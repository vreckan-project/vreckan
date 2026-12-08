//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! BYOVPN (Bring Your Own VPN) — ANT-850.
//!
//! A user supplies their own WireGuard tunnel: they either upload/paste a
//! `.conf` or fill in the fields directly. The non-secret half (endpoint, peer
//! public key, allowed IPs, interface address, label) is persisted in the
//! `vpn_configs` table; the **private key is kept out of the database and the
//! API entirely** and lives as an owner-only `0600` file under
//! [`Settings::byovpn_secrets_dir`] (the on-disk secret store, the same
//! mechanism the E2EE server key uses).
//!
//! At launch, when a session opts in (`use_vpn`), the launch flow reads the
//! key, stages a per-session `wg0.conf` (`0400`) in the secret store, and
//! bind-mounts it read-only into the container. It also sideloads the LSIO
//! docker-mod ([`VPN_MOD_NAME`]) that apt-installs `wireguard-tools` at boot
//! and grants the container `NET_ADMIN`; once the container is ready, the
//! server brings the tunnel up itself via `docker exec -u root wg-quick up
//! wg0` and verifies the handshake ([`bring_up_tunnel`]). This satisfies the
//! security sign-off conditions: the key is never a plaintext launch-form field
//! nor persisted in the DB/API, and it is delivered as a root-only file mount.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sea_orm::sea_query::OnConflict;
use sea_orm::{ActiveValue, ConnectionTrait, EntityTrait, QueryTrait};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::docker_provider::DockerProvider;
use vreckan_acme::e2ee;
use vreckan_auth::auth;
use vreckan_core::entities;
use vreckan_core::settings::Settings;
use vreckan_core::state::AppState;

/// The non-secret half of a BYOVPN profile (mirrors a `vpn_configs` row). The
/// private key is deliberately absent: it is only ever read from the on-disk
/// secret store at launch time.
#[derive(Clone, Debug, Serialize)]
pub struct VpnProfile {
    pub label: String,
    pub endpoint: String,
    pub peer_public_key: String,
    pub allowed_ips: String,
    pub address: String,
}

/// The full parsed `.conf` (includes the secret `private_key` and, when the
/// user's config carries one, the secret peer `psk`).
#[derive(Clone, Debug, Default)]
pub struct ParsedConf {
    pub endpoint: String,
    pub peer_public_key: String,
    pub allowed_ips: String,
    pub address: String,
    pub private_key: String,
    pub psk: String,
}

/// A WireGuard profile has at least one peer; `AllowedIPs` defaults to
/// "everything" when a `.conf` omits it (the common split-tunnel-free case).
const DEFAULT_ALLOWED_IPS: &str = "0.0.0.0/0, ::/0";

/// The LSIO docker-mod sideload name for the in-container WireGuard tool
/// install (ANT-1598). When a session opts in, this mod is bind-mounted at
/// `/mods/{name}` and advertised via `DOCKER_MODS`/`DOCKER_MODS_SIDELOAD`; the
/// image's `run_mods_local` copies it to `/` and its `init-mods-package-install`
/// hook apt-installs the listed packages at boot. That hook is gated ahead of
/// `svc-nginx` in the image's s6 dependency graph, so the `wg` binary is
/// present by the time the container passes its readiness health check.
pub const VPN_MOD_NAME: &str = "vreckan-wg";

/// The single file the mod ships. LSIO's `init-mods-package-install` reads
/// `mod-repo-packages-to-install.list` from the copied-to-`/` mod dir and runs
/// `apt-get install` on the listed packages. We only need `wireguard-tools`
/// (the `wg`/`wg-quick` userland; the kernel module is built-in, no `tun`
/// device is needed).
pub const VPN_MOD_PACKAGE_LIST: &str = "wireguard-tools\n";

/// The LSIO docker-mod that revokes passwordless `sudo` for VPN sessions
/// (ANT-1648 decision 2-A). The kill-switch polices the session's *network*
/// egress; this mod polices the *local* one — without it the image grants the
/// service user `NOPASSWD` root, so anything running in the desktop session can
/// become root without a password (and undo the network posture from inside,
/// e.g. by rewriting `resolv.conf` back). The mod ships a sudoers drop-in that
/// re-states the `%sudo` group rule *without* `NOPASSWD` (drop-ins are read
/// after `/etc/sudoers`, and the last matching rule wins, so the image's
/// passwordless line is superseded) and turns on sudo usage logging. Every
/// VPN session gets it; [`verify_sudo_posture`] fails the session closed when
/// the revocation did not take effect.
pub const SUDO_MOD_NAME: &str = "vreckan-sudo";

/// The package list the sudo mod ships: `sudo` itself (the LSIO images carry
/// it, but the mod must not *depend* on that — the package-install hook is a
/// no-op when it is already present).
pub const SUDO_MOD_PACKAGE_LIST: &str = "sudo\n";

/// The sudoers drop-in the mod ships, at `etc/sudoers.d/vreckan-vpn` (the
/// mod's file tree is copied to `/` by the image's `run_mods_local`, so this
/// lands at `/etc/sudoers.d/vreckan-vpn`). `0440` root-owned is the shape
/// sudo requires — a group/other-writable sudoers file is ignored. Validated
/// live on `lscr.io/linuxserver/firefox:latest` (ANT-1648 V3): the revocation,
/// the log-line shape, and the placement all confirmed; sudo's default log
/// target is `/var/log/sudo-usage.log` inside the container (it does not
/// survive a recreate — recording sudo usage across recreates is a flagged
/// follow-up).
pub const SUDO_DROPIN_CONTENT: &str =
    "%sudo ALL=(ALL:ALL) ALL\nDefaults logfile=/var/log/sudo-usage.log\n";

/// The drop-in's path inside the mod (and, post-copy, inside the container).
pub const SUDO_DROPIN_REL_PATH: &str = "etc/sudoers.d/vreckan-vpn";

/// The service user every LSIO-based image ships, in the `sudo` group by
/// image design (verified: uid 1000, groups include `sudo`). The sudo-posture
/// probe runs as this user — the same identity the desktop session's shell
/// gets.
pub const SERVICE_USER: &str = "abc";

/// Sanitize a username for use as a filename *base* component (mirrors the
/// catalog's `_sanitize_for_filename`). This is lossy — it lowercases, folds
/// `_`/whitespace to `-`, drops other characters, and truncates at 50 chars —
/// so it is only ever used as the human-readable prefix of a secret file name;
/// [`secret_stem`] appends a hash so distinct usernames never collide.
fn sanitize_for_filename(name: &str) -> String {
    let s = name.to_lowercase().trim().to_string();
    let s: String = s
        .split(|c: char| c.is_whitespace() || c == '_')
        .collect::<Vec<_>>()
        .join("-");
    let s: String = s
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    let s = s.chars().take(50).collect::<String>();
    if s.is_empty() {
        "user".to_string()
    } else {
        s
    }
}

/// A collision-free filename stem for one user's secret file (ANT-1551).
///
/// [`sanitize_for_filename`] collapses distinct usernames onto the same base:
/// usernames allow `[A-Za-z0-9_-]`, so `Foo_B` and `Foo-B` both yield `foo-b`,
/// and `ALICE`/`alice` both yield `alice`. Two such accounts sharing a base
/// would share one `<base>.key`/`<base>.psk` file — the later user's save
/// overwrites the earlier user's private key, and the earlier user's tunnel
/// then renders with the other user's key. Suffixing the base with the first
/// 8 hex of `sha256(raw username)` makes the stem unique per account: the raw
/// username is case-sensitive and the store is keyed on it, so any two
/// distinct usernames hash to different 32-bit tags (collision is
/// cryptographically unlikely for a realistic user population).
fn secret_stem(username: &str) -> String {
    let base = sanitize_for_filename(username);
    let digest = Sha256::digest(username.as_bytes());
    let hash: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("{base}-{hash}")
}

/// Resolve the on-disk path of a user's secret file, migrating a legacy
/// (pre-ANT-1551) `<base>`-named file to the collision-free `<base>-<hash>`
/// name on first access so an existing user keeps their key. `ext` is the file
/// suffix without the dot (`"key"` / `"psk"`).
///
/// Migration is best effort: a colliding pair (`Foo_B`/`Foo-B`) shares a
/// single legacy file, so a rename can only rescue one of them; the other
/// finds no file and re-saves (its earlier key was already overwritten by the
/// collision). For a non-colliding account the rename is a one-time move.
fn migrate_secret_file(dir: &std::path::Path, username: &str, ext: &str) -> std::path::PathBuf {
    let new_path = dir.join(format!("{}.{}", secret_stem(username), ext));
    let legacy = dir.join(format!("{}.{}", sanitize_for_filename(username), ext));
    if new_path.exists() {
        // Already on the collision-free name: drop a stray legacy copy so a
        // stale colliding file cannot linger.
        if legacy.exists() {
            if let Err(e) = std::fs::remove_file(&legacy) {
                warn!(
                    "could not remove stray BYOVPN {} file {}: {e}",
                    ext,
                    legacy.display()
                );
            }
        }
    } else if legacy.exists() {
        // First access after the collision fix: move the pre-existing file to
        // its new name, then re-tighten to owner-only.
        if let Err(e) = std::fs::rename(&legacy, &new_path) {
            warn!(
                "could not migrate BYOVPN {} file {} to {}: {e}",
                ext,
                legacy.display(),
                new_path.display()
            );
        } else if let Err(e) = std::fs::set_permissions(&new_path, PermissionsExt::from_mode(0o600))
        {
            warn!(
                "could not tighten migrated {} to 0600: {e}",
                new_path.display()
            );
        }
    }
    new_path
}

// ---------------------------------------------------------------------------
// .conf parsing
// ---------------------------------------------------------------------------

/// Parse a WireGuard `.conf` (INI-ish) into [`ParsedConf`]. Recognizes the
/// `[Interface]` and `[Peer]` sections; only the first `[Peer]` is used (the
/// common single-peer client config). Fails if the private key, peer public
/// key, or endpoint is missing — all three are required to build a tunnel.
pub fn parse_conf(text: &str) -> Result<ParsedConf, String> {
    let mut out = ParsedConf::default();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_lowercase();
            continue;
        }
        let (k, v) = match line.find(['=', ':']) {
            Some(i) => (&line[..i], line[i + 1..].trim()),
            None => continue,
        };
        let key = k.trim().to_lowercase();
        let val = v.to_string();
        match (section.as_str(), key.as_str()) {
            ("interface", "address") => out.address = val,
            ("interface", "privatekey") => out.private_key = val,
            ("peer", "publickey") => out.peer_public_key = val,
            ("peer", "allowedips") => out.allowed_ips = val,
            ("peer", "endpoint") => out.endpoint = val,
            ("peer", "presharedkey") => out.psk = val,
            _ => {}
        }
    }
    if out.peer_public_key.is_empty() {
        return Err("No [Peer] PublicKey found in the configuration.".to_string());
    }
    if out.private_key.is_empty() {
        return Err("No [Interface] PrivateKey found in the configuration.".to_string());
    }
    if out.endpoint.is_empty() {
        return Err("No [Peer] Endpoint found in the configuration.".to_string());
    }
    Ok(out)
}

/// Build a self-contained `wg0.conf` from the (non-secret) profile plus the
/// private key (and, when the user's tunnel is PSK-only, the peer `PreSharedKey`).
/// This is the file mounted read-only into the container; it is the single
/// artifact the image boot mod needs to run `wg-quick up wg0`. The PSK is `None`
/// when the user's `.conf` carried no `PreSharedKey`.
pub fn render_conf(profile: &VpnProfile, private_key: &str, psk: Option<&str>) -> String {
    let allowed = if profile.allowed_ips.trim().is_empty() {
        DEFAULT_ALLOWED_IPS
    } else {
        profile.allowed_ips.as_str()
    };
    let mut s = String::new();
    s.push_str("[Interface]\n");
    if !profile.address.trim().is_empty() {
        s.push_str(&format!("Address = {}\n", profile.address.trim()));
    }
    s.push_str(&format!("PrivateKey = {}\n", private_key.trim()));
    s.push('\n');
    s.push_str("[Peer]\n");
    s.push_str(&format!("PublicKey = {}\n", profile.peer_public_key.trim()));
    s.push_str(&format!("AllowedIPs = {allowed}\n"));
    s.push_str(&format!("Endpoint = {}\n", profile.endpoint.trim()));
    s.push_str("PersistentKeepalive = 25\n");
    if let Some(p) = psk.map(str::trim).filter(|p| !p.is_empty()) {
        s.push_str(&format!("PreSharedKey = {p}\n"));
    }
    s
}

// ---------------------------------------------------------------------------
// On-disk secret store (private key, 0600; per-session conf, 0400)
// ---------------------------------------------------------------------------

/// Owner-only write: a fresh file is created `0600` from the first byte; an
/// existing file (e.g. one left looser by an older version) is rewritten and
/// re-chmodded to `0600`. Mirrors the E2EE server-key writer (ANT-274/ANT-345).
fn write_owner_only(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => file.write_all(content.as_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)?;
            file.write_all(content.as_bytes())?;
            if let Err(c) = std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)) {
                warn!("could not tighten {} to 0600: {c}", path.display());
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// The per-user private-key file path in the secret store.
fn key_file(settings: &Settings, username: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(&settings.byovpn_secrets_dir);
    migrate_secret_file(dir, username, "key")
}

/// Write (or rotate) the user's private key in the secret store (`0600`).
pub fn write_key(settings: &Settings, username: &str, key: &str) -> std::io::Result<()> {
    let path = key_file(settings, username);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        // Best effort: keep the secret-store directory owner-only too.
        let _ = std::fs::set_permissions(parent, PermissionsExt::from_mode(0o700));
    }
    write_owner_only(&path, key)
}

/// Read the user's private key (`None` when unset). The value is trimmed so a
/// trailing newline from the `.conf` does not leak into the rendered config.
pub fn read_key(settings: &Settings, username: &str) -> Option<String> {
    let path = key_file(settings, username);
    std::fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Delete the user's private key file (best effort; a missing file is fine).
pub fn delete_key(settings: &Settings, username: &str) {
    let path = key_file(settings, username);
    if path.exists() {
        if let Err(e) = std::fs::remove_file(&path) {
            warn!("could not delete BYOVPN key {}: {e}", path.display());
        }
    }
}

/// The per-user peer-PSK file path in the secret store. The PSK is a peer
/// secret like the private key, so it lives owner-only (`0600`) next to it and
/// is never persisted in the DB or the API.
fn psk_file(settings: &Settings, username: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(&settings.byovpn_secrets_dir);
    migrate_secret_file(dir, username, "psk")
}

/// Write (or rotate) the user's peer PSK in the secret store (`0600`).
pub fn write_psk(settings: &Settings, username: &str, psk: &str) -> std::io::Result<()> {
    let path = psk_file(settings, username);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        // Best effort: keep the secret-store directory owner-only too.
        let _ = std::fs::set_permissions(parent, PermissionsExt::from_mode(0o700));
    }
    write_owner_only(&path, psk)
}

/// Read the user's peer PSK (`None` when unset). Trimmed so a trailing newline
/// from the `.conf` does not leak into the rendered config.
pub fn read_psk(settings: &Settings, username: &str) -> Option<String> {
    let path = psk_file(settings, username);
    std::fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Delete the user's peer-PSK file (best effort; a missing file is fine).
pub fn delete_psk(settings: &Settings, username: &str) {
    let path = psk_file(settings, username);
    if path.exists() {
        if let Err(e) = std::fs::remove_file(&path) {
            warn!("could not delete BYOVPN PSK {}: {e}", path.display());
        }
    }
}

/// Stage a per-session `wg0.conf` in the secret store, `0400` (owner read-only,
/// so even the secret-store owner cannot write it back). Returns the host path
/// the caller bind-mounts read-only into the container. The file holds the
/// private key, so it must not be left readable by others.
pub fn stage_session_conf(
    settings: &Settings,
    session_id: &str,
    conf: &str,
) -> std::io::Result<std::path::PathBuf> {
    let dir = std::path::Path::new(&settings.byovpn_secrets_dir);
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700));
    let path = dir.join(format!("{session_id}.wg0.conf"));
    match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(&path)
    {
        Ok(mut f) => {
            f.write_all(conf.as_bytes())?;
            Ok(path)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // A same-id session relaunched: rewrite + re-tighten to 0400.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)?;
            f.write_all(conf.as_bytes())?;
            let _ = std::fs::set_permissions(&path, PermissionsExt::from_mode(0o400));
            Ok(path)
        }
        Err(e) => Err(e),
    }
}

/// Remove a staged per-session `wg0.conf` (best effort; called on session stop).
pub fn cleanup_session_conf(settings: &Settings, session_id: &str) {
    let path =
        std::path::Path::new(&settings.byovpn_secrets_dir).join(format!("{session_id}.wg0.conf"));
    if path.exists() {
        if let Err(e) = std::fs::remove_file(&path) {
            warn!(
                "could not delete staged BYOVPN conf {}: {e}",
                path.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// In-container tool install + tunnel bring-up (ANT-1598)
// ---------------------------------------------------------------------------

/// The on-disk location of the in-container WireGuard mod, under the data root
/// so it survives restarts and translates to a daemon-visible host path for the
/// read-only bind mount. This is a *static* resource (the same content for every
/// session) — see [`write_vpn_mod`].
pub fn vpn_mod_dir(settings: &Settings) -> std::path::PathBuf {
    std::path::Path::new(&settings.data_root).join(format!("byovpn_mod/{VPN_MOD_NAME}"))
}

/// Write (or rewrite) `content` to `path` atomically with the default
/// `0644` target mode. See [`write_atomic_mode`] for the mechanism.
pub(crate) fn write_atomic(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    write_atomic_mode(path, content, 0o644)
}

/// Write `content` to `path` **atomically** with an explicit target `mode`
/// (ANT-1598 F3; the mode parameter is ANT-1648 — the sudoers drop-in must
/// land `0440` or sudo ignores it).
///
/// A uniquely-named temp file in the same directory, written, synced, chmodded,
/// then `rename`d over the target. `rename` is atomic within a filesystem, so
/// a reader sees either the old or the new file, never a partial one — which
/// matters because these files drive container boot (a torn
/// `mod-repo-packages-to-install.list` boots the container with a half-written
/// package list) and kernel state (a torn ruleset fails `nft -f`). The temp
/// name carries a per-process counter, so concurrent writers in one process
/// never collide; `create_new` makes a collision an error rather than a silent
/// clobber.
fn write_atomic_mode(path: &std::path::Path, content: &str, mode: u32) -> std::io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{stem}.{seq}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::set_permissions(&tmp, PermissionsExt::from_mode(mode)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Ensure the in-container WireGuard mod exists on disk and return its
/// directory. The mod is a static resource shared by every session, so this is
/// idempotent: it creates the dir and writes `mod-repo-packages-to-install.list`
/// only when absent or when the content differs (keeping an upgraded binary's
/// package list in sync). The write is atomic ([`write_atomic`]) so a concurrent
/// launch can never leave a torn package list behind.
pub fn write_vpn_mod(settings: &Settings) -> std::io::Result<std::path::PathBuf> {
    let dir = vpn_mod_dir(settings);
    std::fs::create_dir_all(&dir)?;
    let list_path = dir.join("mod-repo-packages-to-install.list");
    let existing = std::fs::read_to_string(&list_path).ok();
    if existing.as_deref() != Some(VPN_MOD_PACKAGE_LIST) {
        write_atomic(&list_path, VPN_MOD_PACKAGE_LIST)?;
    }
    Ok(dir)
}

/// The on-disk location of the sudo-revocation mod, alongside [`vpn_mod_dir`]
/// under the data root (static resource, shared by every session).
pub fn sudo_mod_dir(settings: &Settings) -> std::path::PathBuf {
    std::path::Path::new(&settings.data_root).join(format!("byovpn_mod/{SUDO_MOD_NAME}"))
}

/// Ensure the sudo-revocation mod exists on disk and return its directory
/// (ANT-1648 2-A). Mirrors [`write_vpn_mod`]: idempotent, atomic writes, only
/// rewriting when the content (or, for the drop-in, the mode) drifted — the
/// drop-in must be `0440` root-owned or sudo ignores it, and a stale looser
/// mode from an older writer is corrected on the next launch.
pub fn write_sudo_mod(settings: &Settings) -> std::io::Result<std::path::PathBuf> {
    let dir = sudo_mod_dir(settings);
    std::fs::create_dir_all(&dir)?;
    let list_path = dir.join("mod-repo-packages-to-install.list");
    let existing = std::fs::read_to_string(&list_path).ok();
    if existing.as_deref() != Some(SUDO_MOD_PACKAGE_LIST) {
        write_atomic(&list_path, SUDO_MOD_PACKAGE_LIST)?;
    }
    let dropin_path = dir.join(SUDO_DROPIN_REL_PATH);
    if let Some(parent) = dropin_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let drifts = match (
        std::fs::read_to_string(&dropin_path),
        std::fs::metadata(&dropin_path),
    ) {
        (Ok(content), Ok(meta)) => {
            use std::os::unix::fs::PermissionsExt;
            content != SUDO_DROPIN_CONTENT || meta.permissions().mode() & 0o7777 != 0o440
        }
        _ => true,
    };
    if drifts {
        write_atomic_mode(&dropin_path, SUDO_DROPIN_CONTENT, 0o440)?;
    }
    Ok(dir)
}

/// The slice of a container runtime the tunnel bring-up needs (ANT-1598).
///
/// [`DockerProvider`] implements it; the bring-up below is generic over it so
/// the fail-closed invariant — a session is never `ready` without a verified
/// handshake — is covered in CI by a scripted fake rather than only by the live
/// two-container harness. `container_exec` mirrors
/// [`DockerProvider::container_exec`]: `Some((exit_code, combined
/// stdout+stderr))`, or `None` when the exec infrastructure itself failed
/// (daemon error, no output stream), which callers read as "inconclusive".
///
/// The `async fn` in trait is deliberate — the lint's own note endorses
/// suppressing it for traits used only in-crate: the only implementors are
/// [`DockerProvider`] and the test fake, and the future's `Send`-ness is
/// proven at the `tokio::spawn` sites by monomorphization (`P =
/// DockerProvider`; bollard's futures are `Send`).
#[allow(async_fn_in_trait)]
pub trait ContainerExec {
    async fn container_exec(
        &self,
        container_id: &str,
        cmd: &[String],
        user: Option<&str>,
    ) -> Option<(i64, String)>;
}

impl ContainerExec for DockerProvider {
    async fn container_exec(
        &self,
        container_id: &str,
        cmd: &[String],
        user: Option<&str>,
    ) -> Option<(i64, String)> {
        DockerProvider::container_exec(self, container_id, cmd, user).await
    }
}

/// Poll `docker exec -u root wg --version` until the tool the mod installed is
/// present, bounded by `budget`. Returns the reported version on success or a
/// reason string on timeout. The container has already passed its nginx
/// readiness check (which the image's s6 graph gates behind the mod's
/// apt-install), so this normally returns on the first probe; the bounded poll
/// is a defensive margin for slow/odd images.
async fn wait_for_wg_tool<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    budget: Duration,
) -> Result<String, String> {
    let start = std::time::Instant::now();
    let mut last: String;
    loop {
        last = match provider
            .container_exec(
                container_id,
                &["wg".into(), "--version".into()],
                Some("root"),
            )
            .await
        {
            Some((0, out)) => return Ok(out.trim().to_string()),
            Some((code, out)) => format!("wg --version exited {code}: {}", out.trim()),
            None => "wg --version produced no exec result".to_string(),
        };
        if start.elapsed() >= budget {
            return Err(last);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Bring the `wg0` tunnel up from the staged `/etc/wireguard/wg0.conf` and wait
/// for a completed WireGuard handshake, bounded by `budget`.
///
/// `wg-quick up wg0` creates the net device, applies the conf, and (for a
/// client with a known `Endpoint`) initiates the handshake. It manages
/// **addresses and routes only** — it adds no firewall/`nftables` rules; the
/// host-side kill-switch is a separate layer ([`crate::vpn_fw`], applied by
/// the caller once the handshake is verified).
/// All of that needs `NET_ADMIN` + root, so it runs via `docker exec -u root`.
/// `wg-quick` is not idempotent (a second `up` on an already-up device exits
/// non-zero), so an existing `wg0` with a peer is left alone and we go straight
/// to the handshake poll.
async fn wait_for_handshake<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    budget: Duration,
) -> Result<String, String> {
    let already_up = provider
        .container_exec(
            container_id,
            &["wg".into(), "show".into(), "wg0".into()],
            Some("root"),
        )
        .await
        .map(|(code, out)| code == 0 && out.contains("peer:"))
        .unwrap_or(false);
    if !already_up {
        match provider
            .container_exec(
                container_id,
                &["wg-quick".into(), "up".into(), "wg0".into()],
                Some("root"),
            )
            .await
        {
            Some((0, _)) => {}
            Some((code, out)) => {
                return Err(format!(
                    "wg-quick up wg0 failed (exit {code}): {}",
                    out.trim()
                ))
            }
            None => return Err("wg-quick up wg0 produced no exec result".into()),
        }
    }

    let start = std::time::Instant::now();
    let mut last_out: String;
    loop {
        last_out = match provider
            .container_exec(
                container_id,
                &["wg".into(), "show".into(), "wg0".into()],
                Some("root"),
            )
            .await
        {
            Some((0, out)) if out.contains("latest handshake") => return Ok(out),
            Some((0, out)) => out,
            Some((code, out)) => format!("wg show wg0 exited {code}: {out}"),
            None => "wg show wg0 produced no exec result".to_string(),
        };
        if start.elapsed() >= budget {
            return Err(format!(
                "the WireGuard handshake did not complete within {}: {last_out}",
                budget.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Per-step budgets for the server-side bring-up (ANT-1598). Each step is
/// bounded so a hung container fails the launch instead of blocking the
/// background readiness task forever.
const TOOL_BUDGET: Duration = Duration::from_secs(30);
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(30);

/// Budget for the sudo-posture probe (ANT-1648 2-A). The mod applies at boot,
/// ahead of the readiness gate, so the probe normally passes on its first
/// attempt; the bounded poll is the same defensive margin
/// [`wait_for_wg_tool`] uses, and only inconclusive outcomes (an odd exit code,
/// a missing exec result) are retried within it — the verdicts that fail
/// closed return immediately.
const SUDO_PROBE_BUDGET: Duration = Duration::from_secs(15);

/// Point the container's DNS at the operator-chosen resolver (ANT-1648 V1).
///
/// Why this exists: with the Docker embedded resolver, the session's queries
/// are relayed by dockerd **from the host network namespace**, so they never
/// traverse the host's `forward` hook — the kill-switch cannot see or filter
/// them, and their answers bypass the tunnel (validated live: the embedded
/// resolver leaks, the rewrite fails closed). Rewriting `resolv.conf` to the
/// configured resolver makes the queries ordinary forwarded traffic the
/// kill-switch can allow (and, under a full-tunnel `AllowedIPs`, ride the
/// tunnel itself).
///
/// The rewrite runs server-side via exec rather than as a `wg-quick`
/// `PostUp` hook so the mechanism is exactly the one validated live (ANT-1648
/// V1) and unit-testable through [`ContainerExec`]. It is idempotent (a flap
/// re-runs it; the backup is copied **only when absent**, so a recreate
/// preserves the original resolver config instead of clobbering it with the
/// already-rewritten file) and needs no restore path: session stop destroys
/// the container, taking both files with it. `resolver` must be a validated IP
/// literal — it is interpolated into a shell command, and an IP has no
/// metacharacters. A hostname resolver would itself need DNS, which is what
/// this setting exists to control.
async fn rewrite_container_dns<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    resolver: &str,
) -> Result<(), String> {
    let resolver_ip = resolver
        .parse::<std::net::IpAddr>()
        .map_err(|e| format!("byovpn_dns_resolver '{resolver}' is not a valid IP address: {e}"))?;
    let script = format!(
        "[ -f /etc/resolv.conf.vreckan-bak ] || cp /etc/resolv.conf /etc/resolv.conf.vreckan-bak 2>/dev/null; \
printf 'nameserver {resolver_ip}\\noptions timeout:1 attempts:2\\n' > /etc/resolv.conf"
    );
    match provider
        .container_exec(
            container_id,
            &["sh".into(), "-c".into(), script],
            Some("root"),
        )
        .await
    {
        Some((0, _)) => Ok(()),
        Some((code, out)) => Err(format!(
            "the container DNS rewrite to {resolver_ip} failed (exit {code}): {}",
            out.trim()
        )),
        None => Err("the container DNS rewrite produced no exec result".into()),
    }
}

/// Verify the sudo posture the [`SUDO_MOD_NAME`] mod must have produced
/// (ANT-1648 2-A): the service user ([`SERVICE_USER`]) must **not** have
/// passwordless sudo.
///
/// Verdicts (fail closed — anything that is not a proven revocation fails the
/// session):
///
/// * exit `0` — passwordless sudo is still granted: the mod did not apply.
///   Loud, immediate failure.
/// * exit `127`/`126` — the `sudo` binary is absent or not executable: the
///   mod's package install failed. Loud, immediate failure.
/// * exit `1` **and** the output mentions a password (the validated shape is
///   `sudo: a password is required`) — revoked: pass. The strict output check
///   matters: a sudoers *parse error* also exits 1, and a user missing from
///   sudoers entirely also exits 1 — neither proves the revocation took, so
///   both are treated as inconclusive rather than passed.
/// * anything else (odd codes, `None` exec infrastructure) — retried within
///   [`SUDO_PROBE_BUDGET`], then failed with the last outcome surfaced.
async fn verify_sudo_posture<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    budget: Duration,
) -> Result<(), String> {
    let start = std::time::Instant::now();
    let mut last: String;
    loop {
        last = match provider
            .container_exec(
                container_id,
                &["sudo".into(), "-n".into(), "true".into()],
                Some(SERVICE_USER),
            )
            .await
        {
            Some((0, _)) => {
                return Err(
                    "passwordless sudo is still granted to the service user — the vreckan-sudo mod did not apply (check DOCKER_MODS and the container's mod-install log)".to_string(),
                )
            }
            Some((127, out)) => {
                return Err(format!(
                    "sudo is absent from the container (exit 127: {}) — the vreckan-sudo mod's package install failed",
                    out.trim()
                ))
            }
            Some((126, out)) => {
                return Err(format!(
                    "sudo is not executable in the container (exit 126: {}) — the vreckan-sudo mod is broken",
                    out.trim()
                ))
            }
            Some((1, out)) if out.to_lowercase().contains("password") => return Ok(()),
            Some((code, out)) => format!("sudo probe exited {code}: {}", out.trim()),
            None => "sudo probe produced no exec result".to_string(),
        };
        if start.elapsed() >= budget {
            return Err(format!(
                "the sudo posture could not be verified within {}: {last}",
                budget.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Establish the in-container WireGuard tunnel for a ready container and
/// verify the handshake (ANT-1598), then verify the session's remaining
/// security posture (ANT-1648): the optional container DNS rewrite and the
/// sudo-revocation probe. This is the server-side counterpart to the mod
/// install: once the container is ready we (1) confirm the `wg` tool the mod
/// apt-installed is present, (2) bring `wg0` up as root from the staged conf,
/// (3) confirm a live handshake, (4) point the container's DNS at the
/// configured resolver (when one is set), and (5) confirm passwordless sudo is
/// revoked. Fail-closed: any step that does not succeed within its budget
/// yields an `Err` the caller turns into a failed session.
///
/// `dns_resolver` is the trimmed [`Settings::byovpn_dns_resolver`] value
/// (`None`/empty = leave the container on the Docker embedded resolver, whose
/// queries bypass the host-side kill-switch — the documented residual).
///
/// The host-side egress enforcement itself lives in [`crate::vpn_fw`] (the
/// kill-switch ruleset is applied by the caller right after this returns — it
/// needs the session identity and container IP, which this function does not).
///
/// Generic over [`ContainerExec`] so the invariant is testable without a Docker
/// daemon (ANT-1598 F6); [`DockerProvider`] is the only production implementor.
pub async fn bring_up_tunnel<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    session_id: &str,
    dns_resolver: Option<&str>,
) -> Result<(), String> {
    bring_up_tunnel_with_budgets(
        provider,
        container_id,
        session_id,
        TOOL_BUDGET,
        HANDSHAKE_BUDGET,
        SUDO_PROBE_BUDGET,
        dns_resolver,
    )
    .await
}

/// [`bring_up_tunnel`] with the per-step budgets injectable (ANT-1598 F6): the
/// unit tests drive the same state machine with zero budgets so every
/// fail-closed path is covered without wall-clock waits.
async fn bring_up_tunnel_with_budgets<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    session_id: &str,
    tool_budget: Duration,
    handshake_budget: Duration,
    sudo_budget: Duration,
    dns_resolver: Option<&str>,
) -> Result<(), String> {
    let version = wait_for_wg_tool(provider, container_id, tool_budget).await?;
    info!("[{session_id}] BYOVPN: wg tool present in container ({version}); bringing up wg0");
    wait_for_handshake(provider, container_id, handshake_budget).await?;
    info!("[{session_id}] BYOVPN: wg0 handshake complete");
    if let Some(resolver) = dns_resolver.map(str::trim).filter(|r| !r.is_empty()) {
        rewrite_container_dns(provider, container_id, resolver).await?;
        info!("[{session_id}] BYOVPN: container DNS pointed at the configured resolver");
    }
    verify_sudo_posture(provider, container_id, sudo_budget).await?;
    info!("[{session_id}] BYOVPN: sudo posture verified (passwordless sudo revoked)");
    Ok(())
}

// ---------------------------------------------------------------------------
// Tunnel-lifetime monitoring (ANT-1645)
// ---------------------------------------------------------------------------

/// The verdict of one `wg show wg0` probe against the staleness threshold
/// (ANT-1645). The session-lifetime monitor classifies every ready VPN
/// session's tunnel with this; the bring-up path above stays fail-closed on
/// its own (it requires a verified handshake before `ready` — this only
/// watches what happens afterwards).
#[derive(Clone, Debug, PartialEq)]
pub enum TunnelHealth {
    /// The last handshake completed within the threshold: the tunnel is
    /// proven live.
    Healthy,
    /// The device is up but the handshake is older than the threshold, or its
    /// age is unparseable, or the peer has no completed handshake at all: the
    /// tunnel is configured but not proven live. Carries the operator-facing
    /// reason, which becomes the session's `vpn_stale_detail`.
    Stale(String),
    /// The device is gone or has no peer configured: container traffic would
    /// egress directly, breaking the BYOVPN promise. Carries the reason.
    Dead(String),
    /// The exec infrastructure itself failed (daemon error, no output
    /// stream): inconclusive. The monitor skips the session for this tick
    /// rather than marking a healthy tunnel dead on a dead daemon.
    Inconclusive,
}

/// Parse a WireGuard handshake age as `wg show` prints it into a [`Duration`].
///
/// wireguard-tools renders the age with `print_time_diff`: `3 seconds ago`,
/// `1 minute, 23 seconds ago`, `2 hours, 13 minutes ago`, `1 day, 3 hours
/// ago` (singular/plural per quantity, comma+space separated). The parser
/// sums every `<integer> <unit>` pair it finds and tolerates the exact
/// separator layout; `None` means no recognizable unit appeared, which the
/// classifier reads as "unparseable" — deliberately treated as stale, never
/// as healthy (fail-visible, ANT-1598's posture).
pub fn parse_handshake_age(text: &str) -> Option<Duration> {
    let bytes = text.as_bytes();
    let mut total: u64 = 0;
    let mut found = false;
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let Ok(num) = text[num_start..i].parse::<u64>() else {
            return None;
        };
        // Skip the separator between the quantity and its unit.
        let mut j = i;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b',') {
            j += 1;
        }
        let word_start = j;
        while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
            j += 1;
        }
        let word = &text[word_start..j].to_ascii_lowercase();
        let unit_secs: u64 = if word.starts_with("second") {
            1
        } else if word.starts_with("minute") {
            60
        } else if word.starts_with("hour") {
            3600
        } else if word.starts_with("day") {
            86400
        } else {
            // A digit run not followed by a known unit: not a handshake-age
            // component, so the whole text is unparseable.
            return None;
        };
        total = total.saturating_add(num.saturating_mul(unit_secs));
        found = true;
        i = j;
    }
    if found {
        Some(Duration::from_secs(total))
    } else {
        None
    }
}

/// Classify one `wg show wg0` exec result (mirroring [`DockerProvider::
/// container_exec`]: `Some((exit_code, output))`, or `None` when the exec
/// infrastructure itself failed) against the staleness `threshold`.
///
/// The observable outcomes map onto the BYOVPN promise:
/// - exit 0 + a `latest handshake` line within the threshold →
///   [`TunnelHealth::Healthy`];
/// - exit 0 + a peer but a handshake older than the threshold, no handshake
///   line at all, or an unparseable age → [`TunnelHealth::Stale`]: the
///   device is configured but not proven live;
/// - non-zero exit (the device is gone: `rtlink error: No such device`) or
///   exit 0 with no peer at all → [`TunnelHealth::Dead`]: traffic would
///   egress directly.
pub fn classify_wg_show(exec: Option<(i64, String)>, threshold: Duration) -> TunnelHealth {
    let Some((code, out)) = exec else {
        return TunnelHealth::Inconclusive;
    };
    if code != 0 {
        return TunnelHealth::Dead(format!("wg show wg0 exited {code}: {}", out.trim()));
    }
    let Some(line) = out.lines().find(|l| l.trim_start().starts_with("latest handshake:"))
    else {
        // No handshake line: a peer that never handshaken (post-bring-up that
        // means the device state was reset) is stale; no peer at all is dead.
        return if out.contains("peer:") {
            TunnelHealth::Stale("the peer has no completed handshake".to_string())
        } else {
            TunnelHealth::Dead("wg0 has no peer configured".to_string())
        };
    };
    let age_text = line
        .trim_start()
        .strip_prefix("latest handshake:")
        .unwrap_or_default()
        .trim()
        .trim_end_matches("ago")
        .trim();
    match parse_handshake_age(age_text) {
        Some(age) if age <= threshold => TunnelHealth::Healthy,
        Some(_) => TunnelHealth::Stale(format!(
            "the last handshake was {age_text} ago (threshold {}s)",
            threshold.as_secs()
        )),
        None => TunnelHealth::Stale(format!("the last handshake age is unparseable ({age_text:?})")),
    }
}

/// Probe a session container's tunnel liveness: one `wg show wg0` as root
/// through the same [`ContainerExec`] seam the bring-up uses, classified
/// against `threshold`. This is the monitoring half of ANT-1645 — the
/// bring-up half ([`bring_up_tunnel`]) is fail-closed at launch; this watches
/// the tunnel for the lifetime of the session.
pub async fn probe_tunnel_health<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    threshold: Duration,
) -> TunnelHealth {
    let exec = provider
        .container_exec(
            container_id,
            &["wg".into(), "show".into(), "wg0".into()],
            Some("root"),
        )
        .await;
    classify_wg_show(exec, threshold)
}

/// The handshake re-establishment budget for one recovery attempt
/// (ANT-1645): after `wg-quick up`, a reachable peer completes its handshake
/// within a round trip or two; 15s is a generous margin that still bounds a
/// dead endpoint's retry storm.
const RECOVERY_HANDSHAKE_BUDGET: Duration = Duration::from_secs(15);

/// Re-establish a degraded or torn-down tunnel (ANT-1645): `wg-quick down
/// wg0` (best effort — the device may already be gone, and `wg-quick down` on
/// a missing device exits non-zero) then `wg-quick up wg0` from the still
/// bind-mounted staged conf, then a bounded poll for a FRESH handshake.
///
/// The down/up pair destroys and recreates the net device, so any
/// `latest handshake` line the poll sees is necessarily post-recovery — the
/// `contains` check is sound here exactly as it is in the bring-up.
/// Deliberately does NOT restart the container: the tunnel is a userspace
/// device inside it, and a restart would drop the session's app state to fix
/// a network-layer problem (the user-facing recreate path remains the escape
/// hatch). `Err` carries the operator-facing failure reason.
pub async fn recover_tunnel<P: ContainerExec>(
    provider: &P,
    container_id: &str,
) -> Result<(), String> {
    recover_tunnel_with_budget(provider, container_id, RECOVERY_HANDSHAKE_BUDGET).await
}

/// [`recover_tunnel`] with the handshake budget injectable, mirroring
/// [`bring_up_tunnel_with_budgets`]: the unit tests drive the same state
/// machine with zero budgets so the timeout path is covered without
/// wall-clock waits.
async fn recover_tunnel_with_budget<P: ContainerExec>(
    provider: &P,
    container_id: &str,
    budget: Duration,
) -> Result<(), String> {
    // Best-effort teardown: a missing device (the Dead shape) makes this
    // fail, which is exactly what the `up` step needs to succeed next.
    let _ = provider
        .container_exec(
            container_id,
            &["wg-quick".into(), "down".into(), "wg0".into()],
            Some("root"),
        )
        .await;
    match provider
        .container_exec(
            container_id,
            &["wg-quick".into(), "up".into(), "wg0".into()],
            Some("root"),
        )
        .await
    {
        Some((0, _)) => {}
        Some((code, out)) => {
            return Err(format!("wg-quick up wg0 failed (exit {code}): {}", out.trim()))
        }
        None => return Err("wg-quick up wg0 produced no exec result".into()),
    }
    let start = std::time::Instant::now();
    let mut last_out: String;
    loop {
        last_out = match provider
            .container_exec(
                container_id,
                &["wg".into(), "show".into(), "wg0".into()],
                Some("root"),
            )
            .await
        {
            Some((0, out)) if out.contains("latest handshake") => return Ok(()),
            Some((0, out)) => out,
            Some((code, out)) => format!("wg show wg0 exited {code}: {out}"),
            None => "wg show wg0 produced no exec result".to_string(),
        };
        if start.elapsed() >= budget {
            return Err(format!(
                "the WireGuard handshake did not re-establish within {}: {last_out}",
                budget.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

// ---------------------------------------------------------------------------
// Profile store (`vpn_configs`)
// ---------------------------------------------------------------------------

/// Load the user's non-secret profile (`None` when not configured).
pub async fn load_profile(state: &AppState, username: &str) -> Option<VpnProfile> {
    let row = entities::vpn_config::Entity::find_by_id(username.to_string())
        .one(&state.db.conn)
        .await
        .ok()?;
    row.map(|r| VpnProfile {
        label: r.label,
        endpoint: r.endpoint,
        peer_public_key: r.peer_public_key,
        allowed_ips: r.allowed_ips,
        address: r.address,
    })
}

/// Insert-or-update the user's non-secret profile. The private key is never
/// written here (see the secret store).
pub async fn store_profile(
    state: &AppState,
    username: &str,
    profile: &VpnProfile,
) -> Result<(), sea_orm::DbErr> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let existing = entities::vpn_config::Entity::find_by_id(username.to_string())
        .one(&state.db.conn)
        .await
        .ok()
        .flatten();
    let created_at = existing
        .as_ref()
        .map(|r| r.created_at)
        .filter(|c| *c > 0)
        .unwrap_or(now);
    let am = entities::vpn_config::ActiveModel {
        username: ActiveValue::Set(username.to_string()),
        label: ActiveValue::Set(profile.label.clone()),
        endpoint: ActiveValue::Set(profile.endpoint.clone()),
        peer_public_key: ActiveValue::Set(profile.peer_public_key.clone()),
        allowed_ips: ActiveValue::Set(profile.allowed_ips.clone()),
        address: ActiveValue::Set(profile.address.clone()),
        created_at: ActiveValue::Set(created_at),
        updated_at: ActiveValue::Set(now),
    };
    let stmt = entities::vpn_config::Entity::insert(am)
        .on_conflict(
            OnConflict::column(entities::vpn_config::Column::Username)
                .update_column(entities::vpn_config::Column::Label)
                .update_column(entities::vpn_config::Column::Endpoint)
                .update_column(entities::vpn_config::Column::PeerPublicKey)
                .update_column(entities::vpn_config::Column::AllowedIps)
                .update_column(entities::vpn_config::Column::Address)
                .update_column(entities::vpn_config::Column::UpdatedAt)
                .to_owned(),
        )
        .build(state.db.conn.get_database_backend());
    state.db.conn.execute_raw(stmt).await?;
    Ok(())
}

/// Delete the user's profile row (the key file is removed separately).
pub async fn delete_profile(state: &AppState, username: &str) -> Result<(), sea_orm::DbErr> {
    entities::vpn_config::Entity::delete_by_id(username.to_string())
        .exec(&state.db.conn)
        .await?;
    Ok(())
}

// The launch-time hook is orchestrated from `catalog.rs::launch_common` (async):
// it `await`s [`load_profile`], reads the key via [`read_key`], renders the
// config with [`render_conf`], stages the per-session `0400` file with
// [`stage_session_conf`] (file I/O, run off the reactor), then adds the
// read-only container mount and the `VRECKAN_VPN` env flag itself. The
// primitives above are its building blocks.

// ---------------------------------------------------------------------------
// HTTP handlers (E2EE-encrypted, token-authenticated; mounted under /api)
// ---------------------------------------------------------------------------

/// The non-secret view returned to the client (the key and PSK are never
/// returned; only booleans).
#[derive(Serialize)]
pub struct VpnStatus {
    pub has_key: bool,
    /// A peer `PreSharedKey` is stored for this tunnel (the value itself is
    /// never exposed through the API).
    pub has_psk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<VpnProfile>,
}

/// Body for `PUT /api/vpn`. Either a raw `.conf` (`config`) or the explicit
/// fields; an optional `key` (the private key) is accepted for create/rotation.
#[derive(Deserialize)]
pub struct VpnPutRequest {
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default)]
    pub allowed_ips: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    /// An optional peer `PreSharedKey` (create/rotation). When a `.conf` is
    /// provided and carries a PSK it wins; this field covers the explicit-field
    /// form and PSK rotation. A blank value keeps the stored PSK (mirrors `key`).
    #[serde(default)]
    pub psk: Option<String>,
}

fn auth_error_response(e: &vreckan_auth::user_manager::UserError) -> Response {
    (
        StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(serde_json::json!({ "detail": e.to_string() })),
    )
        .into_response()
}

/// `GET /api/vpn` — the caller's VPN status (profile + whether a key is set).
pub async fn get_vpn(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return auth_error_response(&e),
    };
    let uname = user.record.username;
    let has_key = read_key(&state.settings, &uname).is_some();
    let has_psk = read_psk(&state.settings, &uname).is_some();
    let profile = load_profile(&state, &uname).await;
    e2ee::encrypt_response(
        &state,
        &headers,
        StatusCode::OK,
        serde_json::to_value(&VpnStatus {
            has_key,
            has_psk,
            profile,
        })
        .unwrap_or_default(),
    )
    .await
}

/// `PUT /api/vpn` — create / update / rotate the caller's VPN.
pub async fn put_vpn(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return auth_error_response(&e),
    };
    let uname = user.record.username;
    let decrypted = match e2ee::decrypt_request_body(&state, &headers, body).await {
        Ok(v) => v,
        Err((s, d)) => {
            return e2ee::encrypt_response(&state, &headers, s, serde_json::json!({ "detail": d }))
                .await
        }
    };
    let req: VpnPutRequest = match serde_json::from_value(decrypted) {
        Ok(r) => r,
        Err(e) => {
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "detail": format!("Invalid request body: {e}") }),
            )
            .await
        }
    };

    // Start from a parsed .conf when provided, then layer any explicit field
    // overrides on top (an explicit empty string does not clear a parsed value;
    // only a non-empty explicit value wins).
    let mut parsed = match &req.config {
        Some(c) if !c.trim().is_empty() => match parse_conf(c) {
            Ok(p) => p,
            Err(msg) => {
                return e2ee::encrypt_response(
                    &state,
                    &headers,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    serde_json::json!({ "detail": msg }),
                )
                .await
            }
        },
        _ => ParsedConf::default(),
    };
    if let Some(v) = &req.endpoint {
        if !v.trim().is_empty() {
            parsed.endpoint = v.trim().to_string();
        }
    }
    if let Some(v) = &req.peer_public_key {
        if !v.trim().is_empty() {
            parsed.peer_public_key = v.trim().to_string();
        }
    }
    if let Some(v) = &req.allowed_ips {
        if !v.trim().is_empty() {
            parsed.allowed_ips = v.trim().to_string();
        }
    }
    if let Some(v) = &req.address {
        if !v.trim().is_empty() {
            parsed.address = v.trim().to_string();
        }
    }

    if parsed.endpoint.is_empty() || parsed.peer_public_key.is_empty() {
        let msg = if parsed.endpoint.is_empty() {
            "Endpoint is required.".to_string()
        } else {
            "Peer public key is required.".to_string()
        };
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::UNPROCESSABLE_ENTITY,
            serde_json::json!({ "detail": msg }),
        )
        .await;
    }

    // The private key: from the .conf, or an explicit `key` (create/rotation).
    // When neither is present, an existing key is kept (a non-key update).
    let incoming_key = if !parsed.private_key.trim().is_empty() {
        Some(parsed.private_key.trim().to_string())
    } else {
        req.key
            .as_deref()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
    };
    if let Some(k) = &incoming_key {
        if let Err(e) = write_key(&state.settings, &uname, k) {
            warn!("[{uname}] Failed to write BYOVPN key: {e}");
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "detail": "Failed to store the VPN key." }),
            )
            .await;
        }
    }
    let has_key = read_key(&state.settings, &uname).is_some();
    if !has_key {
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::UNPROCESSABLE_ENTITY,
            serde_json::json!({ "detail": "A private key is required (upload a .conf or provide the key)." }),
        )
        .await;
    }

    // The peer PreSharedKey: from the .conf, or an explicit `psk` (create/
    // rotation). Fail closed — if a PSK is supplied but cannot be stored in the
    // secret store, do not save the profile (a PSK-only tunnel would otherwise
    // come up broken with no signal). A `.conf` that carries no PSK clears a
    // previously stored one; explicit-field edits without a PSK keep it.
    let incoming_psk = if !parsed.psk.trim().is_empty() {
        Some(parsed.psk.trim().to_string())
    } else {
        req.psk
            .as_deref()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
    };
    if let Some(p) = &incoming_psk {
        if let Err(e) = write_psk(&state.settings, &uname, p) {
            warn!("[{uname}] Failed to write BYOVPN PSK: {e}");
            return e2ee::encrypt_response(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "detail": "Failed to store the VPN pre-shared key." }),
            )
            .await;
        }
    } else if req
        .config
        .as_deref()
        .map(|c| !c.trim().is_empty())
        .unwrap_or(false)
        && read_psk(&state.settings, &uname).is_some()
    {
        delete_psk(&state.settings, &uname);
    }
    let has_psk = read_psk(&state.settings, &uname).is_some();

    // Derive the label: an explicit one wins; otherwise the endpoint host.
    let label = match &req.label {
        Some(l) if !l.trim().is_empty() => l.trim().to_string(),
        _ => parsed
            .endpoint
            .split(':')
            .next()
            .unwrap_or("VPN")
            .trim()
            .to_string(),
    };
    let profile = VpnProfile {
        label,
        endpoint: parsed.endpoint,
        peer_public_key: parsed.peer_public_key,
        allowed_ips: if parsed.allowed_ips.trim().is_empty() {
            DEFAULT_ALLOWED_IPS.to_string()
        } else {
            parsed.allowed_ips.trim().to_string()
        },
        address: parsed.address,
    };
    if let Err(e) = store_profile(&state, &uname, &profile).await {
        warn!("[{uname}] Failed to store BYOVPN profile: {e}");
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "detail": "Failed to save the VPN configuration." }),
        )
        .await;
    }
    info!(
        "[{uname}] BYOVPN profile saved (endpoint {})",
        profile.endpoint
    );
    e2ee::encrypt_response(
        &state,
        &headers,
        StatusCode::OK,
        serde_json::to_value(&VpnStatus {
            has_key: true,
            has_psk,
            profile: Some(profile),
        })
        .unwrap_or_default(),
    )
    .await
}

/// `DELETE /api/vpn` — revoke the caller's VPN (key file + PSK file + profile
/// row).
pub async fn delete_vpn(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let user = match auth::verify_token(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return auth_error_response(&e),
    };
    let uname = user.record.username;
    let _ = e2ee::decrypt_request_body(&state, &headers, body).await;
    delete_key(&state.settings, &uname);
    delete_psk(&state.settings, &uname);
    if let Err(e) = delete_profile(&state, &uname).await {
        warn!("[{uname}] Failed to delete BYOVPN profile: {e}");
        return e2ee::encrypt_response(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "detail": "Failed to remove the VPN configuration." }),
        )
        .await;
    }
    info!("[{uname}] BYOVPN revoked");
    e2ee::encrypt_response(
        &state,
        &headers,
        StatusCode::OK,
        serde_json::to_value(&VpnStatus {
            has_key: false,
            has_psk: false,
            profile: None,
        })
        .unwrap_or_default(),
    )
    .await
}

/// The BYOVPN router (mounted under `/api` alongside the catalog routes).
pub fn vpn_router() -> Router<AppState> {
    Router::new().route("/vpn", get(get_vpn).put(put_vpn).delete(delete_vpn))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conf() -> &'static str {
        "[Interface]
Address = 10.66.0.2/32
PrivateKey = aaaa-bbbb-cccc-dddd

[Peer]
PublicKey = eeee-ffff-0000-1111
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.com:51820
"
    }

    #[test]
    fn parse_conf_reads_required_fields() {
        let p = parse_conf(sample_conf()).unwrap();
        assert_eq!(p.endpoint, "vpn.example.com:51820");
        assert_eq!(p.peer_public_key, "eeee-ffff-0000-1111");
        assert_eq!(p.address, "10.66.0.2/32");
        assert_eq!(p.private_key, "aaaa-bbbb-cccc-dddd");
        // No PSK in the sample: the field is empty, not silently "keyless".
        assert_eq!(p.psk, "");
    }

    #[test]
    fn parse_conf_reads_presharedkey() {
        let conf = format!("{}PreSharedKey = psk-1234\n", sample_conf());
        let p = parse_conf(&conf).unwrap();
        // A PreSharedKey line is now captured rather than dropped.
        assert_eq!(p.psk, "psk-1234");
    }

    #[test]
    fn parse_conf_still_requires_key() {
        let no_key = "[Peer]\nPublicKey = eeee-ffff-0000-1111\nEndpoint = vpn.example.com:51820\n";
        assert!(parse_conf(no_key).is_err());
    }

    fn sample_profile() -> VpnProfile {
        VpnProfile {
            label: "Test".into(),
            endpoint: "vpn.example.com:51820".into(),
            peer_public_key: "eeee-ffff-0000-1111".into(),
            allowed_ips: "0.0.0.0/0".into(),
            address: "10.66.0.2/32".into(),
        }
    }

    #[test]
    fn render_conf_omits_psk_when_none() {
        let s = render_conf(&sample_profile(), "aaaa-bbbb-cccc-dddd", None);
        assert!(s.contains("[Peer]"));
        assert!(!s.contains("PreSharedKey"));
    }

    #[test]
    fn render_conf_includes_psk_when_provided() {
        let s = render_conf(&sample_profile(), "aaaa-bbbb-cccc-dddd", Some("psk-1234"));
        assert!(s.contains("PreSharedKey = psk-1234"));
    }

    #[test]
    fn render_conf_ignores_blank_psk() {
        let s = render_conf(&sample_profile(), "aaaa-bbbb-cccc-dddd", Some("  "));
        assert!(!s.contains("PreSharedKey"));
    }

    // --- secret-file naming (ANT-1551) ---

    /// A throwaway secret-store dir keyed by `name` so parallel unit tests
    /// never share a directory.
    fn temp_secrets_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ant1551-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn settings_with_secrets_dir(dir: &std::path::Path) -> Settings {
        let mut s = Settings::from_env();
        s.byovpn_secrets_dir = dir.to_string_lossy().to_string();
        s
    }

    #[test]
    fn sanitize_collapses_case_and_separators() {
        // The lossy base: these distinct usernames all collapse onto the same
        // component — the exact collision the hash suffix exists to break.
        assert_eq!(sanitize_for_filename("Foo_B"), "foo-b");
        assert_eq!(sanitize_for_filename("Foo-B"), "foo-b");
        assert_eq!(sanitize_for_filename("ALICE"), "alice");
        assert_eq!(sanitize_for_filename("alice"), "alice");
    }

    #[test]
    fn secret_stem_disambiguates_colliding_usernames() {
        let a = secret_stem("Foo_B");
        let b = secret_stem("Foo-B");
        assert!(a.starts_with("foo-b-"));
        assert!(b.starts_with("foo-b-"));
        assert_ne!(a, b, "underscore/hyphen twins must not share a stem");

        let c = secret_stem("ALICE");
        let d = secret_stem("alice");
        assert_ne!(c, d, "case-differing usernames must not share a stem");
    }

    #[test]
    fn secret_stem_is_stable_and_well_formed() {
        assert_eq!(secret_stem("Alice_1"), secret_stem("Alice_1"));
        let stem = secret_stem("Alice_1");
        let suffix = stem.strip_prefix("alice-1-").unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn read_key_migrates_legacy_file() {
        let dir = temp_secrets_dir("migrate-key");
        let settings = settings_with_secrets_dir(&dir);
        // A pre-ANT-1551 install stored the key at the plain `<base>.key`.
        let legacy = dir.join(format!("{}.key", sanitize_for_filename("Alice_1")));
        std::fs::write(&legacy, "legacy-key-value\n").unwrap();
        // First read on the new code path migrates it and returns the value.
        assert_eq!(
            read_key(&settings, "Alice_1").as_deref(),
            Some("legacy-key-value")
        );
        let migrated = dir.join(format!("{}.key", secret_stem("Alice_1")));
        assert!(
            migrated.exists(),
            "legacy key must be renamed to the collision-free name"
        );
        assert!(
            !legacy.exists(),
            "legacy key name must be gone after migration"
        );
        // The migrated file keeps its owner-only mode.
        let mode = std::fs::metadata(&migrated).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn colliding_users_no_longer_share_a_key_file() {
        let dir = temp_secrets_dir("collide-key");
        let settings = settings_with_secrets_dir(&dir);
        // Two accounts whose sanitized bases collide: before the fix the second
        // save overwrote the first user's stored private key.
        write_key(&settings, "Foo_B", "key-of-foo-under").unwrap();
        write_key(&settings, "Foo-B", "key-of-foo-hyphen").unwrap();
        assert_eq!(
            read_key(&settings, "Foo_B").as_deref(),
            Some("key-of-foo-under")
        );
        assert_eq!(
            read_key(&settings, "Foo-B").as_deref(),
            Some("key-of-foo-hyphen")
        );
        let fa = dir.join(format!("{}.key", secret_stem("Foo_B")));
        let fb = dir.join(format!("{}.key", secret_stem("Foo-B")));
        assert!(fa.exists() && fb.exists() && fa != fb);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn colliding_users_no_longer_share_a_psk_file() {
        let dir = temp_secrets_dir("collide-psk");
        let settings = settings_with_secrets_dir(&dir);
        write_psk(&settings, "ALICE", "psk-of-alice-upper").unwrap();
        write_psk(&settings, "alice", "psk-of-alice-lower").unwrap();
        assert_eq!(
            read_psk(&settings, "ALICE").as_deref(),
            Some("psk-of-alice-upper")
        );
        assert_eq!(
            read_psk(&settings, "alice").as_deref(),
            Some("psk-of-alice-lower")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn settings_with_data_root(dir: &std::path::Path) -> Settings {
        let mut s = Settings::from_env();
        s.data_root = dir.to_string_lossy().to_string();
        s
    }

    #[test]
    fn vpn_mod_consts_target_the_lsio_sideload() {
        assert_eq!(VPN_MOD_NAME, "vreckan-wg");
        assert_eq!(VPN_MOD_PACKAGE_LIST, "wireguard-tools\n");
    }

    #[test]
    fn vpn_mod_dir_lives_under_data_root() {
        let dir = temp_secrets_dir("modpath");
        let settings = settings_with_data_root(&dir);
        assert_eq!(
            vpn_mod_dir(&settings),
            dir.join("byovpn_mod").join("vreckan-wg")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_vpn_mod_creates_list_and_is_idempotent() {
        let dir = temp_secrets_dir("modwrite");
        let settings = settings_with_data_root(&dir);
        // First write creates the dir + the package list.
        let mod_dir = write_vpn_mod(&settings).unwrap();
        let list = mod_dir.join("mod-repo-packages-to-install.list");
        assert_eq!(
            std::fs::read_to_string(&list).unwrap(),
            VPN_MOD_PACKAGE_LIST
        );
        // Second call is a no-op: same dir, content unchanged, no error.
        assert_eq!(write_vpn_mod(&settings).unwrap(), mod_dir);
        assert_eq!(
            std::fs::read_to_string(&list).unwrap(),
            VPN_MOD_PACKAGE_LIST
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_vpn_mod_rewrites_when_content_changes() {
        let dir = temp_secrets_dir("modrewrite");
        let settings = settings_with_data_root(&dir);
        let mod_dir = write_vpn_mod(&settings).unwrap();
        let list = mod_dir.join("mod-repo-packages-to-install.list");
        // Simulate a stale/different list already on disk (e.g. an upgraded
        // binary ships a new list) — the write must overwrite it.
        std::fs::write(&list, "old-package\n").unwrap();
        write_vpn_mod(&settings).unwrap();
        assert_eq!(
            std::fs::read_to_string(&list).unwrap(),
            VPN_MOD_PACKAGE_LIST
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- tunnel bring-up state machine (ANT-1598 F6) ---
    //
    // The `wg show` fixtures below mirror what wireguard-tools actually prints
    // (`src/show.c`, `pretty_print`): the `latest handshake`/`transfer` lines
    // appear **only** after a completed handshake (the code gates them on
    // `last_handshake_time.tv_sec`), and `PersistentKeepalive` renders as
    // `every N seconds`. That is what makes the bring-up's
    // `contains("latest handshake")` check sound: a configured-but-never-
    // handshaken peer cannot match it, so the check cannot pass without a real
    // handshake.

    const WG_VERSION_OUT: &str = "wireguard-tools v1.0.20250521";
    /// `wg show wg0` before the device exists (the `wg-quick up` has not run).
    const WG_SHOW_NO_DEVICE: &str = "rtlink error: No such device";
    /// A configured `wg0` whose peer has never completed a handshake: note the
    /// absence of any `latest handshake`/`transfer` line.
    const WG_SHOW_PEER_NO_HANDSHAKE: &str = "interface: wg0
  public key: xIZ5d0E9/u0TUp3r16zxkb1sTR2KM/gxsWAeyLNJ9VU=
  private key: (hidden)
  listening port: 52011

peer: cGDqGDQ+18byLmDWs+jr83Q7h3/gG2BSScMWUgwarVs=
  endpoint: 198.51.100.7:51820
  allowed ips: 0.0.0.0/0
  persistent keepalive: every 25 seconds";
    /// The same device after the handshake completed.
    const WG_SHOW_HANDSHAKE: &str = "interface: wg0
  public key: xIZ5d0E9/u0TUp3r16zxkb1sTR2KM/gxsWAeyLNJ9VU=
  private key: (hidden)
  listening port: 52011

peer: cGDqGDQ+18byLmDWs+jr83Q7h3/gG2BSScMWUgwarVs=
  endpoint: 198.51.100.7:51820
  allowed ips: 0.0.0.0/0
  latest handshake: 3 seconds ago
  transfer: 12.34 KiB received, 5.67 KiB sent
  persistent keepalive: every 25 seconds";

    /// A scripted [`ContainerExec`]: pops one queued response per call (in
    /// order) and records every command, so a test drives the bring-up state
    /// machine deterministically without a Docker daemon and can assert which
    /// commands ran.
    struct FakeExec {
        responses: std::sync::Mutex<std::collections::VecDeque<Option<(i64, String)>>>,
        calls: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl FakeExec {
        fn new(script: Vec<Option<(i64, String)>>) -> Self {
            FakeExec {
                responses: std::sync::Mutex::new(script.into()),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn commands(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|(c, _)| c.clone())
                .collect()
        }
    }

    impl ContainerExec for FakeExec {
        async fn container_exec(
            &self,
            _container_id: &str,
            cmd: &[String],
            user: Option<&str>,
        ) -> Option<(i64, String)> {
            self.calls
                .lock()
                .unwrap()
                .push((cmd.join(" "), user.map(str::to_string)));
            match self.responses.lock().unwrap().pop_front() {
                Some(r) => r,
                None => panic!(
                    "FakeExec: no scripted response left for exec call: {}",
                    cmd.join(" ")
                ),
            }
        }
    }

    fn ok(out: &str) -> Option<(i64, String)> {
        Some((0, out.to_string()))
    }

    #[tokio::test]
    async fn bring_up_tunnel_happy_path_verifies_handshake() {
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),                                    // wg --version
            Some((1, WG_SHOW_NO_DEVICE.to_string())),              // wg show wg0 → no device yet
            ok(""),                                                // wg-quick up wg0
            ok(WG_SHOW_HANDSHAKE),                                 // wg show wg0 → handshake
            Some((1, "sudo: a password is required".to_string())), // sudo -n true → revoked
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(
            fake.commands(),
            vec![
                "wg --version".to_string(),
                "wg show wg0".to_string(),
                "wg-quick up wg0".to_string(),
                "wg show wg0".to_string(),
                "sudo -n true".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn bring_up_tunnel_fails_when_wg_tool_missing() {
        // The non-LSIO-image shape: the mod install was a no-op, `wg` is absent.
        let fake = FakeExec::new(vec![Some((127, "bash: wg: command not found".to_string()))]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("wg --version exited 127"), "{e}");
        assert!(e.contains("command not found"), "{e}");
        // Only the tool probe ran: nothing was brought up.
        assert_eq!(fake.commands(), vec!["wg --version".to_string()]);
    }

    #[tokio::test]
    async fn bring_up_tunnel_fails_when_exec_infra_fails() {
        // `None` = the exec itself failed (daemon error, no output stream):
        // inconclusive must fail closed, not pass.
        let fake = FakeExec::new(vec![None]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        assert!(r.unwrap_err().contains("produced no exec result"));
    }

    #[tokio::test]
    async fn bring_up_tunnel_fails_when_wg_quick_up_fails() {
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            Some((1, "RTNETLINK answers: Operation not permitted".to_string())),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("wg-quick up wg0 failed (exit 1)"), "{e}");
        assert!(e.contains("Operation not permitted"), "{e}");
    }

    #[tokio::test]
    async fn bring_up_tunnel_fails_closed_without_handshake() {
        // The core invariant: the device is up and the peer configured, but the
        // handshake never completes → Err. The caller turns that into a failed
        // session; it is never `ready` without a verified tunnel.
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_PEER_NO_HANDSHAKE), // poll: peer, no handshake — forever
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("handshake did not complete"), "{e}");
        // The timeout detail surfaces the last `wg show` output (the peer state).
        assert!(e.contains("peer:"), "{e}");
    }

    #[tokio::test]
    async fn bring_up_tunnel_skips_wg_quick_when_already_up() {
        // `wg-quick` is not idempotent: a device that already has the peer must
        // not get a second `up`; the handshake poll runs straight away. (A peer
        // without a handshake still counts as "already up".)
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            ok(WG_SHOW_PEER_NO_HANDSHAKE), // already_up probe: exit 0 + "peer:"
            ok(WG_SHOW_HANDSHAKE),         // poll: handshake present
            Some((1, "sudo: a password is required".to_string())), // sudo -n true → revoked
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
        assert!(
            !fake.commands().iter().any(|c| c.contains("wg-quick")),
            "{:?}",
            fake.commands()
        );
    }

    #[tokio::test]
    async fn bring_up_tunnel_polls_until_handshake_appears() {
        // The bounded poll: the first probe shows the peer without a handshake,
        // the second shows it completed → Ok (one 1s poll interval elapses).
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_PEER_NO_HANDSHAKE),
            ok(WG_SHOW_HANDSHAKE),
            Some((1, "sudo: a password is required".to_string())), // sudo -n true → revoked
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::from_secs(10),
            Duration::ZERO,
            None,
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(
            fake.commands()
                .iter()
                .filter(|c| *c == "wg show wg0")
                .count(),
            3, // already_up probe + 2 polls
            "{:?}",
            fake.commands()
        );
    }

    // --- container DNS rewrite + sudo posture (ANT-1648) ---

    #[tokio::test]
    async fn bring_up_rewrites_dns_when_resolver_set() {
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
            ok(""),                                                // DNS rewrite
            Some((1, "sudo: a password is required".to_string())), // sudo probe
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Some("1.1.1.1"),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
        let calls = fake.calls.lock().unwrap();
        let (rewrite_cmd, rewrite_user) = &calls[4];
        assert!(rewrite_cmd.starts_with("sh -c "), "{rewrite_cmd}");
        assert!(rewrite_cmd.contains("nameserver 1.1.1.1"), "{rewrite_cmd}");
        assert!(rewrite_cmd.contains("> /etc/resolv.conf"), "{rewrite_cmd}");
        assert!(
            rewrite_cmd.contains("[ -f /etc/resolv.conf.vreckan-bak ] ||"),
            "backup must be copy-if-absent (flap safety): {rewrite_cmd}"
        );
        assert_eq!(
            rewrite_user.as_deref(),
            Some("root"),
            "the rewrite runs as root"
        );
        let (probe_cmd, probe_user) = &calls[5];
        assert_eq!(probe_cmd, "sudo -n true");
        assert_eq!(
            probe_user.as_deref(),
            Some(SERVICE_USER),
            "the probe runs as the service user"
        );
    }

    #[tokio::test]
    async fn bring_up_fails_when_dns_rewrite_fails() {
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
            Some((
                1,
                "sh: 1: cannot open /etc/resolv.conf: Permission denied".to_string(),
            )),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Some("1.1.1.1"),
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("DNS rewrite to 1.1.1.1 failed"), "{e}");
        // Fail closed: the sudo probe must not run once DNS failed.
        assert!(
            !fake.commands().iter().any(|c| c.contains("sudo")),
            "{:?}",
            fake.commands()
        );
    }

    #[tokio::test]
    async fn bring_up_fails_fast_on_invalid_resolver() {
        // The resolver is interpolated into a shell script, so it must be a
        // validated IP literal — anything else fails before any exec runs.
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Some("1.1.1.1; rm -rf /"),
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("not a valid IP address"), "{e}");
        assert!(
            !fake.commands().iter().any(|c| c.contains("resolv.conf")),
            "an invalid resolver must fail before any exec: {:?}",
            fake.commands()
        );
    }

    #[tokio::test]
    async fn bring_up_fails_when_sudo_posture_not_revoked() {
        // Exit 0 on `sudo -n true` = passwordless sudo still granted: the
        // vreckan-sudo mod did not apply. Loud, immediate failure.
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
            Some((0, String::new())),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("passwordless sudo is still granted"), "{e}");
        assert!(e.contains("vreckan-sudo"), "{e}");
    }

    #[tokio::test]
    async fn bring_up_fails_when_sudo_binary_absent() {
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
            Some((127, "sh: sudo: command not found".to_string())),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("sudo is absent"), "{e}");
        assert!(e.contains("package install failed"), "{e}");
    }

    #[tokio::test]
    async fn bring_up_fails_when_sudo_probe_inconclusive() {
        // Exit 1 WITHOUT a password complaint = a sudoers parse error (or a
        // user missing from sudoers entirely): inconclusive, so it must fail
        // closed — not be read as "revoked". With a zero budget the
        // fail-closed verdict returns immediately instead of polling.
        let fake = FakeExec::new(vec![
            ok(WG_VERSION_OUT),
            Some((1, WG_SHOW_NO_DEVICE.to_string())),
            ok(""),
            ok(WG_SHOW_HANDSHAKE),
            Some((
                1,
                "sudo: >>> /etc/sudoers.d/vreckan-vpn:7 <<<: parse error".to_string(),
            )),
        ]);
        let r = bring_up_tunnel_with_budgets(
            &fake,
            "cid-1",
            "sess-1",
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            None,
        )
        .await;
        let e = r.unwrap_err();
        assert!(e.contains("could not be verified"), "{e}");
        assert!(e.contains("parse error"), "{e}");
    }

    #[test]
    fn sudo_mod_consts_target_the_lsio_sideload() {
        assert_eq!(SUDO_MOD_NAME, "vreckan-sudo");
        assert_eq!(SUDO_MOD_PACKAGE_LIST, "sudo\n");
        assert_eq!(SUDO_DROPIN_REL_PATH, "etc/sudoers.d/vreckan-vpn");
        // The drop-in must re-state the group rule WITHOUT NOPASSWD and turn
        // on usage logging (ANT-1648 V3 validated this exact shape live).
        assert!(SUDO_DROPIN_CONTENT.contains("%sudo ALL=(ALL:ALL) ALL"));
        assert!(SUDO_DROPIN_CONTENT.contains("logfile=/var/log/sudo-usage.log"));
        assert!(!SUDO_DROPIN_CONTENT.contains("NOPASSWD"));
    }

    #[test]
    fn write_sudo_mod_creates_0440_dropin_and_is_idempotent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_secrets_dir("sudo-mod");
        let settings = settings_with_data_root(&dir);
        let mod_dir = write_sudo_mod(&settings).unwrap();
        let list = mod_dir.join("mod-repo-packages-to-install.list");
        assert_eq!(
            std::fs::read_to_string(&list).unwrap(),
            SUDO_MOD_PACKAGE_LIST
        );
        let dropin = mod_dir.join(SUDO_DROPIN_REL_PATH);
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            SUDO_DROPIN_CONTENT
        );
        let mode = std::fs::metadata(&dropin).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o440,
            "sudo ignores a sudoers file that is group/other writable"
        );
        // Second call is a no-op: same dir, content and mode unchanged.
        assert_eq!(write_sudo_mod(&settings).unwrap(), mod_dir);
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            SUDO_DROPIN_CONTENT
        );
        // A drifted (looser) mode from an older writer is corrected on rewrite.
        std::fs::set_permissions(&dropin, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_sudo_mod(&settings).unwrap();
        let mode = std::fs::metadata(&dropin).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o440);
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            SUDO_DROPIN_CONTENT
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- tunnel-lifetime monitoring (ANT-1645) ---
    //
    // The age fixtures mirror `print_time_diff`'s output shapes (singular/
    // plural per quantity, comma+space separated). The classifier is pure, so
    // every verdict is covered without a Docker daemon; the recovery state
    // machine runs on the same scripted [`FakeExec`] as the bring-up tests.

    /// `wg show wg0` with a handshake that completed 4 minutes ago — older
    /// than the 180s default staleness threshold.
    const WG_SHOW_OLD_HANDSHAKE: &str = "interface: wg0
  public key: xIZ5d0E9/u0TUp3r16zxkb1sTR2KM/gxsWAeyLNJ9VU=
  private key: (hidden)
  listening port: 52011

peer: cGDqGDQ+18byLmDWs+jr83Q7h3/gG2BSScMWUgwarVs=
  endpoint: 198.51.100.7:51820
  allowed ips: 0.0.0.0/0
  latest handshake: 4 minutes ago
  transfer: 12.34 KiB received, 5.67 KiB sent
  persistent keepalive: every 25 seconds";

    /// The default staleness threshold the monitor job reads from settings.
    const STALE_THRESHOLD: Duration = Duration::from_secs(180);

    #[test]
    fn parse_handshake_age_understands_wg_show_formats() {
        assert_eq!(
            parse_handshake_age("3 seconds"),
            Some(Duration::from_secs(3))
        );
        assert_eq!(parse_handshake_age("1 second"), Some(Duration::from_secs(1)));
        assert_eq!(parse_handshake_age("0 seconds"), Some(Duration::ZERO));
        assert_eq!(
            parse_handshake_age("1 minute, 23 seconds"),
            Some(Duration::from_secs(83))
        );
        assert_eq!(
            parse_handshake_age("2 hours, 13 minutes"),
            Some(Duration::from_secs(7980))
        );
        assert_eq!(
            parse_handshake_age("1 day, 3 hours"),
            Some(Duration::from_secs(97200))
        );
        // No recognizable unit: unparseable, never "healthy".
        assert_eq!(parse_handshake_age(""), None);
        assert_eq!(parse_handshake_age("never"), None);
        assert_eq!(parse_handshake_age("12.34 KiB"), None);
    }

    #[test]
    fn classify_wg_show_verdicts() {
        // A fresh handshake within the threshold.
        assert_eq!(
            classify_wg_show(ok(WG_SHOW_HANDSHAKE), STALE_THRESHOLD),
            TunnelHealth::Healthy
        );
        // Boundary: an age exactly equal to the threshold is still healthy.
        assert_eq!(
            classify_wg_show(ok(WG_SHOW_HANDSHAKE), Duration::from_secs(3)),
            TunnelHealth::Healthy
        );
        // An old handshake → stale, carrying the observed age.
        match classify_wg_show(ok(WG_SHOW_OLD_HANDSHAKE), STALE_THRESHOLD) {
            TunnelHealth::Stale(d) => assert!(d.contains("4 minutes"), "{d}"),
            other => panic!("expected stale, got {other:?}"),
        }
        // A peer that never handshaken → stale (no handshake line at all).
        match classify_wg_show(ok(WG_SHOW_PEER_NO_HANDSHAKE), STALE_THRESHOLD) {
            TunnelHealth::Stale(d) => assert!(d.contains("no completed handshake"), "{d}"),
            other => panic!("expected stale, got {other:?}"),
        }
        // The device is gone (non-zero exit) → dead.
        match classify_wg_show(Some((1, WG_SHOW_NO_DEVICE.to_string())), STALE_THRESHOLD) {
            TunnelHealth::Dead(d) => assert!(d.contains("No such device"), "{d}"),
            other => panic!("expected dead, got {other:?}"),
        }
        // Exit 0 but no peer configured → dead (traffic would egress directly).
        match classify_wg_show(ok("interface: wg0\n  listening port: 52011"), STALE_THRESHOLD) {
            TunnelHealth::Dead(d) => assert!(d.contains("no peer"), "{d}"),
            other => panic!("expected dead, got {other:?}"),
        }
        // Exec-infra failure → inconclusive: a dead daemon must never mark a
        // tunnel dead (nor clear a real degradation).
        assert_eq!(classify_wg_show(None, STALE_THRESHOLD), TunnelHealth::Inconclusive);
        // An unparseable age → stale (fail-visible), never healthy.
        let bogus = WG_SHOW_HANDSHAKE.replace("3 seconds ago", "banana ago");
        match classify_wg_show(ok(&bogus), STALE_THRESHOLD) {
            TunnelHealth::Stale(d) => assert!(d.contains("unparseable"), "{d}"),
            other => panic!("expected stale, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn probe_tunnel_health_runs_wg_show_as_root() {
        let fake = FakeExec::new(vec![ok(WG_SHOW_HANDSHAKE)]);
        assert_eq!(
            probe_tunnel_health(&fake, "cid-1", STALE_THRESHOLD).await,
            TunnelHealth::Healthy
        );
        assert_eq!(fake.commands(), vec!["wg show wg0".to_string()]);
    }

    #[tokio::test]
    async fn recover_tunnel_recreates_the_device_and_verifies_a_fresh_handshake() {
        let fake = FakeExec::new(vec![
            ok(""),                 // wg-quick down wg0
            ok(""),                 // wg-quick up wg0
            ok(WG_SHOW_HANDSHAKE),  // wg show wg0 → fresh handshake
        ]);
        let r = recover_tunnel_with_budget(&fake, "cid-1", Duration::ZERO).await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(
            fake.commands(),
            vec![
                "wg-quick down wg0".to_string(),
                "wg-quick up wg0".to_string(),
                "wg show wg0".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn recover_tunnel_tolerates_a_missing_device_on_the_down_step() {
        // The Dead shape: `wg-quick down` fails (no device), but the `up`
        // step must still run and succeed — the down step is best effort by
        // construction.
        let fake = FakeExec::new(vec![
            Some((1, WG_SHOW_NO_DEVICE.to_string())), // wg-quick down → fails
            ok(""),                                    // wg-quick up
            ok(WG_SHOW_HANDSHAKE),                     // fresh handshake
        ]);
        assert!(recover_tunnel_with_budget(&fake, "cid-1", Duration::ZERO).await.is_ok());
    }

    #[tokio::test]
    async fn recover_tunnel_fails_when_wg_quick_up_fails() {
        let fake = FakeExec::new(vec![
            ok(""),                                              // down
            Some((1, "RTNETLINK answers: File exists".to_string())), // up fails
        ]);
        let e = recover_tunnel_with_budget(&fake, "cid-1", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(e.contains("wg-quick up wg0 failed (exit 1)"), "{e}");
        // No handshake poll ran: the failure is the up step itself.
        assert_eq!(fake.commands().len(), 2);
    }

    #[tokio::test]
    async fn recover_tunnel_fails_closed_when_no_handshake_reestablishes() {
        // The up step succeeds but the peer never handshakes again (a dead
        // endpoint): the bounded poll times out with the last output surfaced.
        let fake = FakeExec::new(vec![
            ok(""),
            ok(""),
            ok(WG_SHOW_PEER_NO_HANDSHAKE), // poll: peer, no handshake — forever
        ]);
        let e = recover_tunnel_with_budget(&fake, "cid-1", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(e.contains("did not re-establish"), "{e}");
        assert!(e.contains("peer:"), "{e}");
    }

    #[tokio::test]
    async fn recover_tunnel_surfaces_exec_infra_failure() {
        // `None` = the exec itself failed (daemon error): inconclusive must
        // fail the recovery, not pass it.
        let fake = FakeExec::new(vec![ok(""), None]); // down ok, up → daemon error
        let e = recover_tunnel_with_budget(&fake, "cid-1", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(e.contains("produced no exec result"), "{e}");
    }

    #[test]
    fn cleanup_session_conf_removes_the_staged_file_and_tolerates_absence() {
        // F4: a failed launch must not leave the staged 0400 private-key copy.
        let dir = temp_secrets_dir("cleanup-conf");
        let settings = settings_with_secrets_dir(&dir);
        let conf_path = stage_session_conf(&settings, "sess-9", sample_conf()).unwrap();
        assert!(conf_path.exists());
        let mode = std::fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400, "the staged conf must be owner-read-only");
        cleanup_session_conf(&settings, "sess-9");
        assert!(
            !conf_path.exists(),
            "the staged conf must be gone after cleanup"
        );
        // Absent file: no panic, nothing to do.
        cleanup_session_conf(&settings, "sess-9");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
