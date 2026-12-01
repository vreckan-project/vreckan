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
//! At launch, when a session opts in (`use_vpn`), [`apply_vpn_to_launch`]
//! reads the key, stages a per-session `wg0.conf` (`0400`) in the secret store,
//! and the caller bind-mounts it read-only into the container. The image-side
//! boot mod (`wg-quick up wg0`) brings the tunnel up. This satisfies the
//! security sign-off conditions: the key is never a plaintext launch-form field
//! nor persisted in the DB/API, and it is delivered as a root-only file mount.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sea_orm::sea_query::OnConflict;
use sea_orm::{ActiveValue, ConnectionTrait, EntityTrait, QueryTrait};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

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

/// Sanitize a username for use as a filename component (mirrors the catalog's
/// `_sanitize_for_filename`).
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
            if let Err(c) =
                std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))
            {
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
    dir.join(format!("{}.key", sanitize_for_filename(username)))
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
    dir.join(format!("{}.psk", sanitize_for_filename(username)))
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
    let path = std::path::Path::new(&settings.byovpn_secrets_dir)
        .join(format!("{session_id}.wg0.conf"));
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
pub async fn put_vpn(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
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
        req.key.as_deref().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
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
        req.psk.as_deref().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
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
        _ => parsed.endpoint.split(':').next().unwrap_or("VPN").trim().to_string(),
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
    info!("[{uname}] BYOVPN profile saved (endpoint {})", profile.endpoint);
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
    Router::new().route(
        "/vpn",
        get(get_vpn).put(put_vpn).delete(delete_vpn),
    )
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
        let conf = format!(
            "{}PreSharedKey = psk-1234\n",
            sample_conf()
        );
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
}
