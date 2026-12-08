//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! BYOVPN kill-switch — host-side egress enforcement (ANT-1648, decision 1-A).
//!
//! `wg-quick` manages addresses and routes only: once a VPN session's tunnel is
//! up, the session's *other* egress (anything that does not match the tunnel's
//! `AllowedIPs`) still leaves through the host's default route, unfiltered —
//! the "no kill-switch" gap recorded in `docs/BYOVPN.md`. This module closes it
//! from the host side with a dedicated nftables table:
//!
//! * One base chain hooked at `forward` with **priority -100**, i.e. ahead of
//!   Docker's own `filter/FORWARD` chains (priority 0), policy `accept` so
//!   packets that match no rule fall through to Docker untouched.
//! * First rule `ct state established,related accept` — the WireGuard replies
//!   and any flow already in flight keep working; every rule below keys on the
//!   session container's source address, so one session's rules can never
//!   match another's traffic (validated on a live two-bridge host, ANT-1648 V2).
//! * Per session: an allow for the tunnel endpoint (`udp dport <port> ip saddr
//!   <container> ip daddr <endpoint> accept`, port defaulting to 51820), an
//!   optional allow for the configured DNS resolver (`udp dport 53`), then a
//!   `drop` for everything else from that container. A family mismatch between
//!   container and endpoint emits no allow for that endpoint — the drop still
//!   covers it, so the mismatch fails closed, never open.
//!
//! The rules are applied through a **helper container** ([`FW_HELPER_CONTAINER`],
//! declared in `docker-compose.yml`): the server writes the rendered ruleset
//! under `<data_root>/fw/vreckan-fw.nft` — a path both containers see at the
//! same location because they bind the same host directory at the same mount
//! point — and `docker exec`s `/usr/sbin/nft -f` into it. The helper runs with
//! `network_mode: host` and `NET_ADMIN` because the rules edit the *host's*
//! forward hook; the server itself needs neither.
//!
//! Lifecycle (every point fail-closed: a session whose ruleset cannot be
//! applied does not go `ready`):
//!
//! * **Session launch / recreate** — applied after the tunnel handshake is
//!   verified, including the just-ready session ([`apply_for_vpn_session`]).
//! * **Session stop** — re-applied from the remaining sessions, so the stopped
//!   session's rules disappear (`stop_session`; best effort there — the next
//!   event or boot retries).
//! * **Boot / backup restore** — best-effort reconcile so kernel state matches
//!   the session map after an unclean shutdown.
//! * **Zero VPN sessions** — the managed table is deleted, leaving no stale
//!   rules behind.
//!
//! Setting `byovpn_firewall_enabled = false` is the documented escape hatch:
//! no ruleset is managed at all (and a best-effort attempt deletes any table
//! left over). Setting `byovpn_dns_resolver` (an IP literal) makes the session
//! use that resolver instead of the Docker embedded one — whose queries are
//! relayed by dockerd from the host network namespace and therefore never
//! traverse `forward` at all (the structural leak validated in ANT-1648 V1).
//! The resolv.conf rewrite itself lives in [`crate::vpn`]'s bring-up sequence.
//!
//! Known residuals (recorded in `docs/BYOVPN.md` and the ANT-1648 findings):
//! the boot window before the ruleset is applied, root-in-container and
//! intra-bridge L2 paths that never reach `forward`, the host's own traffic
//! (not forwarded), conntrack entries surviving a ruleset flush, and secondary
//! host IPs on the forwarding path. Shape "S" (shared bridge network, per-source
//! keying) is what ships; per-session networks ("option P") are a flagged
//! follow-up.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};

use serde_json::Value;
use tracing::{info, warn};
use vreckan_core::state::AppState;

use crate::docker_provider::DockerProvider;
use crate::vpn::{self, ContainerExec};

/// The compose service that owns host-network `NET_ADMIN` and runs `nft` on the
/// server's behalf. Fixed name: the server execs into it by name, so no
/// discovery machinery is needed (compose assigns every service a fixed
/// `container_name` anyway).
pub const FW_HELPER_CONTAINER: &str = "vreckan-fw-helper";

/// The managed table/chain names. Deliberately not `fwd` — that is an nft
/// reserved word (validated in ANT-1648 V2); these exact identifiers parsed and
/// hooked correctly on the live host.
pub const FW_TABLE: &str = "vreckan_fw";
pub const FW_CHAIN: &str = "vreckan_fwd";

/// The ruleset file, relative to the data root. The server and the helper bind
/// the same host directory at the same mount point, so one path string is
/// valid from both sides.
pub const FW_RULESET_REL_PATH: &str = "fw/vreckan-fw.nft";

/// WireGuard's default port, used when a profile endpoint carries none.
pub const DEFAULT_WG_PORT: u16 = 51820;

const NFT_BIN: &str = "/usr/sbin/nft";

/// One resolved tunnel endpoint: address plus UDP port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwEndpoint {
    pub addr: IpAddr,
    pub port: u16,
}

/// The fully resolved firewall state of one VPN session — everything the pure
/// renderer needs, with DNS and name resolution already done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwSessionRule {
    /// The session container's address on the Docker network (the rule key).
    pub container_ip: IpAddr,
    /// The profile's endpoint, resolved to one or more addresses (a hostname
    /// may yield several; a literal yields one).
    pub endpoints: Vec<FwEndpoint>,
    /// The operator-chosen DNS resolver, when `byovpn_dns_resolver` is set.
    pub dns_resolver: Option<IpAddr>,
}

/// A session identified for the ruleset apply, from caller scope at launch or
/// recreate time (the in-memory map may not carry the session yet — its `ip`
/// is written by the readiness task — so the caller hands it over explicitly).
#[derive(Clone, Debug)]
pub struct VpnSessionSpec {
    pub session_id: String,
    pub username: String,
    pub container_ip: String,
}

/// Parse a WireGuard endpoint spec (`host`, `host:port`, `[v6]:port`, `[v6]`,
/// or a bare IPv6 literal) into its host part and UDP port.
///
/// The bare form is deliberately conservative: an IPv6 literal contains `:` and
/// cannot carry a port without brackets, so a port is only split off when the
/// part before the last colon contains no colon of its own (IPv4 or a name).
/// Anything else is taken as a host with [`DEFAULT_WG_PORT`].
pub fn parse_endpoint(spec: &str) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("the VPN endpoint is empty".to_string());
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            format!("the VPN endpoint '{spec}' has an unterminated '[' — expected [host]:port")
        })?;
        let host = &rest[..close];
        if host.is_empty() {
            return Err(format!(
                "the VPN endpoint '{spec}' has an empty bracketed host"
            ));
        }
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => parse_port(p, spec)?,
            None if after.is_empty() => DEFAULT_WG_PORT,
            _ => {
                return Err(format!(
                    "unexpected trailing '{after}' after ']' in the VPN endpoint '{spec}'"
                ))
            }
        };
        return Ok((host.to_string(), port));
    }
    match spec.rsplit_once(':') {
        Some((host, port_s)) if !host.contains(':') && !host.is_empty() => {
            Ok((host.to_string(), parse_port(port_s, spec)?))
        }
        // A bare IPv6 literal (or anything else without a clean host:port
        // split): the whole spec is the host, the default port applies.
        _ => Ok((spec.to_string(), DEFAULT_WG_PORT)),
    }
}

fn parse_port(raw: &str, spec: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("the VPN endpoint '{spec}' has a non-numeric port '{raw}'"))?;
    if port == 0 {
        return Err(format!("the VPN endpoint '{spec}' has port 0"));
    }
    Ok(port)
}

/// Resolve an endpoint spec to the addresses the kill-switch must allow: a
/// literal yields itself, a hostname yields every resolved address (deduplicated,
/// stable order). Blocking DNS runs off the reactor.
pub async fn resolve_endpoint(spec: &str) -> Result<Vec<FwEndpoint>, String> {
    let (host, port) = parse_endpoint(spec)?;
    if let Ok(addr) = host.parse::<IpAddr>() {
        return Ok(vec![FwEndpoint { addr, port }]);
    }
    let resolved = tokio::task::spawn_blocking(move || (host.as_str(), port).to_socket_addrs())
        .await
        .map_err(|e| format!("endpoint resolution task failed for '{spec}': {e}"))?
        .map_err(|e| format!("the VPN endpoint '{spec}' could not be resolved: {e}"))?;
    let mut out: Vec<FwEndpoint> = Vec::new();
    for addr in resolved {
        let ep = FwEndpoint {
            addr: addr.ip(),
            port: addr.port(),
        };
        if !out.contains(&ep) {
            out.push(ep);
        }
    }
    if out.is_empty() {
        return Err(format!(
            "the VPN endpoint '{spec}' resolved to no addresses"
        ));
    }
    Ok(out)
}

/// Render the full managed table for the given sessions — a pure function, so
/// the exact kernel state is unit-testable without a daemon.
///
/// Sessions are emitted sorted by container address (deterministic output for
/// identical state); each session gets its endpoint allows, then its optional
/// DNS allow, then its catch-all drop. An endpoint whose address family does
/// not match the container gets no allow rule — the drop still covers that
/// traffic, so the mismatch fails closed.
pub fn render_ruleset(rules: &[FwSessionRule]) -> String {
    let mut sorted: Vec<&FwSessionRule> = rules.iter().collect();
    sorted.sort_by_key(|r| r.container_ip);
    let mut s = String::new();
    s.push_str("# Managed by vreckan (ANT-1648 BYOVPN kill-switch). Regenerated\n");
    s.push_str("# on every reconcile (launch, stop, restore, boot); do not edit.\n");
    s.push_str(&format!("table inet {FW_TABLE} {{\n"));
    s.push_str(&format!("    chain {FW_CHAIN} {{\n"));
    s.push_str("        type filter hook forward priority -100; policy accept;\n");
    s.push_str("        ct state established,related accept\n");
    for r in sorted {
        let (saddr_kw, daddr_kw) = if r.container_ip.is_ipv4() {
            ("ip saddr", "ip daddr")
        } else {
            ("ip6 saddr", "ip6 daddr")
        };
        for ep in &r.endpoints {
            if ep.addr.is_ipv4() != r.container_ip.is_ipv4() {
                continue;
            }
            s.push_str(&format!(
                "        udp dport {} {saddr_kw} {} {daddr_kw} {} accept\n",
                ep.port, r.container_ip, ep.addr
            ));
        }
        if let Some(resolver) = r.dns_resolver {
            if resolver.is_ipv4() == r.container_ip.is_ipv4() {
                s.push_str(&format!(
                    "        udp dport 53 {saddr_kw} {} {daddr_kw} {} accept\n",
                    r.container_ip, resolver
                ));
            }
        }
        s.push_str(&format!("        {saddr_kw} {} drop\n", r.container_ip));
    }
    s.push_str("    }\n}\n");
    s
}

/// Apply a ruleset through the helper container: write the rendered file under
/// the data root (atomically — a torn write would boot the helper's `nft -f`
/// against a half-written table) and `exec` `/usr/sbin/nft -f` into it.
///
/// An empty rule set deletes the managed table instead (best effort by design —
/// a missing table is the norm after a boot; `|| true` keeps that idempotent —
/// but exec-infrastructure failures still surface, so a dead helper is loud).
///
/// Any error here fails the caller: at session launch that means the session
/// does not go `ready` (a VPN session without enforced rules is a leak).
pub async fn apply_ruleset<P: ContainerExec>(
    provider: &P,
    rules: &[FwSessionRule],
    data_root: &str,
) -> Result<(), String> {
    if rules.is_empty() {
        let cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            format!("{NFT_BIN} delete table inet {FW_TABLE} 2>/dev/null || true"),
        ];
        return exec_nft(provider, &cmd).await;
    }
    let ruleset = render_ruleset(rules);
    let path = std::path::Path::new(data_root).join(FW_RULESET_REL_PATH);
    let write_path = path.clone();
    let path_for_exec = path.to_string_lossy().to_string();
    // File I/O off the reactor (same shape as the wg0.conf staging at launch).
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if let Some(parent) = write_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        vpn::write_atomic(&write_path, &ruleset)
    })
    .await
    .map_err(|e| format!("the ruleset write task failed: {e}"))?
    .map_err(|e| {
        format!(
            "could not write the firewall ruleset {}: {e}",
            path.display()
        )
    })?;
    let cmd = vec![NFT_BIN.to_string(), "-f".to_string(), path_for_exec];
    exec_nft(provider, &cmd).await
}

async fn exec_nft<P: ContainerExec>(provider: &P, cmd: &[String]) -> Result<(), String> {
    // No user override: the helper container runs as root by compose design.
    match provider.container_exec(FW_HELPER_CONTAINER, cmd, None).await {
        Some((0, _)) => Ok(()),
        Some((code, out)) => Err(format!(
            "the firewall helper {FW_HELPER_CONTAINER} rejected the ruleset (exit {code}): {}",
            out.trim()
        )),
        None => Err(format!(
            "the firewall helper {FW_HELPER_CONTAINER} did not answer the exec — is the service running? (docker compose up -d {FW_HELPER_CONTAINER})"
        )),
    }
}

/// The exec-only provider: the helper call needs a daemon connection and
/// nothing else, so the empty-config provider is used — the same fallback the
/// stop-teardown path uses when an app was uninstalled since launch (ANT-378).
fn helper_provider() -> Result<DockerProvider, String> {
    DockerProvider::new(serde_json::json!({}))
        .map_err(|e| format!("the Docker provider is unavailable: {}", e.detail))
}

/// Build the desired ruleset from the live session map, with an optional
/// override for a session the map does not (yet) describe fully.
///
/// Map rows that opted into a VPN but lack a username or a resolved IP are
/// skipped with a warning — a not-yet-ready session needs no rules yet (its
/// launch applies them). Rows whose launch failed (`launch_failed`) are
/// skipped silently: the failure path stopped their container, so the IP is
/// back in the pool and a rule keyed to it would drop whichever session gets
/// that address next (the drop is source-IP based — it hits even non-VPN
/// containers). A relaunch re-adds the session through its spec. Everything
/// else is strict: a missing profile row, an unparseable IP, or an endpoint
/// that fails to resolve fails the whole build, because a rewrite that
/// silently drops one session's rules would unfilter that running session.
pub async fn build_desired_rules(
    state: &AppState,
    extra: Option<VpnSessionSpec>,
) -> Result<Vec<FwSessionRule>, String> {
    let settings = &state.settings;
    let dns_resolver = match settings.byovpn_dns_resolver.trim() {
        "" => None,
        raw => Some(raw.parse::<IpAddr>().map_err(|e| {
            format!(
                "byovpn_dns_resolver '{raw}' is not a valid IP address: {e} — the resolver must be an IP literal (resolving a hostname would itself need DNS)"
            )
        })?),
    };

    // Snapshot first: the sessions lock must not be held across the DB calls.
    let snapshot: Vec<(String, Value)> = state
        .sessions
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut collected: HashMap<String, (String, IpAddr)> = HashMap::new();
    for (sid, s) in &snapshot {
        if s.get("use_vpn").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        if s.get("launch_failed").and_then(Value::as_bool) == Some(true) {
            // See the doc comment: a failed launch's container is stopped and
            // its IP is reusable — keeping the row would poison that IP.
            continue;
        }
        let username = s.get("username").and_then(Value::as_str).unwrap_or("");
        let ip_s = s.get("ip").and_then(Value::as_str).unwrap_or("");
        if username.is_empty() || ip_s.is_empty() {
            warn!(
                "[{sid}] BYOVPN firewall: session row lacks a username or IP — skipped (a not-yet-ready session gets its rules at launch)"
            );
            continue;
        }
        match ip_s.parse::<IpAddr>() {
            Ok(ip) => {
                collected.insert(sid.clone(), (username.to_string(), ip));
            }
            Err(_) => warn!(
                "[{sid}] BYOVPN firewall: session IP '{ip_s}' is not parseable — skipped until relaunch"
            ),
        }
    }
    if let Some(spec) = extra.as_ref() {
        let ip = spec.container_ip.trim().parse::<IpAddr>().map_err(|e| {
            format!(
                "the session's container IP '{}' is not parseable: {e}",
                spec.container_ip
            )
        })?;
        if spec.username.trim().is_empty() {
            return Err(
                "the session's username is missing — the VPN profile cannot be looked up"
                    .to_string(),
            );
        }
        collected.insert(
            spec.session_id.clone(),
            (spec.username.trim().to_string(), ip),
        );
    }

    let mut profile_cache: HashMap<String, Option<vpn::VpnProfile>> = HashMap::new();
    let mut endpoint_cache: HashMap<String, Vec<FwEndpoint>> = HashMap::new();
    let mut out: Vec<FwSessionRule> = Vec::new();
    let mut sids: Vec<&String> = collected.keys().collect();
    sids.sort();
    for sid in sids {
        let (username, container_ip) = &collected[sid];
        let is_extra = extra.as_ref().is_some_and(|e| &e.session_id == sid);
        let profile = match profile_cache.get(username.as_str()) {
            Some(cached) => cached.clone(),
            None => {
                let loaded = vpn::load_profile(state, username).await;
                profile_cache.insert(username.clone(), loaded.clone());
                loaded
            }
        };
        let Some(profile) = profile else {
            if is_extra {
                return Err(format!(
                    "the session has no VPN profile row for '{username}' — relaunch after configuring the VPN"
                ));
            }
            warn!(
                "[{sid}] BYOVPN firewall: no VPN profile for '{username}' — the session is skipped (its egress stays unfiltered until relaunch)"
            );
            continue;
        };
        let endpoints = match endpoint_cache.get(&profile.endpoint).cloned() {
            Some(cached) => cached,
            None => {
                let resolved = resolve_endpoint(&profile.endpoint)
                    .await
                    .map_err(|e| format!("session {sid}: {e}"))?;
                endpoint_cache.insert(profile.endpoint.clone(), resolved.clone());
                resolved
            }
        };
        for ep in &endpoints {
            if ep.addr.is_ipv4() != container_ip.is_ipv4() {
                warn!(
                    "[{sid}] BYOVPN firewall: endpoint {} is address-family {} but the container is {} — no allow rule for that endpoint (the drop still covers it; fail closed)",
                    profile.endpoint,
                    if ep.addr.is_ipv4() { "IPv4" } else { "IPv6" },
                    if container_ip.is_ipv4() { "IPv4" } else { "IPv6" }
                );
            }
        }
        out.push(FwSessionRule {
            container_ip: *container_ip,
            endpoints,
            dns_resolver,
        });
    }
    Ok(out)
}

/// Reconcile kernel state with the session map: render + apply the ruleset for
/// every VPN session currently live (or delete the table when there are none).
/// Called at boot, after a backup restore, and on session stop.
pub async fn reconcile_vpn_firewall(state: &AppState) -> Result<(), String> {
    if !state.settings.byovpn_firewall_enabled {
        // Escape hatch: best-effort remove any table a previous enabled run
        // left behind, so kernel state matches "unmanaged". Failures are logged
        // by the caller, never raised — "disabled" means "not managed".
        let provider = helper_provider()?;
        match apply_ruleset(&provider, &[], &state.settings.data_root).await {
            Ok(()) => info!(
                "BYOVPN firewall is disabled — the managed table was removed (best effort)"
            ),
            Err(e) => warn!(
                "BYOVPN firewall is disabled — the managed table could not be removed (best effort): {e}"
            ),
        }
        return Ok(());
    }
    let rules = build_desired_rules(state, None).await?;
    let provider = helper_provider()?;
    apply_ruleset(&provider, &rules, &state.settings.data_root).await?;
    info!(
        "BYOVPN firewall reconciled: ruleset applied for {} VPN session(s)",
        rules.len()
    );
    Ok(())
}

/// Best-effort wrapper for contexts a failed reconcile must not break (boot,
/// restore, session stop): the failure is logged and self-heals at the next
/// launch/stop event, which reconciles the full map anyway.
pub async fn reconcile_vpn_firewall_best_effort(state: &AppState, context: &str) {
    match reconcile_vpn_firewall(state).await {
        Ok(()) => {}
        Err(e) => warn!(
            "[byovpn-fw] {context}: firewall reconcile failed (the next session launch/stop retries): {e}"
        ),
    }
}

/// The session-launch/recreate path: a full reconcile that *includes* the
/// just-ready session (the map may not carry its IP yet — the readiness task
/// writes it — so the caller hands the spec over). Fail-closed: the caller
/// fails the session on any error rather than going `ready` unenforced.
pub async fn apply_for_vpn_session(state: &AppState, spec: VpnSessionSpec) -> Result<(), String> {
    let session_id = spec.session_id.clone();
    if !state.settings.byovpn_firewall_enabled {
        info!("[{session_id}] BYOVPN firewall is disabled — the ruleset apply is skipped");
        return Ok(());
    }
    let rules = build_desired_rules(state, Some(spec)).await?;
    let provider = helper_provider()?;
    apply_ruleset(&provider, &rules, &state.settings.data_root).await?;
    info!(
        "[{session_id}] BYOVPN firewall: ruleset applied ({} VPN session(s) covered)",
        rules.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // --- a scripted exec fake, mirroring vpn.rs's test double -------------

    struct FakeExec {
        responses: Mutex<Vec<Option<(i64, String)>>>,
        calls: Mutex<Vec<(String, Option<String>)>>,
    }

    impl FakeExec {
        fn new(responses: Vec<Option<(i64, String)>>) -> Self {
            FakeExec {
                responses: Mutex::new(responses),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[allow(async_fn_in_trait)]
    impl ContainerExec for FakeExec {
        async fn container_exec(
            &self,
            container_id: &str,
            cmd: &[String],
            _user: Option<&str>,
        ) -> Option<(i64, String)> {
            self.calls
                .lock()
                .unwrap()
                .push((container_id.to_string(), Some(cmd.join(" "))));
            // LIFO; tests script reversed. Exhaustion means the code under
            // test made more exec calls than the test scripted — a test bug,
            // so panic instead of silently answering "no response".
            self.responses
                .lock()
                .unwrap()
                .pop()
                .expect("FakeExec exhausted — more container_exec calls than scripted")
        }
    }

    fn ep(port: u16, ip: &str) -> FwEndpoint {
        FwEndpoint {
            addr: ip.parse().unwrap(),
            port,
        }
    }

    fn temp_data_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ant1648-fw-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // --- endpoint parsing ---------------------------------------------------

    #[test]
    fn parse_endpoint_shapes() {
        assert_eq!(
            parse_endpoint("203.0.113.5:51820").unwrap(),
            ("203.0.113.5".to_string(), 51820)
        );
        assert_eq!(
            parse_endpoint("203.0.113.5").unwrap(),
            ("203.0.113.5".to_string(), DEFAULT_WG_PORT)
        );
        assert_eq!(
            parse_endpoint("wg.example.com:12345").unwrap(),
            ("wg.example.com".to_string(), 12345)
        );
        assert_eq!(
            parse_endpoint("wg.example.com").unwrap(),
            ("wg.example.com".to_string(), DEFAULT_WG_PORT)
        );
        assert_eq!(
            parse_endpoint("[2001:db8::1]:51820").unwrap(),
            ("2001:db8::1".to_string(), 51820)
        );
        assert_eq!(
            parse_endpoint("[2001:db8::1]").unwrap(),
            ("2001:db8::1".to_string(), DEFAULT_WG_PORT)
        );
        // A bare IPv6 literal keeps its colons; no port split.
        assert_eq!(
            parse_endpoint("2001:db8::1").unwrap(),
            ("2001:db8::1".to_string(), DEFAULT_WG_PORT)
        );
        assert!(parse_endpoint("").is_err());
        assert!(parse_endpoint("   ").is_err());
        assert!(parse_endpoint("[2001:db8::1").is_err());
        assert!(parse_endpoint("[]:51820").is_err());
        assert!(parse_endpoint("host:abc").is_err());
        assert!(parse_endpoint("host:0").is_err());
        assert!(parse_endpoint("host:99999").is_err());
        assert!(parse_endpoint("203.0.113.5:").is_err());
    }

    #[tokio::test]
    async fn resolve_endpoint_literals_need_no_dns() {
        let v4 = resolve_endpoint("203.0.113.5:43210").await.unwrap();
        assert_eq!(v4, vec![ep(43210, "203.0.113.5")]);
        let v6 = resolve_endpoint("2001:db8::1").await.unwrap();
        assert_eq!(v6, vec![ep(DEFAULT_WG_PORT, "2001:db8::1")]);
        assert!(resolve_endpoint("host:abc").await.is_err());
    }

    // --- the renderer (golden shapes, V2-proven syntax) --------------------

    #[test]
    fn render_ruleset_golden_v4_with_dns() {
        let rules = vec![FwSessionRule {
            container_ip: "172.20.0.2".parse().unwrap(),
            endpoints: vec![ep(51820, "203.0.113.5")],
            dns_resolver: Some("1.1.1.1".parse().unwrap()),
        }];
        let out = render_ruleset(&rules);
        let expected = concat!(
            "# Managed by vreckan (ANT-1648 BYOVPN kill-switch). Regenerated\n",
            "# on every reconcile (launch, stop, restore, boot); do not edit.\n",
            "table inet vreckan_fw {\n",
            "    chain vreckan_fwd {\n",
            "        type filter hook forward priority -100; policy accept;\n",
            "        ct state established,related accept\n",
            "        udp dport 51820 ip saddr 172.20.0.2 ip daddr 203.0.113.5 accept\n",
            "        udp dport 53 ip saddr 172.20.0.2 ip daddr 1.1.1.1 accept\n",
            "        ip saddr 172.20.0.2 drop\n",
            "    }\n",
            "}\n",
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn render_ruleset_v6_and_mismatch_fails_closed() {
        let rules = vec![FwSessionRule {
            container_ip: "2001:db8::2".parse().unwrap(),
            // A v4 endpoint against a v6 container: no allow rule for it,
            // the drop still covers the mismatch (fail closed).
            endpoints: vec![ep(51820, "203.0.113.5")],
            dns_resolver: None,
        }];
        let out = render_ruleset(&rules);
        assert!(out.contains("ip6 saddr 2001:db8::2 drop"));
        assert!(
            !out.contains("203.0.113.5"),
            "mismatched endpoint must emit no allow rule: {out}"
        );
        let rules6 = vec![FwSessionRule {
            container_ip: "2001:db8::2".parse().unwrap(),
            endpoints: vec![ep(DEFAULT_WG_PORT, "2001:db8::9")],
            dns_resolver: Some("2001:db8::53".parse().unwrap()),
        }];
        let out6 = render_ruleset(&rules6);
        assert!(out6.contains("udp dport 51820 ip6 saddr 2001:db8::2 ip6 daddr 2001:db8::9 accept"));
        assert!(out6.contains("udp dport 53 ip6 saddr 2001:db8::2 ip6 daddr 2001:db8::53 accept"));
    }

    #[test]
    fn render_ruleset_sorted_deterministic_and_empty() {
        let a = FwSessionRule {
            container_ip: "172.20.0.9".parse().unwrap(),
            endpoints: vec![ep(51820, "203.0.113.5")],
            dns_resolver: None,
        };
        let b = FwSessionRule {
            container_ip: "172.20.0.2".parse().unwrap(),
            endpoints: vec![ep(51820, "203.0.113.6")],
            dns_resolver: None,
        };
        let one = render_ruleset(&[a.clone(), b.clone()]);
        let two = render_ruleset(&[b, a]);
        assert_eq!(one, two, "rendering must not depend on input order");
        let pos_a = one.find("172.20.0.2").unwrap();
        let pos_b = one.find("172.20.0.9").unwrap();
        assert!(
            pos_a < pos_b,
            "sessions must be emitted sorted by container IP"
        );
        let empty = render_ruleset(&[]);
        assert!(empty.contains("ct state established,related accept"));
        assert!(
            !empty.contains("drop"),
            "an empty ruleset carries no session rules"
        );
    }

    // --- the applier -------------------------------------------------------

    #[tokio::test]
    async fn apply_ruleset_writes_then_applies() {
        let root = temp_data_root("apply-ok");
        let fake = FakeExec::new(vec![Some((0, String::new()))]);
        let rules = vec![FwSessionRule {
            container_ip: "172.20.0.2".parse().unwrap(),
            endpoints: vec![ep(51820, "203.0.113.5")],
            dns_resolver: None,
        }];
        apply_ruleset(&fake, &rules, root.to_str().unwrap())
            .await
            .unwrap();
        let written = std::fs::read_to_string(root.join(FW_RULESET_REL_PATH)).unwrap();
        assert_eq!(written, render_ruleset(&rules));
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0, FW_HELPER_CONTAINER,
            "exec must target the helper by name"
        );
        assert_eq!(
            calls[0].1,
            Some(format!("{NFT_BIN} -f {}/fw/vreckan-fw.nft", root.display()))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn apply_ruleset_surfaces_helper_failures() {
        let root = temp_data_root("apply-fail");
        let rules = vec![FwSessionRule {
            container_ip: "172.20.0.2".parse().unwrap(),
            endpoints: vec![ep(51820, "203.0.113.5")],
            dns_resolver: None,
        }];
        // nft rejects the file (exit 1): the error must carry the output.
        let fake = FakeExec::new(vec![Some((1, "Error: syntax error".to_string()))]);
        let err = apply_ruleset(&fake, &rules, root.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(err.contains("syntax error"), "{err}");
        assert!(err.contains(FW_HELPER_CONTAINER), "{err}");
        // The helper does not answer at all: the error must name the service.
        let fake = FakeExec::new(vec![None]);
        let err = apply_ruleset(&fake, &rules, root.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(err.contains("docker compose up -d"), "{err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn apply_ruleset_empty_deletes_table() {
        let root = temp_data_root("apply-empty");
        let fake = FakeExec::new(vec![Some((0, String::new()))]);
        apply_ruleset(&fake, &[], root.to_str().unwrap())
            .await
            .unwrap();
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let cmd = calls[0].1.clone().unwrap();
        assert!(cmd.starts_with("sh -c "), "{cmd}");
        assert!(
            cmd.contains(&format!("delete table inet {FW_TABLE}")),
            "{cmd}"
        );
        assert!(
            !root.join(FW_RULESET_REL_PATH).exists(),
            "the empty path must not write a ruleset file"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // --- the map-driven build (ANT-1648 launch-failure filter) -------------

    #[tokio::test]
    async fn build_desired_rules_skips_launch_failed_rows() {
        let dir = temp_data_root("build-skip");
        let db = vreckan_core::db::connect(&format!(
            "sqlite://{}?mode=rwc",
            dir.join("vreckan.db").display()
        ))
        .await
        .unwrap();
        db.init().await.unwrap();
        let state = AppState::new(vreckan_core::settings::Settings::from_env(), db);
        // A launch-failed VPN session: the failure path stopped its container,
        // so its IP is back in the pool. The row must render no rule — the
        // source-IP drop would hit whichever session gets that address next.
        state.sessions.write().await.insert(
            "sess-dead".to_string(),
            serde_json::json!({
                "use_vpn": true,
                "username": "abc",
                "ip": "172.20.0.9",
                "launch_failed": true,
            }),
        );
        let rules = build_desired_rules(&state, None).await.unwrap();
        assert!(
            rules.is_empty(),
            "launch-failed rows must be skipped without a profile lookup: {rules:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
