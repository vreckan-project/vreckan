# BYOVPN — in-container WireGuard tunnel bring-up

This document is the follow-up to the BYOVPN feature (ANT-850, PR #323) and the
parent follow-up issue (ANT-1537). It records how an opted-in session actually
establishes the tunnel inside the app container, how the server then **enforces**
tunnel-only egress (the host-level kill-switch) and **revokes** the app user's
passwordless sudo inside the container (ANT-1648), and the one behavior that is
image-dependent: the container's `wireguard-tools` install.

## What BYOVPN delivers to the container

For a session launched with "Use my VPN" enabled, the server:

1. Renders a self-contained `wg0.conf` (profile + private key, a `PreSharedKey`
   when the user's config carries one, and `PersistentKeepalive = 25`) — the single
   artifact the tunnel bring-up consumes.
2. Stages a per-session copy **`0400`** in the secrets directory
   (`VRECKAN_BYOVPN_SECRETS_DIR`, default `/data/secrets/byovpn`, created `0700`),
   named `<session-id>.wg0.conf`. The file is owned by the **server** user
   (UID 1000 — the server process runs as this user and the data tree is
   chowned `1000:1000`); in-container key readability is UID-dependent (see
   residual 3 below).
3. Bind-mounts that file **read-only** at `/etc/wireguard/wg0.conf`.
4. Sideloads the LSIO docker-mod **`vreckan-wg`** (bind-mounted read-only at
   `/mods/vreckan-wg`, advertised via `DOCKER_MODS`/`DOCKER_MODS_SIDELOAD`) whose
   package list apt-installs `wireguard-tools` at boot. The mod is written
   idempotently to `<data_root>/byovpn_mod/vreckan-wg/` on first opt-in.
   `vreckan-wg` is **appended** to any `DOCKER_MODS` list the app image or
   template already declares — the list is pipe-separated and the server merges
   rather than clobbers. Note that `DOCKER_MODS_SIDELOAD=true` is **global** in
   the image's mod dispatch: after a merge, the app's own remote mod(s) are
   skipped by `run_mods_local` for that session. That is latent today (no
   catalog app declares a `DOCKER_MODS` list); the server logs a warning when it
   merges into a non-empty list.
5. Grants the container the **`NET_ADMIN`** capability (merged into the app's
   `docker_overrides.cap_add`, never clobbering caps an app already declares) so
   `wg-quick up wg0` can create the net device.
6. Sets `VRECKAN_VPN=1` in the container environment (the key is never passed via
   environment variable, never persisted in the DB or returned by the API).
7. Sideloads the **`vreckan-sudo`** LSIO docker-mod (written idempotently to
   `<data_root>/byovpn_mod/vreckan-sudo/`, merged into the same `DOCKER_MODS`
   list as `vreckan-wg`) whose sudoers drop-in re-states the `%sudo` group rule
   *without* `NOPASSWD` (ANT-1648). Drop-ins are read after `/etc/sudoers` and
   the last matching rule wins, so the revocation overrides whatever
   passwordless grant the image ships. The drop-in lands at
   `/etc/sudoers.d/vreckan-vpn`, `0440` root-owned — the shape sudo requires (a
   group- or other-writable sudoers file is ignored).
8. During bring-up, points the container's DNS at `byovpn_dns_resolver` when
   set: the original `/etc/resolv.conf` is backed up to
   `/etc/resolv.conf.vreckan-bak` **only when no backup exists yet** (a
   recreate/flap re-runs the rewrite without clobbering the preserved
   original), then the file is rewritten to the resolver
   (`nameserver <ip>` + `options timeout:1 attempts:2`; the setting must be an
   IP literal). The Docker embedded resolver (`127.0.0.11`) is relayed by
   dockerd from the host network namespace and never traverses the session's
   egress ruleset — an unset resolver is the documented residual leak (see the
   kill-switch section).
9. After the bring-up's posture checks pass, applies the **per-session host
   egress ruleset** — the kill-switch (its own section below). The apply is
   fail-closed: a launch whose ruleset cannot be applied is failed, never
   marked `ready` unenforced.

Launch fails closed with a 400 (loud, non-silent) if the user opts in without a
stored profile ("No VPN is configured. Add one in the VPN panel first.") or if the
stored key file is missing ("VPN key not found on the server.") — the app does
not fall back to direct egress. The staged per-session file is removed on session
stop and on a failed launch (best effort).

**A failed tunnel also tears down what it started, not just the staged file.**
When the bring-up fails after the container is already up — on launch (the
readiness task stops the container and records `launch_failed`) **or** on
recreate (`vpn_recreate_gate`, ANT-1598 F1, stops the recreated containers rather
than leaving them running against a dead session, and errors loudly when the
primary container cannot be identified for bring-up) — the session is marked
`launch_failed` and its containers are stopped. The gate fails closed by
construction: a `use_vpn` session with no readiness wait for the primary app is a
failure, never a silent pass (pinned by
`vpn_recreate_gate_fails_closed_without_primary_wait`).

## How the tunnel is brought up

The bring-up is split between the **image** (tooling) and the **server**
(bring-up + verification):

- **Tooling (image):** the image's `run_mods_local` copies the sideloaded
  `vreckan-wg` mod to `/`, and its `init-mods-package-install` s6 hook
  apt-installs `wireguard-tools`. On LSIO-style images this hook is **observed**
  to run ahead of `svc-nginx` in the s6 dependency graph, so the `wg`/`wg-quick`
  binaries are present by the time the container passes its readiness health
  check. The exact s6 ordering is an image-internal detail the server does not
  assume: the bring-up polls for the tool (bounded 30 s, step 1 below)
  regardless, so it still succeeds on an image whose hook ordering differs.
- **Bring-up + verification (server):** once the container is ready, the server
  runs `bring_up_tunnel` (crates/vreckan-catalog/src/vpn.rs):
  1. `docker exec -u root wg --version` — confirms the mod-installed tool is
     present (bounded 30 s poll; normally returns on the first probe).
  2. `docker exec -u root wg-quick up wg0` — creates the net device, applies the
     staged conf, adds the addresses/routes, and (for a client with a known
     `Endpoint`) initiates the handshake. An already-up `wg0`
     (one with a peer) is left alone and the `up` is skipped — `wg-quick` is not
     idempotent, so a second `up` on a live device exits non-zero.
  3. `docker exec -u root wg show wg0` polled for `latest handshake` (bounded 30 s)
     — confirms the tunnel is actually live.
  4. (only when `byovpn_dns_resolver` is set) `docker exec -u root` rewrites the
     container's resolv.conf — the original copied to
     `/etc/resolv.conf.vreckan-bak` **only if no backup exists** (a flap does
     not clobber the preserved original), then pointed at the resolver
     (ANT-1648; the resolver must be an IP literal, and the rewrite is
     fail-closed).
  5. `docker exec` `sudo -n true` **as the service user** — the fail-closed
     sudo-posture probe (ANT-1648). Only an exit 1 whose output mentions a
     password (the validated shape is `sudo: a password is required`) proves the
     `vreckan-sudo` revocation took; exit 0 (passwordless sudo still granted),
     127 (sudo absent — the mod's package install failed), 126 (not executable),
     and a bare exit 1 (a sudoers parse error, or a user missing from sudoers
     entirely — inconclusive either way) all fail the session. Anything else is
     retried within the probe budget, then failed with the last outcome
     surfaced.

It is **fail-closed**: if any step does not succeed within its budget, the launch
marks the session `launch_failed` with the tool's own error output (a bad key or
an unreachable endpoint surfaces here rather than a silent direct-egress
fallback). The session is never marked `ready` until the handshake has completed
**and the DNS rewrite and sudo-posture probe have passed** — and once the
bring-up returns, the catalog applies the session's host egress ruleset
(fail-closed on any error, including a dead firewall helper), so a session is
never `ready` unenforced. The same hold applies on container recreate (the
ANT-850 recreate path re-runs the bring-up and re-fails-closed).

`wg-quick` is a shell script that shells out to tools the image must provide:
`ip` (iproute2) for link/address/route setup, `sysctl` for the kernel forwarding
toggles, and `nft` or `iptables-restore` when it applies firewall rules. The
security pass (ANT-1604) validated this empirically: on an image without
`sysctl`, `wg-quick up wg0` exits 127 ("command not found") and `wg-quick`'s exit
trap tears the partially-created device back down — so a missing tool surfaces as
a non-zero `wg-quick up` (the bring-up's step 2), not a missing `wg` binary, and
the failure leaves a torn-down partial device rather than a clean "tool absent".
Ship an app image that provides `ip`, `sysctl`, and `nft`/`iptables-restore`
alongside the mod install.

`wg-quick` is a shell script that shells out to tools the image must provide:
`ip` (iproute2) for link/address/route setup, `sysctl` for the kernel forwarding
toggles, and `nft` or `iptables-restore` when it applies firewall rules. The
security pass (ANT-1604) validated this empirically: on an image without
`sysctl`, `wg-quick up wg0` exits 127 ("command not found") and `wg-quick`'s exit
trap tears the partially-created device back down — so a missing tool surfaces as
a non-zero `wg-quick up` (the bring-up's step 2), not a missing `wg` binary, and
the failure leaves a torn-down partial device rather than a clean "tool absent".
Ship an app image that provides `ip`, `sysctl`, and `nft`/`iptables-restore`
alongside the mod install.

The `wg`/`wg-quick` commands run as **root** (`docker exec -u root`) rather than the
app's `PUID` user: creating a net device and writing to the WireGuard kernel
interface need root, and `NET_ADMIN` covers the capability side.

## Pre-tunnel egress window

Egress is **not** tunneled for the container's whole life. The container boots
fully — nginx, selkies, and the app all come up and serve — and passes its
readiness health check **before** `bring_up_tunnel` runs; until that bring-up
completes with a verified handshake, the container egresses via its normal
default route, **directly and un-tunneled**. Every launch and recreate of an
opted-in session therefore opens a short direct-egress window.

This is the docker-mod trust surface the security pass (ANT-1604, S4) flagged as
minor/bounded/fail-closed, and it recurs: the `vreckan-wg` mod's
`init-mods-package-install` hook fires on **every** boot, so each VPN session
re-runs `apt-get install wireguard-tools` every time the container starts — a
recurring network + supply-chain touchpoint. It is bounded in that apt verifies
the Debian/Ubuntu package signatures (a tampered mirror fails the install rather
than being trusted), and the window is bounded in that a failed bring-up marks
the session `launch_failed` rather than letting it run `ready` on direct egress.
The host egress ruleset (next section) only lands at tunnel-up, so it narrows
what happens after the window — it does not close the window itself.

## Kill-switch — host-enforced egress allowlist (ANT-1648)

`wg-quick` manages **addresses and routes only** — it adds no firewall rules of
its own. Since ANT-1648 the server adds them **outside the container**: a
per-session egress allowlist enforced by host netfilter. The tunnel is a
kill-switch in policy, not just in routing.

**Mechanism.** The server renders one nftables ruleset — `table inet
vreckan_fw`, chain `vreckan_fwd` hooked at `forward` with priority `-100` —
covering every live VPN session at once, writes it **atomically** to
`<data_root>/fw/vreckan-fw.nft` (a torn write would load a half-written table),
and applies it by `docker exec`-ing `/usr/sbin/nft -f` into the bundled
**`vreckan-fw-helper`** sidecar (declared in `docker-compose.yml`: the same
image, `network_mode: host`, `NET_ADMIN`, root, `sleep infinity`; the server
execs into it by fixed name — a dead helper is a loud error, not a silent
skip). Per session the ruleset allows exactly:

- `ct state established,related` — return traffic for anything already allowed;
- the WireGuard **endpoint** — `udp dport 51820` (or the profile's own port) to
  the endpoint address, from the session's container IP;
- the configured **DNS resolver** — `udp dport 53` from the session's container
  IP, when `byovpn_dns_resolver` is set;

and then **drops everything else** sourced from that container IP. The drop is
`ip saddr`-scoped per session, so Docker's own forwarding chains keep working
for every other container. Priority `-100` places this chain **ahead of**
Docker's forwarding rules in the forward path; verdicts are not cross-family
terminal: an accept verdict here lets the packet continue on to Docker's own
`FORWARD` chains — a separate hook point that still evaluates the packet and
accepts container egress — while a drop verdict is terminal. Docker's NAT
masquerade in `nat postrouting` still applies to allowed traffic (validated
live, ANT-1648 V4). An endpoint/container
address-family mismatch (IPv4 endpoint vs IPv6 container, or vice versa) logs a
warning and simply gets no endpoint allow rule — the session drop still covers
it, fail closed.

**Lifecycle.** The ruleset is applied when a session's tunnel is verified up —
fail-closed: an apply error fails the launch, and the session is never `ready`
unenforced — and re-applied as the full session map on every launch/stop event.
It is removed on session stop and reconciled best-effort at boot, after a backup
restore, and after a failed launch/recreate: a stale rule for a dead session is
dropped, and a failed reconcile only warns (it self-heals at the next
launch/stop, which rebuilds the whole map). With `byovpn_firewall_enabled=false`
the managed table is removed and nothing is managed — the escape hatch removes
the filter; it does not widen the tunnel. The ruleset is rendered from the
stored profile at apply time; a mid-session profile edit (say, a new endpoint)
takes effect at the next launch/recreate/restore reconcile — a stale endpoint
rule black-holes the tunnel's own traffic, which fails closed, not open.

**What this enforces.** If `wg0` is torn down inside the container mid-session,
the container's default-route traffic no longer matches any allow rule and is
**dropped at the host**: traffic stops when the tunnel stops. (A peer that stays
configured but unreachable black-holes the WireGuard traffic instead — it does
not leak.) The handshake is still verified once at bring-up; the ruleset does
not monitor tunnel liveness for the session's life — staleness alerting over
the session lifetime is tracked separately (ANT-1645).

**AllowedIPs width.** The ruleset is saddr-scoped and tunnel-agnostic, so it
enforces tunnel-or-nothing regardless of the profile's `AllowedIPs`. A
**full-tunnel** profile (`0.0.0.0/0` + `::/0` — the default when a `.conf`
omits `AllowedIPs`) routes everything through `wg0`, which egresses through the
allowed endpoint. A **partial-prefix** (split-tunnel) profile routes its covered
prefixes through `wg0`; traffic outside them follows the container's default
route and — unlike the unenforced behavior — is **dropped at the host instead of
egressing directly**. With the firewall disabled, split-tunnel residual egresses
directly by design; and the "no leak" property of a full-tunnel profile remains
a property of routing, not of `wg-quick` or the server — narrow the
`AllowedIPs` and the uncovered traffic leaves the container through the tunnel
or not at all.

**Residuals (the honest list).** The guarantee is *enforced at the host level;
only operator-level access can bypass*:

1. **Pre-tunnel egress window** — the ruleset lands at tunnel-up, so the
   container egresses directly from boot until the handshake is verified (see
   the section above; bounded, and a failed bring-up marks the session
   `launch_failed` rather than letting it run `ready` on direct egress).
2. **Docker embedded DNS** — with `byovpn_dns_resolver` empty, the container's
   queries go to `127.0.0.11`, which dockerd relays from the host network
   namespace: those queries never traverse the container-sourced `FORWARD` path
   the ruleset guards. Set the resolver to close this; empty is the documented
   default.
3. **Operator-level access** — host root can edit or delete the table
   (`nft delete table inet vreckan_fw`), and `docker exec -u root` inside a
   session container is root there: it can rewrite `resolv.conf` back or tear
   down `wg0`. The sudo revocation closes the in-container *app-code* path to
   **undoing enforcement** (no passwordless root commands); it does not hide
   the key from app code — the staged `wg0.conf` is `0400` owned by the server
   user (UID 1000), so an app user with that UID (LSIO-convention `abc`) can
   read it (the full visibility contract is in ops.md §9). Enforcement cannot
   bind the operator.
4. **The helper is a deployment dependency** — the bundled compose ships
   `vreckan-fw-helper`; a deployment that runs the server outside the bundled
   compose must provide an equivalent exec target (that name, root, `NET_ADMIN`,
   host network, netfilter-capable) or VPN launches fail closed at the apply.
5. **Stale rules on a failed stop reconcile** — removal works by re-applying
   the full session map, so if the helper is down when a session stops, that
   session's saddr rules survive until the next successful reconcile (boot,
   launch, stop, or restore — each warns loudly when it fails). A later
   session assigned the same container IP would then inherit the stale
   allowlist until the next apply — in the **fail-closed** direction (its
   tunnel endpoint black-holes; it does not leak). Lifetime staleness
   alerting is tracked separately (ANT-1645).

## Tunnel-lifetime monitoring

The lifetime gap named above is closed on the detection side (ANT-1645; C2 of
the 2026-11-09 VPN sidecar sign-off, ANT-1604 condition 4c). A background job
(`background_vpn_tunnel_monitor_job`, crates/vreckan-catalog/src/catalog.rs)
probes every **ready** VPN session for the lifetime of the session:

- **Probe.** Each tick, for every session that opted into the VPN and is
  `ready`, the server runs `docker exec -u root wg show wg0` through the same
  exec seam the bring-up uses, and classifies the output against the staleness
  threshold: a `latest handshake` newer than the threshold is **healthy**; a
  handshake older than the threshold, a peer with no completed handshake, or
  an unparseable age is **stale**; a non-zero exit (the device is gone — the
  torn-down-tunnel case above) or no peer at all is **dead**; an exec-
  infrastructure failure is **inconclusive** and skips that session for the
  tick (a dead Docker daemon must not mark every tunnel dead).
- **Surface.** A stale/dead verdict is persisted on the session row
  (`vpn_stale`, `vpn_stale_detail`, `vpn_recovery_attempts`) and surfaced on
  `GET /api/sessions/{id}/status` and the session list — both keys are omitted
  while the tunnel is healthy. The session deliberately stays `ready`: the app
  is still serving, and the flag degrades and marks instead of going silent.
  The detail text (observed age vs threshold + the recovery outcome) is the
  session owner's diagnostic; the flag itself is a public health signal.
- **Recover.** The detecting tick immediately attempts an in-band
  `wg-quick down wg0` (best effort — the device may be gone) →
  `wg-quick up wg0` from the still-staged conf → a bounded 15 s poll for a
  **fresh** handshake (the down/up pair destroys and recreates the device, so
  any handshake the poll sees is post-recovery). Success clears the flags.
  Failure retries on later ticks up to 2 consecutive attempts
  (`VPN_RECOVERY_MAX_ATTEMPTS`; the count persists on the row, so a server
  restart does not reset the backoff), after which the session stays flagged
  with one loud `error!` until the tunnel heals on its own — probing
  continues, only the disruptive recovery is bounded — or the user recreates
  the session (the recreate success branch clears the flags; the recreate
  gate itself re-verifies the tunnel fail-closed, untouched). Deliberately
  **no container restart**: the tunnel is a userspace device inside the app
  container, and a restart would drop the session's app state to fix a
  network-layer problem.
- **Alert.** Per the ops.md conventions (structured `tracing` events on
  `docker compose logs -f vreckan-http`, proxy-failure-log-style suppression):
  one edge-triggered `warn!` per degradation episode (healthy→stale, carrying
  the `wg` output), one `error!` when the recovery budget is spent, one
  `info!` on stale→healthy recovery. Never one line per tick — the
  suppression state derives from the persisted flags.
- **Tune.** `vpn_tunnel_monitor_interval_seconds` (default 60, floor 10) and
  `vpn_tunnel_stale_seconds` (default 180, floor 30) — admin-editable, re-read
  every tick, so edits apply without a restart. The 180 s default is ~ the
  2-minute rekey cadence implied by `PersistentKeepalive = 25`, plus margin;
  worst-case detection is ≈ interval + threshold (~4 min at defaults).

What this is **not**: a kill-switch, and not instant. Enforcement is
separate: the host-side ruleset above (ANT-1648) is what drops a torn-down
tunnel's traffic in the window before this monitor detects and recovers it.
An unreachable peer reads as stale (its handshake age grows) — flagged and
bounded-recovered like any other degradation, even though its traffic
black-holes rather than leaks; and a split-tunnel profile's covered-prefix
gaps follow the AllowedIPs scoping above — dropped at the host while the
ruleset is applied, direct by design when it is disabled.

## Image-dependency note (validated)

The `wireguard-tools` install is **image-dependent**: it relies on the LSIO-style
`/docker-mods` sideload + `init-mods-package-install` hook that stock `lscr.io/*`
app images provide. This path was validated live against the real LSIO boot: a
served container given the `vreckan-wg` mod sideload + `NET_ADMIN` installed
`wireguard-tools` during `/init`, a `wg-quick up wg0` handshake completed over the
docker bridge, and live traffic crossed the tunnel in both directions. Do **not**
assume a non-LSIO app image can bring up the tunnel — on such an image the mod
install is a no-op and the bring-up fails closed at the `wg --version` step.

## PreSharedKey

`parse_conf` now reads `PreSharedKey` from a `[Peer]` section, and `render_conf`
emits it into the staged `wg0.conf`. A `.conf` carrying a PSK therefore produces a
working PSK tunnel (the PSK is kept in the on-disk secret store, not the DB or
API). This resolves the earlier parser gap.

## Cross-references

- Operator reference (where keys live, launch delivery, rotation/revocation,
  visibility contract): [ops.md §9 — BYOVPN](./ops.md).
- Tracking: parent follow-up ANT-1537 (non-blocking); in-container bring-up —
  mod + `NET_ADMIN` + `wg-quick` + handshake verification — ANT-1598;
  tunnel-lifetime monitoring (staleness detection + bounded recovery +
  alerting) — ANT-1645 (C2 of the 2026-11-09 sidecar sign-off).
- Enforcement hardening (host egress allowlist, sudo revocation + probe, DNS
  resolver, fail-closed posture checks): ANT-1648 — the kill-switch section
  above is its specification.
