# BYOVPN — in-container WireGuard tunnel bring-up

This document is the follow-up to the BYOVPN feature (ANT-850, PR #323) and the
parent follow-up issue (ANT-1537). It records how an opted-in session actually
establishes the tunnel inside the app container, and the one behavior that is
image-dependent: the container's `wireguard-tools` install.

## What BYOVPN delivers to the container

For a session launched with "Use my VPN" enabled, the server:

1. Renders a self-contained `wg0.conf` (profile + private key, a `PreSharedKey`
   when the user's config carries one, and `PersistentKeepalive = 25`) — the single
   artifact the tunnel bring-up consumes.
2. Stages a per-session copy **`0400`** in the secrets directory
   (`VRECKAN_BYOVPN_SECRETS_DIR`, default `/data/secrets/byovpn`, created `0700`),
   named `<session-id>.wg0.conf`.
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

It is **fail-closed**: if any step does not succeed within its budget, the launch
marks the session `launch_failed` with the tool's own error output (a bad key or
an unreachable endpoint surfaces here rather than a silent direct-egress
fallback). The session is never marked `ready` until the handshake has completed.
The same hold applies on container recreate (the ANT-850 recreate path re-runs the
bring-up and re-fails-closed).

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

## No kill-switch

`wg-quick` manages **addresses and routes only** — it adds no firewall or
`nftables` rules, and the server adds none either. There is **no kill-switch**:
the tunnel covers traffic by routing, not by policy. If `wg0` is torn down
inside the container after bring-up (anything with exec/root access can run
`wg-quick down wg0`), the container's regular default route takes over and
traffic egresses **directly**, un-tunneled, with nothing blocking it. (A peer
that stays configured but unreachable black-holes the traffic instead — it does
not leak.) The server verifies the handshake once at bring-up; it does not
monitor the tunnel for the lifetime of the session.

The coverage is **AllowedIPs-scoped**. The no-leak / black-hole behavior above
holds only for a **full-tunnel** profile whose `AllowedIPs` covers the whole
address space (`0.0.0.0/0` + `::/0` — the default when a `.conf` omits
`AllowedIPs`). A **partial-prefix** (split-tunnel) profile routes only its
covered prefixes through `wg0`; traffic outside them follows the container's
normal default route and egresses **directly**, so it never depended on the
tunnel in the first place. The "no leak" property is therefore a property of
full-tunnel routing, not of `wg-quick` or the server — narrow the `AllowedIPs`
and the uncovered traffic egresses directly by design.

The fail-closed guarantee therefore applies at **launch/recreate time** — the
session is never marked `ready` without a verified handshake — not for the
lifetime of the session. If you need traffic to stop when the tunnel stops,
enforce it outside the container (host firewall rules, or an app image with a
built-in kill-switch).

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
  mod + `NET_ADMIN` + `wg-quick` + handshake verification — ANT-1598.
