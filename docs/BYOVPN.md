# BYOVPN — image-dependent data-plane limitation

This document is the follow-up to the BYOVPN feature (ANT-850, PR #323) and
the parent follow-up issue (ANT-1537). It records the one limitation that is
**not** covered by the operator reference in [ops.md §9](./ops.md):
the in-container tunnel bring-up is image-dependent and has not been validated
live against an image that ships the required tooling.

## What BYOVPN delivers to the container

For a session launched with "Use my VPN" enabled, the server:

1. Renders a self-contained `wg0.conf` (profile + private key, incl.
   `PersistentKeepalive = 25`) — the same artifact the image boot mod consumes.
2. Stages a per-session copy **`0400`** in the secrets directory
   (`VRECKAN_BYOVPN_SECRETS_DIR`, default `/data/secrets/byovpn`, created `0700`),
   named `<session-id>.wg0.conf`.
3. Bind-mounts that file **read-only** at `/etc/wireguard/wg0.conf`.
4. Sets `VRECKAN_VPN=1` in the container environment (the key is never passed via
   environment variable, never persisted in the DB or returned by the API).

Launch fails closed with a 400 (loud, non-silent) if the user opts in without a
stored profile ("No VPN is configured. Add one in the VPN panel first.") or if the
stored key file is missing ("VPN key not found on the server.") — the app does
not fall back to direct egress. The staged per-session file is removed on session
stop (best effort).

The boot-time tunnel bring-up (`wg-quick up wg0`) is owned by the **image**: the
app image must ship `wireguard-tools` and a boot mod that runs `wg-quick up wg0`
from the mounted config. The server does not run any of that itself.

## Image-dependency limitation (unvalidated)

The `wg-quick up wg0` path is **image-dependent and has not been validated live
against an image that carries the boot mod**. The stock `lscr.io/*` app images do
not ship `wireguard-tools` or the boot mod, so the in-container tunnel bring-up
currently fails on those images (fail-closed 400 happens at launch time for
config problems, but the in-container bring-up is never exercised on stock
images). Do **not** treat BYOVPN as verified end-to-end until the target app
image carries the boot mod and the tunnel has been brought up on it.

## Known gap: `.conf` parser drops PreSharedKey lines

`parse_conf` (crates/vreckan-catalog/src/vpn.rs) recognizes `Address`,
`PrivateKey`, `PublicKey`, `AllowedIPs`, and `Endpoint`, and uses the first
`[Peer]` section. It does **not** recognize `PreSharedKey`: a `.conf` that
carries one has that line silently dropped, and the rendered `wg0.conf` will
not include it. This is a known limitation tracked as ANT-1538 (non-blocking) —
not a fixed defect. Operators relying on PreSharedKey should not upload such
configs until ANT-1538 is closed; the VPN panel and fields UI are unaffected
(profile fields are stored as-is), but a parsed `.conf` with a PSK line will
not produce a working PSK tunnel.

## Cross-references

- Operator reference (where keys live, launch delivery, rotation/revocation,
  visibility contract): [ops.md §9 — BYOVPN](./ops.md).
- Tracking: parent follow-up ANT-1537 (non-blocking); PSK parser gap ANT-1538.
