# Vreckan

> **Vreckan is a hard fork of [SealSkin](https://github.com/linuxserver/docker-sealskin).** It continues the project under a new name with a leaner codebase and its own roadmap. The server has been rewritten in Rust (see [REWRITE_EVALUATION.md](./REWRITE_EVALUATION.md) and [docs/port-status.md](./docs/port-status.md)). Project homepage: [vreckanproject.com](https://vreckanproject.com) · Server source: [github.com/vreckan-project/vreckan](https://github.com/vreckan-project/vreckan) (this repo) · Original (Python): [github.com/vreckan-project/vreckan-python](https://github.com/vreckan-project/vreckan-python)

Vreckan is a self-hosted, client-server platform that enables users to run powerful, containerized desktop applications streamed directly to a web browser. A built-in web client provides the interface for launching applications, managing files, and, for administrators, managing the platform. Everything runs in the browser, so there is nothing to install.

Get the server [HERE](https://github.com/vreckan-project/vreckan)

## Primary Functions

1.  **Remote Application Access:**
    Stream demanding desktop applications (e.g., video editors, IDEs, 3D modeling software, office suites) to any device with a web browser. This allows any file or link on the web to be opened directly in a full-featured application. It leverages the server's hardware (CPU, GPU, RAM) and provides access to powerful tools without local installation.

2.  **Secure Browser & File Isolation:**
    Isolate the local machine from the public internet. All web content, downloads, and application processes are executed within a sandboxed container on the remote server. This prevents malware, exploits, and trackers from ever reaching the client device, ensuring a clean and secure local environment.

3.  **Centralized Data Management:**
    Manage files through an integrated file manager that stores them in persistent storage on the server. This keeps your data centralized and makes files immediately available to your suite of remote applications for editing and processing, linked through multiple configurable home directories.

## Core Architecture

The system is composed of two primary components that communicate over a secure, end-to-end encrypted channel.

### Vreckan Server

The server is a single Rust binary (axum + tokio; SeaORM on SQLite, Postgres, or MySQL) that handles all management, orchestration, and traffic proxying. It serves two kinds of traffic on the same HTTPS endpoint:

*   **API (control plane):** Handles user authentication, application management, and the orchestration of new application sessions. All management communication is protected by end-to-end encryption.
*   **Session proxy (data plane):** A set of reverse-proxy routes (`/api/apps/session/{id}/...`) that forward live application traffic (HTTP and WebSockets) to the internal application containers, so the containers are never directly exposed to the internet.

The server terminates TLS itself and listens on a single endpoint: `0.0.0.0:$VRECKAN_API_PORT` (default **443**). In the Rust port both planes are served on that one listener; the `api_port` setting is carried over from the Python port as published-port metadata. Because TLS and plaintext share that one port, the server sniffs each new connection's first byte (ANT-652): a TLS ClientHello is served over TLS, while a plain-HTTP request is answered with a `301` to `https://{Host}{uri}` so `http://host:443` bounces to the working HTTPS URL instead of a handshake error. Set `VRECKAN_TLS_HTTP_REDIRECT_ENABLED=false` to restore the old handshake-only behavior.

All durable configuration (users, groups, applications, sessions, tokens, shares, templates) lives in a database — the bundled compose deployment defaults to the included `postgres` service (PostgreSQL), the server's built-in default is SQLite, and MySQL is supported — rather than config files.

### Vreckan Web Client

The web client is the user's entry point into the Vreckan environment. It is a single-page web application served directly by the server, so there is nothing to install. It provides the UI for launching and managing remote sessions, browsing and sharing files, and, for administrators, managing users, groups, and applications. It is responsible for all client-side cryptographic operations, including the E2EE handshake and authentication.

## How It Works: A Typical Workflow

The interaction between the web client and the server follows a secure and orchestrated process:

1.  **Sign-In:** A user opens the Vreckan web client in their browser and signs in, using a password or single sign-on.
2.  **App Selection:** The **Web Client** presents the user with a list of available remote applications.
3.  **Secure Communication:** The web client establishes an End-to-End Encrypted (E2EE) channel with the server's API and authenticates the user with a secure, server-issued session token.
4.  **Server Orchestration:** The **Server** receives the encrypted launch request. After authenticating the user and verifying permissions, it instructs its backend provider (e.g., Docker) to launch a new, isolated application container.
5.  **Proxy Connection:** Once the container is running, the server returns a unique, single-use URL. The web client opens this URL in a new tab; the server exchanges the one-time token for a session cookie and then proxies all subsequent traffic for that session (HTTP and WebSockets) to the running application container.

## Key Features

*   **End-to-End Encrypted API:** All management communication between the client and server is encrypted, protecting sensitive data like launch parameters and user information.
*   **Flexible Authentication:** Users sign in with a password or via single sign-on (OIDC — authentik, Keycloak, Entra ID, ...), with sessions maintained by secure, server-issued tokens.
*   **Session Proxy:** Live application traffic is reverse-proxied by the server, so application containers are never directly exposed to the internet.
*   **Share-session links:** A session owner can hand a running session — plain or room — to a recipient with no Vreckan account: **full** links let them drive the app, **view-only** links let them watch; each link carries its own file capabilities (browse / download / upload), an optional password, an optional expiry, and per-link revocation, and each visit mints its own per-visit token, so revoking a link strips every token it ever issued (v0.8.0).
*   **Containerized Application Backend:** Uses Docker as the provider to run applications in isolated, sandboxed environments.
*   **BYOVPN (bring-your-own VPN, ANT-850):** Users supply their own WireGuard tunnel from the VPN panel (paste or upload a `.conf`); the private key stays in the server's secret store — never in the DB or the API — and is delivered to opted-in sessions as a read-only file mount (mode `0400`, owned by the server user) that the app image's boot mod brings up (`wg-quick up wg0`). Launches fail closed (loud 400) when the VPN is not fully configured; since v0.13.9 the server monitors tunnel lifetime (handshake-staleness detection, bounded recovery, staleness alerting), and since v0.13.10 it enforces tunnel-only egress at the host level (a per-session nftables allowlist — the kill-switch) and revokes the app user's passwordless sudo inside the container.
*   **Role-Based Access Control (RBAC):** A clear distinction between Admins (full system control) and Users (can only launch and manage their own sessions).
*   **Database-backed configuration:** Users, groups, apps, sessions, tokens, and shares live in a database (SQLite by default; PostgreSQL and MySQL supported), so there are no config files to manage by hand.
*   **ACME certificates:** Optional automatic issuance and renewal of real TLS certificates via a built-in ACME client (Let's Encrypt, ZeroSSL, or Google; DNS-01 via eleven providers or HTTP-01), configurable from the admin UI.
*   **No Installation Required:** The full client experience, including launching apps, managing files, and administration, runs entirely in the browser.
*   **Full Admin UI:** A dedicated admin area provides a complete management dashboard for administrators, allowing for user, group, application, template, SSO, and certificate management directly from the browser.

## Getting Started

### Prerequisites
*   A server with **Docker** and **Docker Compose** installed, with access to the Docker daemon (the server spawns and manages app containers through it).
*   An SSL certificate for your domain (optional — a self-signed certificate is generated automatically on first run, and ACME can be enabled to issue real certificates from Let's Encrypt, ZeroSSL, or Google).
*   For GPU-accelerated apps, install the host GPU drivers first:
    *   **NVIDIA:** use the closed-source NVIDIA drivers with the `nvidia-drm.modeset=1` kernel module parameter set, and install the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html).
    *   **Intel:** install the [Intel Xe drivers](https://dgpu-docs.intel.com/installation-guides/index.html).
    *   **AMD:** install the [AMD GPU drivers](https://amdgpu-install.readthedocs.io/en/latest/).

### 1. Run the server
The recommended deployment is the pre-built container image:

```bash
git clone --depth 1 https://github.com/vreckan-project/vreckan.git
cd vreckan
cp .env.example .env   # edit to taste (OIDC, ACME, ...)
docker pull ghcr.io/vreckan-project/vreckan:latest
docker compose up -d
```

(The `docker-compose.yml` also carries a `build:` fallback, so without the
explicit pull a fresh clone would build the image from source; the pull
keeps the quickstart on the pre-built image. Versioned tags such as
`v0.13.12` are published alongside `latest` if you want to pin.)

* This runs the server with TLS on port 443 by default, a persistent `vreckan-data`
bind mount, Docker-socket access for the app containers, and DRI/GPU device
pass-through (see [docs/ops.md](./docs/ops.md)). 

### 2. Web Client Access
1.  Open the server's web address in any modern browser (for example, `https://<your-server>/`).
2.  Sign in. On first run the server creates a default `admin` account (bootstrap password `admin1234`, configurable via `VRECKAN_BOOTSTRAP_ADMIN_*`). The account is flagged *must-change-password* — change it from the web client (or set up SSO) as soon as possible; while the flag is set, `VRECKAN_DEFAULT_PASSWORD_POLICY` controls how a login with the literal default password is handled. The startup log names the username (and the well-known default password only when it is in use) rather than printing a configured one. If OIDC/SSO is configured, you can sign in via the provider instead.
3.  Use the web client to launch applications, manage files, and, if you are an administrator, manage users, groups, and applications.

## Configuration

The Vreckan server is configured entirely through `VRECKAN_*` environment variables (see `.env.example`). Settings edited on the admin UI (SSO, certificates, CORS, and app auto-update) are stored in the database and override the environment. The table below lists all available settings.

### Core

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_LOG_LEVEL` | Logging level (e.g., DEBUG, INFO, WARNING). | `INFO` |
| `VRECKAN_API_PORT` | Port the server binds with TLS. The entrypoint reads this directly and defaults to `443` when it is unset. The `api_port` entry on the admin Settings page is carried-over metadata from the Python port (default `8000`); it does not affect the bind port. | `443` |
| `VRECKAN_HOST_PORT` | Compose-only knob: the host side of the published port mapping in `docker-compose.yml` (`${VRECKAN_HOST_PORT:-443}:${VRECKAN_API_PORT:-443}`). Not read by the server process. | `443` |
| `VRECKAN_TLS_HTTP_REDIRECT_ENABLED` | Same-port HTTP to HTTPS redirect: each new connection to the TLS port is sniffed on its first byte; a TLS ClientHello (`0x16`) proceeds to the TLS handshake, anything else gets a `301` to `https://{Host}{uri}`, so plain-HTTP clients (e.g. `http://host:443`) bounce to the working HTTPS URL instead of a TLS handshake error. Set `false` for deployments behind a TLS-terminating reverse proxy that already redirects (ANT-652). | `true` |
| `VRECKAN_DATABASE_URL` | Full override of the configuration-database URL (sqlx format). When empty, the URL is built from the `VRECKAN_DB_*` settings below. | *(empty)* |
| `VRECKAN_APP_RESOURCE_PATH` | URL for the YAML file defining default available applications. | `https://raw.githubusercontent.com/linuxserver/sealskin-apps/refs/heads/master/apps.yml` |
| `VRECKAN_DEFAULT_APP_TEMPLATES_PATH` | Path to the directory for default application templates. | `server/default_templates` |
| `VRECKAN_TEMPLATE_SCHEMA_PATH` | Path to the bundled template-schema YAML (the image baseline for the template editor). | `server/template_schema.yml` |
| `VRECKAN_AUTO_UPDATE_APPS` | Enable automatic pulling of the latest app images in the background. | `true` |
| `VRECKAN_AUTO_UPDATE_INTERVAL_SECONDS` | How often to check for app image updates (in seconds). | `3600` |
| `VRECKAN_REGISTRY_PULL_CONCURRENCY` | Process-wide cap on concurrent image pulls (auto-update tick, "Update all", single-app pulls, and launch-time pulls); values are clamped to 1–128. Lower is gentler on per-IP registry pull-rate budgets (e.g. LinuxServer.io). Can also be set on the admin UI's Settings page (a value set there overrides the environment). | `2` |

### Database

Backends are selected with `VRECKAN_DB_BACKEND` (SQLite is the default; the
same 15-table schema is created and migrated idempotently on every start).

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_DB_BACKEND` | Database backend: `sqlite`, `postgres`, or `mysql`. | `sqlite` |
| `VRECKAN_DB_HOST` | Database host (postgres/mysql). | `localhost` |
| `VRECKAN_DB_PORT` | Database port; `0` means the backend default (5432 postgres, 3306 mysql). | `0` |
| `VRECKAN_DB_USER` | Database username (postgres/mysql). | *(empty)* |
| `VRECKAN_DB_PASS` | Database password (postgres/mysql). | *(empty)* |
| `VRECKAN_DB_NAME` | Database name (postgres/mysql). | `vreckan` |
| `VRECKAN_DB_PATH` | SQLite database file path. | `{data_root}/vreckan.db` |
| `VRECKAN_POSTGRES_PORT` | Host port the bundled compose Postgres is published on; loopback-only by default (the server reaches it over the internal compose network either way). Set to `5432` to publish on every interface, or drop the `ports` entry in `docker-compose.yml` to disable host publication. | `127.0.0.1:5432` |
| `VRECKAN_ALLOW_DEFAULT_DB_CREDS` | Escape hatch for the default-credentials guard (P2-6): unset/empty makes the server log a warning when it starts on the default `vreckan`/`vreckan` Postgres credentials; `1`/`true` silences it; `refuse`/`strict`/`fail` stops startup. Only fires when the resolved DB URL carries the default credentials. | *(empty → warn)* |

The default compose setup points the server at the bundled `postgres:16`
service out of the box (Postgres is the v0.6.0 deployment default; the
bare-binary default remains SQLite). Since v0.6.1 that service is published
on the host loopback interface only by default (`VRECKAN_POSTGRES_PORT`) —
set it to `5432` to expose Postgres on every interface again
(see [docs/ops.md](./docs/ops.md) §4). Starting against the default
`vreckan`/`vreckan` credentials logs a warning by default and can be
silenced or made fatal with `VRECKAN_ALLOW_DEFAULT_DB_CREDS` (P2-6).

### Docker (app-container provider)

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_DOCKER_GROUP` | Name or GID of the host group that owns `/var/run/docker.sock`. Since v0.6.1 the server process runs non-root (UID/GID 1000) and reaches the host daemon through this group instead of `privileged: true`; the default compose also keeps the `devices: /dev/dri` + `group_add: 990, 44` GPU passthrough. Override the group only for daemons whose group is not named `docker` (see [docs/ops.md](./docs/ops.md) §6). | `docker` |

The compose file also runs a one-shot `data-perms` service that chowns the `vreckan-data` volume to UID/GID 1000 before the server starts, so no manual `chown` is needed on fresh installs or when upgrading from a v0.5.x deployment.

### Storage & paths

All persistent data lives under the data root (`VRECKAN_DATA_ROOT`, default `/data` — the `vreckan-data` volume in the default compose setup).

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_DATA_ROOT` | Root of the persistent data tree (database, storage, caches, backups). | `/data` |
| `VRECKAN_DATA_PATH` | Compose-only knob: the host path bound to the data root in `docker-compose.yml` (`${VRECKAN_DATA_PATH:-./vreckan-data}:${VRECKAN_DATA_ROOT:-/data}`). Not read by the server process. | `./vreckan-data` |
| `VRECKAN_STATIC_DIR` | Directory the server serves the web client from (overrides the built-in `server/static`). | `server/static` |
| `VRECKAN_STORAGE_PATH` | Base directory for user home directories. | `/data/storage` |
| `VRECKAN_UPLOAD_DIR` | Directory for temporary file uploads. | `/data/storage/vreckan_uploads` |
| `VRECKAN_APP_ICONS_PATH` | Directory for storing custom-uploaded application icons. | `/data/storage/vreckan_app_icons` |
| `VRECKAN_HOME_TEMPLATES_PATH` | Base directory for meta-app home directory templates. | `/data/storage/vreckan_home_templates` |
| `VRECKAN_PUBLIC_STORAGE_PATH` | Directory for storing publicly shared files. | `/data/storage/vreckan_public` |
| `VRECKAN_CONTAINER_CONFIG_PATH` | Mount point for home directories inside the container. | `/config` |
| `VRECKAN_AUTOSTART_CACHE_PATH` | Path to cache autostart scripts. | `/data/autostart_cache` |
| `VRECKAN_APP_STORE_CACHE_PATH` | Path to cache app store YAML files. | `/data/app_stores_cache` |
| `VRECKAN_BACKUPS_PATH` | Directory for backup archives. | `/data/backups` |
| `VRECKAN_BACKUP_RETENTION` | Number of backup archives to keep; 0 keeps all. Archives are written `0600` (owner read/write); the in-archive database dump excludes live session tokens (`auth_tokens`) so a restore leaves in-flight logins untouched. | `7` |
| `VRECKAN_PUID` | Default User ID to run containers as. The server's own process also runs as UID/GID 1000 (non-root since v0.6.1), so server-created and container-owned files under `/data` share ownership. | `1000` |
| `VRECKAN_PGID` | Default Group ID to run containers as. | `1000` |
| `VRECKAN_BYOVPN_SECRETS_DIR` | Owner-only directory (created `0700`) holding per-user BYOVPN WireGuard private keys (each written `0600` — the key never reaches the DB or the API) and the staged per-session `wg0.conf` files (written `0400`, mounted read-only into the container). Part of the enumerated config backup only while inside the data root. | `/data/secrets/byovpn` |

### BYOVPN (bring-your-own VPN)

Tunnel kill-switch and tunnel-lifetime monitoring knobs (ANT-1645/ANT-1648). The private key itself is never configured here — it lives in the per-user secret store under `VRECKAN_BYOVPN_SECRETS_DIR` above.

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_BYOVPN_FIREWALL_ENABLED` | Host-side nftables kill-switch for BYOVPN sessions (v0.13.10): an opted-in container may only reach its WireGuard endpoint's UDP port and the configured DNS resolver. Set to `false` only to debug connectivity — it removes the filter, it does not widen the tunnel. Environment-only (no admin-UI field). | `true` |
| `VRECKAN_BYOVPN_DNS_RESOLVER` | IP address of the DNS resolver BYOVPN containers should use — the container's resolv.conf is rewritten to it at tunnel start. Empty keeps the Docker embedded resolver, whose queries are relayed by dockerd from the host network namespace and bypass the kill-switch (the documented residual leak). Environment-only (no admin-UI field). | *(empty)* |
| `VRECKAN_VPN_TUNNEL_MONITOR_INTERVAL_SECONDS` | How often the background job probes `wg show wg0` inside ready VPN sessions for handshake staleness (seconds, clamped to a 10-second floor). Admin-editable; re-read every tick, so edits apply without a restart (v0.13.9). | `60` |
| `VRECKAN_VPN_TUNNEL_STALE_SECONDS` | A VPN session's last WireGuard handshake older than this many seconds (clamped to a 30-second floor) flags the session VPN-degraded and starts bounded tunnel recovery; must exceed the monitor interval to be meaningful. Admin-editable; re-read every tick (v0.13.9). | `180` |

### Authentication & sessions

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_SESSION_COOKIE_NAME` | Name of the session cookie. | `vreckan_session_token` |
| `VRECKAN_AUTH_COOKIE_NAME` | Name of the web-login authentication cookie. | `vreckan_auth` |
| `VRECKAN_AUTH_TOKEN_TTL_SECONDS` | Lifetime (in seconds) of a server-issued web authentication token/cookie. | `28800` |
| `VRECKAN_SHARE_CLEANUP_INTERVAL_SECONDS` | How often to run the cleanup job for expired shares (in seconds). | `600` |
| `VRECKAN_SERVER_PRIVATE_KEY_PATH` | Path to the server E2EE RSA key PEM file (used for the E2EE handshake). Written `0600`; defaults to the persistent data root so the key survives container recreation (it was previously ephemeral under `/config`). | `/data/ssl/server_key.pem` |
| `VRECKAN_BOOTSTRAP_ADMIN_USERNAME` | Username of the admin account created on first run (when no admin exists yet). | `admin` |
| `VRECKAN_BOOTSTRAP_ADMIN_PASSWORD` | Initial password for the bootstrap admin account; the account is marked must-change-password until the first change. | `admin1234` |
| `VRECKAN_DEFAULT_PASSWORD_POLICY` | Policy for logging in with the literal default password `admin1234` while the account is still marked must-change: `allow`, `warn`, or `reject`. | `warn` |
| `VRECKAN_LOGIN_MAX_ATTEMPTS` | Failed logins from one (client IP, username) pair within the lockout window before a temporary lockout (HTTP 429, fail closed); a successful login clears the pair. 0 disables the limiter. | `5` |
| `VRECKAN_LOGIN_LOCKOUT_SECONDS` | Length of the failed-login window and of the temporary lockout (seconds). Counters are in-memory only (a restart resets them); lockout events are logged at `warn`. | `900` |
| `VRECKAN_SHARE_PASSWORD_MAX_ATTEMPTS` | Failed share-password guesses on one share within the lockout window before that share is temporarily locked out (the anonymous `/public` and `/share` password pages carry no caller identity, so the budget is per share; HTTP 429, fail closed). 0 disables the limiter. | `5` |
| `VRECKAN_SHARE_PASSWORD_LOCKOUT_SECONDS` | Length of the failed share-password guess window and of the temporary lockout (seconds). Counters are in-memory only (a restart resets them). | `900` |
| `VRECKAN_TRUSTED_PROXIES` | Comma-separated IPs/CIDRs of reverse proxies that may sit in front of the server. Only when the **direct TCP peer** matches the effective list are forwarded headers honoured: the leftmost `X-Forwarded-For` entry for the login limiter, `X-Forwarded-Proto` for the session cookie's `Secure` flag and the OIDC redirect URL, and `X-Forwarded-Host` for the derived public host (ANT-879). Empty = trust no proxy (fail closed) — correct for a directly-exposed origin. The effective value is resolved DB-over-env per request (an `app_settings` row `VRECKAN_TRUSTED_PROXIES`, when present, wins and takes effect on the next request without a restart); there is no admin-UI field and no admin-settings API field that writes it, so in practice it is still set via the environment. | _empty_ |
| `VRECKAN_CORS_MODE` | CORS behaviour for API calls from a different origin (e.g. the same server reached via a different hostname, IP address, or port): `loose` (default) echoes the requesting `Origin` into `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`, answers OPTIONS preflights, and issues the login cookie as `SameSite=None; Secure` so it can cross to the other alias; `strict` sends no CORS headers at all (same-origin only, the pre-v0.9.5 behaviour). Can also be set on the admin UI's Settings page (a value set there overrides the environment); changes take effect on the next request. See [ops.md §2](./docs/ops.md#21-cors-ant-653). | `loose` |
| `VRECKAN_CORS_ALLOWED_ORIGINS` | Comma-separated origin allowlist for loose CORS mode (e.g. `https://a.example.com, https://b.example.com`). Empty = every origin is accepted. Can also be set on the admin UI's Settings page (a value set there overrides the environment). | _empty_ |

### OIDC / SSO

These settings can also be edited from the admin UI's SSO page (a value set there overrides the environment).

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_OIDC_ENABLED` | Enable OIDC/SSO login (requires an issuer URL and client_id). | `False` |
| `VRECKAN_OIDC_ISSUER` | OIDC issuer base URL (e.g. `https://auth.example.com/application/o/vreckan/`). Discovery is fetched from `{issuer}/.well-known/openid-configuration`. | *(empty)* |
| `VRECKAN_OIDC_CLIENT_ID` | OIDC client_id for the authorization-code flow. | *(empty)* |
| `VRECKAN_OIDC_CLIENT_SECRET` | OIDC client_secret (optional for public clients). | *(empty)* |
| `VRECKAN_OIDC_REDIRECT_URI` | Registered redirect_uri. Defaults to `{base}/api/auth/oidc/callback` if empty. | *(empty)* |
| `VRECKAN_OIDC_SCOPES` | Space-separated OIDC scopes requested from the provider. | `openid email profile` |
| `VRECKAN_OIDC_ALLOW_SIGNUP` | Auto-provision a Vreckan user when an OIDC identity does not exist yet. | `True` |
| `VRECKAN_OIDC_STATE_TTL_SECONDS` | Lifetime of a single OIDC authorize state token (seconds). | `600` |
| `VRECKAN_OIDC_ADMIN_GROUPS` | Comma/space-separated group names; OIDC users in any of these groups are auto-promoted to admin. | *(empty)* |
| `VRECKAN_OIDC_USER_GROUPS` | Comma/space-separated group names that map to regular (non-admin) Vreckan groups; an SSO user not in an admin group is assigned to their first group in this list. | *(empty)* |
| `VRECKAN_OIDC_REQUIRE_SIGNATURE` | Require a verified `id_token` signature; fail closed when the JWKS is unreachable (set `false` for a claims-only fallback). | `true` |

### ACME certificates (native `acmex` client)

Issuance and renewal run in-process through the native `acmex` Rust ACME
client — no external certbot container or Docker socket is needed for
certificates (ANT-128). These settings can also be edited from the admin UI's
Certificates page (a value set there overrides the environment).

| Environment Variable | Description | Default Value |
| --- | --- | --- |
| `VRECKAN_ACME_ENABLED` | Issue ACME (Let's Encrypt / ZeroSSL / Google) certificates. When off, the server uses a self-signed certificate. | `False` |
| `VRECKAN_ACME_CA` | The ACME certificate authority to use: `letsencrypt` (default), `zerossl`, or `google`, or a full custom ACME directory URL. Only `letsencrypt` honours `VRECKAN_ACME_STAGING` (staging vs production). | `letsencrypt` |
| `VRECKAN_ACME_ALLOW_HTTP_CA` | Allow a plaintext `http://` custom ACME directory URL (`VRECKAN_ACME_CA`). Off by default: `https` is required so the account-key JWSes and CA responses stay encrypted in transit. | `False` |
| `VRECKAN_ACME_DOMAINS` | Comma-separated domain(s) to issue certificates for (e.g. `example.com,www.example.com`). | *(empty)* |
| `VRECKAN_ACME_AUTH` | ACME challenge method: `dns-cloudflare` (Cloudflare DNS-01) or `http-01`. | `dns-cloudflare` |
| `VRECKAN_ACME_CLOUDFLARE_EMAIL` | Account email for Let's Encrypt (used with Cloudflare DNS auth). | *(empty)* |
| `VRECKAN_ACME_CLOUDFLARE_TOKEN` | Cloudflare API token with Zone.DNS edit permission for the domain's zone (held in memory; the DB is the source of truth). | *(empty)* |
| `VRECKAN_ACME_STAGING` | Use the Let's Encrypt staging server (test certificates, no production rate limits). | `False` |
| `VRECKAN_ACME_AUTO_RENEW` | Automatically renew ACME certificates in the background. | `True` |
| `VRECKAN_ACME_RENEW_CHECK_HOURS` | How often to check for certificate renewal (in hours). | `6` |
| `VRECKAN_ACME_RENEW_BEFORE_DAYS` | Renew the certificate when it expires within this many days. | `30` |
| `VRECKAN_ACME_DNS_PROVIDER` | DNS-01 provider used for validation when auth is not `http-01`: `cloudflare`, `route53`, `digitalocean`, `linode`, `azure`, `google`, `alibaba`, `godaddy`, `tencent`, `huawei`, `cloudns`. | `cloudflare` |
| `VRECKAN_ACME_CLOUDFLARE_ZONE_ID` | Cloudflare zone ID for the domain's zone. Leave blank to auto-discover it from the API token. | *(empty)* |
| `VRECKAN_ACME_DNS_PROVIDER_CONFIG` | JSON object with credentials for the selected DNS provider (e.g. `{"hosted_zone_id":"Z..."}` for route53). | *(empty)* |

The issued certificate (PEM chain + private key + expiry) is stored in the
configuration database; a best-effort file mirror is written to
`/data/acme/live/<primary>/`. After a successful issuance or renewal the TLS
endpoint is hot-reloaded without a restart.

## Documentation

- **[docs/api.md](./docs/api.md)** — full REST/WS endpoint reference for the Rust port, with per-route auth and E2EE requirements.
- **[docs/ops.md](./docs/ops.md)** — operations & deployment: the container and its host privileges (docker-sock, DRI, group add), image build and registries, the Gitea vLLM-pattern CI/CD flow, database backends, TLS / ACME, and the data layout.
- **[docs/release.md](./docs/release.md)** — the release & changelog process (`bump-and-tag`, `.base-image-digest`, changelog conventions).
- **[docs/control-plane.md](./docs/control-plane.md)** — the paperclip01 control plane: the source was removed from this repo without relocation (ANT-1389), the running image, and the rebuild-from-git-history path.
- **[docs/port-status.md](./docs/port-status.md)** — living record of known gaps vs the Python original, sourced from the ANT-5 parity audit.
- **[REWRITE_EVALUATION.md](./REWRITE_EVALUATION.md)** — the feasibility assessment that kicked off the Rust rewrite.
- **[HISTORY.md](./HISTORY.md)** — the full record of the original SealSkin hard fork (pre-Rust).
- **[CHANGELOG.md](./CHANGELOG.md)** — development log, newest first (post-fork).
- **[AGENTS.md](./AGENTS.md)** — agent working conventions, including the public-GitHub @-mention rule.

## Details

This README covers the Vreckan server. The web client is served by the server and requires no separate installation or documentation.

## Paperclip control plane (source removed)

The paperclip01 control plane runs the Paperclip platform. Its source was in
this repo until 2026-11-23 and was then removed without relocation
([ANT-1389](/ANT/issues/ANT-1389)) — it no longer lives in any repo. The
board rolled the running plane back to the stock vendor release
(`ghcr.io/paperclipai/paperclip:2026.1023.0` — no dist-bake, no fork) on
2026-11-24 1:46 PM MST; the `2026.1117.0-wikidist` cutover of 2026-11-22 and
the fork-overlay build are retained as rollback backstops. Details and the
rebuild-from-git-history path are in
[docs/control-plane.md](./docs/control-plane.md).
