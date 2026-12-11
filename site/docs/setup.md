---
layout: default
title: Setup
nav: setup
description: Prerequisites, server installation, configuration, and getting your first Vreckan session running.
---

<div class="doc">
  <h1>Setup</h1>
  <p class="doc-sub">Run Vreckan from a Docker image — no Python required on the host.</p>

  <h2>Prerequisites</h2>
  <ul>
    <li>A server with <strong>Docker</strong> and <strong>Docker Compose</strong> installed.</li>
    <li>Access to the Docker daemon (the server spawns and manages app containers through it).</li>
    <li>An SSL certificate for your domain — <em>optional</em>. A self-signed certificate is generated automatically on first run, and ACME can be enabled to issue real certificates (see below).</li>
  </ul>

  <h2>1. Get the image</h2>
  <p>Vreckan ships as a container image. Pull the latest release:</p>
  <pre><code>docker pull ghcr.io/vreckan-project/vreckan:latest</code></pre>
  <p>Versioned tags (for example <code>:v0.13.12</code>) are published alongside <code>latest</code> for every release. The current release is <strong>v0.13.12</strong>. Every release since v0.12.25 keeps the same binary name, the same <code>VRECKAN_*</code> environment variables, and a superset of the previous API surface. The user-facing feature thread in that window is <strong>BYOVPN</strong> (bring-your-own WireGuard VPN) — v0.13.0 introduced it, v0.13.3 added peer <code>PreSharedKey</code> support, v0.13.7 added the server-run, fail-closed tunnel bring-up, v0.13.9 added tunnel-lifetime monitoring (handshake-staleness detection, bounded recovery, and staleness alerting), and v0.13.10 added the host-enforced egress kill-switch — see the callout below and the <a href="{{ '/docs/ops/byovpn' | relative_url }}">ops guide §9</a>. See the <a href="https://github.com/vreckan-project/vreckan/blob/main/CHANGELOG.md">changelog</a> for what changed in each version.</p>

  <h2>2. Configure</h2>
  <p>Vreckan is configured entirely through <code>VRECKAN_*</code> environment variables. The repository ships a <code>.env.example</code> you can copy and edit:</p>
  <pre><code>git clone --depth 1 https://github.com/vreckan-project/vreckan.git
cd vreckan
cp .env.example .env</code></pre>
  <p>The most important settings:</p>
  <table>
    <thead>
      <tr><th scope="col">Variable</th><th scope="col">Description</th><th scope="col">Default</th></tr>
    </thead>
    <tbody>
      <tr><td><code>VRECKAN_API_PORT</code></td><td>Port the server listens on (TLS). The Rust server entrypoint reads this directly and defaults to <code>443</code> when unset.</td><td><code>443</code></td></tr>
      <tr><td><code>VRECKAN_DATABASE_URL</code></td><td>Configuration database. A bare-binary run defaults to a SQLite file; the bundled compose deployment defaults to the bundled PostgreSQL service (see below).</td><td>*(empty)* — SQLite file at <code>/data/vreckan.db</code></td></tr>
      <tr><td><code>VRECKAN_STORAGE_PATH</code></td><td>Base directory for user home directories.</td><td><code>/data/storage</code></td></tr>
      <tr><td><code>VRECKAN_LOG_LEVEL</code></td><td>Logging level (DEBUG, INFO, WARNING, ERROR).</td><td><code>INFO</code></td></tr>
    </tbody>
  </table>
  <p>The full list of settings is in the <a href="https://github.com/vreckan-project/vreckan#configuration">README</a>.</p>

  <h2>3. Run it</h2>
  <p>The repository's <code>docker-compose.yml</code> runs the server with TLS on port 443, mounts a persistent <code>./vreckan-data</code> bind mount (the <code>data-perms</code> service takes ownership of it before first boot), and connects to the Docker daemon. It uses the pre-built image by default:</p>
  <pre><code>docker compose up -d</code></pre>
  <p>On first run the server creates a default <code>admin</code> account (bootstrap password <code>admin1234</code>, configurable via <code>VRECKAN_BOOTSTRAP_ADMIN_*</code>). The account is flagged must-change-password — change the password from the web client (or set up SSO) as soon as possible; while the flag is set, <code>VRECKAN_DEFAULT_PASSWORD_POLICY</code> controls how a login with the literal default <code>admin1234</code> is handled. The startup log (<code>docker compose logs</code>) names the username but only prints the well-known default password, not a configured one.</p>
  <p>Since v0.6.1 the server process runs <strong>non-root</strong> (no <code>privileged</code> container): it reaches the Docker daemon through the host's <code>docker</code> group, and a one-shot step in the compose file takes ownership of <code>vreckan-data</code> (UID/GID 1000) before first boot, so no manual <code>chown</code> is needed on fresh installs or when upgrading from v0.5.x.</p>

  <div class="callout tip">
    <strong>Prefer to build from source?</strong> The bundled <code>docker-compose.yml</code> already carries a <code>build: .</code> fallback (the bundled <code>Dockerfile</code>) — <code>docker compose up --build</code> builds the Rust image from this repo when the image tag is not present, or build manually: <code>docker build -t vreckan .</code>
  </div>

  <div class="callout">
    <strong>BYOVPN (bring-your-own VPN) — new in v0.13.0, hardened since.</strong> Users can store their own WireGuard tunnel in the <strong>VPN</strong> panel of the web client (paste or upload a <code>.conf</code>, or fill in the fields), and opt in per launch with the "Use my VPN" toggle. The server owns the key handling — the private key never reaches the database or the API — mounts a rendered <code>wg0.conf</code> into each opted-in session, and since v0.13.7 sideloads the <code>vreckan-wg</code> docker-mod that installs <code>wireguard-tools</code> at boot and runs the tunnel bring-up itself (server-run <code>wg-quick up wg0</code> + handshake verification; tunnels fail closed with a loud message rather than silently dropping to direct egress). Since v0.13.9 (ANT-1645) the server also monitors tunnel lifetime — probing handshakes in ready sessions, flagging VPN-degraded ones, running bounded recovery, and raising staleness alerts — and since v0.13.10 (ANT-1648) it enforces tunnel-only egress at the host level (a per-session nftables allowlist — the kill-switch) and revokes the app user's passwordless sudo inside the container. Full operator details: <a href="{{ '/docs/ops/byovpn' | relative_url }}">ops guide §9</a>. Peer <code>PreSharedKey</code> support landed in v0.13.3.
  </div>

  <div class="callout">
    <strong>New in v0.10.0 — two default behavior changes.</strong> Plain-HTTP connections to the TLS port now <em>redirect to HTTPS</em> instead of dying in the TLS handshake (set <code>VRECKAN_TLS_HTTP_REDIRECT_ENABLED=false</code> behind a TLS-terminating reverse proxy that already redirects), and <em>loose CORS is on by default</em>, so the same server reached under a different hostname, IP address, or port shares the login instead of dropping the session cookie (use <code>VRECKAN_CORS_MODE=strict</code>, or restrict origins with <code>VRECKAN_CORS_ALLOWED_ORIGINS</code>, to change it — both are also editable on the admin Settings page). Details in the ops guide (<a href="{{ '/docs/ops/quick-start' | relative_url }}#cors">CORS</a>, <a href="{{ '/docs/ops/tls' | relative_url }}">TLS</a>) and the <a href="https://github.com/vreckan-project/vreckan/blob/main/CHANGELOG.md">v0.10.0 changelog entry</a>.
  </div>

  <h2>4. Open the web client</h2>
  <p>Point a browser at <code>https://your-server/</code>, sign in, and you're in. Launch an app, manage files, and — as an admin — manage users, groups, and applications.</p>

  <h2>ACME certificates (optional)</h2>
  <p>By default Vreckan serves a self-signed certificate. To issue and auto-renew real certificates, enable ACME — either via environment variables or the admin <strong>Certificates</strong> page:</p>
  <pre><code>VRECKAN_ACME_ENABLED=true
VRECKAN_ACME_DOMAINS=example.com,www.example.com
VRECKAN_ACME_AUTH=dns-cloudflare
VRECKAN_ACME_CLOUDFLARE_EMAIL=you@example.com
VRECKAN_ACME_CLOUDFLARE_TOKEN=your-cloudflare-api-token</code></pre>
  <p>Issuance is handled by the native <code>acmex</code> Rust client — no external container or Docker socket is needed for certificate issuance. Three CAs are supported: <strong>Let's Encrypt</strong> (default), <strong>ZeroSSL</strong>, and <strong>Google Public Certificates</strong>. Two challenge types are available: <code>dns-cloudflare</code> (DNS-01, works behind a reverse proxy) and <code>http-01</code> (the ACME server fetches from your domain over HTTP). Eleven DNS-01 providers are supported (Cloudflare, Route 53, DigitalOcean, Linode, Azure, Google Cloud DNS, Alibaba Cloud, GoDaddy, Tencent Cloud, Huawei Cloud, CloudNS); select one with <code>VRECKAN_ACME_DNS_PROVIDER</code>. The issued certificate is stored in the configuration database; a best-effort file mirror is written to <code>/data/acme/</code>. Renewal is automatic: the server checks every <code>VRECKAN_ACME_RENEW_CHECK_HOURS</code> hours and renews within <code>VRECKAN_ACME_RENEW_BEFORE_DAYS</code> days of expiry, with the new certificate hot-reloaded without a restart.</p>

  <h2>Behind a reverse proxy (optional)</h2>
  <p>Vreckan terminates TLS itself, so no proxy configuration is needed in the default setup. If you do terminate TLS at a proxy in front of it, set that proxy's address so forwarded headers are believed:</p>
  <pre><code>VRECKAN_TRUSTED_PROXIES=10.0.0.0/8, 192.168.1.5</code></pre>
  <p>Only when the <strong>direct TCP peer</strong> matches this comma-separated IP/CIDR list are <code>X-Forwarded-Proto</code>, <code>X-Forwarded-Host</code>, and the leftmost <code>X-Forwarded-For</code> entry honoured — otherwise a client that reaches the origin port directly could rotate those headers at will. <code>X-Forwarded-Proto</code> drives the session cookie's <code>Secure</code> flag and the scheme of a derived OIDC <code>redirect_uri</code>; <code>X-Forwarded-Host</code> supplies the public host for that same derived <code>redirect_uri</code> and the post-SSO session redirect; <code>X-Forwarded-For</code> is the client IP the login limiter keys on, so behind an unnamed proxy every client shares one rate-limit bucket. The default (empty) trusts no proxy, which is the right posture for a directly exposed origin, and malformed entries never match — a typo fails closed. Like the other <code>VRECKAN_*</code> settings, a value stored in the config database overrides this variable on every request — but it has no admin-UI field, so the database row is only written by a direct database edit. See the <a href="https://github.com/vreckan-project/vreckan/blob/main/docs/ops.md#5-tls">ops guide</a> for the details.</p>

  <h2>PostgreSQL</h2>
  <p>The default <code>docker-compose.yml</code> deployment uses the bundled <code>postgres:16</code> service out of the box (Postgres has been the compose default since v0.6.0). To use SQLite instead, set <code>VRECKAN_DATABASE_URL</code> in your <code>.env</code> to a <code>sqlite:////data/vreckan.db</code> URL (a bare-binary run also defaults to a SQLite file at <code>/data/vreckan.db</code>). MySQL is the third supported backend: point <code>VRECKAN_DATABASE_URL</code> at a <code>mysql://user:pass@host:3306/vreckan</code> URL (or set <code>VRECKAN_DB_BACKEND=mysql</code> together with the <code>VRECKAN_DB_*</code> settings) at a server you run yourself — the compose file does not bundle one.</p>
  <p>Since v0.6.1 that service's host port is published on the host <strong>loopback interface only</strong> (<code>127.0.0.1:5432</code>) by default — the server reaches it over the internal compose network either way. Set <code>VRECKAN_POSTGRES_PORT=5432</code> to publish it on every interface again, or comment out the <code>ports</code> entry in <code>docker-compose.yml</code> to disable host publication entirely. Starting against the default <code>vreckan</code>/<code>vreckan</code> credentials logs a warning by default; change them with <code>VRECKAN_DB_USER</code>/<code>VRECKAN_DB_PASS</code>, silence the warning with <code>VRECKAN_ALLOW_DEFAULT_DB_CREDS=1</code>, or make startup fail with <code>VRECKAN_ALLOW_DEFAULT_DB_CREDS=refuse</code>.</p>

  <h2>Security &amp; data (v0.6.1)</h2>
  <p>v0.6.1 addresses the outstanding findings from the v0.6.0 security review. Operator-relevant details:</p>
  <ul>
    <li><strong>Non-root server.</strong> The server process runs as a non-root user (UID/GID 1000) with no <code>privileged</code> container; it reaches the Docker daemon through the host <code>docker</code> group. A one-shot compose step takes ownership of <code>vreckan-data</code> before first boot (no manual <code>chown</code> needed).</li>
    <li><strong>First-boot admin.</strong> The seeded <code>admin</code> account is flagged must-change-password (change it from the web client). <code>VRECKAN_DEFAULT_PASSWORD_POLICY</code> controls how a login with the literal default <code>admin1234</code> is handled while that flag is set.</li>
    <li><strong>E2EE server key.</strong> The server's E2EE RSA key defaults to <code>/data/ssl/server_key.pem</code> (written <code>0600</code>) and now survives container recreation; override the location with <code>VRECKAN_SERVER_PRIVATE_KEY_PATH</code>.</li>
    <li><strong>ACME certificate storage.</strong> The issued ACME certificate (PEM chain + private key + expiry) is persisted in the configuration database; a best-effort file mirror is written to <code>/data/acme/</code>.</li>
    <li><strong>Login rate limiting.</strong> <code>/api/auth/login</code> rate-limits per (client IP, username): <code>VRECKAN_LOGIN_MAX_ATTEMPTS</code> (default 5) failures within <code>VRECKAN_LOGIN_LOCKOUT_SECONDS</code> (default 900 s) lock the pair out with HTTP 429; a successful login clears it.</li>
    <li><strong>Backups.</strong> Config-DB backup archives live in <code>/data/backups</code> (written <code>0600</code>); the in-archive dump excludes live session tokens, and the server keeps the newest <code>VRECKAN_BACKUP_RETENTION</code> (default 7). <code>scripts/backup-postgres.sh</code> provides dated Postgres dumps.</li>
  </ul>
</div>
