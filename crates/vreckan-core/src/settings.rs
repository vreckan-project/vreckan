//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! Application settings.
//!
//! Ports `server/settings`. Every setting is sourced from a `VRECKAN_*`
//! environment variable with a code default. The *effective* value of a
//! setting can also be overridden at runtime by a row in the `app_settings`
//! table (edited on the admin SSO / Certificates pages); that DB-over-env-
//! over-default precedence is applied by the DB layer (see `db.rs`) and the
//! admin endpoints, mirroring `AppSettings.get_setting`.

use std::collections::HashMap;
use std::sync::OnceLock;
use tracing::warn;

/// A single setting definition, mirroring one entry of `SETTING_DEFINITIONS`.
#[derive(Clone, Debug)]
pub struct SettingDef {
    pub name: &'static str,
    pub type_: &'static str, // "str" | "int" | "bool"
    pub default: &'static str,
    pub help: &'static str,
}

/// The full, ordered list of setting definitions. This is the source of truth
/// for the admin Settings page and for the env/DB precedence logic.
pub const SETTING_DEFINITIONS: &[SettingDef] = &[
    SettingDef { name: "log_level", type_: "str", default: "INFO", help: "Logging level (e.g., DEBUG, INFO, WARNING)." },
    SettingDef { name: "api_port", type_: "int", default: "8000", help: "Port for the main API server." },
    SettingDef { name: "database_url", type_: "str", default: "", help: "Full database URL override (sqlx format, e.g. postgres://user:pass@host:5432/db). If empty, the URL is built from the db_* settings below." },
    SettingDef { name: "db_backend", type_: "str", default: "sqlite", help: "Database backend: 'sqlite', 'postgres', or 'mysql'." },
    SettingDef { name: "db_host", type_: "str", default: "localhost", help: "Database host (postgres/mysql)." },
    SettingDef { name: "db_port", type_: "int", default: "0", help: "Database port. 0 = backend default (5432 postgres, 3306 mysql)." },
    SettingDef { name: "db_user", type_: "str", default: "", help: "Database username (postgres/mysql)." },
    SettingDef { name: "db_pass", type_: "str", default: "", help: "Database password (postgres/mysql)." },
    SettingDef { name: "db_name", type_: "str", default: "vreckan", help: "Database name (postgres/mysql)." },
    SettingDef { name: "db_path", type_: "str", default: "", help: "SQLite database file path. Defaults to {data_root}/vreckan.db." },
    SettingDef { name: "app_resource_path", type_: "str", default: "https://raw.githubusercontent.com/linuxserver/sealskin-apps/refs/heads/master/apps.yml", help: "URL for the YAML file defining default available applications." },
    SettingDef { name: "default_app_templates_path", type_: "str", default: "server/default_templates", help: "Path to the directory for default application templates." },
    SettingDef { name: "template_schema_path", type_: "str", default: "server/template_schema.yml", help: "Path to the bundled template schema YAML (the image baseline for the template editor)." },
    SettingDef { name: "upload_dir", type_: "str", default: "/data/storage/vreckan_uploads", help: "Directory for temporary file uploads." },
    SettingDef { name: "session_cookie_name", type_: "str", default: "vreckan_session_token", help: "Name of the session cookie." },
    SettingDef { name: "auth_cookie_name", type_: "str", default: "vreckan_auth", help: "Name of the web-login authentication cookie." },
    SettingDef { name: "auth_token_ttl_seconds", type_: "int", default: "28800", help: "Lifetime (in seconds) of a server-issued web authentication token/cookie." },
    SettingDef { name: "autostart_cache_path", type_: "str", default: "/data/autostart_cache", help: "Path to cache autostart scripts." },
    SettingDef { name: "app_store_cache_path", type_: "str", default: "/data/app_stores_cache", help: "Directory to cache app store YAML files." },
    SettingDef { name: "auto_update_apps", type_: "bool", default: "true", help: "Enable automatic pulling of the latest app images in the background." },
    SettingDef { name: "auto_update_interval_seconds", type_: "int", default: "3600", help: "How often to check for app image updates (in seconds)." },
    SettingDef { name: "registry_pull_concurrency", type_: "int", default: "2", help: "Maximum number of concurrent image pulls across the whole server (auto-update tick, 'Update all', single-app pulls, and launch-time pulls). Lower is gentler on per-IP registry pull-rate budgets (e.g. lscr.io); values are clamped to 1–128." },
    SettingDef { name: "puid", type_: "int", default: "1000", help: "Default User ID to run containers as." },
    SettingDef { name: "pgid", type_: "int", default: "1000", help: "Default Group ID to run containers as." },
    SettingDef { name: "data_root", type_: "str", default: "/data", help: "Root of the persistent data tree (database, storage, caches, backups)." },
    SettingDef { name: "backups_path", type_: "str", default: "/data/backups", help: "Directory for backup archives." },
    SettingDef { name: "backup_retention", type_: "int", default: "7", help: "Number of backup archives to keep; 0 keeps all." },
    SettingDef { name: "storage_path", type_: "str", default: "/data/storage", help: "Base directory for user home directories." },
    SettingDef { name: "app_icons_path", type_: "str", default: "/data/storage/vreckan_app_icons", help: "Directory for storing custom-uploaded application icons." },
    SettingDef { name: "home_templates_path", type_: "str", default: "/data/storage/vreckan_home_templates", help: "Base directory for meta-app home directory templates." },
    SettingDef { name: "container_config_path", type_: "str", default: "/config", help: "Mount point for home directories inside the container." },
    SettingDef { name: "server_private_key_path", type_: "str", default: "/data/ssl/server_key.pem", help: "Path to the server private key PEM file (written 0600). Default lives under the persistent data root so the key survives container recreation." },
    SettingDef { name: "public_storage_path", type_: "str", default: "/data/storage/vreckan_public", help: "Directory for storing publicly shared files." },
    SettingDef { name: "share_cleanup_interval_seconds", type_: "int", default: "600", help: "How often to run the cleanup job for expired shares (in seconds)." },
    // --- OIDC / SSO settings ---
    SettingDef { name: "oidc_enabled", type_: "bool", default: "false", help: "Enable OIDC/SSO login (requires an issuer URL and client_id)." },
    SettingDef { name: "oidc_issuer", type_: "str", default: "", help: "OIDC issuer base URL. Discovery is fetched from {issuer}/.well-known/openid-configuration." },
    SettingDef { name: "oidc_client_id", type_: "str", default: "", help: "OIDC client_id for the authorization-code flow." },
    SettingDef { name: "oidc_client_secret", type_: "str", default: "", help: "OIDC client_secret (optional for public clients)." },
    SettingDef { name: "oidc_redirect_uri", type_: "str", default: "", help: "Registered redirect_uri. Defaults to {base}/api/auth/oidc/callback if empty." },
    SettingDef { name: "oidc_scopes", type_: "str", default: "openid email profile", help: "Space-separated OIDC scopes requested from the provider." },
    SettingDef { name: "oidc_allow_signup", type_: "bool", default: "true", help: "Auto-provision a Vreckan user when an OIDC identity does not exist yet." },
    SettingDef { name: "oidc_state_ttl_seconds", type_: "int", default: "600", help: "Lifetime of a single OIDC authorize state token (seconds)." },
    SettingDef { name: "oidc_admin_groups", type_: "str", default: "", help: "Comma/space-separated group names; OIDC users in any of these groups are auto-promoted to admin." },
    SettingDef { name: "oidc_user_groups", type_: "str", default: "", help: "Comma/space-separated group names that map to regular (non-admin) Vreckan groups." },
    SettingDef { name: "oidc_require_signature", type_: "bool", default: "true", help: "Require a verified id_token signature for OIDC login. When true (default), login fails closed if the provider's JWKS is unreachable; when false, a claims-only (unsigned) fallback is used for providers that omit a JWKS." },
    // --- Bootstrap admin ---
    SettingDef { name: "bootstrap_admin_username", type_: "str", default: "admin", help: "Username of the admin account created on first run (when no admin exists yet)." },
    SettingDef { name: "bootstrap_admin_password", type_: "str", default: "admin1234", help: "Initial password for the bootstrap admin account; change it after first login." },
    SettingDef { name: "default_password_policy", type_: "str", default: "warn", help: "Policy for a login with the literal default password 'admin1234' while the account is still marked must-change: 'allow' (dev/test), 'warn' (log a warning), or 'reject' (fail the login)." },
    // --- Login rate limiting ---
    SettingDef { name: "login_max_attempts", type_: "int", default: "5", help: "Failed logins from one (client IP, username) pair within the lockout window before the pair is temporarily locked out. 0 disables the limiter." },
    SettingDef { name: "login_lockout_seconds", type_: "int", default: "900", help: "Length of the failed-login window and of the temporary lockout (seconds)." },
    // --- Share password rate limiting (ANT-884) ---
    SettingDef { name: "share_password_max_attempts", type_: "int", default: "5", help: "Failed share-password guesses on one share (the anonymous /public and /share routes carry no caller identity, so the budget is per share) within the lockout window before the share is temporarily locked out. 0 disables the limiter." },
    SettingDef { name: "share_password_lockout_seconds", type_: "int", default: "900", help: "Length of the failed share-password guess window and of the temporary lockout (seconds)." },
    SettingDef { name: "trusted_proxies", type_: "str", default: "", help: "Comma-separated IPs/CIDRs of reverse proxies that may sit in front of the server (e.g. '10.0.0.0/8, 192.168.1.5'). Only when the direct TCP peer matches this list are forwarded headers honoured: the leftmost `X-Forwarded-For` entry for the login rate limiter (otherwise the direct peer address is used) and the `X-Forwarded-Proto` scheme for the session cookie's Secure flag and OIDC redirect URL (otherwise the actual connection scheme, https, is used). Empty = trust no proxy (fail closed)." },
    // --- CORS (ANT-653) ---
    SettingDef { name: "cors_mode", type_: "str", default: "loose", help: "CORS behavior for API calls from a different origin (e.g. the same server reached via a different hostname, IP address, or port): 'loose' (default) echoes the requesting origin with credentials and issues the login cookie as SameSite=None; Secure; 'strict' sends no CORS headers at all (same-origin only, the pre-0.9.5 behavior)." },
    SettingDef { name: "cors_allowed_origins", type_: "str", default: "", help: "Comma-separated origin allowlist for loose CORS mode (e.g. 'https://a.example.com, https://b.example.com'). Empty = every origin is accepted." },
    // --- TLS / listener (ANT-652) ---
    SettingDef { name: "tls_http_redirect_enabled", type_: "bool", default: "true", help: "Same-port HTTP→HTTPS redirect (ANT-652): each new connection to the TLS port is sniffed on its first byte; a TLS ClientHello (0x16) proceeds to the rustls handshake, anything else is answered with a 301 to https://{Host}{uri} so plain-HTTP clients (http://host:443) bounce to the working HTTPS URL instead of a handshake error. Off = today's behavior (plain-HTTP connections fail the TLS handshake). Deployments behind a TLS-terminating reverse proxy that already redirects should set this off." },
    // --- ACME (native acmex) ---
    SettingDef { name: "acme_enabled", type_: "bool", default: "false", help: "Issue ACME (Let's Encrypt / ZeroSSL / Google) certificates. When off, the server uses a self-signed certificate." },
    SettingDef { name: "acme_ca", type_: "str", default: "letsencrypt", help: "The ACME certificate authority to use: 'letsencrypt' (default), 'zerossl', 'google', or a full custom ACME directory URL. Only letsencrypt honours acme_staging (staging vs production)." },
    SettingDef { name: "acme_allow_http_ca", type_: "bool", default: "false", help: "Allow a plaintext http:// custom ACME directory URL (acme_ca). Off by default: https is required so the account-key JWSes and CA responses stay encrypted in transit (ANT-275)." },
    SettingDef { name: "acme_domains", type_: "str", default: "", help: "Comma-separated domain(s) to issue certificates for." },
    SettingDef { name: "acme_auth", type_: "str", default: "dns-cloudflare", help: "ACME challenge method: 'dns-cloudflare' (Cloudflare DNS-01) or 'http-01'." },
    SettingDef { name: "acme_cloudflare_email", type_: "str", default: "", help: "Account email for Let's Encrypt (used with Cloudflare DNS auth)." },
    SettingDef { name: "acme_cloudflare_token", type_: "str", default: "", help: "Cloudflare API token with Zone.DNS edit permission for the domain's zone." },
    SettingDef { name: "acme_staging", type_: "bool", default: "false", help: "Use the Let's Encrypt staging server (test certificates, no production rate limits)." },
    SettingDef { name: "acme_auto_renew", type_: "bool", default: "true", help: "Automatically renew ACME certificates in the background." },
    SettingDef { name: "acme_renew_check_hours", type_: "int", default: "6", help: "How often to check for certificate renewal (in hours). Values are clamped to 1-24 (ANT-878)." },
    SettingDef { name: "acme_renew_before_days", type_: "int", default: "30", help: "Renew the certificate when it expires within this many days." },
    SettingDef { name: "acme_dns_provider", type_: "str", default: "cloudflare", help: "DNS-01 provider used for validation when acme_auth is not 'http-01': cloudflare, route53, digitalocean, linode, azure, google, alibaba, godaddy, tencent, huawei, cloudns." },
    SettingDef { name: "acme_cloudflare_zone_id", type_: "str", default: "", help: "Cloudflare zone ID for the domain's zone. Leave blank to auto-discover it from the API token." },
    SettingDef { name: "acme_dns_provider_config", type_: "str", default: "", help: "JSON object with credentials for the selected DNS provider (e.g. {\"hosted_zone_id\":\"Z...\"} for route53, {\"api_token\":\"...\",\"domain\":\"example.com\"} for digitalocean)." },
    // --- BYOVPN (ANT-850) ---
    SettingDef { name: "byovpn_secrets_dir", type_: "str", default: "/data/secrets/byovpn", help: "Owner-only directory holding per-user BYOVPN WireGuard private keys (each written 0600, never in the DB or the API). Launch-time wg0.conf files generated for a session are staged here 0400 and mounted read-only into the container." },
    SettingDef { name: "byovpn_firewall_enabled", type_: "bool", default: "true", help: "Apply the host-side nftables kill-switch for BYOVPN sessions (ANT-1648): a container may only reach its WireGuard endpoint's UDP port and the configured DNS resolver. Set to false only to debug connectivity — it removes the filter, it does not widen the tunnel." },
    SettingDef { name: "byovpn_dns_resolver", type_: "str", default: "", help: "IP address of the DNS resolver BYOVPN containers should use (the container's resolv.conf is rewritten to it at tunnel start). Empty keeps the Docker embedded resolver, whose queries are relayed by dockerd from the host network namespace and bypass the kill-switch — the documented residual leak." },
    // --- BYOVPN tunnel-lifetime monitoring (ANT-1645) ---
    SettingDef { name: "vpn_tunnel_monitor_interval_seconds", type_: "int", default: "60", help: "How often the background job probes `wg show wg0` inside ready VPN sessions for handshake staleness (in seconds). Clamped to a 10-second floor; re-read every tick, so admin edits apply without a restart." },
    SettingDef { name: "vpn_tunnel_stale_seconds", type_: "int", default: "180", help: "A VPN session's last WireGuard handshake is older than this many seconds before the session is flagged VPN-degraded (and bounded tunnel recovery starts). Clamped to a 30-second floor; must exceed the monitoring interval to be meaningful." },
];

/// Parse a raw string into a setting value according to its declared type.
fn parse_value(type_: &str, raw: &str) -> String {
    match type_ {
        "bool" => {
            if raw.eq_ignore_ascii_case("true") || raw == "1" || raw.eq_ignore_ascii_case("yes") {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        "int" => raw
            .parse::<i64>()
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "0".to_string()),
        _ => raw.to_string(),
    }
}

/// Application settings, parsed from the environment with code defaults.
///
/// This is the env/default layer of the precedence chain. The DB layer
/// (`app_settings` table) can override any of these at runtime.
#[derive(Clone, Debug)]
pub struct Settings {
    pub log_level: String,
    pub api_port: i64,
    pub database_url: String,
    pub db_backend: String,
    pub db_host: String,
    pub db_port: i64,
    pub db_user: String,
    pub db_pass: String,
    pub db_name: String,
    pub db_path: String,
    pub app_resource_path: String,
    pub default_app_templates_path: String,
    pub template_schema_path: String,
    pub upload_dir: String,
    pub session_cookie_name: String,
    pub auth_cookie_name: String,
    pub auth_token_ttl_seconds: i64,
    pub autostart_cache_path: String,
    pub app_store_cache_path: String,
    pub auto_update_apps: bool,
    pub auto_update_interval_seconds: i64,
    pub registry_pull_concurrency: i64,
    pub puid: i64,
    pub pgid: i64,
    pub data_root: String,
    pub backups_path: String,
    pub backup_retention: i64,
    pub storage_path: String,
    pub app_icons_path: String,
    pub home_templates_path: String,
    pub container_config_path: String,
    pub server_private_key_path: String,
    pub public_storage_path: String,
    pub share_cleanup_interval_seconds: i64,
    pub oidc_enabled: bool,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_redirect_uri: String,
    pub oidc_scopes: String,
    pub oidc_allow_signup: bool,
    pub oidc_state_ttl_seconds: i64,
    pub oidc_admin_groups: String,
    pub oidc_user_groups: String,
    pub oidc_require_signature: bool,
    pub bootstrap_admin_username: String,
    pub bootstrap_admin_password: String,
    pub default_password_policy: String,
    pub login_max_attempts: i64,
    pub login_lockout_seconds: i64,
    pub share_password_max_attempts: i64,
    pub share_password_lockout_seconds: i64,
    pub trusted_proxies: String,
    pub cors_mode: String,
    pub cors_allowed_origins: String,
    pub tls_http_redirect_enabled: bool,
    /// The resolved `VRECKAN_ALLOW_DEFAULT_DB_CREDS` escape hatch (ANT-45
    /// P2-6), captured at settings-build time so callers (startup guard,
    /// default-password login policy) share one value.
    pub default_db_creds_policy: DefaultDbCredsPolicy,
    pub acme_enabled: bool,
    pub acme_ca: String,
    pub acme_allow_http_ca: bool,
    pub acme_domains: String,
    pub acme_auth: String,
    pub acme_cloudflare_email: String,
    pub acme_cloudflare_token: String,
    pub acme_staging: bool,
    pub acme_auto_renew: bool,
    pub acme_renew_check_hours: i64,
    pub acme_renew_before_days: i64,
    pub acme_dns_provider: String,
    pub acme_cloudflare_zone_id: String,
    pub acme_dns_provider_config: String,
    /// Owner-only directory for per-user BYOVPN private keys (ANT-850).
    pub byovpn_secrets_dir: String,
    /// Host-side kill-switch enforcement for BYOVPN sessions (ANT-1648).
    pub byovpn_firewall_enabled: bool,
    /// Operator-chosen DNS resolver (IP literal) for BYOVPN containers
    /// (ANT-1648); empty keeps the Docker embedded resolver.
    pub byovpn_dns_resolver: String,
    /// Tunnel-lifetime monitor cadence + staleness threshold (ANT-1645).
    pub vpn_tunnel_monitor_interval_seconds: i64,
    pub vpn_tunnel_stale_seconds: i64,
}

/// The outcome of reading one key from the `app_settings` table, splitting the
/// three cases the old `get_setting` collapsed into a single `_ =>` arm: a
/// stored override, an absent key (a normal, silent fallback to the env/
/// default value), and a DB error (the table is unreachable, which must be
/// logged and, for security-relevant settings, fail closed — audit finding 10).
#[derive(Debug)]
enum DbSetting {
    /// A value is stored in `app_settings`; it wins over env/default.
    Override(String),
    /// The key is absent; fall back to the env/default value (no log).
    Absent,
    /// The `app_settings` table could not be read; the caller logs the error
    /// and applies its fallback.
    Unreachable(sea_orm::DbErr),
}

/// The fail-closed value for a security-relevant setting, or `None` for a
/// setting that simply falls back to its env/default value on a DB error.
///
/// When the `app_settings` table is unreachable, a transient blip must not
/// silently relax the operator's security posture: these settings return their
/// strictest value instead of reverting to the env/default. Each entry is the
/// strict direction documented by the setting's own help text. `oidc_enabled`
/// is deliberately *not* here — "strict" is ambiguous for a login-method
/// toggle (is "SSO required" or "SSO off" stricter depends on the rest of the
/// deployment), so a blip there is logged but falls back to env/default.
fn security_fail_closed(name: &str) -> Option<serde_json::Value> {
    match name {
        // 'allow' / 'warn' / 'reject'; 'reject' fails the login with the
        // default password, the strictest of the three.
        "default_password_policy" => Some(serde_json::Value::String("reject".to_string())),
        // "When true, login fails closed if the provider's JWKS is
        // unreachable"; hold the restrictive value when the override can't
        // be read.
        "oidc_require_signature" => Some(serde_json::Value::Bool(true)),
        // "Empty = trust no proxy (fail closed)".
        "trusted_proxies" => Some(serde_json::Value::String(String::new())),
        // "0 disables the limiter"; the tightest throttle is fail-closed (a
        // blip must not loosen brute-force protection, and 0 is the literal
        // fail-open).
        "login_max_attempts" => Some(serde_json::Value::Number(1.into())),
        _ => None,
    }
}

impl Settings {
    /// Build settings from the `VRECKAN_*` environment, falling back to the
    /// code defaults. Mirrors `AppSettings._process_and_set_attributes`.
    pub fn from_env() -> Self {
        let mut values: HashMap<&str, String> = HashMap::new();
        for def in SETTING_DEFINITIONS {
            let env_var = format!("VRECKAN_{}", def.name.to_uppercase());
            let raw = std::env::var(&env_var).unwrap_or_else(|_| def.default.to_string());
            values.insert(def.name, parse_value(def.type_, &raw));
        }
        let get = |name: &str| values.get(name).cloned().unwrap_or_default();
        let get_bool = |name: &str| get(name) == "true";
        let get_int = |name: &str| get(name).parse::<i64>().unwrap_or(0);

        Self {
            log_level: get("log_level"),
            api_port: get_int("api_port"),
            database_url: get("database_url"),
            db_backend: get("db_backend"),
            db_host: get("db_host"),
            db_port: get_int("db_port"),
            db_user: get("db_user"),
            db_pass: get("db_pass"),
            db_name: get("db_name"),
            db_path: get("db_path"),
            app_resource_path: get("app_resource_path"),
            default_app_templates_path: get("default_app_templates_path"),
            template_schema_path: get("template_schema_path"),
            upload_dir: get("upload_dir"),
            session_cookie_name: get("session_cookie_name"),
            auth_cookie_name: get("auth_cookie_name"),
            auth_token_ttl_seconds: get_int("auth_token_ttl_seconds"),
            autostart_cache_path: get("autostart_cache_path"),
            app_store_cache_path: get("app_store_cache_path"),
            auto_update_apps: get_bool("auto_update_apps"),
            auto_update_interval_seconds: get_int("auto_update_interval_seconds"),
            registry_pull_concurrency: get_int("registry_pull_concurrency"),
            puid: get_int("puid"),
            pgid: get_int("pgid"),
            data_root: get("data_root"),
            backups_path: get("backups_path"),
            backup_retention: get_int("backup_retention"),
            storage_path: get("storage_path"),
            app_icons_path: get("app_icons_path"),
            home_templates_path: get("home_templates_path"),
            container_config_path: get("container_config_path"),
            server_private_key_path: get("server_private_key_path"),
            public_storage_path: get("public_storage_path"),
            share_cleanup_interval_seconds: get_int("share_cleanup_interval_seconds"),
            oidc_enabled: get_bool("oidc_enabled"),
            oidc_issuer: get("oidc_issuer"),
            oidc_client_id: get("oidc_client_id"),
            oidc_client_secret: get("oidc_client_secret"),
            oidc_redirect_uri: get("oidc_redirect_uri"),
            oidc_scopes: get("oidc_scopes"),
            oidc_allow_signup: get_bool("oidc_allow_signup"),
            oidc_state_ttl_seconds: get_int("oidc_state_ttl_seconds"),
            oidc_admin_groups: get("oidc_admin_groups"),
            oidc_user_groups: get("oidc_user_groups"),
            oidc_require_signature: get_bool("oidc_require_signature"),
            bootstrap_admin_username: get("bootstrap_admin_username"),
            bootstrap_admin_password: get("bootstrap_admin_password"),
            default_password_policy: get("default_password_policy"),
            login_max_attempts: get_int("login_max_attempts"),
            login_lockout_seconds: get_int("login_lockout_seconds"),
            share_password_max_attempts: get_int("share_password_max_attempts"),
            share_password_lockout_seconds: get_int("share_password_lockout_seconds"),
            trusted_proxies: get("trusted_proxies"),
            cors_mode: get("cors_mode"),
            cors_allowed_origins: get("cors_allowed_origins"),
            tls_http_redirect_enabled: get_bool("tls_http_redirect_enabled"),
            default_db_creds_policy: default_db_creds_policy(),
            acme_enabled: get_bool("acme_enabled"),
            acme_ca: get("acme_ca"),
            acme_allow_http_ca: get_bool("acme_allow_http_ca"),
            acme_domains: get("acme_domains"),
            acme_auth: get("acme_auth"),
            acme_cloudflare_email: get("acme_cloudflare_email"),
            acme_cloudflare_token: get("acme_cloudflare_token"),
            acme_staging: get_bool("acme_staging"),
            acme_auto_renew: get_bool("acme_auto_renew"),
            acme_renew_check_hours: get_int("acme_renew_check_hours"),
            acme_renew_before_days: get_int("acme_renew_before_days"),
            acme_dns_provider: get("acme_dns_provider"),
            acme_cloudflare_zone_id: get("acme_cloudflare_zone_id"),
            acme_dns_provider_config: get("acme_dns_provider_config"),
            byovpn_secrets_dir: get("byovpn_secrets_dir"),
            byovpn_firewall_enabled: get_bool("byovpn_firewall_enabled"),
            byovpn_dns_resolver: get("byovpn_dns_resolver"),
            vpn_tunnel_monitor_interval_seconds: get_int("vpn_tunnel_monitor_interval_seconds"),
            vpn_tunnel_stale_seconds: get_int("vpn_tunnel_stale_seconds"),
        }
    }

    /// Look up a setting definition by name.
    pub fn definition(name: &str) -> Option<&'static SettingDef> {
        SETTING_DEFINITIONS.iter().find(|d| d.name == name)
    }

    /// The raw env/default value of a setting (before any DB override).
    pub fn raw_value(&self, name: &str) -> Option<String> {
        Some(match name {
            "log_level" => self.log_level.clone(),
            "api_port" => self.api_port.to_string(),
            "database_url" => self.database_url.clone(),
            "db_backend" => self.db_backend.clone(),
            "db_host" => self.db_host.clone(),
            "db_port" => self.db_port.to_string(),
            "db_user" => self.db_user.clone(),
            "db_pass" => self.db_pass.clone(),
            "db_name" => self.db_name.clone(),
            "db_path" => self.db_path.clone(),
            "app_resource_path" => self.app_resource_path.clone(),
            "default_app_templates_path" => self.default_app_templates_path.clone(),
            "template_schema_path" => self.template_schema_path.clone(),
            "upload_dir" => self.upload_dir.clone(),
            "session_cookie_name" => self.session_cookie_name.clone(),
            "auth_cookie_name" => self.auth_cookie_name.clone(),
            "auth_token_ttl_seconds" => self.auth_token_ttl_seconds.to_string(),
            "autostart_cache_path" => self.autostart_cache_path.clone(),
            "app_store_cache_path" => self.app_store_cache_path.clone(),
            "auto_update_apps" => self.auto_update_apps.to_string(),
            "auto_update_interval_seconds" => self.auto_update_interval_seconds.to_string(),
            "registry_pull_concurrency" => self.registry_pull_concurrency.to_string(),
            "puid" => self.puid.to_string(),
            "pgid" => self.pgid.to_string(),
            "data_root" => self.data_root.clone(),
            "backups_path" => self.backups_path.clone(),
            "backup_retention" => self.backup_retention.to_string(),
            "storage_path" => self.storage_path.clone(),
            "app_icons_path" => self.app_icons_path.clone(),
            "home_templates_path" => self.home_templates_path.clone(),
            "container_config_path" => self.container_config_path.clone(),
            "server_private_key_path" => self.server_private_key_path.clone(),
            "public_storage_path" => self.public_storage_path.clone(),
            "share_cleanup_interval_seconds" => self.share_cleanup_interval_seconds.to_string(),
            "oidc_enabled" => self.oidc_enabled.to_string(),
            "oidc_issuer" => self.oidc_issuer.clone(),
            "oidc_client_id" => self.oidc_client_id.clone(),
            "oidc_client_secret" => self.oidc_client_secret.clone(),
            "oidc_redirect_uri" => self.oidc_redirect_uri.clone(),
            "oidc_scopes" => self.oidc_scopes.clone(),
            "oidc_allow_signup" => self.oidc_allow_signup.to_string(),
            "oidc_state_ttl_seconds" => self.oidc_state_ttl_seconds.to_string(),
            "oidc_admin_groups" => self.oidc_admin_groups.clone(),
            "oidc_user_groups" => self.oidc_user_groups.clone(),
            "oidc_require_signature" => self.oidc_require_signature.to_string(),
            "bootstrap_admin_username" => self.bootstrap_admin_username.clone(),
            "bootstrap_admin_password" => self.bootstrap_admin_password.clone(),
            "default_password_policy" => self.default_password_policy.clone(),
            "login_max_attempts" => self.login_max_attempts.to_string(),
            "login_lockout_seconds" => self.login_lockout_seconds.to_string(),
            "share_password_max_attempts" => self.share_password_max_attempts.to_string(),
            "share_password_lockout_seconds" => self.share_password_lockout_seconds.to_string(),
            "trusted_proxies" => self.trusted_proxies.clone(),
            "cors_mode" => self.cors_mode.clone(),
            "cors_allowed_origins" => self.cors_allowed_origins.clone(),
            "acme_enabled" => self.acme_enabled.to_string(),
            "acme_ca" => self.acme_ca.clone(),
            "acme_allow_http_ca" => self.acme_allow_http_ca.to_string(),
            "acme_domains" => self.acme_domains.clone(),
            "acme_auth" => self.acme_auth.clone(),
            "acme_cloudflare_email" => self.acme_cloudflare_email.clone(),
            "acme_cloudflare_token" => self.acme_cloudflare_token.clone(),
            "acme_staging" => self.acme_staging.to_string(),
            "acme_auto_renew" => self.acme_auto_renew.to_string(),
            "acme_renew_check_hours" => self.acme_renew_check_hours.to_string(),
            "acme_renew_before_days" => self.acme_renew_before_days.to_string(),
            "acme_dns_provider" => self.acme_dns_provider.clone(),
            "acme_cloudflare_zone_id" => self.acme_cloudflare_zone_id.clone(),
            "acme_dns_provider_config" => self.acme_dns_provider_config.clone(),
            "byovpn_secrets_dir" => self.byovpn_secrets_dir.clone(),
            "byovpn_firewall_enabled" => self.byovpn_firewall_enabled.to_string(),
            "byovpn_dns_resolver" => self.byovpn_dns_resolver.clone(),
            "vpn_tunnel_monitor_interval_seconds" => self.vpn_tunnel_monitor_interval_seconds.to_string(),
            "vpn_tunnel_stale_seconds" => self.vpn_tunnel_stale_seconds.to_string(),
            "tls_http_redirect_enabled" => self.tls_http_redirect_enabled.to_string(),
            _ => return None,
        })
    }

    /// The *effective* value of a setting, applying the DB-over-env-over-
    /// default precedence. A value stored in the `app_settings` table (edited
    /// on the admin SSO page) wins over the `VRECKAN_*` environment variable,
    /// which wins over the code default. Mirrors `AppSettings.get_setting`.
    ///
    /// The value is parsed according to the setting's declared type
    /// (bool/int/str) and returned as a `serde_json::Value`.
    ///
    /// A DB error is distinguished from an absent key (audit finding 10): an
    /// absent key silently falls back to the env/default value, but an
    /// unreachable `app_settings` table is logged and, for security-relevant
    /// settings, fails closed to the strictest value so a transient blip cannot
    /// silently relax the operator's security posture.
    pub async fn get_setting(&self, db: &crate::db::Db, name: &str) -> serde_json::Value {
        let def = Self::definition(name);
        let stype = def.map(|d| d.type_).unwrap_or("str");
        let default = def.map(|d| d.default).unwrap_or("");

        let raw = match self.read_app_setting(db, name).await {
            DbSetting::Override(v) => v,
            DbSetting::Absent => match self.raw_value(name) {
                Some(v) => v,
                None => return serde_json::Value::String(default.to_string()),
            },
            DbSetting::Unreachable(e) => {
                warn!(
                    setting = %name,
                    error = %e,
                    "get_setting: app_settings lookup failed; falling back to env/default value",
                );
                // A DB blip must not silently relax the security posture:
                // security-relevant settings fail closed to their strict value.
                if let Some(v) = security_fail_closed(name) {
                    return v;
                }
                match self.raw_value(name) {
                    Some(v) => v,
                    None => return serde_json::Value::String(default.to_string()),
                }
            }
        };
        match stype {
            "bool" => serde_json::Value::Bool(parse_value("bool", &raw) == "true"),
            "int" => serde_json::Value::Number(
                parse_value("int", &raw).parse::<i64>().unwrap_or(0).into(),
            ),
            _ => serde_json::Value::String(raw),
        }
    }

    /// Read one key from the `app_settings` table, distinguishing a stored
    /// override, an absent key, and an unreachable table (see [`DbSetting`]).
    /// Shared by `get_setting` and `cors_config` so the error path is logged
    /// consistently.
    async fn read_app_setting(&self, db: &crate::db::Db, name: &str) -> DbSetting {
        let env_var = format!("VRECKAN_{}", name.to_uppercase());
        match db.get_app_setting(&env_var).await {
            Ok(Some(v)) => DbSetting::Override(v),
            Ok(None) => DbSetting::Absent,
            Err(e) => DbSetting::Unreachable(e),
        }
    }

    /// The effective CORS configuration (ANT-653), resolved with the usual
    /// DB-over-env-over-default precedence: a row in the `app_settings` table
    /// (saved on the admin Settings page) wins over the `VRECKAN_CORS_*`
    /// environment variables, which win over the code defaults (loose mode;
    /// empty allowlist = every origin accepted).
    ///
    /// The value is re-resolved on every call, so a change saved on the admin
    /// page takes effect on the next request without a restart.
    pub async fn cors_config(&self, db: &crate::db::Db) -> CorsConfig {
        // Logging only: the value semantics (empty allowlist, mode parsing)
        // stay finding 9 / ANT-880's domain. The only change here is that a
        // DB error is logged and distinguished from an absent key, matching
        // `get_setting` (audit finding 10).
        let mode_raw = match self.read_app_setting(db, "cors_mode").await {
            DbSetting::Override(v) => v,
            DbSetting::Absent => self.cors_mode.clone(),
            DbSetting::Unreachable(e) => {
                warn!(
                    setting = "cors_mode",
                    error = %e,
                    "cors_config: app_settings lookup failed; falling back to env/default value",
                );
                self.cors_mode.clone()
            }
        };
        let origins_raw = match self.read_app_setting(db, "cors_allowed_origins").await {
            DbSetting::Override(v) => v,
            DbSetting::Absent => self.cors_allowed_origins.clone(),
            DbSetting::Unreachable(e) => {
                warn!(
                    setting = "cors_allowed_origins",
                    error = %e,
                    "cors_config: app_settings lookup failed; falling back to env/default value",
                );
                self.cors_allowed_origins.clone()
            }
        };
        let mode = CorsMode::parse(&mode_raw).unwrap_or(CorsMode::Loose);
        let allowed_origins = origins_raw
            .split(',')
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();
        CorsConfig {
            mode,
            allowed_origins,
        }
    }

    /// The effective `trusted_proxies` list (DB-over-env-over-default),
    /// re-resolved on every call so a value saved on the admin SSO page takes
    /// effect on the next request without a restart (mirrors
    /// [`Self::cors_config`]; ANT-879). The trusted-proxy gate
    /// (`vreckan_auth::auth::peer_is_trusted_proxy`) used to read only the
    /// startup env snapshot, so an admin-UI override was a silent no-op.
    pub async fn effective_trusted_proxies(&self, db: &crate::db::Db) -> String {
        match db.get_app_setting("VRECKAN_TRUSTED_PROXIES").await {
            Ok(Some(v)) => v,
            _ => self.trusted_proxies.clone(),
        }
    }

    /// Build the sqlx database URL from the discrete `db_*` settings.
    ///
    /// If `database_url` is explicitly set (non-empty), it is used as-is
    /// (after normalising any legacy SQLAlchemy-style scheme). Otherwise the
    /// URL is assembled from `db_backend`, `db_host`, `db_port`, `db_user`,
    /// `db_pass`, `db_name` (postgres/mysql) or `db_path` (sqlite).
    pub fn build_database_url(&self) -> String {
        // Explicit override wins.
        if !self.database_url.is_empty() {
            return Self::normalize_url(&self.database_url);
        }

        match self.db_backend.as_str() {
            "postgres" | "postgresql" => {
                let port = if self.db_port > 0 { self.db_port } else { 5432 };
                let user = if self.db_user.is_empty() {
                    "postgres"
                } else {
                    &self.db_user
                };
                let name = if self.db_name.is_empty() {
                    "vreckan"
                } else {
                    &self.db_name
                };
                let host = if self.db_host.is_empty() {
                    "localhost"
                } else {
                    &self.db_host
                };
                if self.db_pass.is_empty() {
                    format!("postgres://{}@{}:{}/{}", user, host, port, name)
                } else {
                    format!(
                        "postgres://{}:{}@{}:{}/{}",
                        user, self.db_pass, host, port, name
                    )
                }
            }
            "mysql" | "mariadb" => {
                let port = if self.db_port > 0 { self.db_port } else { 3306 };
                let user = if self.db_user.is_empty() {
                    "root"
                } else {
                    &self.db_user
                };
                let name = if self.db_name.is_empty() {
                    "vreckan"
                } else {
                    &self.db_name
                };
                let host = if self.db_host.is_empty() {
                    "localhost"
                } else {
                    &self.db_host
                };
                if self.db_pass.is_empty() {
                    format!("mysql://{}@{}:{}/{}", user, host, port, name)
                } else {
                    format!(
                        "mysql://{}:{}@{}:{}/{}",
                        user, self.db_pass, host, port, name
                    )
                }
            }
            _ => {
                // sqlite (default)
                let path = if self.db_path.is_empty() {
                    format!("{}/vreckan.db", self.data_root)
                } else {
                    self.db_path.clone()
                };
                format!("sqlite://{}?mode=rwc", path)
            }
        }
    }

    /// Normalise a user-supplied URL, converting legacy SQLAlchemy-style
    /// schemes (`sqlite+aiosqlite`, `postgresql+asyncpg`, `mysql+aiomysql`)
    /// to their sqlx equivalents.
    fn normalize_url(url: &str) -> String {
        if url.starts_with("sqlite+") {
            let after = url.split_once(':').map(|(_, after)| after).unwrap_or("");
            let sep = if after.contains('?') { "&" } else { "?" };
            let with_mode = if after.contains("mode=") {
                after.to_string()
            } else {
                format!("{}{}mode=rwc", after, sep)
            };
            format!("sqlite:{}", with_mode)
        } else if url.starts_with("postgresql+") || url.starts_with("postgres+") {
            let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
            format!("postgres://{}", rest)
        } else if url.starts_with("mysql+") || url.starts_with("mariadb+") {
            let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
            format!("mysql://{}", rest)
        } else {
            url.to_string()
        }
    }

    /// Extract the `user:pass` userinfo from a sqlx database URL, or `None`
    /// when the URL carries no `@`-separated credentials (e.g. the
    /// `postgres://localhost:5432/db` form, which has nothing to compare
    /// against the default).
    fn extract_url_creds(url: &str) -> Option<(String, String)> {
        let after_scheme = url.split("://").nth(1)?;
        let at = after_scheme.rfind('@')?;
        let userinfo = &after_scheme[..at];
        let mut parts = userinfo.splitn(2, ':');
        let user = parts.next().unwrap_or("").to_string();
        let pass = parts.next().unwrap_or("").to_string();
        Some((user, pass))
    }

    /// Whether the resolved database connection uses the bundled Postgres
    /// service's default `vreckan`/`vreckan` credentials (ANT-45, P2-6).
    ///
    /// The compose `VRECKAN_DATABASE_URL` default injects exactly these
    /// credentials when `.env` is left at defaults, leaving the database that
    /// holds every password hash and auth token reachable with trivially
    /// guessable creds. This inspects the *resolved* URL (an explicit
    /// `VRECKAN_DATABASE_URL`, or one assembled from the `db_*` settings), so
    /// it catches every deployment path that ends up on the defaults.
    pub fn uses_default_postgres_creds(&self) -> bool {
        let url = self.build_database_url();
        if !url.starts_with("postgres://") {
            return false;
        }
        match Self::extract_url_creds(&url) {
            Some((user, pass)) => user == "vreckan" && pass == "vreckan",
            None => false,
        }
    }
}

/// A lazily-built, process-wide copy of the env/default settings. Handlers
/// that only need the env/default layer (not the DB override) can use this to
/// avoid threading `&Settings` through. The DB layer reads `Settings` directly
/// from `AppState` when it needs the full precedence chain.
pub fn global_settings() -> &'static Settings {
    static SETTINGS: OnceLock<Settings> = OnceLock::new();
    SETTINGS.get_or_init(Settings::from_env)
}

/// The effective CORS mode (ANT-653).
///
/// - [`CorsMode::Loose`] (the default): the server echoes the request's
///   `Origin` into `Access-Control-Allow-Origin` (with
///   `Access-Control-Allow-Credentials: true`) and answers OPTIONS preflights,
///   so a page served from a different origin — e.g. the same server reached
///   via a different hostname, IP address, or port — can call the API with
///   the login cookie. In this mode the login cookie is issued with
///   `SameSite=None; Secure` so it can cross sites.
/// - [`CorsMode::Strict`]: no CORS headers at all (the pre-ANT-653 behavior);
///   only same-origin requests are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsMode {
    Loose,
    Strict,
}

impl CorsMode {
    /// Parse a raw setting value (`loose` / `strict`, case-insensitive).
    /// Unrecognised values (including empty) resolve to the loose default at
    /// the call site rather than failing.
    pub fn parse(raw: &str) -> Option<CorsMode> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "loose" => Some(CorsMode::Loose),
            "strict" => Some(CorsMode::Strict),
            _ => None,
        }
    }
}

/// The resolved CORS configuration for one request (ANT-653).
#[derive(Clone, Debug)]
pub struct CorsConfig {
    pub mode: CorsMode,
    /// Origins accepted in loose mode. An empty list means every origin is
    /// accepted; comparison is case-insensitive.
    pub allowed_origins: Vec<String>,
}

/// How the server reacts when it starts against Postgres with the default
/// `vreckan`/`vreckan` credentials (ANT-45, P2-6), selected by the
/// `VRECKAN_ALLOW_DEFAULT_DB_CREDS` escape hatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultDbCredsPolicy {
    /// Log a prominent warning and continue starting (the default).
    Warn,
    /// The operator explicitly opted in; start silently.
    Silent,
    /// Fail startup — for hardened deployments that must not run on defaults.
    Refuse,
}

/// Resolve the `VRECKAN_ALLOW_DEFAULT_DB_CREDS` escape hatch into a
/// [`DefaultDbCredsPolicy`].
///
/// - unset/empty → [`DefaultDbCredsPolicy::Warn`] (a loud warning)
/// - `1` / `true` / `yes` / `on` / `silent` / `allow` → [`DefaultDbCredsPolicy::Silent`]
/// - `refuse` / `strict` / `fail` → [`DefaultDbCredsPolicy::Refuse`] (fail-fast)
pub fn default_db_creds_policy() -> DefaultDbCredsPolicy {
    let raw = std::env::var("VRECKAN_ALLOW_DEFAULT_DB_CREDS")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    match raw.as_deref() {
        Some("1" | "true" | "yes" | "on" | "silent" | "allow") => DefaultDbCredsPolicy::Silent,
        Some("refuse" | "strict" | "fail") => DefaultDbCredsPolicy::Refuse,
        _ => DefaultDbCredsPolicy::Warn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `raw_value` must expose `trusted_proxies` (ANT-879 finding 8b). Before
    /// the fix this arm was missing, so `setting_source` reported "default"
    /// even when `VRECKAN_TRUSTED_PROXIES` was set in the environment.
    #[test]
    fn raw_value_exposes_trusted_proxies() {
        let mut s = Settings::from_env();
        s.trusted_proxies = "10.0.0.0/8, 192.168.1.5".to_string();
        assert_eq!(
            s.raw_value("trusted_proxies"),
            Some("10.0.0.0/8, 192.168.1.5".to_string())
        );
    }

    #[test]
    fn raw_value_neighbors_and_unknown() {
        let mut s = Settings::from_env();
        s.cors_mode = "strict".to_string();
        s.cors_allowed_origins = "https://a.example".to_string();
        assert_eq!(s.raw_value("cors_mode"), Some("strict".to_string()));
        assert_eq!(
            s.raw_value("cors_allowed_origins"),
            Some("https://a.example".to_string())
        );
        // Unknown settings still resolve to None (not a default string).
        assert_eq!(s.raw_value("no_such_setting"), None);
    }

    use crate::db::connect;
    use sea_orm::ConnectionTrait;

    /// A real SQLite-backed `Db` with the schema synced, so `app_settings`
    /// exists. Fresh file per test to avoid cross-test interference.
    async fn fresh_db(name: &str) -> crate::db::Db {
        let dir = std::env::temp_dir().join(format!(
            "vreckan-settings-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.db");
        let db = connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        db.init().await.unwrap();
        db
    }

    /// `Settings` with the fields under test pinned to known values so the
    /// assertions are deterministic regardless of the process environment
    /// (env vars are process-global and tests run on parallel threads).
    fn pinned_settings() -> Settings {
        let mut s = Settings::from_env();
        s.default_password_policy = "warn".to_string();
        s.log_level = "INFO".to_string();
        s.oidc_require_signature = true;
        s.trusted_proxies = String::new();
        s.login_max_attempts = 5;
        s
    }

    // --- the fail-closed mapping table (pure, no DB) ---

    #[test]
    fn security_fail_closed_maps_security_settings_to_strict_values() {
        assert_eq!(
            security_fail_closed("default_password_policy"),
            Some(serde_json::Value::String("reject".to_string())),
        );
        assert_eq!(
            security_fail_closed("oidc_require_signature"),
            Some(serde_json::Value::Bool(true)),
        );
        assert_eq!(
            security_fail_closed("trusted_proxies"),
            Some(serde_json::Value::String(String::new())),
        );
        assert_eq!(
            security_fail_closed("login_max_attempts"),
            Some(serde_json::Value::Number(1.into())),
        );
        // Non-security settings fall back to env/default, not a strict value.
        assert_eq!(security_fail_closed("log_level"), None);
        assert_eq!(security_fail_closed("oidc_enabled"), None);
        assert_eq!(security_fail_closed("cors_mode"), None);
        assert_eq!(security_fail_closed("auto_update_apps"), None);
    }

    // --- the three-way DB outcome, exercised end-to-end through get_setting ---

    #[tokio::test]
    async fn ok_some_db_override_wins_over_env_default() {
        let db = fresh_db("ok-some").await;
        // An admin saved a *looser* policy than both the code default ('warn')
        // and the fail-closed value ('reject'); the DB value must win, since
        // fail-closed only applies when the table itself errors.
        db.set_app_setting("VRECKAN_DEFAULT_PASSWORD_POLICY", "allow")
            .await
            .unwrap();
        let v = pinned_settings()
            .get_setting(&db, "default_password_policy")
            .await;
        assert_eq!(v, serde_json::Value::String("allow".to_string()));
    }

    #[tokio::test]
    async fn ok_none_absent_key_falls_back_to_env_default_not_fail_closed() {
        let db = fresh_db("ok-none").await;
        // The table exists but holds no override: the setting falls back to
        // the env/default value ('warn'), NOT the fail-closed 'reject' — an
        // absent key is a normal, silent fallback, not an error.
        let v = pinned_settings()
            .get_setting(&db, "default_password_policy")
            .await;
        assert_eq!(v, serde_json::Value::String("warn".to_string()));
    }

    #[tokio::test]
    async fn err_unreachable_table_fails_closed_for_security_settings() {
        let db = fresh_db("err-security").await;
        // Make the app_settings table unreadable: the next lookup errors.
        db.conn
            .execute_raw(sea_orm::Statement::from_string(
                db.conn.get_database_backend(),
                "DROP TABLE app_settings".to_string(),
            ))
            .await
            .unwrap();
        let s = pinned_settings();
        // Security settings fail closed to their strict values...
        assert_eq!(
            s.get_setting(&db, "default_password_policy").await,
            serde_json::Value::String("reject".to_string()),
        );
        assert_eq!(
            s.get_setting(&db, "oidc_require_signature").await,
            serde_json::Value::Bool(true),
        );
        assert_eq!(
            s.get_setting(&db, "login_max_attempts").await,
            serde_json::Value::Number(1.into()),
        );
        // ...while a non-security setting still falls back to its env/default.
        assert_eq!(
            s.get_setting(&db, "log_level").await,
            serde_json::Value::String("INFO".to_string()),
        );
    }

    #[tokio::test]
    async fn err_unreachable_table_logs_and_falls_back_for_cors_config() {
        let db = fresh_db("err-cors").await;
        db.conn
            .execute_raw(sea_orm::Statement::from_string(
                db.conn.get_database_backend(),
                "DROP TABLE app_settings".to_string(),
            ))
            .await
            .unwrap();
        // cors_config logs the error and falls back to the env/default values
        // (no fail-closed value change for CORS — that is finding 9's domain).
        let s = pinned_settings();
        let cors = s.cors_config(&db).await;
        assert_eq!(cors.mode, CorsMode::Loose);
        assert!(cors.allowed_origins.is_empty());
    }
}
