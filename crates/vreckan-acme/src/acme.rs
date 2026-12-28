//! Copyright (c) 2026 Antitux Networks LLC. SPDX-License-Identifier: MPL-2.0
//! Native ACME issuance via the [`acmex`] crate.
//!
//! This replaces the legacy certbot sidecar container for issuance. It drives
//! the ACME v2 protocol in-process: it registers (or reuses a persisted)
//! account, creates an order, and fulfils the challenge (DNS-01 by default, or
//! HTTP-01). The resulting certificate chain + key are carried back to the
//! caller in `AcmeIssueResult` so it can persist them to the config DB (the
//! authoritative source of truth); they are also written as a best-effort
//! mirror into the app's `{data_root}/acme` layout
//! (`live/{primary}/cert.pem` + `privkey.pem`) for backward compatibility.
//!
//! DNS-01 is routed through a small provider registry so a user can choose
//! any of the DNS providers acmex ships (Cloudflare is the default; Route53,
//! DigitalOcean, Linode, Azure, Google, Alibaba, GoDaddy, Tencent, Huawei and
//! CloudNS are also wired). Each identifier in an order is routed to the
//! provider that owns its zone, so multi-domain and wildcard orders work.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use acmex::crypto::{KeyPairGenerator, KeyType};
use acmex::dns::propagation::{
    DnsPropagationObserver, ExpectedTxt, HickoryPropagationObserver, PropagationPolicyV2,
    PropagationReport, ResponseKind,
};
use acmex::dns::providers::cloudflare::CloudFlareConfig;
use acmex::dns::providers::digitalocean::DigitalOceanConfig;
use acmex::dns::providers::linode::LinodeConfig;
use acmex::dns::providers::route53::Route53Config;
use acmex::dns::record::txt_value_hash;
use acmex::dns::zone::HickoryZoneResolver;
use acmex::domain::Quorum;
use acmex::{
    AcmeClient, AcmeConfig, AlibabaCloudDnsProvider, AzureDnsProvider, CAConfig,
    CertificateAuthority, Challenge, ChallengeSolver, ChallengeSolverRegistry, ChallengeType,
    ClouDnsProvider, CloudFlareDnsProvider, Contact, DigitalOceanDnsProvider, DnsProvider,
    Environment, GodaddyDnsProvider, GoogleCloudDnsProvider, Http01Solver, HuaweiCloudDnsProvider,
    Identifier, KeyPair, LinodeDnsProvider, Route53DnsProvider, TencentCloudDnsProvider,
};

/// ACME directory URLs per CA, resolved through acmex's CA table so the
/// endpoints track upstream (Let's Encrypt production/staging, ZeroSSL's
/// EAB-gated `DV90` endpoint, Google Trust Services — the previously
/// hand-coded ZeroSSL/Google URLs had gone stale; ANT-138).
pub fn ca_directory(ca: &str, staging: bool) -> String {
    let authority = match ca.to_ascii_lowercase().as_str() {
        "letsencrypt" => CertificateAuthority::LetsEncrypt,
        "zerossl" => CertificateAuthority::ZeroSSL,
        "google" | "google-public-certs" => CertificateAuthority::Google,
        // Any other value is treated as a full custom directory URL.
        other => return other.to_string(),
    };
    let environment = if staging {
        Environment::Staging
    } else {
        Environment::Production
    };
    match CAConfig::new(authority, environment).directory_url() {
        Ok(url) => url,
        Err(e) => {
            warn!("Could not resolve the ACME directory for {ca}: {e}");
            String::new()
        }
    }
}

/// The built-in CA identifiers everything else is a custom directory URL for.
pub const KNOWN_CA_IDS: &[&str] = &["letsencrypt", "zerossl", "google", "google-public-certs"];

/// Resolve the ACME directory URL for `ca`, enforcing the scheme policy for
/// custom URLs (ANT-275): any value that is not one of [`KNOWN_CA_IDS`] is
/// treated as a full directory URL and must use `https://` unless
/// `allow_http_ca` explicitly opts in to plaintext `http://` (which would
/// expose the account-key JWSes and CA responses in transit). Fails before
/// any network I/O so a misconfigured CA never leaks to the wire.
pub fn resolve_ca_directory(
    ca: &str,
    staging: bool,
    allow_http_ca: bool,
) -> Result<String, String> {
    if KNOWN_CA_IDS.contains(&ca.trim().to_ascii_lowercase().as_str()) {
        return Ok(ca_directory(ca, staging));
    }
    let url = ca.trim();
    if url.is_empty() {
        return Err("custom ACME CA must be a full directory URL (https://…)".to_string());
    }
    if url.starts_with("https://") || (allow_http_ca && url.starts_with("http://")) {
        return Ok(url.to_string());
    }
    Err(format!(
        "custom ACME CA directory {url} must use https:// unless acme_allow_http_ca is enabled (plaintext http:// exposes the account-key JWSes and CA responses)"
    ))
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Maps a DNS zone (lower-cased apex, e.g. `example.com`) to the acmex
/// [`DnsProvider`] that manages it. Routing resolves a concrete domain to its
/// provider by exact-then-longest-suffix match, so `www.example.com` resolves
/// to the provider registered for `example.com`.
pub struct DnsProviderRegistry {
    providers: HashMap<String, Arc<dyn DnsProvider>>,
}

impl Default for DnsProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsProviderRegistry {
    pub fn new() -> Self {
        Self {
            providers: HashMap::new(),
        }
    }

    pub fn insert(&mut self, zone: &str, provider: Arc<dyn DnsProvider>) {
        self.providers.insert(normalize_name(zone), provider);
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// The registered zone names (lower-cased), for diagnostics.
    pub fn zones(&self) -> Vec<String> {
        self.providers.keys().cloned().collect()
    }

    /// Resolve `domain` to a provider: exact match first, then the longest
    /// registered zone that `domain` lies under.
    pub fn get(&self, domain: &str) -> Option<Arc<dyn DnsProvider>> {
        let d = normalize_name(domain);
        if let Some(p) = self.providers.get(&d) {
            return Some(p.clone());
        }
        let mut best: Option<(usize, &Arc<dyn DnsProvider>)> = None;
        for (zone, p) in self.providers.iter() {
            if d == *zone || d.ends_with(&format!(".{zone}")) {
                let zlen = zone.len();
                match best {
                    Some((blen, _)) if blen >= zlen => {}
                    _ => best = Some((zlen, p)),
                }
            }
        }
        best.map(|(_, p)| p.clone())
    }
}

/// Minimum delay between TXT record creation and the first propagation
/// query / challenge submit (board direction on ANT-2075, 2026-12-22 MST).
/// Polling alone with a short interval does not satisfy this: the floor is
/// 60 s even when a resolver answers immediately. This is a hardcoded
/// production constant (no settings/DB knob); tests inject a smaller value
/// via `with_observer`.
pub const DEFAULT_MIN_PROPAGATION_DELAY: Duration = Duration::from_secs(60);

/// Default propagation policy: authoritative quorum `All`, at least one of
/// 1.1.1.1 / 8.8.8.8 recursive, 5 s poll, 300 s budget measured from record
/// creation (the 60 s floor above counts against the budget). The `All`
/// quorum is computed per address by acmex, so `propagation_accepted`
/// re-judges it per nameserver (ANT-2168: unreachable AAAA endpoints in
/// IPv6-less containers must not veto a matched v4 address).
pub fn default_propagation_policy() -> PropagationPolicyV2 {
    PropagationPolicyV2::from_config(
        Quorum::All,
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        Quorum::AtLeast(1),
        Duration::from_secs(300),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
}

/// Whether a DNS query outcome is an infrastructure error (Timeout/ServFail)
/// rather than a definitive answer (Matched/NoData/NxDomain).
fn is_infra_error(outcome: &acmex::dns::propagation::QueryOutcome) -> bool {
    matches!(
        outcome.response_kind,
        ResponseKind::Timeout | ResponseKind::ServFail
    )
}

/// The nameserver an authoritative outcome belongs to. Hickory labels
/// authoritative outcomes `"{ns}@{addr}:53"` (one outcome per resolved
/// address); anything without `@` is its own group.
fn authoritative_group(server: &str) -> &str {
    server.split('@').next().unwrap_or(server)
}

/// Whether a propagation report may proceed to challenge submit.
///
/// Quorum is judged per nameserver, not per address: `lookup_ip` returns
/// every A/AAAA address for an NS, and a container without an IPv6 route
/// (the normal Docker bridge) can never answer the AAAA endpoints, so
/// acmex's per-address `All` quorum (`report.quorum_reached`) is
/// unreachable from inside the container even when the TXT is visible on
/// every reachable address (ANT-2168). An NS counts as matched when any
/// of its addresses matched; a definitive NoData/NxDomain from any
/// address is a hard miss; infrastructure errors alone are soft.
///
/// Accepts when at least one NS matched, no NS gave a definitive miss,
/// and the recursive quorum is reached — or, when the recursive quorum
/// is not reached but every recursive answer is an infrastructure error,
/// drops the recursive requirement: a dead public resolver must not
/// stall issuance for the full budget.
fn propagation_accepted(report: &PropagationReport) -> bool {
    if report.authoritative.is_empty() && report.recursive.is_empty() {
        return true; // nothing to observe; caller logs and proceeds
    }
    let mut groups: Vec<(&str, bool, bool)> = Vec::new(); // (ns, matched, definitive_miss)
    for outcome in &report.authoritative {
        let entry = match groups.iter_mut().find(|(ns, _, _)| *ns == authoritative_group(&outcome.server)) {
            Some(entry) => entry,
            None => {
                groups.push((authoritative_group(&outcome.server), false, false));
                groups.last_mut().unwrap()
            }
        };
        if outcome.matched {
            entry.1 = true;
        } else if !is_infra_error(outcome) {
            entry.2 = true;
        }
    }
    let authoritative_ok = if groups.is_empty() {
        // No authoritative evidence at all: fall back to recursive evidence.
        report.recursive.iter().any(|o| o.matched)
    } else {
        groups.iter().any(|(_, matched, _)| *matched)
            && !groups.iter().any(|(_, _, miss)| *miss)
    };
    if !authoritative_ok {
        return false;
    }
    if report.recursive.is_empty() || report.recursive.iter().any(|o| o.matched) {
        return true;
    }
    report.recursive.iter().all(is_infra_error)
}

/// Whether a DNS-validation failure is worth a fresh order. Only an
/// `invalid` order (the CA rejected validation, e.g. TXT not yet visible)
/// is retried; other errors (transport, rate limit, config) are not.
fn should_retry_dns_validation(
    error: &acmex::error::AcmeError,
    attempt: usize,
) -> Option<Duration> {
    const MAX_ATTEMPTS: usize = 3;
    if attempt >= MAX_ATTEMPTS - 1 {
        return None;
    }
    match error {
        acmex::error::AcmeError::Order { status, detail } => {
            let invalid = detail.trim().eq_ignore_ascii_case("invalid")
                || status.to_ascii_lowercase().contains("invalid");
            if invalid {
                Some(match attempt {
                    0 => Duration::from_secs(5),
                    _ => Duration::from_secs(15),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A DNS-01 challenge solver that routes each identifier to the
/// [`DnsProvider`] owning its zone. Unlike acmex's built-in `Dns01Solver`
/// (which is scoped to a single fixed domain), this handles multi-domain and
/// wildcard orders, and supports any number of configured providers.
///
/// `present()` waits for the created TXT to propagate (authoritative +
/// recursive quorum via the fork's propagation observer) before the fork
/// submits the challenge — the previous no-op `present()` submitted ~46 ms
/// after record creation, before Let's Encrypt's resolver could see it
/// (ANT-2078). A 60 s minimum delay (`DEFAULT_MIN_PROPAGATION_DELAY`) from
/// record creation gates the first visibility query, then polling runs up to
/// the 300 s budget. The wait degrades to "submit anyway" on observer errors,
/// infrastructure-only recursive failures, or budget exhaustion.
pub struct VreckanDns01Solver {
    registry: Arc<DnsProviderRegistry>,
    pending: Mutex<Vec<PendingDnsRecord>>,
    observer: Option<Arc<dyn DnsPropagationObserver>>,
    max_wait: Duration,
    min_delay: Duration,
}

#[derive(Clone)]
struct PendingDnsRecord {
    target: String,
    name: String,
    record_id: String,
    value: String,
    observed: bool,
    created_at: std::time::Instant,
}

impl VreckanDns01Solver {
    pub fn new(registry: Arc<DnsProviderRegistry>) -> Self {
        Self::with_observer(
            registry,
            None,
            default_propagation_policy().max_wait,
            DEFAULT_MIN_PROPAGATION_DELAY,
        )
    }

    /// Solver with an explicit observer (tests inject `FakePropagationObserver`).
    /// `min_delay` is the propagation floor from record creation to the first
    /// visibility query; `max_wait` is the total budget from creation.
    pub fn with_observer(
        registry: Arc<DnsProviderRegistry>,
        observer: Option<Arc<dyn DnsPropagationObserver>>,
        max_wait: Duration,
        min_delay: Duration,
    ) -> Self {
        let observer = match observer {
            Some(o) => Some(o),
            None => {
                let policy = default_propagation_policy();
                match HickoryZoneResolver::from_system()
                    .and_then(|zone| HickoryPropagationObserver::new(Arc::new(zone), policy))
                {
                    Ok(o) => Some(Arc::new(o) as Arc<dyn DnsPropagationObserver>),
                    Err(e) => {
                        warn!("DNS-01 propagation observer unavailable ({e}); challenges will submit without a propagation wait");
                        None
                    }
                }
            }
        };
        Self {
            registry,
            pending: Mutex::new(Vec::new()),
            observer,
            max_wait,
            min_delay,
        }
    }

    async fn wait_for_record(&self, record: &PendingDnsRecord) {
        let Some(observer) = &self.observer else {
            return;
        };
        let expected = ExpectedTxt {
            provider_id: None,
            record_name: record.name.clone(),
            value_hash: txt_value_hash(&record.value),
        };
        // 60 s floor (DEFAULT_MIN_PROPAGATION_DELAY in production): never
        // query for visibility — or submit — before it elapses from record
        // creation, even if a resolver would answer immediately.
        if let Some(remaining) = self.min_delay.checked_sub(record.created_at.elapsed()) {
            if !remaining.is_zero() {
                info!(
                    "DNS-01 waiting {:?} propagation floor for {}",
                    remaining, record.name
                );
                tokio::time::sleep(remaining).await;
            }
        }
        loop {
            match observer.observe(&expected).await {
                Ok(report) => {
                    if propagation_accepted(&report) {
                        if report.quorum_reached {
                            info!(
                                "DNS-01 TXT propagated: {} (auth {}/{}, recursive {}/{})",
                                record.name,
                                report.matched_authoritative(),
                                report.authoritative.len(),
                                report.matched_recursive(),
                                report.recursive.len()
                            );
                        } else {
                            warn!(
                                "DNS-01 propagation degraded, submitting anyway: {} (quorum_reached={}, auth_quorum={}, recursive={:?})",
                                record.name, report.quorum_reached, report.authoritative_quorum_reached, report.recursive.len()
                            );
                        }
                        return;
                    }
                    if record.created_at.elapsed() >= self.max_wait {
                        warn!(
                            "DNS-01 propagation budget ({:?}) exhausted for {}, submitting anyway",
                            self.max_wait, record.name
                        );
                        return;
                    }
                    tokio::time::sleep(observer.poll_interval(None)).await;
                }
                Err(e) => {
                    warn!(
                        "DNS-01 propagation observer error for {} ({e}); submitting anyway",
                        record.name
                    );
                    return;
                }
            }
        }
    }
}

#[async_trait]
impl ChallengeSolver for VreckanDns01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Dns01
    }

    async fn prepare(
        &mut self,
        _challenge: &Challenge,
        identifier: &Identifier,
        key_authorization: &str,
    ) -> acmex::error::Result<()> {
        let Some(dns) = identifier.as_dns() else {
            return Err(acmex::error::AcmeError::challenge(
                "dns-01".to_string(),
                "identifier is not a DNS name".to_string(),
            ));
        };
        // The host that carries the TXT record: for a wildcard
        // (`*.example.com`) it is the apex; for a normal name it is the name
        // itself.
        let target = dns.base_name().to_string();
        let name = format!("_acme-challenge.{target}");

        let provider = self.registry.get(&target).ok_or_else(|| {
            acmex::error::AcmeError::Configuration(format!(
                "no DNS provider configured for zone `{target}` (configured: {:?})",
                self.registry.zones()
            ))
        })?;

        let digest = Sha256::digest(key_authorization.as_bytes());
        let value = URL_SAFE_NO_PAD.encode(digest);

        let record_id = provider.create_txt_record(&name, &value).await?;
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(PendingDnsRecord {
                target: target.clone(),
                name,
                record_id,
                value,
                observed: false,
                created_at: std::time::Instant::now(),
            });
        info!("DNS-01 record created: {target}");
        Ok(())
    }

    async fn present(&self) -> acmex::error::Result<()> {
        // Wait for each not-yet-observed TXT to propagate before the fork
        // submits the challenge (ANT-2078). Repeat present() calls only
        // re-wait records that are still unobserved.
        let unobserved: Vec<PendingDnsRecord> = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|r| !r.observed)
            .cloned()
            .collect();
        for record in &unobserved {
            self.wait_for_record(record).await;
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter_mut()
                .filter(|r| r.name == record.name && r.value == record.value)
                .for_each(|r| r.observed = true);
        }
        Ok(())
    }

    async fn verify(&self) -> acmex::error::Result<bool> {
        let records = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for r in &records {
            if let Some(p) = self.registry.get(&r.target) {
                if !p.verify_record(&r.name, &r.value).await? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    async fn cleanup(&mut self) -> acmex::error::Result<()> {
        let records = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for r in &records {
            if let Some(p) = self.registry.get(&r.target) {
                p.delete_txt_record(&r.name, &r.record_id).await?;
                info!("DNS-01 record deleted: {}", r.name);
            }
        }
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        Ok(())
    }
}

/// The DNS provider and its credentials, read from the effective LE settings.
pub struct AcmeDnsConfig<'a> {
    /// Provider id: `cloudflare`, `route53`, `digitalocean`, `linode`,
    /// `azure`, `google`, `alibaba`, `godaddy`, `tencent`, `huawei`,
    /// `cloudns`.
    pub provider: &'a str,
    pub cloudflare_token: String,
    pub cloudflare_zone_id: String,
    pub cloudflare_email: String,
    /// The primary domain (first in `acme_domains`), used for Cloudflare zone
    /// auto-discovery and as the registration key for the provider.
    pub domain: String,
    /// Free-form JSON holding provider-specific credentials for the non-
    /// Cloudflare providers (see each provider's fields).
    pub provider_config: &'a Value,
}

fn jstr<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

/// Build the DNS provider registry from settings. Only the selected provider
/// is instantiated; its zone is registered under the primary domain.
pub async fn build_provider_registry(
    cfg: &AcmeDnsConfig<'_>,
) -> Result<Arc<DnsProviderRegistry>, String> {
    let mut reg = DnsProviderRegistry::new();
    let pc = cfg.provider_config;
    match cfg.provider.to_ascii_lowercase().as_str() {
        "cloudflare" | "dns-cloudflare" => {
            if cfg.cloudflare_token.is_empty() {
                return Err(
                    "Cloudflare DNS provider selected but the Cloudflare API token is not set"
                        .to_string(),
                );
            }
            let zone_id = if cfg.cloudflare_zone_id.is_empty() {
                discover_cloudflare_zone(&cfg.cloudflare_token, &cfg.domain).await?
            } else {
                cfg.cloudflare_zone_id.clone()
            };
            if zone_id.is_empty() {
                return Err(format!(
                    "Could not resolve a Cloudflare zone ID for {} — set the zone ID explicitly",
                    cfg.domain
                ));
            }
            reg.insert(
                &cfg.domain,
                Arc::new(CloudFlareDnsProvider::new(CloudFlareConfig {
                    api_token: cfg.cloudflare_token.clone(),
                    zone_id,
                })),
            );
        }
        "route53" => {
            let hosted_zone_id = jstr(pc, "hosted_zone_id").to_string();
            if hosted_zone_id.is_empty() {
                return Err("Route53 selected but `hosted_zone_id` is missing from the provider config".to_string());
            }
            let provider = Route53DnsProvider::new(Route53Config { hosted_zone_id }).await;
            reg.insert(&cfg.domain, Arc::new(provider));
        }
        "digitalocean" => {
            let api_token = jstr(pc, "api_token").to_string();
            let domain = jstr(pc, "domain").to_string();
            if api_token.is_empty() || domain.is_empty() {
                return Err("DigitalOcean selected but `api_token`/`domain` are missing from the provider config".to_string());
            }
            reg.insert(
                domain.as_str(),
                Arc::new(DigitalOceanDnsProvider::new(DigitalOceanConfig {
                    api_token,
                    domain: domain.clone(),
                })),
            );
        }
        "linode" => {
            let api_token = jstr(pc, "api_token").to_string();
            let domain_id = pc
                .get("domain_id")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            if api_token.is_empty() || domain_id == 0 {
                return Err("Linode selected but `api_token`/`domain_id` are missing from the provider config".to_string());
            }
            reg.insert(
                &cfg.domain,
                Arc::new(LinodeDnsProvider::new(LinodeConfig {
                    api_token,
                    domain_id,
                })),
            );
        }
        "azure" => {
            let subscription_id = jstr(pc, "subscription_id").to_string();
            let resource_group = jstr(pc, "resource_group").to_string();
            let client_id = jstr(pc, "client_id").to_string();
            let client_secret = jstr(pc, "client_secret").to_string();
            let tenant_id = jstr(pc, "tenant_id").to_string();
            if subscription_id.is_empty() || resource_group.is_empty() || client_id.is_empty()
            {
                return Err(
                    "Azure selected but `subscription_id`/`resource_group`/`client_id` are missing from the provider config"
                        .to_string(),
                );
            }
            reg.insert(
                &cfg.domain,
                Arc::new(AzureDnsProvider::new(
                    subscription_id,
                    resource_group,
                    client_id,
                    client_secret,
                    tenant_id,
                )),
            );
        }
        "google" => {
            let project_id = jstr(pc, "project_id").to_string();
            if project_id.is_empty() {
                return Err("Google Cloud DNS selected but `project_id` is missing from the provider config".to_string());
            }
            reg.insert(&cfg.domain, Arc::new(GoogleCloudDnsProvider::new(project_id)));
        }
        "alibaba" => {
            let access_key_id = jstr(pc, "access_key_id").to_string();
            let access_key_secret = jstr(pc, "access_key_secret").to_string();
            let region = jstr(pc, "region").to_string();
            if access_key_id.is_empty() || access_key_secret.is_empty() {
                return Err("Alibaba Cloud DNS selected but `access_key_id`/`access_key_secret` are missing from the provider config".to_string());
            }
            reg.insert(
                &cfg.domain,
                Arc::new(AlibabaCloudDnsProvider::new(
                    access_key_id,
                    access_key_secret,
                    region,
                )),
            );
        }
        "godaddy" => {
            let api_key = jstr(pc, "api_key").to_string();
            let api_secret = jstr(pc, "api_secret").to_string();
            if api_key.is_empty() || api_secret.is_empty() {
                return Err("GoDaddy selected but `api_key`/`api_secret` are missing from the provider config".to_string());
            }
            reg.insert(&cfg.domain, Arc::new(GodaddyDnsProvider::new(api_key, api_secret)));
        }
        "tencent" => {
            let secret_id = jstr(pc, "secret_id").to_string();
            let secret_key = jstr(pc, "secret_key").to_string();
            let region = jstr(pc, "region").to_string();
            if secret_id.is_empty() || secret_key.is_empty() {
                return Err("Tencent Cloud DNS selected but `secret_id`/`secret_key` are missing from the provider config".to_string());
            }
            reg.insert(
                &cfg.domain,
                Arc::new(TencentCloudDnsProvider::new(secret_id, secret_key, region)),
            );
        }
        "huawei" => {
            let access_key = jstr(pc, "access_key").to_string();
            let secret_key = jstr(pc, "secret_key").to_string();
            let project_id = jstr(pc, "project_id").to_string();
            let region = jstr(pc, "region").to_string();
            if access_key.is_empty() || secret_key.is_empty() {
                return Err("Huawei Cloud DNS selected but `access_key`/`secret_key` are missing from the provider config".to_string());
            }
            reg.insert(
                &cfg.domain,
                Arc::new(HuaweiCloudDnsProvider::new(
                    access_key,
                    secret_key,
                    project_id,
                    region,
                )),
            );
        }
        "cloudns" => {
            let auth_id = jstr(pc, "auth_id").to_string();
            let auth_password = jstr(pc, "auth_password").to_string();
            if auth_id.is_empty() || auth_password.is_empty() {
                return Err("CloudNS selected but `auth_id`/`auth_password` are missing from the provider config".to_string());
            }
            reg.insert(&cfg.domain, Arc::new(ClouDnsProvider::new(auth_id, auth_password)));
        }
        other => {
            return Err(format!(
                "Unknown DNS provider '{other}' (expected one of: cloudflare, route53, digitalocean, linode, azure, google, alibaba, godaddy, tencent, huawei, cloudns)"
            ))
        }
    }
    Ok(Arc::new(reg))
}

/// Resolve a Cloudflare zone ID for `domain` using the token, trying the
/// domain and each of its parent suffixes (so subdomains resolve to their
/// zone apex). Returns an empty string when nothing matches.
async fn discover_cloudflare_zone(token: &str, domain: &str) -> Result<String, String> {
    let client = reqwest::Client::new();
    let mut candidate = normalize_name(domain);
    // (zone-name length, zone id) of the longest zone found that owns the
    // original domain; updated as we walk up the suffix chain.
    let mut best: Option<(usize, String)> = None;
    loop {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones?name={}",
            candidate
        );
        if let Ok(resp) = client.get(&url).bearer_auth(token).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<Value>().await {
                    if let Some(arr) = body.get("result").and_then(|r| r.as_array()) {
                        for z in arr {
                            let name = z
                                .get("name")
                                .and_then(|n| n.as_str())
                                .map(str::to_ascii_lowercase)
                                .unwrap_or_default();
                            let id = z
                                .get("id")
                                .and_then(|n| n.as_str())
                                .unwrap_or("")
                                .to_string();
                            if id.is_empty() {
                                continue;
                            }
                            if name == candidate {
                                return Ok(id);
                            }
                            let len = name.len();
                            match best {
                                Some((blen, _)) if blen >= len => {}
                                _ => best = Some((len, id)),
                            }
                        }
                    }
                }
            }
        }
        match candidate.find('.') {
            Some(pos) => candidate = candidate[pos + 1..].to_string(),
            None => break,
        }
    }
    Ok(best.map(|(_, id)| id).unwrap_or_default())
}

/// The on-disk location of the persisted ACME account key (lives in the
/// app-side cert dir derived from the configured data root, ANT-273).
pub fn account_key_path(dir: &str) -> String {
    format!("{dir}/acme-account.key")
}

/// Write `pem` to `path` owner-only (`0600`), closing the create-then-chmod
/// race (ANT-274; shared with the E2EE server key and the self-signed dev
/// TLS key per ANT-345): a fresh file is created owner-only from the first
/// byte, while a replacement of an existing file (e.g. one left
/// world-readable by an older version) is rewritten and re-chmodded to
/// `0600`. A failed chmod is logged instead of swallowed, so a key that
/// could not be tightened is diagnosable from the log.
pub(crate) fn write_owner_only(path: &str, pem: &str) -> std::io::Result<()> {
    match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => file.write_all(pem.as_bytes()),
        // The file exists (or appeared in the meantime): rewrite and
        // tighten.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)?;
            file.write_all(pem.as_bytes())?;
            if let Err(c) =
                std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            {
                warn!("could not tighten {path} to 0600: {c}");
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Write the best-effort on-disk cert mirror for `primary` under
/// `{cert_dir}/live/{primary}` (certbot layout), creating the per-domain
/// directory itself — not just its `live/` parent (ANT-2082: creating only
/// the parent left `write_owner_only` failing with ENOENT on fresh hosts
/// where the domain directory did not pre-exist). Returns
/// `(cert_path, key_path)`.
fn write_cert_mirror(
    cert_dir: &str,
    primary: &str,
    cert_pem: &str,
    key_pem: &str,
) -> std::io::Result<(String, String)> {
    let live = format!("{cert_dir}/live/{primary}");
    std::fs::create_dir_all(&live)?;
    let cert_path = format!("{live}/cert.pem");
    let key_path = format!("{live}/privkey.pem");
    // Both mirror files land 0600 through the same owner-only write as the
    // account key (ANT-274); `privkey.pem` is the same key TLS serves, so it
    // must not sit at the process umask.
    write_owner_only(&cert_path, cert_pem)?;
    write_owner_only(&key_path, key_pem)?;
    Ok((cert_path, key_path))
}

/// Load the persisted ACME account key, or generate and persist a new one.
/// Reusing the same key keeps the ACME account stable across restarts so we
/// don't burn new-account rate limits.
///
/// The default key type is **ECDSA P-256**: its JWS algorithm (ES256) is
/// accepted by all three supported CAs, whereas the `acmex` crate's built-in
/// default (Ed25519/EdDSA) is no longer accepted by Let's Encrypt production
/// (ANT-138). A persisted key of any other type is replaced — its ACME
/// account, if one was ever registered, is simply orphaned and a new
/// account is registered under the new key.
pub async fn load_or_create_account_key(dir: &str) -> Result<KeyPair, String> {
    let path = account_key_path(dir);
    if let Ok(kp) = KeyPair::load_from_file(&path) {
        match KeyType::for_key_pair(&kp.0) {
            Ok(KeyType::EcdsaP256) => {
                info!("Loaded ACME account key from {path}");
                return Ok(kp);
            }
            Ok(other) => info!(
                "Replacing ACME account key at {path}: existing key is {other}, \
                 but ECDSA P-256 (ES256) is expected — the account-key type \
                 Let's Encrypt production accepts (ANT-138)"
            ),
            Err(e) => info!(
                "Replacing ACME account key at {path}: existing key could not be classified ({e})"
            ),
        }
    }
    let kp = KeyPair(
        KeyPairGenerator::ecdsa_p256()
            .generate()
            .map_err(|e| e.to_string())?,
    );
    if let Some(parent) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Owner-only from the first byte (ANT-274): the previous write-then-chmod
    // left a world-readable window on first write, and `let _ =` swallowed
    // chmod failures on odd filesystems.
    write_owner_only(&path, &kp.serialize_pem()).map_err(|e| e.to_string())?;
    info!("Generated and persisted new ACME account key (ECDSA P-256) at {path}");
    Ok(kp)
}

/// Everything `issue_certificate` needs to run one ACME order.
pub struct IssueArgs<'a> {
    pub ca: &'a str,
    pub staging: bool,
    pub email: &'a str,
    /// `http-01` or a DNS-01 provider id (`dns-cloudflare`, `cloudflare`, ...).
    pub auth: &'a str,
    pub provider: &'a str,
    pub domains: Vec<String>,
    pub registry: Arc<DnsProviderRegistry>,
    /// Configurable persistent data root; the account key and the on-disk
    /// cert mirror live under `{data_root}/acme` (ANT-273).
    pub data_root: &'a str,
    /// Allow a plaintext `http://` custom CA directory URL (ANT-275).
    pub allow_http_ca: bool,
}

/// The outcome of an issuance attempt.
pub struct AcmeIssueResult {
    pub ok: bool,
    pub logs: String,
    pub error: Option<String>,
    /// The issued certificate chain PEM (populated on success). Carried out of
    /// the issuance path so the caller can persist it to the config DB — the
    /// authoritative store (the on-disk write is a best-effort mirror).
    pub cert_pem: Option<String>,
    /// The issued private key PEM (populated on success).
    pub key_pem: Option<String>,
}

/// Delete challenge state from every registered solver. Errors are logged
/// and never mask the issuance outcome (ANT-2078).
async fn cleanup_solvers(registry: &mut ChallengeSolverRegistry) {
    for challenge_type in registry.supported_types() {
        if let Some(solver) = registry.get_mut(challenge_type) {
            if let Err(e) = solver.cleanup().await {
                warn!("ACME solver cleanup failed for {challenge_type:?}: {e}");
            }
        }
    }
}

/// Run a full ACME order: register/reuse the account, create the order, and
/// fulfil the chosen challenge. On success the issued certificate chain and
/// private key are carried back in the result (for the caller to persist to
/// the config DB — the authoritative store) and also written as a best-effort
/// on-disk mirror in the `{data_root}/acme` layout. Collects human-readable milestone
/// `logs` so the result can be surfaced to the user (the original "button did
/// nothing" complaint).
pub async fn issue_certificate(args: &IssueArgs<'_>) -> AcmeIssueResult {
    let mut logs: Vec<String> = Vec::new();
    macro_rules! log {
        ($($arg:tt)*) => {{
            let m = format!($($arg)*);
            logs.push(m.clone());
            info!(target: "acme", "{m}");
        }};
    }

    let cert_dir = crate::acme_orchestrator::app_cert_dir_from(args.data_root);
    let key_pair = match load_or_create_account_key(&cert_dir).await {
        Ok(k) => {
            log!("Account key ready.");
            k
        }
        Err(e) => {
            return AcmeIssueResult {
                ok: false,
                logs: logs.join("\n"),
                error: Some(e),
                cert_pem: None,
                key_pem: None,
            };
        }
    };

    let directory = match resolve_ca_directory(args.ca, args.staging, args.allow_http_ca) {
        Ok(url) => url,
        Err(e) => {
            warn!(target: "acme", "{e}");
            return AcmeIssueResult {
                ok: false,
                logs: logs.join("\n"),
                error: Some(e),
                cert_pem: None,
                key_pem: None,
            };
        }
    };
    let mut config = AcmeConfig::new(directory.clone());
    if !args.email.is_empty() {
        config = config.with_contact(Contact::email(args.email));
    }
    config = config.with_tos_agreed(true);

    let mut client = AcmeClient::with_key_pair(config, key_pair);

    if let Err(e) = client.register_account().await {
        return AcmeIssueResult {
            ok: false,
            logs: logs.join("\n"),
            error: Some(format!("ACME account registration failed: {e}")),
            cert_pem: None,
            key_pem: None,
        };
    }
    log!("ACME account ready: {}", client.account_id().unwrap_or("?"));

    let mut registry = ChallengeSolverRegistry::new();
    if args.auth == "http-01" {
        registry.register(Http01Solver::default());
        log!("Using HTTP-01 challenge solver.");
    } else {
        registry.register(VreckanDns01Solver::new(args.registry.clone()));
        log!(
            "Using DNS-01 challenge solver (provider: {}).",
            args.provider
        );
    }

    // The fork's issue_order never calls solver cleanup, so delete challenge
    // TXT records ourselves after every attempt (success or terminal
    // failure) and on every retry before a fresh order (ANT-2078).
    let mut attempt = 0usize;
    let outcome = loop {
        match client
            .issue_certificate(args.domains.clone(), &mut registry)
            .await
        {
            Ok(bundle) => break Ok(bundle),
            Err(e) => {
                cleanup_solvers(&mut registry).await;
                match should_retry_dns_validation(&e, attempt) {
                    Some(backoff) => {
                        attempt += 1;
                        log!("DNS-01 validation failed (attempt {attempt}); retrying in {backoff:?}.");
                        tokio::time::sleep(backoff).await;
                    }
                    None => break Err(e),
                }
            }
        }
    };
    cleanup_solvers(&mut registry).await;

    match outcome {
        Ok(bundle) => {
            // Capture the bundle in memory: the config DB is the authoritative
            // store (persisted by the caller), so even if the on-disk mirror
            // write fails below, issuance still succeeds.
            let cert_pem = bundle.certificate_pem.clone();
            let key_pem = bundle.private_key_pem.clone();
            let primary = args.domains.first().cloned().unwrap_or_default();
            // Best-effort on-disk mirror (backward compat with the certbot
            // layout); the DB is authoritative, so a write failure is a
            // warning, not an issuance failure.
            match write_cert_mirror(&cert_dir, &primary, &cert_pem, &key_pem) {
                Ok((cert_path, key_path)) => {
                    log!("Certificate mirror written to {cert_path} (key {key_path}).");
                }
                Err(e) => {
                    warn!("best-effort cert mirror write failed (DB is authoritative): {e}");
                }
            }
            log!("Issuance completed for {}.", args.domains.join(", "));
            AcmeIssueResult {
                ok: true,
                logs: logs.join("\n"),
                error: None,
                cert_pem: Some(cert_pem),
                key_pem: Some(key_pem),
            }
        }
        Err(e) => {
            warn!("ACME issuance failed: {e}");
            AcmeIssueResult {
                ok: false,
                logs: logs.join("\n"),
                error: Some(e.to_string()),
                cert_pem: None,
                key_pem: None,
            }
        }
    }
}

/// The set of DNS provider ids Vreckan can expose in the admin UI, in
/// display order. Cloudflare is the default.
pub const DNS_PROVIDER_IDS: &[&str] = &[
    "cloudflare",
    "route53",
    "digitalocean",
    "linode",
    "azure",
    "google",
    "alibaba",
    "godaddy",
    "tencent",
    "huawei",
    "cloudns",
];

/// Build a JSON array describing the available DNS providers for the admin
/// UI (id + a short label).
pub fn dns_provider_choices() -> Value {
    let labels: [(&str, &str); DNS_PROVIDER_IDS.len()] = [
        ("cloudflare", "Cloudflare"),
        ("route53", "AWS Route 53"),
        ("digitalocean", "DigitalOcean"),
        ("linode", "Linode"),
        ("azure", "Azure DNS"),
        ("google", "Google Cloud DNS"),
        ("alibaba", "Alibaba Cloud DNS"),
        ("godaddy", "GoDaddy"),
        ("tencent", "Tencent Cloud DNS"),
        ("huawei", "Huawei Cloud DNS"),
        ("cloudns", "CloudNS"),
    ];
    let arr: Vec<Value> = labels
        .iter()
        .map(|(id, label)| json!({ "id": *id, "label": *label, "default": *id == "cloudflare" }))
        .collect();
    Value::Array(arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ca_directory_maps_lets_encrypt() {
        assert!(ca_directory("letsencrypt", true).contains("acme-staging-v02"));
        assert!(ca_directory("letsencrypt", false).contains("acme-v02.api.letsencrypt.org"));
        assert!(ca_directory("zerossl", false).contains("zerossl"));
        assert!(ca_directory("google", false).contains("dv.google.com"));
    }

    #[test]
    fn registry_routes_by_longest_suffix() {
        let mut reg = DnsProviderRegistry::new();
        reg.insert(
            "example.com",
            Arc::new(acmex::challenge::MockDnsProvider::new()),
        );
        reg.insert(
            "internal.example.com",
            Arc::new(acmex::challenge::MockDnsProvider::new()),
        );
        // apex + subdomain route to example.com provider; deeper to the more specific one
        assert!(reg.get("example.com").is_some());
        assert!(reg.get("www.example.com").is_some());
        assert!(reg.get("deep.internal.example.com").is_some());
        assert!(reg.get("unrelated.net").is_none());
    }

    #[test]
    fn dns01_record_value_is_base64url_sha256() {
        let digest = Sha256::digest(b"token.auth");
        let v = URL_SAFE_NO_PAD.encode(digest);
        // no padding, base64url alphabet
        assert!(!v.contains('='));
        assert!(!v.contains('+') && !v.contains('/'));
    }

    #[test]
    fn provider_choices_list_is_wellformed() {
        let v = dns_provider_choices();
        let arr = v.as_array().expect("array");
        assert!(arr.len() >= 10);
        let cf = arr
            .iter()
            .find(|x| x.get("id") == Some(&json!("cloudflare")))
            .expect("cloudflare present");
        assert_eq!(cf.get("default"), Some(&json!(true)));
    }

    #[test]
    fn resolve_ca_directory_passthrough_for_known_cas() {
        assert!(resolve_ca_directory("letsencrypt", true, false)
            .unwrap()
            .contains("acme-staging-v02"));
        assert!(resolve_ca_directory("Google", false, false)
            .unwrap()
            .contains("dv.google.com"));
        assert!(resolve_ca_directory("zerossl", false, false).is_ok());
    }

    #[test]
    fn resolve_ca_directory_custom_requires_https() {
        let https = "https://acme.internal.example:14000/directory";
        let http = "http://acme.internal.example:14000/directory";
        // https is always fine, with or without the opt-in.
        assert_eq!(resolve_ca_directory(https, false, false).unwrap(), https);
        assert_eq!(resolve_ca_directory(https, false, true).unwrap(), https);
        // plaintext http is rejected unless the admin explicitly opts in.
        let err = resolve_ca_directory(http, false, false).unwrap_err();
        assert!(err.contains("https://"), "{err}");
        assert!(err.contains("acme_allow_http_ca"), "{err}");
        assert_eq!(resolve_ca_directory(http, false, true).unwrap(), http);
        // A bare hostname is not a URL; whitespace-only is empty.
        assert!(resolve_ca_directory("acme.internal.example", false, true).is_err());
        assert!(resolve_ca_directory("   ", false, true).is_err());
    }

    // --- ANT-274: owner-only key/mirror files ---

    fn file_mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn temp_acme_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ant274-acme-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_owner_only_fresh_file_lands_0600() {
        let dir = temp_acme_dir();
        let path = dir.join("acme-account.key");
        write_owner_only(path.to_str().unwrap(), "PEM-DATA").unwrap();
        assert_eq!(file_mode(&path), 0o600, "fresh key file must be owner-only");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "PEM-DATA");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_owner_only_replacement_retightens_to_0600() {
        let dir = temp_acme_dir();
        let path = dir.join("acme-account.key");
        // A key left world-readable by an older version (write at umask, no
        // chmod).
        std::fs::write(&path, "OLD").unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        write_owner_only(path.to_str().unwrap(), "NEW").unwrap();
        assert_eq!(
            file_mode(&path),
            0o600,
            "replacement must re-tighten to 0600"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "NEW");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn load_or_create_account_key_fresh_key_lands_0600() {
        let dir = temp_acme_dir();
        let kp = load_or_create_account_key(dir.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            KeyType::for_key_pair(&kp.0).unwrap(),
            KeyType::EcdsaP256,
            "new account key must be ECDSA P-256"
        );
        let key = account_key_path(dir.to_str().unwrap());
        assert_eq!(
            file_mode(std::path::Path::new(&key)),
            0o600,
            "account key must land 0600"
        );
        // Round-trip: the persisted key reloads and is the same key.
        let reloaded = KeyPair::load_from_file(&key).unwrap();
        assert_eq!(reloaded.serialize_pem(), kp.serialize_pem());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn load_or_create_account_key_replaces_wrong_type_key_and_retightens() {
        let dir = temp_acme_dir();
        let key = account_key_path(dir.to_str().unwrap());
        // Seed a world-readable Ed25519 key (the pre-fix shape).
        let ed = KeyPair(KeyPairGenerator::ed25519().generate().unwrap());
        ed.save_to_file(&key).unwrap();
        std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        let kp = load_or_create_account_key(dir.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            KeyType::for_key_pair(&kp.0).unwrap(),
            KeyType::EcdsaP256,
            "wrong-type key must be replaced with ECDSA P-256"
        );
        assert_eq!(
            file_mode(std::path::Path::new(&key)),
            0o600,
            "replacement must land 0600"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cert_mirror_on_fresh_cert_dir_creates_domain_dir_and_lands_0600() {
        // ANT-2082: neither `live/` nor the per-domain directory pre-exists
        // (fresh host). The old code created only `live/`'s parent, so both
        // writes failed with ENOENT. The helper must create the domain dir.
        let base = temp_acme_dir();
        let cert_dir = base.join("fresh").join("acme");
        assert!(!cert_dir.exists());
        let (cert_path, key_path) = write_cert_mirror(
            cert_dir.to_str().unwrap(),
            "example.com",
            "CERT-PEM",
            "KEY-PEM",
        )
        .unwrap();
        assert_eq!(
            cert_path,
            format!("{}/live/example.com/cert.pem", cert_dir.display())
        );
        assert_eq!(
            key_path,
            format!("{}/live/example.com/privkey.pem", cert_dir.display())
        );
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), "CERT-PEM");
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "KEY-PEM");
        assert_eq!(file_mode(std::path::Path::new(&cert_path)), 0o600);
        assert_eq!(file_mode(std::path::Path::new(&key_path)), 0o600);
        // Re-issuance overwrites both in place and keeps them 0600.
        write_cert_mirror(
            cert_dir.to_str().unwrap(),
            "example.com",
            "CERT-PEM-v2",
            "KEY-PEM-v2",
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), "CERT-PEM-v2");
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "KEY-PEM-v2");
        assert_eq!(file_mode(std::path::Path::new(&cert_path)), 0o600);
        assert_eq!(file_mode(std::path::Path::new(&key_path)), 0o600);
        let _ = std::fs::remove_dir_all(&base);
    }

    // --- ANT-2078: propagation wait, TXT cleanup, DNS-validation retry ---

    struct RecordingProvider {
        deleted: Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl DnsProvider for RecordingProvider {
        async fn create_txt_record(
            &self,
            _domain: &str,
            _value: &str,
        ) -> acmex::error::Result<String> {
            Ok("rec-1".to_string())
        }
        async fn delete_txt_record(
            &self,
            domain: &str,
            record_id: &str,
        ) -> acmex::error::Result<()> {
            self.deleted
                .lock()
                .unwrap()
                .push((domain.to_string(), record_id.to_string()));
            Ok(())
        }
        async fn verify_record(&self, _domain: &str, _value: &str) -> acmex::error::Result<bool> {
            Ok(true)
        }
    }

    fn recording_registry() -> (Arc<DnsProviderRegistry>, Arc<RecordingProvider>) {
        let mut reg = DnsProviderRegistry::new();
        let provider = Arc::new(RecordingProvider {
            deleted: Mutex::new(Vec::new()),
        });
        reg.insert("example.com", provider.clone());
        (Arc::new(reg), provider)
    }

    fn test_challenge() -> Challenge {
        serde_json::from_value(json!({
            "type": "dns-01",
            "url": "https://acme.example.invalid/challenge/1",
            "status": "pending",
            "token": "tok"
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn present_waits_for_propagation_then_cleanup_deletes_txt() {
        let (registry, provider) = recording_registry();
        let observer: Arc<dyn DnsPropagationObserver> =
            Arc::new(acmex::dns::propagation::FakePropagationObserver::all_matched());
        let mut solver = VreckanDns01Solver::with_observer(
            registry,
            Some(observer),
            Duration::from_secs(5),
            Duration::ZERO,
        );
        solver
            .prepare(
                &test_challenge(),
                &Identifier::try_dns("example.com").unwrap(),
                "token.auth",
            )
            .await
            .unwrap();
        solver.present().await.unwrap();
        solver.cleanup().await.unwrap();
        assert_eq!(
            provider.deleted.lock().unwrap().clone(),
            vec![(
                "_acme-challenge.example.com".to_string(),
                "rec-1".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn present_enforces_min_propagation_delay_before_first_query() {
        // Fake observer matches immediately, so any elapsed time in present()
        // is the floor itself — production uses 60 s, tests use 200 ms.
        let (registry, _provider) = recording_registry();
        let observer: Arc<dyn DnsPropagationObserver> =
            Arc::new(acmex::dns::propagation::FakePropagationObserver::all_matched());
        let mut solver = VreckanDns01Solver::with_observer(
            registry,
            Some(observer),
            Duration::from_secs(5),
            Duration::from_millis(200),
        );
        solver
            .prepare(
                &test_challenge(),
                &Identifier::try_dns("example.com").unwrap(),
                "token.auth",
            )
            .await
            .unwrap();
        let start = std::time::Instant::now();
        solver.present().await.unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "present returned after {:?}, before the propagation floor",
            start.elapsed()
        );
    }

    #[test]
    fn production_min_propagation_delay_is_60s() {
        assert_eq!(DEFAULT_MIN_PROPAGATION_DELAY, Duration::from_secs(60));
    }

    #[tokio::test]
    async fn present_with_no_observer_is_immediate() {
        let (registry, _provider) = recording_registry();
        let mut solver = VreckanDns01Solver::with_observer(
            registry,
            None,
            Duration::from_secs(5),
            Duration::ZERO,
        );
        solver
            .prepare(
                &test_challenge(),
                &Identifier::try_dns("example.com").unwrap(),
                "token.auth",
            )
            .await
            .unwrap();
        solver.present().await.unwrap();
    }

    #[test]
    fn should_retry_only_invalid_orders_within_budget() {
        let invalid =
            acmex::error::AcmeError::order("Order not ready after authorization", "invalid");
        assert_eq!(
            should_retry_dns_validation(&invalid, 0),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            should_retry_dns_validation(&invalid, 1),
            Some(Duration::from_secs(15))
        );
        assert_eq!(should_retry_dns_validation(&invalid, 2), None);
        let pending =
            acmex::error::AcmeError::order("Order not ready after authorization", "pending");
        assert_eq!(should_retry_dns_validation(&pending, 0), None);
        let other = acmex::error::AcmeError::protocol("boom");
        assert_eq!(should_retry_dns_validation(&other, 0), None);
    }

    #[tokio::test]
    #[ignore = "live DNS probe: run with -- --ignored --nocapture inside a container"]
    async fn live_observer_probe_example_com() {
        let zone = HickoryZoneResolver::from_system().expect("from_system");
        let observer = HickoryPropagationObserver::new(
            Arc::new(zone),
            default_propagation_policy(),
        )
        .expect("observer");
        let report = observer
            .observe(&ExpectedTxt {
                provider_id: None,
                record_name: "_acme-challenge.example.com".to_string(),
                value_hash: txt_value_hash("probe-bogus-value"),
            })
            .await
            .expect("observe");
        println!("REPORT: {report:#?}");
        assert!(!report.authoritative.is_empty(), "authoritative outcomes empty");
        assert!(!report.recursive.is_empty(), "recursive outcomes empty");
    }

    #[test]
    fn propagation_accepted_degrades_on_recursive_infra_errors_only() {
        let outcome = |matched: bool, kind: ResponseKind| acmex::dns::propagation::QueryOutcome {
            server: "s".to_string(),
            matched,
            response_kind: kind,
            ttl_secs: None,
            error: None,
        };
        let base = |authoritative, recursive, auth_quorum, quorum| PropagationReport {
            record_name: "_acme-challenge.example.com".to_string(),
            value_hash: "h".to_string(),
            authoritative,
            recursive,
            authoritative_quorum_reached: auth_quorum,
            recursive_quorum_reached: false,
            quorum_reached: quorum,
        };
        // Authoritative quorum reached; every recursive answer is an infra
        // error (Timeout/ServFail) — degrade and submit anyway.
        assert!(propagation_accepted(&base(
            vec![outcome(true, ResponseKind::Matched)],
            vec![
                outcome(false, ResponseKind::Timeout),
                outcome(false, ResponseKind::ServFail)
            ],
            true,
            false,
        )));
        // A definitive NoData recursive answer is a real miss, not infra.
        assert!(!propagation_accepted(&base(
            vec![outcome(true, ResponseKind::Matched)],
            vec![outcome(false, ResponseKind::NoData)],
            true,
            false,
        )));
        // Authoritative quorum not reached: never degrade.
        assert!(!propagation_accepted(&base(
            vec![outcome(false, ResponseKind::NoData)],
            vec![outcome(false, ResponseKind::Timeout)],
            false,
            false,
        )));
        // Quorum reached: accept outright.
        assert!(propagation_accepted(&base(vec![], vec![], true, true)));
    }

    #[test]
    fn propagation_accepted_judges_quorum_per_nameserver_not_per_address() {
        // ANT-2168: lookup_ip returns A and AAAA for an anycast NS; a
        // container without an IPv6 route always gets ServFail on the AAAA
        // endpoints, so per-address `All` quorum is unreachable. One NS
        // with a matched v4 address and a ServFail v6 address is matched.
        let outcome = |server: &str, matched: bool, kind: ResponseKind| {
            acmex::dns::propagation::QueryOutcome {
                server: server.to_string(),
                matched,
                response_kind: kind,
                ttl_secs: None,
                error: None,
            }
        };
        let report = |authoritative, recursive| PropagationReport {
            record_name: "_acme-challenge.example.com".to_string(),
            value_hash: "h".to_string(),
            authoritative,
            recursive,
            authoritative_quorum_reached: false,
            recursive_quorum_reached: false,
            quorum_reached: false,
        };
        let v4 = outcome("hera.ns.cloudflare.com@172.64.32.162:53", true, ResponseKind::Matched);
        let v6 = outcome(
            "hera.ns.cloudflare.com@2606:4700:50::adf5:3aa2:53",
            false,
            ResponseKind::ServFail,
        );
        let rec_ok = outcome("1.1.1.1", true, ResponseKind::Matched);
        let rec_miss = outcome("1.1.1.1", false, ResponseKind::NoData);
        // v4 matched + v6 ServFail, recursive matched: accept.
        assert!(propagation_accepted(&report(vec![v4.clone(), v6.clone()], vec![rec_ok.clone()])));
        // Same authoritative, recursive definitive miss: keep polling.
        assert!(!propagation_accepted(&report(vec![v4.clone(), v6.clone()], vec![rec_miss])));
        // A second NS with a definitive miss blocks, even if one NS matched.
        let other_miss = outcome("elliott.ns.cloudflare.com@172.64.35.228:53", false, ResponseKind::NoData);
        assert!(!propagation_accepted(&report(vec![v4.clone(), other_miss], vec![rec_ok.clone()])));
        // A second NS reachable only via unreachable v6 (all infra) does
        // not block when another NS matched and recursive matched.
        let other_v6 = outcome(
            "elliott.ns.cloudflare.com@2a06:98c1:50::ac40:23e4:53",
            false,
            ResponseKind::ServFail,
        );
        assert!(propagation_accepted(&report(vec![v4, other_v6], vec![rec_ok.clone()])));
        // No matched authoritative address at all: never accept.
        assert!(!propagation_accepted(&report(vec![v6], vec![rec_ok])));
    }
}
