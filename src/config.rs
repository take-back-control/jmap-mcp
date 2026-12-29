//! Process-level configuration.
//!
//! Config construction is split into a pure constructor (`Config::new`)
//! and an env-var wrapper (`Config::from_env`). Tests build Config directly
//! and never touch process-global env state — Rust 2024 makes `set_var`
//! unsafe (correctly: it's racy under multi-threaded test harnesses), and
//! we forbid `unsafe_code` at the crate root, so this split is the clean
//! way to keep both invariants.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use anyhow::{Context, Result};

use crate::oauth_redirect;
use crate::tool_access::{self, ToolAccess};

/// Public URL of this MCP server, used as the OAuth `resource` identifier
/// (RFC 8707) and as the `resource` field in the protected-resource metadata
/// document (RFC 9728). Also the audience jmap-mcp requires on inbound
/// Logto access tokens.
const ENV_RESOURCE_URL: &str = "JMAP_MCP_RESOURCE_URL";
/// Issuer URL of the authorization server (Logto) that mints tokens for this
/// resource, e.g. `https://login.example.org/oidc`.
const ENV_AUTH_SERVER_URL: &str = "JMAP_MCP_AUTHORIZATION_SERVER";
/// Base URL of the Stalwart server we discover the JMAP session from
/// (`{base}/.well-known/jmap`), e.g. `https://mail.example.org`.
const ENV_STALWART_JMAP_BASE_URL: &str = "JMAP_MCP_STALWART_JMAP_BASE_URL";
/// Bind address, defaults to `0.0.0.0:3000` for container deployment.
const ENV_BIND_ADDR: &str = "JMAP_MCP_BIND_ADDR";
/// Separate bind for the cluster-internal `/metrics` endpoint. Never binds
/// `0.0.0.0` unless an operator explicitly sets this var. See
/// [`resolve_metrics_bind_addr`].
const ENV_METRICS_BIND_ADDR: &str = "JMAP_MCP_METRICS_BIND_ADDR";
/// Kubernetes downward-API pod IP. Injected via `fieldRef: status.podIP`.
/// Used to derive the metrics bind address.
const ENV_POD_IP: &str = "POD_IP";
/// Pre-provisioned Logto `client_id` handed back by the RFC 7591 dynamic client
/// registration shim. Logto has no DCR endpoint, so claude.ai (which only
/// onboards via DCR) gets this static public-SPA client. When unset, the
/// `/register` endpoint and `registration_endpoint` advertisement are disabled.
const ENV_DCR_CLIENT_ID: &str = "JMAP_MCP_DCR_CLIENT_ID";
/// Per-identity read quota (per minute).
const ENV_RATE_LIMIT_READS: &str = "JMAP_MCP_RATE_LIMIT_READS_PER_MIN";
/// Per-identity write quota (per minute).
const ENV_RATE_LIMIT_WRITES: &str = "JMAP_MCP_RATE_LIMIT_WRITES_PER_MIN";
/// Maximum bytes a single `download_attachment` fetch may pull. Default 5 MiB.
const ENV_DOWNLOAD_MAX_BYTES: &str = "JMAP_MCP_DOWNLOAD_MAX_BYTES";
/// Maximum bytes `send_email_with_url_attachment` fetches. Default 10 MiB.
pub const ENV_UPLOAD_MAX_BYTES: &str = "JMAP_MCP_UPLOAD_MAX_BYTES";
const ENV_TRUSTED_PROXY_HOPS: &str = "JMAP_MCP_TRUSTED_PROXY_HOPS";
/// Optional IP to connect to when reaching the Stalwart host, overriding DNS.
/// Used in-cluster to avoid hairpin NAT on the public `LoadBalancer`: we keep
/// `Host` = the public hostname (so TLS + JMAP session URLs stay valid) but
/// dial the in-cluster Service `ClusterIP` on port 443.
const ENV_STALWART_CONNECT_IP: &str = "JMAP_MCP_STALWART_CONNECT_IP";
/// Opt in to accepting a Stalwart app password over HTTP Basic, in addition to
/// the Logto JWT over Bearer.
///
/// **Off by default.** A Stalwart app password is long-lived and validated by
/// the mail server instead of by Logto, so accepting it is the operator's
/// decision.
///
/// It does not make any bearer acceptable. `Bearer` is Logto-JWT-only;
/// `Basic` is a separate path that Stalwart itself accepts or refuses. The two
/// never merge into "forwarded to Stalwart either way", which is how a
/// validated credential and an unvalidated one become the same thing to the
/// next reader.
const ENV_ALLOW_APP_PASSWORD: &str = "JMAP_MCP_ALLOW_STALWART_APP_PASSWORD";

/// Additional addresses this mailbox may send as, declared by the operator.
///
/// Stalwart shows aliases only to admin tokens, so the operator names them.
pub const ENV_EXTRA_FROM_ADDRESSES: &str = "JMAP_MCP_EXTRA_FROM_ADDRESSES";
/// `json` for JSON log lines.
pub const ENV_LOG_FORMAT: &str = "JMAP_MCP_LOG_FORMAT";

/// Every setting that starts with `JMAP_MCP_`.
const KNOWN_SETTINGS: &[&str] = &[
    ENV_RESOURCE_URL,
    ENV_AUTH_SERVER_URL,
    ENV_STALWART_JMAP_BASE_URL,
    ENV_BIND_ADDR,
    ENV_METRICS_BIND_ADDR,
    ENV_DCR_CLIENT_ID,
    ENV_RATE_LIMIT_READS,
    ENV_RATE_LIMIT_WRITES,
    ENV_DOWNLOAD_MAX_BYTES,
    ENV_UPLOAD_MAX_BYTES,
    ENV_TRUSTED_PROXY_HOPS,
    ENV_STALWART_CONNECT_IP,
    ENV_ALLOW_APP_PASSWORD,
    ENV_EXTRA_FROM_ADDRESSES,
    ENV_LOG_FORMAT,
    oauth_redirect::ENV_OAUTH_REDIRECT_URIS,
    crate::origin_allowlist::ENV_ALLOWED_ORIGINS,
    tool_access::ENV_READ_ONLY,
    tool_access::ENV_TOOLS,
    tool_access::ENV_DISABLED_TOOLS,
];

const DEFAULT_RATE_LIMIT_READS: u32 = 60;
const DEFAULT_RATE_LIMIT_WRITES: u32 = 30;
const DEFAULT_DOWNLOAD_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const DEFAULT_UPLOAD_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Trusted proxies that write to `X-Forwarded-For`. Too high a value can select
/// an entry the caller supplied; 0 ignores the header.
const DEFAULT_TRUSTED_PROXY_HOPS: usize = 1;

#[derive(Debug, Clone)]
pub struct Config {
    /// Our own public URL (e.g. `https://jmap-mcp.example.org`). Never
    /// trailing-slashed — RFC 8707 resource indicators are compared as
    /// strings.
    pub resource_url: String,
    /// Authorization server (Logto OIDC issuer). No trailing slash.
    pub authorization_server: String,
    /// Stalwart base URL for JMAP session discovery. No trailing slash.
    pub stalwart_jmap_base_url: String,
    /// TCP bind address for the public API (rmcp + health + .well-known).
    pub bind_addr: SocketAddr,
    /// TCP bind for the cluster-internal metrics endpoint.
    pub metrics_bind_addr: SocketAddr,
    /// Per-minute read quota. 0 is rejected at parse time.
    pub rate_limit_reads_per_min: u32,
    /// Per-minute write quota. 0 is rejected at parse time.
    pub rate_limit_writes_per_min: u32,
    /// Maximum attachment download size (bytes).
    pub download_max_bytes: u64,
    /// Maximum outbound URL-fetch size (bytes) for blob uploads.
    pub upload_max_bytes: usize,
    /// Number of trusted proxies in front of jmap-mcp (X-Forwarded-For).
    pub trusted_proxy_hops: usize,
    /// Accept a Stalwart app password over HTTP Basic. See
    /// [`ENV_ALLOW_APP_PASSWORD`]. Default `false`.
    pub allow_app_password: bool,
    /// Optional IP to dial for the Stalwart host (DNS override). `None` = use
    /// normal DNS resolution.
    pub stalwart_connect_ip: Option<String>,
    /// Optional static Logto `client_id` returned by the DCR shim (`/register`).
    /// `None` disables dynamic client registration advertisement.
    pub dcr_client_id: Option<String>,
    /// Exact OAuth redirect URIs accepted by the proxy and DCR shim.
    pub oauth_redirect_uris: Vec<String>,
    /// Operator-declared addresses this mailbox may send as, in addition to
    /// the JMAP identities. Lower-cased, de-duplicated, and guaranteed free of
    /// role addresses by [`parse_extra_from_addresses`].
    pub extra_from_addresses: Vec<OwnedFromAddress>,
    /// Declared addresses that name no owner. Granted to nobody; startup warns.
    pub unowned_from_addresses: Vec<String>,
    /// Browser origins allowed to call `/mcp`. See
    /// [`crate::origin_allowlist`]; never empty.
    pub allowed_origins: Vec<String>,
    /// Which tools are offered. See [`crate::tool_access`].
    pub tool_access: ToolAccess,
}

impl Config {
    /// Pure constructor. Validates URLs are absolute http(s) and strips
    /// trailing slashes. Used directly by tests; `from_env` wraps it.
    pub fn new(
        resource_url: impl Into<String>,
        authorization_server: impl Into<String>,
        stalwart_jmap_base_url: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> Result<Self> {
        let resource_url = canonical_resource_origin(resource_url.into());
        let authorization_server = strip_trailing_slash(authorization_server.into());
        let stalwart_jmap_base_url = strip_trailing_slash(stalwart_jmap_base_url.into());
        validate_url(&resource_url, ENV_RESOURCE_URL)?;
        validate_url(&authorization_server, ENV_AUTH_SERVER_URL)?;
        validate_url(&stalwart_jmap_base_url, ENV_STALWART_JMAP_BASE_URL)?;
        let allowed_origins = crate::origin_allowlist::default_allowed_origins(&resource_url);
        Ok(Self {
            resource_url,
            authorization_server,
            stalwart_jmap_base_url,
            bind_addr,
            metrics_bind_addr: SocketAddr::from(([127, 0, 0, 1], 9090)),
            rate_limit_reads_per_min: DEFAULT_RATE_LIMIT_READS,
            rate_limit_writes_per_min: DEFAULT_RATE_LIMIT_WRITES,
            download_max_bytes: DEFAULT_DOWNLOAD_MAX_BYTES,
            upload_max_bytes: DEFAULT_UPLOAD_MAX_BYTES,
            trusted_proxy_hops: DEFAULT_TRUSTED_PROXY_HOPS,
            allow_app_password: false,
            stalwart_connect_ip: None,
            dcr_client_id: None,
            oauth_redirect_uris: Vec::new(),
            extra_from_addresses: Vec::new(),
            unowned_from_addresses: Vec::new(),
            allowed_origins,
            tool_access: ToolAccess::default(),
        })
    }

    /// Load from environment variables. Missing required vars are fatal at
    /// startup — we refuse to boot rather than silently fall back to a
    /// development default in production.
    pub fn from_env() -> Result<Self> {
        let resource_url = require_env(ENV_RESOURCE_URL)?;
        let authorization_server = require_env(ENV_AUTH_SERVER_URL)?;
        let stalwart_jmap_base_url = require_env(ENV_STALWART_JMAP_BASE_URL)?;
        let bind_addr_str = std::env::var(ENV_BIND_ADDR).unwrap_or_else(|_| "0.0.0.0:3000".into());
        let bind_addr = SocketAddr::from_str(&bind_addr_str)
            .with_context(|| format!("invalid {ENV_BIND_ADDR}: {bind_addr_str}"))?;
        let explicit_addr = std::env::var(ENV_METRICS_BIND_ADDR).ok();
        let pod_ip = std::env::var(ENV_POD_IP).ok();
        let metrics_bind_addr =
            resolve_metrics_bind_addr(explicit_addr.as_deref(), pod_ip.as_deref())?;

        let mut cfg = Self::new(
            resource_url,
            authorization_server,
            stalwart_jmap_base_url,
            bind_addr,
        )?;
        cfg.metrics_bind_addr = metrics_bind_addr;
        cfg.tool_access = ToolAccess::from_env()?;
        cfg.rate_limit_reads_per_min =
            parse_rate_limit(ENV_RATE_LIMIT_READS, DEFAULT_RATE_LIMIT_READS)?;
        cfg.rate_limit_writes_per_min =
            parse_rate_limit(ENV_RATE_LIMIT_WRITES, DEFAULT_RATE_LIMIT_WRITES)?;
        cfg.download_max_bytes = parse_u64_env(ENV_DOWNLOAD_MAX_BYTES, DEFAULT_DOWNLOAD_MAX_BYTES)?;
        cfg.upload_max_bytes = usize::try_from(parse_u64_env(
            ENV_UPLOAD_MAX_BYTES,
            DEFAULT_UPLOAD_MAX_BYTES as u64,
        )?)
        .unwrap_or(DEFAULT_UPLOAD_MAX_BYTES);
        cfg.trusted_proxy_hops = parse_trusted_proxy_hops()?;
        cfg.allow_app_password = parse_bool_env(ENV_ALLOW_APP_PASSWORD)?;
        cfg.stalwart_connect_ip = std::env::var(ENV_STALWART_CONNECT_IP)
            .ok()
            .filter(|s| !s.trim().is_empty());
        cfg.dcr_client_id = std::env::var(ENV_DCR_CLIENT_ID)
            .ok()
            .filter(|s| !s.trim().is_empty());
        cfg.oauth_redirect_uris = parse_redirect_uris_env()?;
        let parsed = parse_extra_from_addresses_env()?;
        cfg.extra_from_addresses = parsed.owned;
        cfg.unowned_from_addresses = parsed.unowned;
        cfg.allowed_origins = crate::origin_allowlist::allowed_origins_from_env(&cfg.resource_url)?;
        Ok(cfg)
    }
}

/// The names in `names` that look like a setting of this server but are none,
/// such as a misspelled one.
pub fn unknown_settings(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut unknown: Vec<String> = names
        .filter(|name| name.starts_with("JMAP_MCP_") && !KNOWN_SETTINGS.contains(&name.as_str()))
        .collect();
    without_service_links("JMAP_MCP_", &mut unknown);
    unknown.sort();
    unknown
}

/// Kubernetes sets `…SERVICE_HOST`, `…PORT` and more by itself where a Service
/// has the name of this server.
fn without_service_links(prefix: &str, names: &mut Vec<String>) {
    if names.contains(&format!("{prefix}SERVICE_HOST")) {
        names.retain(|name| {
            let rest = &name[prefix.len()..];
            !rest.starts_with("SERVICE_") && !rest.starts_with("PORT")
        });
    }
}

#[cfg(test)]
#[test]
fn what_kubernetes_adds_is_not_called_unknown() {
    let left = |names: &[&str]| {
        let mut names = names.iter().map(|name| format!("X_{name}")).collect();
        without_service_links("X_", &mut names);
        names
    };
    let added = ["SERVICE_HOST", "SERVICE_PORT_HTTP", "PORT", "PORT_80_TCP"];
    assert!(left(&added).is_empty());
    assert_eq!(left(&["SERVICE_HOST", "READONLY"]), ["X_READONLY"]);
    assert_eq!(left(&["PORT"]), ["X_PORT"]);
}

/// Resolve the metrics listener bind address. Priority: explicit env →
/// `{POD_IP}:9090` → `127.0.0.1:9090`. Never returns `0.0.0.0` by default.
fn resolve_metrics_bind_addr(
    explicit_addr: Option<&str>,
    pod_ip: Option<&str>,
) -> Result<SocketAddr> {
    if let Some(addr) = explicit_addr {
        return SocketAddr::from_str(addr)
            .with_context(|| format!("invalid {ENV_METRICS_BIND_ADDR}: {addr}"));
    }
    let ip = pod_ip.map_or(Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)), |ip| {
        IpAddr::from_str(ip).with_context(|| format!("invalid {ENV_POD_IP}: {ip}"))
    })?;
    Ok(SocketAddr::new(ip, 9090))
}

fn require_env(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("required env var {key} is not set"))
}

/// Canonicalise `JMAP_MCP_RESOURCE_URL` to the bare **origin**, accepting
/// either `https://host` or `https://host/mcp`.
///
/// Both spellings are natural to write — the public MCP endpoint really is
/// `<origin>/mcp`, so operators reasonably set that — but `resource_url` is
/// the base every other URL hangs off, and only the origin works for all of
/// them:
///
/// * RFC 9728 `resource` is derived as `<origin>/mcp`
///   ([`crate::oauth_metadata::mcp_resource`]) — an origin that already ended
///   in `/mcp` would advertise `/mcp/mcp`.
/// * The `WWW-Authenticate` challenge appends
///   `/.well-known/oauth-protected-resource/mcp`.
/// * RFC 8414 `issuer` must equal the origin the metadata is served from, and
///   `authorization_endpoint`/`token_endpoint` are `<origin>/authorize` and
///   `<origin>/token` — routes mounted at the origin, not under `/mcp`.
/// * `/oauth/callback` is registered with Logto at the origin.
/// * It is the JWT `aud` we validate, which Logto mints as the origin and
///   which Stalwart's directory `requireAudience` must match byte-for-byte.
///
/// So normalising here lets the env var carry either form while every derived
/// URL stays correct, instead of silently doubling the path segment.
fn canonical_resource_origin(raw: String) -> String {
    let trimmed = strip_trailing_slash(raw);
    match trimmed.strip_suffix("/mcp") {
        // Guard against eating the whole value for a pathological input like
        // `https:///mcp`; only strip when an origin remains.
        Some(origin) if origin.contains("://") && !origin.ends_with('/') => origin.to_owned(),
        _ => trimmed,
    }
}

fn validate_url(url: &str, key: &str) -> Result<()> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        anyhow::bail!("{key} must be an absolute http(s) URL, got: {url}");
    }
    let host = url.split('/').nth(2).unwrap_or_default();
    if host.contains('@') {
        anyhow::bail!("{key} must not contain a user name or password");
    }
    Ok(())
}

fn parse_rate_limit(key: &str, default: u32) -> Result<u32> {
    match std::env::var(key) {
        Err(_) => Ok(default),
        Ok(raw) => {
            let v: u32 = raw
                .trim()
                .parse()
                .with_context(|| format!("{key} must be a positive integer, got: {raw}"))?;
            if v == 0 {
                anyhow::bail!("{key} must be > 0");
            }
            Ok(v)
        }
    }
}

fn parse_u64_env(key: &str, default: u64) -> Result<u64> {
    std::env::var(key).map_or_else(
        |_| Ok(default),
        |raw| {
            raw.trim()
                .parse()
                .with_context(|| format!("{key} must be a non-negative integer, got: {raw}"))
        },
    )
}

fn parse_redirect_uris_env() -> Result<Vec<String>> {
    match std::env::var(oauth_redirect::ENV_OAUTH_REDIRECT_URIS) {
        Ok(raw) => oauth_redirect::parse_allowlist(&raw, oauth_redirect::ENV_OAUTH_REDIRECT_URIS),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(e) => {
            Err(e).with_context(|| format!("invalid {}", oauth_redirect::ENV_OAUTH_REDIRECT_URIS))
        }
    }
}

fn parse_extra_from_addresses_env() -> Result<ParsedFromAddresses> {
    match std::env::var(ENV_EXTRA_FROM_ADDRESSES) {
        Ok(raw) => parse_extra_from_addresses(&raw),
        Err(std::env::VarError::NotPresent) => Ok(ParsedFromAddresses {
            owned: Vec::new(),
            unowned: Vec::new(),
        }),
        Err(e) => Err(e).with_context(|| format!("invalid {ENV_EXTRA_FROM_ADDRESSES}")),
    }
}

/// An operator-declared From address and the account it belongs to. Only that
/// account may send as it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedFromAddress {
    /// The mail account this address belongs to, matched case-insensitively
    /// against the JMAP session's `username`.
    pub owner: String,
    /// The address that account may put in `From`.
    pub email: String,
}

/// Outcome of parsing `JMAP_MCP_EXTRA_FROM_ADDRESSES`.
#[derive(Debug)]
pub struct ParsedFromAddresses {
    /// Entries of the form `owner@domain=address@domain`.
    pub owned: Vec<OwnedFromAddress>,
    /// Bare `address@domain` entries, which name no owner.
    ///
    /// **Granted to nobody**, and kept only so startup can say so. Honouring
    /// them would let every caller send as them; refusing to start would
    /// take a live mail server down over a config line. Fail closed, stay up,
    /// and name the fix.
    pub unowned: Vec<String>,
}

fn parse_one_address(entry: &str, raw_entry: &str) -> Result<String> {
    let addr = entry.trim().to_ascii_lowercase();
    let mut parts = addr.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        anyhow::bail!(
            "{ENV_EXTRA_FROM_ADDRESSES}: {raw_entry} is not a single user@domain address"
        );
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        anyhow::bail!("{ENV_EXTRA_FROM_ADDRESSES}: {raw_entry} is not a valid user@domain address");
    }
    // Checked here rather than on the granted address alone, so an unowned
    // entry is still refused loudly. Setting a role address aside quietly
    // would keep it out of every caller's From and lose the error that says
    // the operator asked for something forbidden.
    if crate::mcp::is_role_address(&addr) {
        anyhow::bail!(
            "{ENV_EXTRA_FROM_ADDRESSES}: {raw_entry} is a shared role address and must never be \
             configured as a personal From"
        );
    }
    Ok(addr)
}

/// Parse a comma- or whitespace-separated address allowlist.
///
/// Rejects the whole configuration rather than dropping a bad entry: a typo
/// that silently disappears is how an operator ends up believing an address is
/// sendable when it is not. Role addresses are refused here as well as at send
/// time, so a shared inbox cannot be turned into a personal `From` by config.
pub fn parse_extra_from_addresses(raw: &str) -> Result<ParsedFromAddresses> {
    let mut owned: Vec<OwnedFromAddress> = Vec::new();
    let mut unowned: Vec<String> = Vec::new();
    for entry in raw.split([',', '\n', '\r', '\t', ' ']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((owner_raw, email_raw)) = entry.split_once('=') else {
            // No owner. Parsed for its shape so a typo is still an error, then
            // set aside ungranted.
            let addr = parse_one_address(entry, entry)?;
            if !unowned.contains(&addr) {
                unowned.push(addr);
            }
            continue;
        };
        let account = parse_one_address(owner_raw, entry)?;
        let email = parse_one_address(email_raw, entry)?;
        let candidate = OwnedFromAddress {
            owner: account,
            email,
        };
        if !owned.contains(&candidate) {
            owned.push(candidate);
        }
    }
    Ok(ParsedFromAddresses { owned, unowned })
}

/// Parse a boolean env var. Absent is `false`; only the exact strings below are
/// accepted, so a typo is an error rather than a silent `false` on a flag that
/// widens the auth surface.
fn parse_bool_env(name: &str) -> Result<bool> {
    match std::env::var(name) {
        Err(_) => Ok(false),
        Ok(raw) => match raw.trim() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" | "" => Ok(false),
            other => anyhow::bail!("{name} must be one of 1/true/yes/0/false/no, got: {other}"),
        },
    }
}

fn parse_trusted_proxy_hops() -> Result<usize> {
    std::env::var(ENV_TRUSTED_PROXY_HOPS).map_or_else(
        |_| Ok(DEFAULT_TRUSTED_PROXY_HOPS),
        |raw| {
            raw.trim().parse().with_context(|| {
                format!("{ENV_TRUSTED_PROXY_HOPS} must be a non-negative integer, got: {raw}")
            })
        },
    )
}

fn strip_trailing_slash(mut s: String) -> String {
    while s.ends_with('/') {
        s.pop();
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod extra_from_address_tests {
    use super::{OwnedFromAddress, parse_extra_from_addresses};

    fn owned(owner: &str, email: &str) -> OwnedFromAddress {
        OwnedFromAddress {
            owner: owner.into(),
            email: email.into(),
        }
    }

    #[test]
    fn parses_separated_and_normalises() {
        let out = parse_extra_from_addresses(
            "Alice@Example.Org=Alice@Example.Com, alice@example.org=alias@example.net\n \
             alice@example.org=alias@example.net",
        )
        .expect("valid list");
        assert_eq!(
            out.owned,
            vec![
                owned("alice@example.org", "alice@example.com"),
                owned("alice@example.org", "alias@example.net"),
            ]
        );
        assert!(out.unowned.is_empty());
    }

    #[test]
    fn empty_is_empty() {
        let out = parse_extra_from_addresses("   ,,\n ").unwrap();
        assert!(out.owned.is_empty() && out.unowned.is_empty());
    }

    /// A bare address names no owner, so it is granted to nobody rather than
    /// to everybody. Granting it to everybody is what this change removes.
    #[test]
    fn an_entry_without_an_owner_is_granted_to_nobody() {
        let out = parse_extra_from_addresses("alice@example.com").expect("still valid syntax");
        assert!(
            out.owned.is_empty(),
            "an unowned entry must not become a grant"
        );
        assert_eq!(out.unowned, vec!["alice@example.com"]);
    }

    /// The whole point of the allowlist is that it cannot be used to turn a
    /// shared inbox into a personal From, and that holds for an entry with no
    /// owner too, where it would otherwise be set aside silently.
    #[test]
    fn role_addresses_are_refused() {
        for role in [
            "team@example.org",
            "TEAM@example.org",
            "postmaster@example.com",
            "alice@example.com, team@example.org",
            "alice@example.org=team@example.org",
            "team@example.org=alice@example.com",
        ] {
            let err = parse_extra_from_addresses(role).expect_err("role address must be refused");
            assert!(
                err.to_string().contains("role address"),
                "unexpected error for {role}: {err}"
            );
        }
    }

    /// A malformed entry fails the whole configuration rather than vanishing:
    /// a silently dropped typo leaves the operator believing an address is
    /// sendable when it is not. Both halves of an owned entry are checked.
    #[test]
    fn malformed_entries_fail_loudly() {
        for bad in [
            "notanemail",
            "two@at@signs.example",
            "@example.com",
            "alice@",
            "alice@local",
            "alice@example.org=notanemail",
            "notanemail=alice@example.com",
            "=alice@example.com",
            "alice@example.org=",
        ] {
            assert!(
                parse_extra_from_addresses(bad).is_err(),
                "{bad} should be rejected"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn an_address_with_a_login_is_refused_without_repeating_it() {
        let error = validate_url("https://user:s3cret@mail.example.org", "KEY").unwrap_err();
        assert!(!error.to_string().contains("s3cret"));
        assert!(validate_url("https://mail.example.org/a@b", "KEY").is_ok());
    }

    #[test]
    fn trusted_proxy_hops_defaults_to_one_proxy() {
        assert_eq!(cfg().trusted_proxy_hops, 1);
    }

    fn cfg() -> Config {
        Config::new(
            "https://jmap-mcp.example.test/",
            "https://login.example.test/oidc",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    #[test]
    fn strips_trailing_slash_on_resource_url() {
        assert_eq!(cfg().resource_url, "https://jmap-mcp.example.test");
    }

    fn cfg_with(resource_url: &str) -> Config {
        Config::new(
            resource_url,
            "https://login.example.test/oidc",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    /// `JMAP_MCP_RESOURCE_URL` may be written with or without the `/mcp`
    /// suffix — the public endpoint really is `<origin>/mcp`, so operators
    /// reasonably set that. Both must canonicalise to the origin.
    #[test]
    fn resource_url_accepts_mcp_suffix() {
        for raw in [
            "https://jmap-mcp.example.org",
            "https://jmap-mcp.example.org/",
            "https://jmap-mcp.example.org/mcp",
            "https://jmap-mcp.example.org/mcp/",
        ] {
            assert_eq!(
                cfg_with(raw).resource_url,
                "https://jmap-mcp.example.org",
                "{raw} should canonicalise to the origin"
            );
        }
    }

    /// The whole point of normalising: every derived URL must come out
    /// byte-identical whichever spelling the operator used. These are the
    /// exact strings the contract pins.
    #[test]
    fn both_spellings_derive_identical_urls() {
        let plain = cfg_with("https://jmap-mcp.example.org");
        let suffixed = cfg_with("https://jmap-mcp.example.org/mcp");

        // RFC 9728 resource — must be the origin + /mcp exactly once.
        let resource = crate::oauth_metadata::mcp_resource(&suffixed.resource_url);
        assert_eq!(resource, "https://jmap-mcp.example.org/mcp");
        assert_eq!(
            resource,
            crate::oauth_metadata::mcp_resource(&plain.resource_url)
        );

        // WWW-Authenticate resource_metadata path.
        let challenge = crate::oauth_metadata::www_authenticate_header(&suffixed.resource_url);
        assert!(challenge.contains(
            r#"resource_metadata="https://jmap-mcp.example.org/.well-known/oauth-protected-resource/mcp""#
        ));
        assert_eq!(
            challenge,
            crate::oauth_metadata::www_authenticate_header(&plain.resource_url)
        );

        // RFC 8414 issuer / authorize / token must stay on the origin, where
        // the routes are actually mounted.
        let meta = crate::oauth_metadata::AuthorizationServerMetadata::from_config(&suffixed);
        assert_eq!(meta.issuer, "https://jmap-mcp.example.org");
        assert_eq!(
            meta.authorization_endpoint,
            "https://jmap-mcp.example.org/authorize"
        );
        assert_eq!(meta.token_endpoint, "https://jmap-mcp.example.org/token");

        // The JWT audience we validate — must match Logto's minted `aud` and
        // Stalwart's `requireAudience` byte-for-byte.
        assert_eq!(suffixed.resource_url, "https://jmap-mcp.example.org");
    }

    /// Only a whole trailing `/mcp` path segment is stripped.
    #[test]
    fn resource_url_keeps_other_paths_and_lookalikes() {
        assert_eq!(
            cfg_with("https://jmap-mcp.example.org/mcpx").resource_url,
            "https://jmap-mcp.example.org/mcpx"
        );
        // The host itself contains "mcp" — must survive untouched.
        assert_eq!(
            cfg_with("https://jmap-mcp.example.org/mcp/mcp").resource_url,
            "https://jmap-mcp.example.org/mcp"
        );
    }

    #[test]
    fn rejects_non_http_url() {
        let err = Config::new(
            "jmap-mcp.example.test",
            "https://login.example.test",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        );
        assert!(err.is_err());
    }

    #[test]
    fn metrics_bind_prefers_explicit_then_pod_ip_then_localhost() {
        assert_eq!(
            resolve_metrics_bind_addr(Some("0.0.0.0:1234"), Some("10.0.0.5"))
                .unwrap()
                .to_string(),
            "0.0.0.0:1234"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, Some("10.0.0.5"))
                .unwrap()
                .to_string(),
            "10.0.0.5:9090"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, Some("fd00:10:244::5"))
                .unwrap()
                .to_string(),
            "[fd00:10:244::5]:9090"
        );
        let err = resolve_metrics_bind_addr(None, Some("pod")).unwrap_err();
        assert!(err.to_string().contains("POD_IP"), "{err}");
        assert_eq!(
            resolve_metrics_bind_addr(None, None).unwrap().to_string(),
            "127.0.0.1:9090"
        );
    }

    #[test]
    fn only_a_misspelled_setting_is_unknown() {
        let documented: Vec<String> = include_str!("../.env.example")
            .lines()
            .filter_map(|line| line.trim_start_matches("# ").split_once('='))
            .map(|(name, _)| name.to_owned())
            .filter(|name| name.starts_with("JMAP_MCP_"))
            .collect();
        assert!(documented.len() > 5, "{documented:?}");
        let misspelled = format!("JMAP_MCP_{}", "READONLY");
        let names = documented
            .into_iter()
            .chain([misspelled.clone(), "PATH".to_owned()]);
        assert_eq!(unknown_settings(names), [misspelled]);
    }

    /// Every setting in the code is in the README table, and the other way round.
    #[test]
    fn the_readme_lists_every_setting() {
        let sources = [
            include_str!("config.rs"),
            include_str!("main.rs"),
            include_str!("oauth_redirect.rs"),
            include_str!("origin_allowlist.rs"),
            include_str!("tool_access.rs"),
        ];
        let mut in_code: Vec<&str> = sources
            .iter()
            .flat_map(|source| source.split('"'))
            .filter(|text| {
                text.strip_prefix("JMAP_MCP_").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                })
            })
            .collect();
        in_code.sort_unstable();
        in_code.dedup();
        let mut in_readme: Vec<&str> = include_str!("../README.md")
            .lines()
            .filter_map(|line| {
                line.strip_prefix("| `")?
                    .split_once('`')
                    .map(|(name, _)| name)
            })
            .filter(|name| name.starts_with("JMAP_MCP_"))
            .collect();
        in_readme.sort_unstable();
        assert_eq!(in_code, in_readme);
        let mut known = KNOWN_SETTINGS.to_vec();
        known.sort_unstable();
        assert_eq!(known, in_readme);
    }
}
