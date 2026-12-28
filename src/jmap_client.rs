//! Minimal JMAP (RFC 8620/8621) client over `reqwest`, talking to Stalwart.
//!
//! The user's credential is forwarded verbatim on every call.
//!
//! Per-token we cache only the discovered Session resource (apiUrl,
//! account id, blob URL templates). Everything else is stateless.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::body::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::{debug, warn};

/// JMAP Mail capability URN — used to resolve the primary mail account id.
pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
pub const CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// How long a discovered Session is cached before re-fetching.
/// `from_secs(3600)` not `from_hours(1)`: the unit constructors are unstable
/// on our pinned Rust 1.93 toolchain.
#[allow(unknown_lints, clippy::duration_suboptimal_units)]
const SESSION_TTL: Duration = Duration::from_secs(3600);
const SESSION_CAP: usize = 256;
/// Most bytes of one answer. The size of a message is up to its sender.
const MAX_ANSWER_BYTES: u64 = 32 * 1024 * 1024;
/// Most memory of one answer once it is parsed, estimated.
const MAX_PARSED_BYTES: usize = 64 * 1024 * 1024;
/// An answer that outgrows this waits for one of [`LARGE_ANSWERS`] slots, which
/// it keeps until it is parsed.
const LARGE_ANSWER_BYTES: usize = 1024 * 1024;
const LARGE_ANSWERS: usize = 1;
/// How long an answer may keep its slot while nothing arrives.
const STALLED: Duration = Duration::from_secs(1);

#[derive(Debug, Error)]
pub enum JmapError {
    #[error("not authenticated to Stalwart (token expired or rejected)")]
    Unauthorized,
    #[error("{}", crate::upstream::transport(.0))]
    Http(#[from] reqwest::Error),
    #[error("{}", crate::upstream::status(*status))]
    Upstream { status: u16 },
    #[error(
        "the mail server answered with a web page instead of data. It may be in maintenance, or `JMAP_MCP_STALWART_JMAP_BASE_URL` is not its address"
    )]
    WebPage,
    #[error("JMAP method error: {error_type}{}", .description.as_deref().map(|d| format!(" — {d}")).unwrap_or_default())]
    Method {
        error_type: String,
        description: Option<String>,
    },
    #[error("unexpected JMAP response shape: {0}")]
    Parse(String),
    #[error("attachment exceeds the configured size cap")]
    TooLarge,
    #[error("the mail server's answer is too large; ask for fewer messages at once")]
    AnswerTooLarge,
    #[error("the mail server names an address without HTTPS, so the sign-in is not sent there")]
    NoHttps,
}

impl JmapError {
    /// The request went out, but its answer got lost.
    pub fn is_unconfirmed(&self) -> bool {
        match self {
            Self::Http(error) => !error.is_connect(),
            Self::Upstream { status } => matches!(status, 502 | 504),
            _ => false,
        }
    }
}

/// The JMAP Session resource (subset we use).
#[derive(Clone, Debug, Deserialize)]
pub struct JmapSession {
    #[serde(rename = "apiUrl")]
    pub api_url: String,
    #[serde(rename = "downloadUrl")]
    pub download_url: String,
    #[serde(rename = "uploadUrl")]
    pub upload_url: String,
    #[serde(rename = "primaryAccounts")]
    pub primary_accounts: HashMap<String, String>,
    #[serde(default)]
    pub username: Option<String>,
}

impl JmapSession {
    /// Primary mail account id, if the session advertises the mail capability.
    pub fn mail_account_id(&self) -> Option<&str> {
        self.primary_accounts.get(CAP_MAIL).map(String::as_str)
    }

    /// Whether this session belongs to somebody.
    ///
    /// Stalwart returns **200** with a capabilities-only document when no
    /// `Authorization` header is sent at all, and that document parses into
    /// this struct without error: `primary_accounts` `{}` and `username` `""`.
    /// So "the fetch succeeded" cannot distinguish a valid credential from a
    /// forgotten one, and this is the predicate that can.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        !self.primary_accounts.is_empty()
            || self
                .username
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct BlobUploadResponse {
    #[serde(rename = "blobId")]
    pub blob_id: String,
    #[serde(rename = "type")]
    pub content_type: String,
}

#[derive(Clone)]
pub struct JmapClient {
    http: reqwest::Client,
    discovery_url: String,
    /// Stalwart itself has HTTPS, so the addresses it names must, too.
    https_only_addresses: bool,
    sessions: Arc<RwLock<HashMap<[u8; 32], CachedSession>>>,
    large_answers: Arc<Semaphore>,
}

#[allow(clippy::missing_fields_in_debug)] // intentionally redacts session/token state
impl std::fmt::Debug for JmapClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapClient")
            .field("discovery_url", &self.discovery_url)
            .finish()
    }
}

#[derive(Clone)]
struct CachedSession {
    session: JmapSession,
    cached_at: Instant,
}

impl JmapClient {
    /// `stalwart_base` is the Stalwart host base; the JMAP session resource
    /// is discovered at `{base}/.well-known/jmap`. When `connect_ip` is set,
    /// DNS for the base host is overridden to that IP on port 443 — keeping
    /// `Host`/SNI = the public hostname (TLS + session URLs stay valid) while
    /// dialling the in-cluster Service IP to avoid `LoadBalancer` hairpin NAT.
    pub fn new(stalwart_base: &str, connect_ip: Option<&str>) -> Result<Self> {
        let base = stalwart_base.trim_end_matches('/');
        let discovery_url = format!("{base}/.well-known/jmap");
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("jmap-mcp/", env!("CARGO_PKG_VERSION")));
        if let Some(ip) = connect_ip {
            let host = url::Url::parse(base)
                .ok()
                .and_then(|u| u.host_str().map(ToOwned::to_owned))
                .context("cannot parse host from Stalwart base URL for connect-IP override")?;
            let addr: std::net::IpAddr = ip
                .parse()
                .context("JMAP_MCP_STALWART_CONNECT_IP is not a valid IP")?;
            builder = builder.resolve(&host, std::net::SocketAddr::new(addr, 443));
        }
        let http = builder.build().context("build reqwest client")?;
        Ok(Self {
            http,
            https_only_addresses: !is_plain_http(&discovery_url),
            discovery_url,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            large_answers: Arc::new(Semaphore::new(LARGE_ANSWERS)),
        })
    }

    /// Fetch (and cache) the JMAP Session for this credential.
    ///
    /// `token` is the **complete `Authorization` header value**, scheme
    /// included, as produced by `AccessToken::header_value`. Every method here
    /// takes it in that form so that no call site chooses a scheme and a
    /// Stalwart app password can never go out as `Bearer`.
    ///
    /// **A success here is not proof of authentication.** Stalwart answers an
    /// *absent* `Authorization` header with **200** and a capabilities-only
    /// document that deserialises cleanly into [`JmapSession`], with empty
    /// `primary_accounts` and an empty `username`. Only a *bad* credential
    /// gives 401. Use [`JmapSession::is_authenticated`] before treating a
    /// session as evidence that a credential is good.
    pub async fn session_for(&self, token: &str) -> Result<JmapSession, JmapError> {
        let key = hash_token(token);
        if let Some(s) = self.session_lookup(&key) {
            return Ok(s);
        }
        let resp = crate::upstream::send(
            self.http
                .get(&self.discovery_url)
                .header(reqwest::header::AUTHORIZATION, token),
        )
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            self.evict(token);
            return Err(JmapError::Unauthorized);
        }
        if !status.is_success() {
            return Err(JmapError::Upstream {
                status: status.as_u16(),
            });
        }
        if crate::upstream::is_web_page(resp.headers()) {
            return Err(JmapError::WebPage);
        }
        let session: JmapSession = serde_json::from_slice(&self.read_answer(resp).await?.0)
            .map_err(|e| JmapError::Parse(format!("session resource: {e}")))?;
        let addresses = [&session.api_url, &session.download_url, &session.upload_url];
        if self.https_only_addresses && addresses.into_iter().any(|url| is_plain_http(url)) {
            return Err(JmapError::NoHttps);
        }
        self.session_insert(key, &session);
        Ok(session)
    }

    /// Whether [`Self::session_for`] would answer without asking Stalwart.
    pub fn has_cached_session(&self, token: &str) -> bool {
        self.session_lookup(&hash_token(token)).is_some()
    }

    /// Primary mail account id for this token (from the cached session).
    pub async fn account_id(&self, token: &str) -> Result<String, JmapError> {
        let session = self.session_for(token).await?;
        session
            .mail_account_id()
            .map(ToOwned::to_owned)
            .ok_or_else(|| JmapError::Parse("session has no primary mail account".into()))
    }

    /// Issue a JMAP method batch. `method_calls` is a list of
    /// `(method_name, args, call_id)`; `accountId` must already be present in
    /// each method's args (use [`Self::account_id`]). Returns the
    /// `methodResponses` as `(name, payload, call_id)` tuples.
    ///
    /// A method-level `error` response surfaces as `JmapError::Method`.
    pub async fn call(
        &self,
        token: &str,
        using: &[&str],
        method_calls: Vec<(&str, Value, &str)>,
    ) -> Result<Vec<(String, Value, String)>, JmapError> {
        let session = self.session_for(token).await?;
        let calls: Vec<Value> = method_calls
            .into_iter()
            .map(|(name, args, id)| json!([name, args, id]))
            .collect();
        let body = json!({ "using": using, "methodCalls": calls });

        let resp = crate::upstream::send(
            self.http
                .post(&session.api_url)
                .header(reqwest::header::AUTHORIZATION, token)
                .json(&body),
        )
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            self.evict(token);
            return Err(JmapError::Unauthorized);
        }
        if !status.is_success() {
            return Err(JmapError::Upstream {
                status: status.as_u16(),
            });
        }
        if crate::upstream::is_web_page(resp.headers()) {
            return Err(JmapError::WebPage);
        }
        let (answer, _slot) = self.read_answer(resp).await?;
        let mut envelope: Value = serde_json::from_slice(&answer)
            .map_err(|e| JmapError::Parse(format!("method response envelope: {e}")))?;
        drop(answer);
        let Some(Value::Array(responses)) = envelope.get_mut("methodResponses").map(Value::take)
        else {
            return Err(JmapError::Parse("missing methodResponses array".into()));
        };

        let mut out = Vec::with_capacity(responses.len());
        for mut r in responses {
            let arr = r
                .as_array_mut()
                .ok_or_else(|| JmapError::Parse("methodResponse is not an array".into()))?;
            let name = arr
                .first()
                .and_then(Value::as_str)
                .ok_or_else(|| JmapError::Parse("methodResponse[0] not a string".into()))?
                .to_owned();
            let payload = arr.get_mut(1).map(Value::take).unwrap_or_default();
            let call_id = arr.get(2).and_then(Value::as_str).unwrap_or("").to_owned();
            if name == "error" {
                let error_type = payload
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknownError")
                    .to_owned();
                let description = payload
                    .get("description")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                return Err(JmapError::Method {
                    error_type,
                    description,
                });
            }
            out.push((name, payload, call_id));
        }
        Ok(out)
    }

    /// Download a blob (attachment) via the session's `downloadUrl` template.
    /// Honors `max_bytes` against the `Content-Length` and the streamed body.
    pub async fn download_blob(
        &self,
        token: &str,
        blob_id: &str,
        content_type: &str,
        name: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, JmapError> {
        let session = self.session_for(token).await?;
        let account_id = session
            .mail_account_id()
            .ok_or_else(|| JmapError::Parse("session has no primary mail account".into()))?;
        let url = expand_download_url(
            &session.download_url,
            account_id,
            blob_id,
            content_type,
            name,
        );
        let resp = crate::upstream::send(
            self.http
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, token),
        )
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            self.evict(token);
            return Err(JmapError::Unauthorized);
        }
        if !status.is_success() {
            return Err(JmapError::Upstream {
                status: status.as_u16(),
            });
        }
        // An attachment can be a web page itself; then its type says so.
        if crate::upstream::is_web_page(resp.headers())
            && !content_type.to_ascii_lowercase().contains("html")
            && content_type != "application/octet-stream"
        {
            return Err(JmapError::WebPage);
        }
        let read = read_limited(resp, max_bytes, &self.large_answers).await?;
        read.map(|(body, _)| body).ok_or(JmapError::TooLarge)
    }

    /// Upload raw bytes to the session's `uploadUrl` template, returning the
    /// blob id Stalwart assigned.
    pub async fn upload_blob(
        &self,
        token: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<BlobUploadResponse, JmapError> {
        let session = self.session_for(token).await?;
        let account_id = session
            .mail_account_id()
            .ok_or_else(|| JmapError::Parse("session has no primary mail account".into()))?;
        let url = session.upload_url.replace("{accountId}", account_id);
        let resp = crate::upstream::send(
            self.http
                .post(&url)
                .header(reqwest::header::AUTHORIZATION, token)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(bytes),
        )
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            self.evict(token);
            return Err(JmapError::Unauthorized);
        }
        if !status.is_success() {
            return Err(JmapError::Upstream {
                status: status.as_u16(),
            });
        }
        if crate::upstream::is_web_page(resp.headers()) {
            return Err(JmapError::WebPage);
        }
        serde_json::from_slice(&self.read_answer(resp).await?.0)
            .map_err(|e| JmapError::Parse(format!("blob upload response: {e}")))
    }

    async fn read_answer(
        &self,
        response: reqwest::Response,
    ) -> Result<(Vec<u8>, Option<SemaphorePermit<'_>>), JmapError> {
        read_limited(response, MAX_ANSWER_BYTES, &self.large_answers)
            .await?
            .filter(|(body, _)| fits_when_parsed(body))
            .ok_or(JmapError::AnswerTooLarge)
    }

    /// Drop the cached session for a token (after a 401 from Stalwart).
    pub fn evict(&self, token: &str) {
        let key = hash_token(token);
        if let Ok(mut g) = self.sessions.write()
            && g.remove(&key).is_some()
        {
            debug!("evicted JMAP session cache entry");
        }
    }

    fn session_lookup(&self, key: &[u8; 32]) -> Option<JmapSession> {
        let g = self.sessions.read().ok()?;
        let r = g
            .get(key)
            .and_then(|c| (c.cached_at.elapsed() < SESSION_TTL).then(|| c.session.clone()));
        drop(g);
        r
    }

    fn session_insert(&self, key: [u8; 32], session: &JmapSession) {
        let Ok(mut g) = self.sessions.write() else {
            return;
        };
        if g.len() >= SESSION_CAP {
            g.retain(|_, c| c.cached_at.elapsed() < SESSION_TTL);
        }
        if g.len() >= SESSION_CAP
            && !g.contains_key(&key)
            && let Some(oldest) = g
                .iter()
                .max_by_key(|(_, cached)| cached.cached_at.elapsed())
                .map(|(key, _)| *key)
        {
            g.remove(&oldest);
        }
        g.insert(
            key,
            CachedSession {
                session: session.clone(),
                cached_at: Instant::now(),
            },
        );
    }
}

/// Expand a JMAP `downloadUrl` URI template. Stalwart uses
/// `{accountId}`, `{blobId}`, `{type}`, `{name}` placeholders.
#[allow(clippy::literal_string_with_formatting_args)] // these are URI-template placeholders, not format args
fn expand_download_url(
    template: &str,
    account_id: &str,
    blob_id: &str,
    content_type: &str,
    name: &str,
) -> String {
    template
        .replace("{accountId}", &url_escape(account_id))
        .replace("{blobId}", &url_escape(blob_id))
        .replace("{type}", &url_escape(content_type))
        .replace("{name}", &url_escape(name))
}

/// Percent-encode a path/query component (RFC 3986 unreserved kept as-is).
fn url_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

/// Warn-log a JMAP method's record-level partial failures (notCreated etc.).
pub fn log_set_failures(method: &str, payload: &Value) {
    for k in ["notCreated", "notUpdated", "notDestroyed"] {
        if let Some(obj) = payload.get(k).and_then(Value::as_object)
            && !obj.is_empty()
        {
            warn!(
                method,
                kind = k,
                count = obj.len(),
                "JMAP set partial failure"
            );
        }
    }
}

fn is_plain_http(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| url.scheme() == "http")
}

/// Whether the parsed form of a JSON text fits in [`MAX_PARSED_BYTES`]. Small
/// objects, such as the addresses of a message, take far more memory than text.
fn fits_when_parsed(json: &[u8]) -> bool {
    let mut bytes = json.len();
    let (mut in_text, mut escaped) = (false, false);
    for byte in json {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_text => escaped = true,
            b'"' => in_text = !in_text,
            _ if in_text => {}
            b'{' => bytes += 640,
            b'[' => bytes += 144,
            b',' => bytes += 128,
            _ => {}
        }
    }
    bytes <= MAX_PARSED_BYTES
}

/// The body, or `None` as soon as it is larger than `max_bytes`. A body that
/// outgrows [`LARGE_ANSWER_BYTES`] waits for one of `slots` and comes with it.
/// While nothing arrives, the slot is free for others.
async fn read_limited(
    mut response: reqwest::Response,
    max_bytes: u64,
    slots: &Semaphore,
) -> Result<Option<(Vec<u8>, Option<SemaphorePermit<'_>>)>, reqwest::Error> {
    if response.content_length().is_some_and(|len| len > max_bytes) {
        return Ok(None);
    }
    let mut body = Vec::new();
    let mut slot = None;
    loop {
        let chunk = if let Ok(chunk) = tokio::time::timeout(STALLED, response.chunk()).await {
            chunk?
        } else {
            slot = None;
            response.chunk().await?
        };
        let len = body.len() + chunk.as_ref().map_or(0, Bytes::len);
        if len as u64 > max_bytes {
            return Ok(None);
        }
        if len > LARGE_ANSWER_BYTES && slot.is_none() {
            // Fails only once the semaphore is closed, which nobody does.
            slot = slots.acquire().await.ok();
        }
        let Some(chunk) = chunk else { break };
        body.extend_from_slice(&chunk);
    }
    Ok(Some((body, slot)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Stalwart answers a request carrying **no** `Authorization` header with
    /// 200 and this body. It deserialises without error, so `session_for`
    /// returns `Ok` and a validator built on "the fetch succeeded" would
    /// authenticate a request whose credential was never attached.
    const UNAUTHENTICATED_SESSION: &str = r#"{
        "apiUrl": "https://mail.example.org/jmap/",
        "downloadUrl": "https://mail.example.org/jmap/download/{accountId}/{blobId}/{name}",
        "uploadUrl": "https://mail.example.org/jmap/upload/{accountId}/",
        "primaryAccounts": {},
        "username": ""
    }"#;

    #[test]
    fn the_unauthenticated_session_parses_but_is_not_authenticated() {
        let s: JmapSession = serde_json::from_str(UNAUTHENTICATED_SESSION)
            .expect("Stalwart's no-credential 200 body must still parse; that is the trap");
        assert!(
            !s.is_authenticated(),
            "a session with no account and no username belongs to nobody"
        );
        assert_eq!(s.mail_account_id(), None);
    }

    #[test]
    fn a_real_session_is_authenticated() {
        let raw = r#"{
            "apiUrl": "https://example.test/jmap/",
            "downloadUrl": "d",
            "uploadUrl": "u",
            "primaryAccounts": {"urn:ietf:params:jmap:mail": "acct-1"},
            "username": "bob@example.test"
        }"#;
        let s: JmapSession = serde_json::from_str(raw).unwrap();
        assert!(s.is_authenticated());
    }

    /// Either signal alone is enough, so a backend that reports only one of
    /// them still authenticates.
    #[test]
    fn either_account_or_username_is_enough() {
        let account_only = r#"{"apiUrl":"a","downloadUrl":"d","uploadUrl":"u",
            "primaryAccounts":{"urn:ietf:params:jmap:mail":"x"},"username":""}"#;
        let username_only = r#"{"apiUrl":"a","downloadUrl":"d","uploadUrl":"u",
            "primaryAccounts":{},"username":"someone@example.test"}"#;
        let blank_username = r#"{"apiUrl":"a","downloadUrl":"d","uploadUrl":"u",
            "primaryAccounts":{},"username":"   "}"#;
        assert!(
            serde_json::from_str::<JmapSession>(account_only)
                .unwrap()
                .is_authenticated()
        );
        assert!(
            serde_json::from_str::<JmapSession>(username_only)
                .unwrap()
                .is_authenticated()
        );
        assert!(
            !serde_json::from_str::<JmapSession>(blank_username)
                .unwrap()
                .is_authenticated(),
            "whitespace is not a username"
        );
    }

    #[test]
    fn download_url_template_expands() {
        let u = expand_download_url(
            "https://mail.example/jmap/download/{accountId}/{blobId}/{name}?type={type}",
            "acct1",
            "blob9",
            "image/png",
            "photo.png",
        );
        assert!(u.contains("/acct1/blob9/photo.png"));
        assert!(u.contains("type=image%2Fpng"));
    }

    #[test]
    fn url_escape_leaves_unreserved() {
        assert_eq!(url_escape("abc-1.2_3~"), "abc-1.2_3~");
        assert_eq!(url_escape("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn session_cache_is_hard_capped() {
        let client = JmapClient::new("https://mail.example.test", None).unwrap();
        let session: JmapSession = serde_json::from_value(session_body()).unwrap();
        for i in 0..=SESSION_CAP {
            let mut key = [0_u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            client.session_insert(key, &session);
        }
        assert_eq!(client.sessions.read().unwrap().len(), SESSION_CAP);
    }

    // ----- session discovery against a mock Stalwart -----

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn session_body() -> Value {
        json!({
            "apiUrl": "https://mail.example.test/jmap/",
            "downloadUrl": "https://mail.example.test/jmap/download/{accountId}/{blobId}/{name}?type={type}",
            "uploadUrl": "https://mail.example.test/jmap/upload/{accountId}/",
            "username": "alice@example.org",
            "primaryAccounts": { CAP_MAIL: "acct-1" }
        })
    }

    /// The data `whoami` reports comes straight off the discovered session:
    /// the account id, and the username it falls back to when the Logto
    /// token carried no `email` claim.
    #[tokio::test]
    async fn session_discovery_yields_username_and_account_id() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .and(header("authorization", "Bearer live-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_body()))
            .mount(&server)
            .await;

        // The credential is the complete header value, scheme included. The
        // mock asserts the exact bytes that go on the wire.
        let client = JmapClient::new(&server.uri(), None).unwrap();
        let session = client.session_for("Bearer live-token").await.unwrap();

        assert!(session.is_authenticated());
        assert_eq!(session.username.as_deref(), Some("alice@example.org"));
        assert_eq!(session.mail_account_id(), Some("acct-1"));
        assert_eq!(
            client.account_id("Bearer live-token").await.unwrap(),
            "acct-1".to_owned()
        );
    }

    #[tokio::test]
    async fn an_answer_is_read_only_up_to_the_cap() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "apiUrl": format!("{}/api", server.uri()),
                "downloadUrl": "", "uploadUrl": "",
                "primaryAccounts": { CAP_MAIL: "acct-1" }
            })))
            .mount(&server)
            .await;
        let size = usize::try_from(MAX_ANSWER_BYTES).unwrap() + 1;
        Mock::given(method("POST"))
            .and(path("/api"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b' '; size]))
            .mount(&server)
            .await;
        let client = JmapClient::new(&server.uri(), None).unwrap();
        let error = client.call("Bearer t", &[], vec![]).await.unwrap_err();
        assert!(matches!(error, JmapError::AnswerTooLarge), "{error:?}");

        // Without a length in the header, too.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n0123456789")
                .await;
        });
        let response = reqwest::get(url).await.unwrap();
        let slots = Semaphore::new(1);
        assert!(read_limited(response, 9, &slots).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_stalled_answer_gives_its_slot_to_others() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        // The first answer stops half way, the second one is complete.
        tokio::spawn(async move {
            let half = vec![b'x'; 2 * LARGE_ANSWER_BYTES];
            for parts in [1, 2] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0; 1024]).await.unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                    2 * half.len()
                );
                socket.write_all(head.as_bytes()).await.unwrap();
                for _ in 0..parts {
                    socket.write_all(&half).await.unwrap();
                }
                // Stays open.
                std::mem::forget(socket);
            }
            std::future::pending::<()>().await;
        });
        let slots = Arc::new(Semaphore::new(1));
        let first = reqwest::get(&url).await.unwrap();
        let held = Arc::clone(&slots);
        tokio::spawn(async move { read_limited(first, u64::MAX, &held).await.map(|_| ()) });
        tokio::time::timeout(Duration::from_secs(5), async {
            while slots.available_permits() == 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let second = reqwest::get(&url).await.unwrap();
        let read = read_limited(second, u64::MAX, &slots);
        let read = tokio::time::timeout(Duration::from_secs(10), read).await;
        assert_eq!(
            read.unwrap().unwrap().unwrap().0.len(),
            4 * LARGE_ANSWER_BYTES
        );
    }

    #[test]
    fn many_small_objects_do_not_fit() {
        let addresses = |count| {
            let one = r#"{"name":null,"email":"a@b"},"#;
            format!("[{}null]", one.repeat(count)).into_bytes()
        };
        assert!(fits_when_parsed(&addresses(65_000)));
        assert!(!fits_when_parsed(&addresses(100_000)));
        // Text that only looks like it.
        let text = json!(r#"\"{,{"#.repeat(1_000_000)).to_string();
        assert!(fits_when_parsed(text.as_bytes()));
    }

    #[test]
    fn plain_http_is_found_however_it_is_written() {
        for url in ["http://m/x", " http://m/x", "\nHTTP://m/x", "ht\ttp://m/x"] {
            assert!(is_plain_http(url), "{url:?}");
        }
        assert!(!is_plain_http("https://m/{accountId}/?type={type}"));
    }

    #[tokio::test]
    async fn a_token_is_not_sent_to_an_address_without_https() {
        let server = MockServer::start().await;
        let mut body = session_body();
        body["uploadUrl"] = json!("HTTP://mail.example.test/upload");
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        // A server without HTTPS itself may name such addresses.
        let mut client = JmapClient::new(&server.uri(), None).unwrap();
        assert!(client.session_for("Bearer a").await.is_ok());
        // As for a server with HTTPS, which the mock cannot be.
        client.https_only_addresses = true;
        let error = client.session_for("Bearer b").await.unwrap_err();
        assert!(matches!(error, JmapError::NoHttps), "{error:?}");
        assert!(!client.has_cached_session("Bearer b"));
    }

    /// Second call is served from cache — one upstream request only.
    #[tokio::test]
    async fn session_is_cached_per_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_body()))
            .expect(1)
            .mount(&server)
            .await;

        let client = JmapClient::new(&server.uri(), None).unwrap();
        client.session_for("live-token").await.unwrap();
        client.session_for("live-token").await.unwrap();
        // `expect(1)` is asserted on drop.
    }

    /// Stalwart refusing the bearer (what `requireAudience` produced) must
    /// surface as `Unauthorized`, which is what the MCP layer keys on.
    #[tokio::test]
    async fn stalwart_401_maps_to_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let client = JmapClient::new(&server.uri(), None).unwrap();
        assert!(matches!(
            client.session_for("rejected-token").await,
            Err(JmapError::Unauthorized)
        ));
    }

    /// A rejection must not leave a poisoned cache entry behind.
    #[tokio::test]
    async fn unauthorized_evicts_cached_session() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_body()))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        let client = JmapClient::new(&server.uri(), None).unwrap();
        client.session_for("tok").await.unwrap();
        assert!(client.session_lookup(&hash_token("tok")).is_some());

        // Backend now rejects: the cached session must be dropped.
        Mock::given(method("GET"))
            .and(path("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        client.evict("tok");
        assert!(matches!(
            client.session_for("tok").await,
            Err(JmapError::Unauthorized)
        ));
        assert!(client.session_lookup(&hash_token("tok")).is_none());
    }
}
