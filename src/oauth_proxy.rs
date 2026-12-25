//! Transparent OAuth 2.0 proxy fronting Logto.
//!
//! claude.ai's connector requires the authorization server's `authorize` and
//! `token` endpoints to be **same-origin as the issuer** (a mix-up-attack
//! defense in the MCP auth spec). Logto lives on a different origin, so a
//! metadata document that points `authorization_endpoint` at Logto is rejected
//! and the connector never redirects the user to log in.
//!
//! So we proxy on our own origin and broker to Logto. Because Logto sees only
//! our callback URL, we must enforce the client redirect URI allowlist before
//! forwarding the flow:
//! - `GET /authorize` — validate the client's `redirect_uri`, sign it and their
//!   `state` into our own state, then redirect to Logto's `/auth` with **our**
//!   callback + that signed state, preserving everything else
//!   (PKCE `code_challenge`, `nonce`, `scope`, `resource`).
//! - `GET /oauth/callback` — Logto returns here; verify the signed state and
//!   redirect to the client's original `redirect_uri` with the code + their
//!   state, plus `iss` = **our** issuer (RFC 9207). Logto's own `iss` is never
//!   forwarded: the client talks to us, and ChatGPT/Codex compare `iss` with
//!   the issuer of the metadata they discovered (mix-up defence).
//! - `POST /token` — relay the form to Logto's `/token`, rewriting
//!   allowlisted `redirect_uri` to our callback (Logto bound the code to it). PKCE verifier
//!   and the returned tokens pass through untouched — we mint nothing.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, get_current_timestamp,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use crate::oauth_redirect::is_allowed_redirect_uri;

/// How long a login may take between `/authorize` and `/oauth/callback`.
const LOGIN_TTL_SECS: u64 = 600;
/// The client's state travels in the URL inside ours, so keep it short.
const MAX_CLIENT_STATE_BYTES: usize = 4096;

#[derive(Clone)]
pub struct OAuthProxyState {
    inner: Arc<Inner>,
}

struct Inner {
    /// Logto OIDC base, e.g. `https://login.example.org/oidc`.
    logto_base: String,
    /// Our own callback, `{resource_url}/oauth/callback`.
    callback_url: String,
    /// The RFC 8414 issuer we advertise (the bare origin). Echoed as `iss` in
    /// every authorization response we send back to a client (RFC 9207).
    issuer: String,
    http: reqwest::Client,
    allowed_redirect_uris: Vec<String>,
    /// Random per process: a restart drops logins in progress.
    state_key: [u8; 32],
}

/// Carried through the provider as our `state`, signed as an HS256 JWT, so an
/// anonymous `/authorize` request leaves nothing behind on this server.
#[derive(Serialize, Deserialize)]
struct Pending {
    client_redirect_uri: String,
    client_state: Option<String>,
    exp: u64,
}

impl OAuthProxyState {
    pub fn new(logto_base: &str, resource_url: &str, allowed_redirect_uris: Vec<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("jmap-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                logto_base: logto_base.trim_end_matches('/').to_owned(),
                callback_url: format!("{}/oauth/callback", resource_url.trim_end_matches('/')),
                issuer: resource_url.trim_end_matches('/').to_owned(),
                http,
                allowed_redirect_uris,
                state_key: rand::random(),
            }),
        }
    }

    fn sign_state(&self, pending: &Pending) -> jsonwebtoken::errors::Result<String> {
        let key = EncodingKey::from_secret(&self.inner.state_key);
        jsonwebtoken::encode(&Header::new(Algorithm::HS256), pending, &key)
    }

    fn verify_state(&self, state: &str) -> Option<Pending> {
        let key = DecodingKey::from_secret(&self.inner.state_key);
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        let data = jsonwebtoken::decode(state, &key, &validation).ok()?;
        Some(data.claims)
    }
}

/// RFC 6749 §5.2 error body: `{"error", "error_description"}` as JSON, never
/// cached. `description` is fixed text, never request data.
fn oauth_error(status: StatusCode, error: &'static str, description: &'static str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn parse_pairs(q: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(q.as_bytes())
        .into_owned()
        .collect()
}

/// Normalize an RFC 8707 `resource` indicator before proxying to Logto.
///
/// claude.ai sends `https://host/`; Logto matches the registered API
/// resource (`https://host`) byte-for-byte and rejects the slashed form
/// with `invalid_target`. After we advertise `resource = {origin}/mcp`,
/// clients send that path too. Logto's registered API resource (and the
/// JWT `aud` we validate) remains the origin, so strip a trailing `/mcp`.
fn normalize_resource(v: &mut String) {
    let trimmed = v.trim_end_matches('/');
    let s = trimmed.strip_suffix("/mcp").unwrap_or(trimmed).to_owned();
    if s != *v {
        *v = s;
    }
}

/// `GET /authorize` — redirect to Logto, swapping in our callback + signed
/// state while preserving PKCE/nonce/scope/resource.
pub async fn authorize(State(st): State<OAuthProxyState>, RawQuery(q): RawQuery) -> Response {
    let mut pairs = parse_pairs(&q.unwrap_or_default());

    let Some(client_redirect_uri) = pairs
        .iter()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.clone())
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required",
        );
    };
    if !is_allowed_redirect_uri(&st.inner.allowed_redirect_uris, &client_redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered with this server",
        );
    }

    let client_state = pairs
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.clone());
    if client_state
        .as_ref()
        .is_some_and(|state| state.len() > MAX_CLIENT_STATE_BYTES)
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "state is too large",
        );
    }

    let Ok(proxy_state) = st.sign_state(&Pending {
        client_redirect_uri,
        client_state,
        exp: get_current_timestamp() + LOGIN_TTL_SECS,
    }) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not start the login",
        );
    };

    let mut saw_state = false;
    for (k, v) in &mut pairs {
        if k == "redirect_uri" {
            v.clone_from(&st.inner.callback_url);
        } else if k == "state" {
            v.clone_from(&proxy_state);
            saw_state = true;
        } else if k == "resource" {
            normalize_resource(v);
        }
    }
    if !saw_state {
        pairs.push(("state".to_owned(), proxy_state));
    }

    let qs = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    Redirect::to(&format!("{}/auth?{}", st.inner.logto_base, qs)).into_response()
}

/// `GET /oauth/callback` — Logto redirects here; bounce back to the client's
/// original `redirect_uri` with their state and our `iss` (never Logto's).
pub async fn callback(State(st): State<OAuthProxyState>, RawQuery(q): RawQuery) -> Response {
    let pairs: HashMap<String, String> = parse_pairs(&q.unwrap_or_default()).into_iter().collect();

    let Some(state) = pairs.get("state") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "state is required",
        );
    };
    let Some(pending) = st.verify_state(state) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "unknown or expired state",
        );
    };
    let Ok(mut url) = Url::parse(&pending.client_redirect_uri) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client redirect_uri is not a valid URL",
        );
    };

    {
        let mut qp = url.query_pairs_mut();
        if let Some(code) = pairs.get("code") {
            qp.append_pair("code", code);
        }
        if let Some(err) = pairs.get("error") {
            qp.append_pair("error", err);
        }
        if let Some(desc) = pairs.get("error_description") {
            qp.append_pair("error_description", desc);
        }
        if let Some(cs) = &pending.client_state {
            qp.append_pair("state", cs);
        }
        // RFC 9207: name the issuer on success *and* on error. The metadata
        // advertises `authorization_response_iss_parameter_supported`, and
        // ChatGPT rejects a response that omits it or names another issuer.
        qp.append_pair("iss", &st.inner.issuer);
    }
    Redirect::to(url.as_str()).into_response()
}

/// `POST /token` — relay the code/refresh exchange to Logto, rewriting
/// `redirect_uri` to our callback so it matches what Logto saw at `/authorize`.
pub async fn token(State(st): State<OAuthProxyState>, body: String) -> Response {
    let mut pairs = parse_pairs(&body);
    let is_authorization_code = pairs
        .iter()
        .any(|(k, v)| k == "grant_type" && v == "authorization_code");
    let mut saw_redirect_uri = false;
    for (k, v) in &mut pairs {
        if k == "redirect_uri" {
            if !is_allowed_redirect_uri(&st.inner.allowed_redirect_uris, v) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri is not registered with this server",
                );
            }
            saw_redirect_uri = true;
            v.clone_from(&st.inner.callback_url);
        } else if k == "resource" {
            normalize_resource(v);
        }
    }
    if is_authorization_code && !saw_redirect_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required for authorization_code",
        );
    }
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();

    let resp = st
        .inner
        .http
        .post(format!("{}/token", st.inner.logto_base))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await;
    // The body can fail after the status has arrived.
    let answer = match resp {
        Ok(r) => {
            let status = r.status();
            let content_type = r
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_owned();
            r.bytes().await.map(|bytes| (status, content_type, bytes))
        }
        Err(e) => Err(e),
    };

    match answer {
        Ok((status, content_type, bytes)) => {
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                // RFC 6749 §5.1: token responses must not be stored by
                // browsers or intermediary caches. Reassert these because
                // this proxy reconstructs, rather than forwards, the upstream
                // response headers.
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::PRAGMA, "no-cache")
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            warn!(error = %e, "token proxy upstream error");
            oauth_error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "token endpoint upstream error",
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn callback_url_derived_from_resource() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc/",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
        );
        assert_eq!(
            st.inner.callback_url,
            "https://jmap-mcp.example.test/oauth/callback"
        );
        assert_eq!(st.inner.logto_base, "https://login.example.test/oidc");
    }

    #[test]
    fn state_is_accepted_only_unexpired_and_signed_by_this_process() {
        let new = || OAuthProxyState::new("https://l.test/oidc", "https://r.test", vec![]);
        let st = new();
        let pending = |exp| Pending {
            client_redirect_uri: "https://claude.ai/cb".to_owned(),
            client_state: Some("xyz".to_owned()),
            exp,
        };
        let now = get_current_timestamp();
        let state = st.sign_state(&pending(now + 60)).unwrap();
        let p = st.verify_state(&state).expect("valid");
        assert_eq!(p.client_redirect_uri, "https://claude.ai/cb");
        assert_eq!(p.client_state.as_deref(), Some("xyz"));

        assert!(new().verify_state(&state).is_none());
        let expired = st.sign_state(&pending(now - 1)).unwrap();
        assert!(st.verify_state(&expired).is_none());
    }

    /// Status and RFC 6749 §5.2 `error` of a JSON error response.
    async fn oauth_error_of(response: Response) -> (StatusCode, String) {
        let status = response.status();
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["error_description"].is_string(), "{v}");
        (status, v["error"].as_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn authorize_and_token_errors_are_rfc6749_json() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
        );
        let r = authorize(State(st.clone()), RawQuery(Some("client_id=a".to_owned()))).await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_request".to_owned())
        );
        let r = token(
            State(st.clone()),
            "grant_type=authorization_code&code=c&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"
                .to_owned(),
        )
        .await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_grant".to_owned())
        );
        let r = token(State(st), "grant_type=authorization_code&code=c".to_owned()).await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_request".to_owned())
        );
    }

    /// Logto's 200 must not reach the client without its body.
    #[tokio::test]
    async fn token_reports_an_upstream_body_that_breaks_off() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let logto = format!("http://{}/oidc", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut [0; 4096]).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"access")
                .await
                .unwrap();
        });
        let st = OAuthProxyState::new(&logto, "https://jmap-mcp.example.test", vec![]);
        let response = token(
            State(st),
            "grant_type=refresh_token&refresh_token=x".to_owned(),
        )
        .await;
        assert_eq!(
            oauth_error_of(response).await,
            (StatusCode::BAD_GATEWAY, "server_error".to_owned())
        );
    }

    #[tokio::test]
    async fn token_response_is_never_cacheable() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "redacted"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let st = OAuthProxyState::new(
            &server.uri(),
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
        );
        let response = token(
            State(st),
            "grant_type=refresh_token&refresh_token=opaque".to_owned(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    }

    #[tokio::test]
    async fn authorize_rejects_oversized_client_state() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
        );
        let query = format!(
            "redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&state={}",
            "a".repeat(MAX_CLIENT_STATE_BYTES + 1)
        );
        let response = authorize(State(st), RawQuery(Some(query))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn authorize_rejects_unregistered_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        );

        let response = authorize(
            State(st),
            RawQuery(Some(
                "client_id=abc&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&response_type=code"
                    .to_owned(),
            )),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn authorize_signs_the_allowed_redirect_uri_into_the_state() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        );

        let response = authorize(
            State(st.clone()),
            RawQuery(Some(
                "client_id=abc&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&state=client-state&resource=https%3A%2F%2Fjmap-mcp.example.test%2F"
                    .to_owned(),
            )),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("redirect location")
            .to_str()
            .unwrap();
        let upstream = Url::parse(location).unwrap();
        let params: HashMap<String, String> = upstream.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("https://jmap-mcp.example.test/oauth/callback")
        );
        assert_eq!(
            params.get("resource").map(String::as_str),
            Some("https://jmap-mcp.example.test")
        );
        let proxy_state = params.get("state").expect("proxy state");
        let pending = st.verify_state(proxy_state).expect("signed state");
        assert_eq!(
            pending.client_redirect_uri,
            "https://claude.ai/api/mcp/auth_callback"
        );
        assert_eq!(pending.client_state.as_deref(), Some("client-state"));
    }

    async fn callback_location(st: &OAuthProxyState, query: &str) -> Url {
        let response = callback(State(st.clone()), RawQuery(Some(query.to_owned()))).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("redirect location")
            .to_str()
            .unwrap()
            .to_owned();
        Url::parse(&location).unwrap()
    }

    fn pending_for(st: &OAuthProxyState, redirect: &str, state: Option<&str>) -> String {
        st.sign_state(&Pending {
            client_redirect_uri: redirect.to_owned(),
            client_state: state.map(str::to_owned),
            exp: get_current_timestamp() + LOGIN_TTL_SECS,
        })
        .unwrap()
    }

    /// RFC 9207 / `OpenAI` Apps SDK: every authorization response, success or
    /// error, carries `iss` equal to the advertised issuer, and never Logto's.
    #[tokio::test]
    async fn callback_names_our_issuer_on_success() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test/",
            vec!["https://chatgpt.com/connector_platform_oauth_redirect".to_owned()],
        );
        let ps = pending_for(
            &st,
            "https://chatgpt.com/connector_platform_oauth_redirect",
            Some("client-state"),
        );
        let url = callback_location(
            &st,
            &format!("code=upstream-code&state={ps}&iss=https%3A%2F%2Flogin.example.test%2Foidc"),
        )
        .await;
        let params: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let iss: Vec<&str> = params
            .iter()
            .filter(|(k, _)| k == "iss")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(iss, vec!["https://jmap-mcp.example.test"]);
        assert!(params.contains(&("code".to_owned(), "upstream-code".to_owned())));
        assert!(params.contains(&("state".to_owned(), "client-state".to_owned())));
        assert_eq!(
            format!(
                "{}://{}{}",
                url.scheme(),
                url.host_str().unwrap(),
                url.path()
            ),
            "https://chatgpt.com/connector_platform_oauth_redirect"
        );
    }

    #[tokio::test]
    async fn callback_names_our_issuer_on_error() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        );
        let ps = pending_for(&st, "https://claude.ai/api/mcp/auth_callback", None);
        let url = callback_location(&st, &format!("error=access_denied&state={ps}")).await;
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("error").map(String::as_str),
            Some("access_denied")
        );
        assert_eq!(
            params.get("iss").map(String::as_str),
            Some("https://jmap-mcp.example.test")
        );
        assert!(!params.contains_key("code"));
    }

    #[tokio::test]
    async fn token_rejects_unregistered_authorization_code_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        );

        let response = token(
            State(st),
            "grant_type=authorization_code&code=abc&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&code_verifier=v"
                .to_owned(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_rejects_missing_authorization_code_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://jmap-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        );

        let response = token(
            State(st),
            "grant_type=authorization_code&code=abc&code_verifier=v".to_owned(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn normalize_resource_strips_trailing_slash() {
        let mut a = "https://jmap-mcp.example.org/".to_owned();
        normalize_resource(&mut a);
        assert_eq!(a, "https://jmap-mcp.example.org");
        // already-canonical is untouched
        let mut b = "https://jmap-mcp.example.org".to_owned();
        normalize_resource(&mut b);
        assert_eq!(b, "https://jmap-mcp.example.org");
    }

    #[test]
    fn normalize_resource_strips_mcp_path() {
        let mut a = "https://jmap-mcp.example.org/mcp".to_owned();
        normalize_resource(&mut a);
        assert_eq!(a, "https://jmap-mcp.example.org");
        let mut b = "https://jmap-mcp.example.org/mcp/".to_owned();
        normalize_resource(&mut b);
        assert_eq!(b, "https://jmap-mcp.example.org");
    }
}
