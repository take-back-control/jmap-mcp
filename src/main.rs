//! `jmap-mcp` — Remote MCP server exposing a Stalwart JMAP mailbox to
//! claude.ai.
//!
//! Inbound requests are authenticated against Logto (JWKS plus an allowlist
//! of asymmetric signing algorithms); the validated bearer is forwarded
//! verbatim to Stalwart on every JMAP call.
//! No per-user store and no database.

mod answer;
mod audit;
mod audit_mailbox;
mod auth;
/// Handler-level tests for `list_emails_since` and `get_emails`.
#[cfg(test)]
mod batch_reads_tests;
mod config;
mod content_sandbox;
#[cfg(test)]
mod draft_tests;
mod error_page;
mod extract;
mod html_text;
mod http_log;
mod jmap_client;
mod last_used;
mod logto_oidc;
mod mcp;
mod metrics;
mod missing;
mod oauth_metadata;
mod oauth_proxy;
mod oauth_redirect;
mod orders;
mod origin_allowlist;
/// Handler-level tests for `query_email_ids`, in their own file: there are
/// enough of them to bury the transport tests `mod tests` exists for.
#[cfg(test)]
mod query_ids_tests;
mod rate_limit;
mod session;
mod start_page;
mod telemetry;
mod token_introspect;
mod tool_access;
mod upstream;
mod url_safety;
mod views;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

use crate::auth::{AccessToken, AuthState, bearer_auth};
use crate::config::Config;
use crate::jmap_client::JmapClient;
use crate::logto_oidc::LogtoValidationClient;
use crate::mcp::JmapMcpService;
use crate::oauth_metadata::{authorization_server_metadata, protected_resource_metadata, register};
use crate::rate_limit::{
    AppPasswordLimiter, InitializeLimiter, Limiter, MAX_INITIALIZES_PER_IDENTITY,
};

/// MCP JSON-RPC requests are small; cap the transport body before rmcp
/// collects it into memory. Four MiB leaves ample room for batched tool
/// arguments while preventing a valid bearer from exhausting the process.
const MCP_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Below the 10 seconds `docker stop` waits before it kills the process.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(8);

/// `rmcp` logs session ids at INFO, and `rmcp::service` the full text of tool
/// errors at WARN, which can name addresses and URLs.
const DEFAULT_LOG_FILTER: &str =
    "jmap_mcp=info,tower_http=info,axum=info,rmcp=warn,rmcp::service=error";

fn main() -> Result<()> {
    // `jmap-mcp extract-text <format>` reads one document as a child of the
    // server, before any runtime or setting exists; see `extract`.
    let args: Vec<String> = std::env::args().collect();
    if let Some(status) = extract::child_main(&args) {
        std::process::exit(status);
    }
    match args.get(1).map(String::as_str) {
        None => {}
        Some("--check-config") => return check_config(),
        Some(other) => anyhow::bail!("unknown option {other}; the only one is --check-config"),
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?
        .block_on(run())
}

async fn run() -> Result<()> {
    init_tracing();
    metrics::init();
    let cfg = Config::from_env()?;
    let bind_addr = cfg.bind_addr;
    let metrics_bind_addr = cfg.metrics_bind_addr;
    let app = build_app(cfg)?;

    let listener = listen(bind_addr, "JMAP_MCP_BIND_ADDR").await?;
    info!(%bind_addr, "jmap-mcp listening (public)");

    let metrics_listener = listen(metrics_bind_addr, "JMAP_MCP_METRICS_BIND_ADDR").await?;
    info!(%metrics_bind_addr, "jmap-mcp metrics listening (internal)");
    serve(listener, app, metrics_listener).await
}

/// Opens the port. The error names the address and the setting it comes from.
async fn listen(address: std::net::SocketAddr, setting: &str) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("cannot listen on {address} ({setting})"))
}

/// Values that were left as they are in `.env.example`.
fn example_values(vars: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .filter(|(name, value)| {
            name.starts_with("JMAP_MCP_")
                && (value.contains("your-domain.example") || value.starts_with("replace-with-"))
        })
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names
}

/// Reads all settings, prints what they lead to and exits. Contacts nobody.
#[allow(clippy::print_stdout)]
fn check_config() -> Result<()> {
    let unchanged =
        example_values(std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        }));
    anyhow::ensure!(
        unchanged.is_empty(),
        "still set to the example value: {}",
        unchanged.join(", ")
    );
    let cfg = Config::from_env()?;
    let tools = JmapMcpService::router(&cfg.tool_access)?.list_all();
    // Also finds mistakes that only show when the parts are put together.
    drop(build_app(cfg.clone())?);
    println!("Settings are valid.");
    let names = std::env::vars_os().filter_map(|(name, _)| name.into_string().ok());
    for name in config::unknown_settings(names) {
        println!("Unknown setting, ignored: {name}");
    }
    println!(
        "Address:    {}",
        oauth_metadata::mcp_resource(&cfg.resource_url)
    );
    println!("Sign-in:    {}", cfg.authorization_server);
    println!("Mail:       {}", cfg.stalwart_jmap_base_url);
    println!("Tools ({}):", tools.len());
    for tool in tools {
        let reads = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
        println!(
            "  {} ({})",
            tool.name,
            if reads { "reads" } else { "changes data" }
        );
    }
    Ok(())
}

/// Serves until SIGTERM or SIGINT, then lets running requests finish for up
/// to [`SHUTDOWN_DRAIN`].
async fn serve(listener: TcpListener, app: Router, metrics_listener: TcpListener) -> Result<()> {
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));
    tokio::select! {
        result = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal()) => result?,
        // No graceful shutdown here: an idle metrics server would drain at
        // once and end the select while tool calls are still running.
        result = axum::serve(metrics_listener, metrics_app) => result?,
        // An open SSE stream never finishes by itself.
        () = async {
            shutdown_signal().await;
            tokio::time::sleep(SHUTDOWN_DRAIN).await;
        } => {}
    }
    Ok(())
}

fn build_app(cfg: Config) -> Result<Router> {
    let logto = LogtoValidationClient::new(&cfg.authorization_server, cfg.resource_url.clone())?;
    let jmap = JmapClient::new(
        &cfg.stalwart_jmap_base_url,
        cfg.stalwart_connect_ip.as_deref(),
    )?;
    let auth_state = AuthState {
        config: cfg.clone(),
        logto: logto.clone(),
        last_used: last_used::LastUsedTracker::new(),
        jmap: jmap.clone(),
        app_password_limiter: Arc::new(AppPasswordLimiter::new()),
    };
    let limiter = Arc::new(
        Limiter::new(cfg.rate_limit_reads_per_min, cfg.rate_limit_writes_per_min)
            .ok_or_else(|| anyhow::anyhow!("rate-limit quotas must be > 0"))?,
    );
    let download_max_bytes = cfg.download_max_bytes;
    let upload_max_bytes = cfg.upload_max_bytes;
    let tools = Arc::new(JmapMcpService::router(&cfg.tool_access)?);
    Ok(build_router(
        cfg,
        auth_state,
        jmap,
        logto,
        limiter,
        download_max_bytes,
        upload_max_bytes,
        tools,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_router(
    cfg: Config,
    auth_state: AuthState,
    jmap: JmapClient,
    logto: LogtoValidationClient,
    limiter: Arc<Limiter>,
    download_max_bytes: u64,
    upload_max_bytes: usize,
    tools: Arc<ToolRouter<JmapMcpService>>,
) -> Router {
    let resource_host = parse_host(&cfg.resource_url);
    let mut allowed_hosts: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Some(h) = resource_host {
        allowed_hosts.push(h);
    }
    let audit_registry = audit_mailbox::AuditMailboxRegistry::new();
    if !cfg.unowned_from_addresses.is_empty() {
        tracing::warn!(
            count = cfg.unowned_from_addresses.len(),
            "JMAP_MCP_EXTRA_FROM_ADDRESSES entries name no owner and are granted to nobody; \
             write them as owner@domain=address@domain"
        );
    }
    let extra_from_addresses = Arc::new(cfg.extra_from_addresses.clone());
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(JmapMcpService::new(
                jmap.clone(),
                logto.clone(),
                Arc::clone(&limiter),
                download_max_bytes,
                upload_max_bytes,
                audit_registry.clone(),
                Arc::clone(&extra_from_addresses),
                Arc::clone(&tools),
            ))
        },
        Arc::new(session::CappedSessionManager::new()),
        StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts)
            .with_allowed_origins(cfg.allowed_origins.clone()),
    );

    let initialize_limiter = Arc::new(InitializeLimiter::new(
        crate::rate_limit::INITIALIZE_REFILL_INTERVAL,
        MAX_INITIALIZES_PER_IDENTITY,
    ));

    let mcp_routes = Router::new()
        .nest_service("/mcp", mcp_service)
        .route("/token/introspect", get(token_introspect::handler))
        .layer(middleware::from_fn_with_state(
            initialize_limiter,
            initialize_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            session::SessionIdentityBindings::new(),
            session::bind_session_identity,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            bearer_auth,
        ))
        .layer(RequestBodyLimitLayer::new(MCP_MAX_REQUEST_BYTES))
        .with_state(auth_state);

    Router::new()
        .route(
            "/",
            get(start_page::show).with_state(start_page::StartPage::new(&oauth_metadata::mcp_resource(&cfg.resource_url))),
        )
        .route("/health", get(health))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        // RFC 9728 §3.1 path-aware variant. Clients that canonicalise this
        // server as `<origin>/mcp` probe `/.well-known/oauth-protected-resource/mcp`
        // FIRST; without this route they hit the catch-all 401 and can never
        // show a connect card. Serves the same document as the origin well-known
        // (`resource` = `<origin>/mcp`; JWT audience stays the origin).
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        // Authorization-server metadata (RFC 8414) + DCR shim (RFC 7591) that
        // front Logto so claude.ai's connector can self-register. Public — the
        // OAuth dance happens before any bearer exists.
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        // Transparent OAuth proxy: authorize/token must be same-origin as the
        // issuer for claude.ai to redirect. These broker to Logto. Public.
        .merge(
            Router::new()
                .route("/authorize", get(oauth_proxy::authorize))
                .route("/oauth/callback", get(oauth_proxy::callback))
                .route("/token", post(oauth_proxy::token))
                .layer(middleware::from_fn(error_page::readable))
                .with_state(oauth_proxy::OAuthProxyState::new(
                    &cfg.authorization_server,
                    &cfg.resource_url,
                    cfg.oauth_redirect_uris.clone(),
                )),
        )
        .merge(mcp_routes)
        .layer(TraceLayer::new_for_http().make_span_with(http_log::request_span::<Body>))
        .with_state(cfg)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// Rejects fresh MCP session creation when the caller's per-identity
/// initialize bucket is exhausted. Only fires on POSTs to /mcp without an
/// `mcp-session-id` header (the rmcp `initialize` call). `server/discover` is
/// free: it opens no session, and clients send it right before `initialize`.
async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MCP_MAX_REQUEST_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let is_discover = is_discover_request(&body);
    let request = Request::from_parts(parts, Body::from(body));
    if is_discover {
        return next.run(request).await;
    }
    let Some(token) = request.extensions().get::<AccessToken>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing token extension\n",
        )
            .into_response();
    };
    let Some(identity) = request
        .extensions()
        .get::<crate::logto_oidc::AuthenticatedIdentity>()
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let bearer_hash = crate::audit::token_hash(token.secret());
    if limiter
        .check(&bearer_hash, Some(identity.user_id.as_str()))
        .is_err()
    {
        http_log::rejection(
            StatusCode::TOO_MANY_REQUESTS,
            request.method(),
            request.uri().path(),
            "initialize_quota_exhausted",
        );
        metrics::record_initialize_refusal();
        return initialize_rate_limited();
    }
    next.run(request).await
}

/// 429 for a throttled `initialize`.
///
/// Shaped as a JSON-RPC error rather than bare text: the client posted a
/// JSON-RPC `initialize`, and one that cannot parse the response has no way
/// to distinguish throttling from a broken server — it reports a dead
/// connector. `Retry-After` (seconds, per the bucket's refill rate) tells a
/// well-behaved client exactly how long to wait. `id` is null because this
/// layer does not extract it (JSON-RPC 2.0 §5 allows null when the id cannot be
/// determined).
fn initialize_rate_limited() -> axum::response::Response {
    let retry_after = crate::rate_limit::INITIALIZE_REFILL_INTERVAL.as_secs();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": {
            "code": crate::audit::RATE_LIMITED_CODE,
            "message": format!(
                "Too many MCP session initializations for this identity. \
                 Retry in {retry_after}s; reuse the existing session where possible."
            ),
        },
    });
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (axum::http::header::RETRY_AFTER, retry_after.to_string()),
            (
                axum::http::header::CONTENT_TYPE,
                "application/json".to_owned(),
            ),
        ],
        axum::Json(body),
    )
        .into_response()
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    request.method() == Method::POST
        && request
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .is_none()
}

/// Decodes the body with the type rmcp uses, so both agree on the method. The
/// `Mcp-Method` header is not proof: rmcp accepts some `initialize` requests
/// whose header names another method.
fn is_discover_request(body: &[u8]) -> bool {
    matches!(
        serde_json::from_slice(body),
        Ok(ClientJsonRpcMessage::Request(request))
            if matches!(request.request, ClientRequest::DiscoverRequest(_))
    )
}

/// Best-effort `https://host:port/path` → `host[:port]` extraction.
fn parse_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_owned())
    }
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    let otel_layer = telemetry::try_build_otel_layer();
    let json_layer = std::env::var(config::ENV_LOG_FORMAT).as_deref() == Ok("json");
    let registry = tracing_subscriber::registry()
        .with(env_filter)
        .with(otel_layer);
    if json_layer {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer().compact()).init();
    }
}

#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler at startup");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler at startup");
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM"),
        _ = sigint.recv() => info!("received SIGINT"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    use base64::Engine as _;

    use super::*;

    #[tokio::test]
    async fn a_taken_port_is_named_with_its_setting() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = taken.local_addr().unwrap();
        let error = listen(address, "SETTING").await.unwrap_err().to_string();
        assert_eq!(error, format!("cannot listen on {address} (SETTING)"));
    }

    #[test]
    fn example_values_are_found_by_name() {
        let vars = include_str!("../.env.example")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let own = [
            ("JMAP_MCP_LOG_FORMAT", "json"),
            ("OTHER", "https://a.your-domain.example"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let found = super::example_values(vars.chain(own));
        for name in ["AUTHORIZATION_SERVER", "DCR_CLIENT_ID", "RESOURCE_URL"] {
            assert!(found.contains(&format!("JMAP_MCP_{name}")), "{found:?}");
        }
        assert!(
            !found
                .iter()
                .any(|name| name.ends_with("LOG_FORMAT") || name == "OTHER")
        );
    }

    fn test_config() -> Config {
        Config::new(
            "https://jmap-mcp.example.test",
            "https://login.example.test/oidc",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    pub fn router(cfg: Config) -> Router {
        let logto = LogtoValidationClient::new(&cfg.authorization_server, cfg.resource_url.clone())
            .unwrap();
        router_with(cfg, logto)
    }

    fn router_with(cfg: Config, logto: LogtoValidationClient) -> Router {
        let jmap = JmapClient::new(&cfg.stalwart_jmap_base_url, None).unwrap();
        let auth_state = AuthState {
            config: cfg.clone(),
            logto: logto.clone(),
            last_used: crate::last_used::LastUsedTracker::new(),
            jmap: jmap.clone(),
            app_password_limiter: Arc::new(AppPasswordLimiter::new()),
        };
        let limiter = Arc::new(crate::rate_limit::Limiter::new(100_000, 100_000).unwrap());
        let tools = Arc::new(JmapMcpService::router(&cfg.tool_access).unwrap());
        build_router(
            cfg,
            auth_state,
            jmap,
            logto,
            limiter,
            5 * 1024 * 1024,
            10 * 1024 * 1024,
            tools,
        )
    }

    #[tokio::test]
    async fn health_is_public() {
        let app = router(test_config());
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["status"], "healthy");
        assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn sigterm_lets_a_running_request_finish() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&upstream)
            .await;
        let mut config = test_config();
        config.authorization_server = upstream.uri();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, router(config), metrics_listener));
        let request = tokio::spawn(
            reqwest::Client::new()
                .post(url)
                .body("grant_type=refresh_token&refresh_token=x")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .send(),
        );
        while upstream.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn mcp_without_token_returns_401() {
        let app = router(test_config());
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let www = r
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www.contains("oauth-protected-resource/mcp"));
    }

    #[tokio::test]
    async fn oversized_mcp_body_is_rejected_before_collection() {
        let app = router(test_config());
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::CONTENT_LENGTH, MCP_MAX_REQUEST_BYTES + 1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// A throttled initialize must be machine-readable: JSON-RPC body so the
    /// client can tell throttling from a broken server, and `Retry-After` so
    /// it backs off instead of hammering or declaring the connector dead.
    #[tokio::test]
    async fn initialize_429_is_json_rpc_with_retry_after() {
        let r = initialize_rate_limited();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);

        let retry_after = r
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .expect("Retry-After present")
            .to_str()
            .unwrap()
            .parse::<u64>()
            .expect("Retry-After is an integer number of seconds");
        assert_eq!(
            retry_after,
            crate::rate_limit::INITIALIZE_REFILL_INTERVAL.as_secs()
        );

        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON-RPC body");
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["error"]["code"], crate::audit::RATE_LIMITED_CODE);
    }

    /// The initialize bucket must absorb an ordinary reconnect storm. Cursor
    /// alone opens two sessions per connect, so a handful of connects cannot
    /// be allowed to lock the identity out of its first tool call.
    #[test]
    fn initialize_burst_absorbs_repeated_reconnects() {
        let limiter = crate::rate_limit::InitializeLimiter::new(
            crate::rate_limit::INITIALIZE_REFILL_INTERVAL,
            MAX_INITIALIZES_PER_IDENTITY,
        );
        // Ten back-to-back connects at two sessions each: all must pass.
        for i in 0..20 {
            assert!(
                limiter.check("bearer-hash", Some("user-sub")).is_ok(),
                "initialize {i} should not be throttled"
            );
        }
    }

    // ----- handler harness -----
    //
    // Drives a real `tools/call` through the router, to assert on what the
    // caller receives. Auth is a Stalwart app password against a mock backend.

    /// A JMAP mock that answers every method this server asks for in one
    /// response. Each caller filters `methodResponses` by name, so one body
    /// satisfies `Mailbox/get`, `Identity/get`, `Email/get` and the two `set`s
    /// regardless of which was requested.
    pub async fn mock_jmap(html_body: Option<&str>) -> wiremock::MockServer {
        use wiremock::matchers::{method as wm, path as wp};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let mut body_values = serde_json::json!({ "b": { "value": "plain text" } });
        let mut email = serde_json::json!({
            "id": "email-1",
            "from": [{ "email": "someone@example.test" }],
            "to": [{ "email": "bob@example.com" }],
            "subject": "hello",
            "textBody": [{ "partId": "b", "type": "text/plain" }],
            "attachments": []
        });
        if let Some(html) = html_body {
            body_values["h"] = serde_json::json!({ "value": html });
            email["htmlBody"] = serde_json::json!([{ "partId": "h", "type": "text/html" }]);
        }
        email["bodyValues"] = body_values;

        Mock::given(wm("GET"))
            .and(wp("/.well-known/jmap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "apiUrl": format!("{}/jmap/", server.uri()),
                "downloadUrl": "d", "uploadUrl": "u",
                "username": "bob@example.com",
                "primaryAccounts": { "urn:ietf:params:jmap:mail": "acct-1" }
            })))
            .mount(&server)
            .await;
        Mock::given(wm("POST"))
            .and(wp("/jmap/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "methodResponses": [
                    ["Mailbox/get", { "list": [
                        { "id": "mb-drafts", "role": "drafts", "name": "Drafts" },
                        { "id": "mb-sent", "role": "sent", "name": "Sent" }
                    ] }, "m"],
                    ["Identity/get", { "list": [
                        { "id": "id-1", "email": "bob@example.com", "name": "Bob" }
                    ] }, "i"],
                    ["Email/get", { "list": [email] }, "g"],
                    ["Email/set", { "created": { "draft": { "id": "email-new" } } }, "s"],
                    ["EmailSubmission/set", { "created": { "sub": { "id": "sub-1" } } }, "e"],
                    ["EmailSubmission/get", { "list": [{ "deliveryStatus": {} }] }, "r"]
                ]
            })))
            .mount(&server)
            .await;
        server
    }

    /// Answer every request that contains `method` with `template` instead.
    pub async fn answer(
        server: &wiremock::MockServer,
        method: &str,
        template: wiremock::ResponseTemplate,
    ) {
        wiremock::Mock::given(wiremock::matchers::body_string_contains(format!(
            "\"{method}\""
        )))
        .respond_with(template)
        .with_priority(1)
        .mount(server)
        .await;
    }

    // `pub` rather than `pub(crate)`: the module itself is private and
    // `#[cfg(test)]`, so this reaches no further than the crate either way,
    // and clippy::redundant_pub_crate objects to the narrower spelling.
    pub fn harness_config(stalwart_uri: &str) -> Config {
        let mut cfg = Config::new(
            "https://jmap-mcp.example.test",
            "https://login.example.test/oidc",
            stalwart_uri,
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap();
        cfg.allow_app_password = true;
        cfg
    }

    pub const INITIALIZE_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"harness","version":"1"}}}"#;

    fn mcp_request(basic: &str, session: Option<&str>, body: String) -> Request<Body> {
        let mut rb = Request::builder()
            .method("POST")
            .uri("/mcp")
            // `Request::builder()` sets no Host on a relative URI, and without
            // one every call is `400 Bad Request: missing Host header`.
            .header(header::HOST, "jmap-mcp.example.test")
            .header(header::AUTHORIZATION, basic)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(sid) = session {
            rb = rb.header("mcp-session-id", sid);
        }
        rb.body(Body::from(body)).unwrap()
    }

    #[allow(clippy::panic)] // a harness fault, and the frame is the diagnosis
    fn panic_on_empty(text: &str) -> &'static str {
        panic!("no JSON-RPC payload in the SSE frame: {text}")
    }

    /// The JSON-RPC payload out of the `text/event-stream` frame.
    async fn sse_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .expect("body");
        let text = String::from_utf8_lossy(&bytes);
        let data = text
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .find(|d| !d.trim().is_empty())
            .unwrap_or_else(|| {
                // An empty SSE frame here means the tool never answered, which
                // is a harness fault rather than a result worth asserting on.
                panic_on_empty(&text)
            });
        serde_json::from_str(data).expect("JSON-RPC in the SSE frame")
    }

    /// `initialize`, then one `tools/call`, returning the JSON-RPC response.
    ///
    /// **The router is cloned, never rebuilt.** A fresh `router(cfg)` is
    /// identical in construction and shares no session manager, so the id
    /// `initialize` returns is meaningless to it and the second call answers
    /// `404 Session not found` — which reads as a session bug rather than as
    /// two routers. `Router` being `Clone` is what makes the wrong version look
    /// correct, because rebuilding is what a careful person does to avoid
    /// shared state.
    pub async fn call_tool(cfg: Config, tool: &str, args: serde_json::Value) -> serde_json::Value {
        rpc_after_initialize(
            cfg,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
        )
        .await
    }

    /// `initialize`, then `tools/list`, returning the JSON-RPC response.
    pub async fn list_tools(cfg: Config) -> serde_json::Value {
        rpc_after_initialize(
            cfg,
            serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await
    }

    /// The shared half: open a session and send one request on it.
    async fn rpc_after_initialize(cfg: Config, request: serde_json::Value) -> serde_json::Value {
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        rpc_on(router(cfg), &basic, request).await
    }

    async fn rpc_on(app: Router, auth: &str, request: serde_json::Value) -> serde_json::Value {
        let init = app
            .clone()
            .oneshot(mcp_request(auth, None, INITIALIZE_BODY.to_owned()))
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK, "initialize must succeed");
        let sid = init
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("initialize returns a session id")
            .to_owned();

        let resp = app
            .clone()
            .oneshot(mcp_request(auth, Some(&sid), request.to_string()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "tools/call transport");
        sse_json(resp).await
    }

    #[tokio::test]
    async fn unreadable_session_id_counts_as_a_new_session() {
        let stalwart = mock_jmap(None).await;
        let app = router(harness_config(&stalwart.uri()));
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        for attempt in 0..=MAX_INITIALIZES_PER_IDENTITY {
            let mut request = mcp_request(&basic, None, INITIALIZE_BODY.to_owned());
            request.headers_mut().insert(
                "mcp-session-id",
                axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
            );
            let status = app.clone().oneshot(request).await.unwrap().status();
            let expected = if attempt < MAX_INITIALIZES_PER_IDENTITY {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(status, expected, "attempt {attempt}");
        }
    }

    /// A request with the `_meta` keys of protocol 2026-07-28.
    fn per_request_meta_request(
        basic: &str,
        sid: Option<&str>,
        method: &'static str,
        version: &'static str,
    ) -> Request<Body> {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": method,
            "params": { "name": "whoami", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        });
        let mut request = mcp_request(basic, sid, body.to_string());
        for (name, value) in [
            ("mcp-protocol-version", version),
            ("mcp-method", method),
            ("mcp-name", "whoami"),
        ] {
            request
                .headers_mut()
                .insert(name, axum::http::HeaderValue::from_static(value));
        }
        request
    }

    /// Clients that probe with `server/discover` need one slot per connect. The
    /// body decides, so an `initialize` cannot pass as a probe.
    #[tokio::test]
    async fn discover_does_not_use_an_initialize_slot() {
        let stalwart = mock_jmap(None).await;
        let app = router(harness_config(&stalwart.uri()));
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        for attempt in 0..=MAX_INITIALIZES_PER_IDENTITY {
            let probe = per_request_meta_request(&basic, None, "server/discover", "2026-07-28");
            let status = app.clone().oneshot(probe).await.unwrap().status();
            assert_eq!(status, StatusCode::NOT_FOUND, "probe {attempt}");

            let mut init = mcp_request(&basic, None, INITIALIZE_BODY.to_owned());
            init.headers_mut().insert(
                "mcp-method",
                axum::http::HeaderValue::from_static("server/discover"),
            );
            let status = app.clone().oneshot(init).await.unwrap().status();
            let expected = if attempt < MAX_INITIALIZES_PER_IDENTITY {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(status, expected, "initialize {attempt}");
        }
    }

    /// The `_meta` keys of protocol 2026-07-28 select rmcp's session-less path
    /// whatever version they name, and a call there would run outside the
    /// session cap and session ownership. `server/discover` must look unknown, so
    /// that probing clients fall back to `initialize`.
    #[tokio::test]
    async fn session_less_calls_are_refused() {
        let stalwart = mock_jmap(None).await;
        let app = router(harness_config(&stalwart.uri()));
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        for (method, version, code) in [
            ("server/discover", "2026-07-28", -32601),
            ("server/discover", "2025-11-25", -32601),
            ("tools/list", "2026-07-28", -32022),
            ("tools/list", "2025-11-25", -32022),
            ("tools/call", "2026-07-28", -32022),
            ("tools/call", "2025-11-25", -32022),
            ("tools/call", "2025-06-18", -32022),
        ] {
            let request = per_request_meta_request(&basic, None, method, version);
            let response = app.clone().oneshot(request).await.unwrap();
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], code, "{method} {version}: {body}");
        }
    }

    /// rmcp answers "method not found" with 404, like an unknown session.
    #[tokio::test]
    async fn method_not_found_does_not_end_the_session() {
        let stalwart = mock_jmap(None).await;
        let app = router(harness_config(&stalwart.uri()));
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        let init = app
            .clone()
            .oneshot(mcp_request(&basic, None, INITIALIZE_BODY.to_owned()))
            .await
            .unwrap();
        let sid = init.headers()["mcp-session-id"].to_str().unwrap();

        let discover = per_request_meta_request(&basic, Some(sid), "server/discover", "2026-07-28");
        let response = app.clone().oneshot(discover).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let list = serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let response = app
            .oneshot(mcp_request(&basic, Some(sid), list.to_string()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// The handler must pass on `build_email_object`'s error.
    #[tokio::test]
    async fn send_email_with_html_and_empty_text_is_an_error_to_the_caller() {
        let stalwart = mock_jmap(None).await;
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "send_email",
            serde_json::json!({
                "from": "bob@example.com",
                "to": ["alice@example.com"],
                "subject": "Briefing",
                "body_text": "   ",
                "body_html": "<h1>Briefing</h1>"
            }),
        )
        .await;

        let is_error = out["result"]["isError"].as_bool();
        let rpc_error = out.get("error").is_some();
        assert!(
            is_error == Some(true) || rpc_error,
            "the caller must be told this was refused, got: {out}"
        );
        let rendered = out.to_string();
        assert!(
            rendered.contains("body_html requires a non-empty body_text"),
            "and told why, got: {rendered}"
        );
    }

    #[tokio::test]
    async fn an_answer_named_by_the_email_id_joins_the_conversation() {
        let send = async |parent: serde_json::Value, in_reply_to: &str| {
            let stalwart = mock_jmap(None).await;
            answer(
                &stalwart,
                "Email/get",
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "methodResponses": [["Email/get", { "list": parent }, "g"]]
                })),
            )
            .await;
            let out = call_tool(
                harness_config(&stalwart.uri()),
                "send_email",
                serde_json::json!({
                    "from": "bob@example.com", "to": ["alice@example.com"],
                    "subject": "Re: Offer", "body_text": "Yes", "in_reply_to": in_reply_to
                }),
            )
            .await;
            let requests = stalwart.received_requests().await.unwrap();
            let sets: Vec<serde_json::Value> = requests
                .iter()
                .filter_map(|r| r.body_json::<serde_json::Value>().ok())
                .flat_map(|body| body["methodCalls"].as_array().cloned().unwrap_or_default())
                .filter(|call| call[0] == "Email/set")
                .map(|call| call[1].clone())
                .collect();
            (out, sets)
        };
        let parent = serde_json::json!([{
            "id": "e1", "messageId": ["m2@x.test"], "references": ["m1@x.test"]
        }]);
        let (out, sets) = send(parent.clone(), "e1").await;
        assert_eq!(out["result"]["isError"], false, "{out}");
        let created = sets[0]["create"].as_object().unwrap();
        let email = created.values().next().unwrap();
        assert_eq!(email["inReplyTo"], serde_json::json!(["m2@x.test"]));
        assert_eq!(
            email["references"],
            serde_json::json!(["m1@x.test", "m2@x.test"])
        );
        let last = sets.last().unwrap();
        assert_eq!(last["update"]["e1"]["keywords/$answered"], true, "{last}");

        let (out, sets) = send(serde_json::json!([]), "<m2@x.test>").await;
        assert_eq!(out["result"]["isError"], false, "{out}");
        let email = &sets[0]["create"].as_object().unwrap().values().next();
        assert_eq!(
            email.unwrap()["references"],
            serde_json::json!(["m2@x.test"])
        );

        for (parent, wrong) in [(serde_json::json!([]), "e9"), (parent, "$mid")] {
            let (out, sets) = send(parent, wrong).await;
            assert!(out.to_string().contains("no email has this id"), "{out}");
            assert!(sets.is_empty(), "nothing is written for {wrong}");
        }
    }

    /// The handler must return what `read_email_html_body` found.
    #[tokio::test]
    async fn read_email_returns_the_html_the_backend_served() {
        let html = "<div style=\"color:#0a0\">briefing</div>";
        let stalwart = mock_jmap(Some(html)).await;
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "read_email",
            serde_json::json!({ "email_id": "email-1" }),
        )
        .await;

        assert_eq!(
            out["result"]["isError"].as_bool(),
            Some(false),
            "got: {out}"
        );
        assert_eq!(
            out["result"]["structuredContent"]["body_html"].as_str(),
            Some(html),
            "the html the backend served must reach the caller, got: {out}"
        );
    }

    #[tokio::test]
    async fn vacation_response_clears_what_the_caller_leaves_out() {
        let stalwart = mock_jmap(None).await;
        call_tool(
            harness_config(&stalwart.uri()),
            "set_vacation_response",
            serde_json::json!({ "enabled": true, "message": "Away" }),
        )
        .await;
        let requests = stalwart.received_requests().await.unwrap();
        let sent: serde_json::Value = requests.last().unwrap().body_json().unwrap();
        assert_eq!(
            sent["methodCalls"][1][1]["update"]["singleton"],
            serde_json::json!({
                "isEnabled": true, "subject": null, "textBody": "Away",
                "htmlBody": null, "fromDate": null, "toDate": null
            })
        );
    }

    /// The names `get_vacation_response` returns must work here, and a name the
    /// tool does not know must not clear the end date in silence.
    #[tokio::test]
    async fn vacation_dates_use_one_name_and_unknown_arguments_are_refused() {
        let stalwart = mock_jmap(None).await;
        let updated = serde_json::json!({ "methodResponses": [
            ["VacationResponse/set", { "updated": { "singleton": null } }, "v"]
        ] });
        answer(
            &stalwart,
            "VacationResponse/set",
            wiremock::ResponseTemplate::new(200).set_body_json(updated),
        )
        .await;
        for (from, to) in [("from_date", "to_date"), ("start_date", "end_date")] {
            let out = call_tool(
                harness_config(&stalwart.uri()),
                "set_vacation_response",
                serde_json::json!({
                    "enabled": true, "message": "Away",
                    from: "2026-12-01T00:00:00Z", to: "2026-12-31T00:00:00Z"
                }),
            )
            .await;
            assert_eq!(
                out["result"]["structuredContent"],
                serde_json::json!({
                    "enabled": true, "message": "Away",
                    "from_date": "2026-12-01T00:00:00Z", "to_date": "2026-12-31T00:00:00Z"
                }),
                "{out}"
            );
            let requests = stalwart.received_requests().await.unwrap();
            let sent: serde_json::Value = requests.last().unwrap().body_json().unwrap();
            let sent = &sent["methodCalls"][1][1]["update"]["singleton"];
            assert_eq!(sent["fromDate"], "2026-12-01T00:00:00Z");
            assert_eq!(sent["toDate"], "2026-12-31T00:00:00Z");
        }

        let before = stalwart.received_requests().await.unwrap().len();
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "set_vacation_response",
            serde_json::json!({ "enabled": true, "message": "Away", "subject": "x" }),
        )
        .await;
        assert!(out.to_string().contains("unknown field"), "{out}");
        let requests = stalwart.received_requests().await.unwrap();
        assert!(
            !requests[before..].iter().any(|r| r.method == "POST"),
            "nothing may be written"
        );
    }

    #[tokio::test]
    async fn an_auto_reply_that_was_on_is_named_and_turning_it_off_keeps_it() {
        let stalwart = mock_jmap(None).await;
        let answers = serde_json::json!({ "methodResponses": [
            ["VacationResponse/get", { "list": [{
                "id": "singleton", "isEnabled": true, "subject": "Out", "textBody": "Skiing",
                "htmlBody": "<p>Call Ann</p>",
                "fromDate": "2027-01-18T00:00:00Z", "toDate": null
            }] }, "before"],
            ["VacationResponse/set", { "updated": { "singleton": null } }, "v"]
        ] });
        answer(
            &stalwart,
            "VacationResponse/set",
            wiremock::ResponseTemplate::new(200).set_body_json(answers),
        )
        .await;
        let change = async |args| {
            let config = harness_config(&stalwart.uri());
            let out = call_tool(config, "set_vacation_response", args).await;
            let requests = stalwart.received_requests().await.unwrap();
            let sent: serde_json::Value = requests.last().unwrap().body_json().unwrap();
            (
                out["result"]["structuredContent"].clone(),
                sent["methodCalls"][1][1]["update"]["singleton"].clone(),
            )
        };
        let old = serde_json::json!({
            "enabled": true, "subject": "Out", "message": "Skiing",
            "html_body": "<p>Call Ann</p>", "from_date": "2027-01-18T00:00:00Z", "to_date": null
        });

        let (out, _) = change(serde_json::json!({ "enabled": true, "message": "Away" })).await;
        assert_eq!(out["message"], "Away");
        assert_eq!(out["replaced"], old);

        let (out, sent) = change(serde_json::json!({ "enabled": false })).await;
        assert_eq!(sent, serde_json::json!({ "isEnabled": false }));
        assert_eq!(out["message"], "Skiing");
        assert_eq!(out["from_date"], old["from_date"]);
        assert_eq!(out["html_body"], old["html_body"]);
        let (out, sent) = change(serde_json::json!({ "enabled": false, "message": "Later" })).await;
        assert_eq!(sent["htmlBody"], serde_json::Value::Null);
        assert!(sent.as_object().unwrap().contains_key("htmlBody"));
        assert!(
            out.get("html_body").is_none() && out["subject"] == "Out",
            "{out}"
        );
        assert!(out.get("replaced").is_none(), "{out}");

        let out = call_tool(
            harness_config(&stalwart.uri()),
            "set_vacation_response",
            serde_json::json!({ "enabled": true }),
        )
        .await;
        assert!(out.to_string().contains("must not be empty"), "{out}");
    }

    #[tokio::test]
    async fn vacation_dates_are_days_or_moments_and_come_back_as_stored() {
        let stalwart = mock_jmap(None).await;
        let updated = serde_json::json!({ "methodResponses": [
            ["VacationResponse/set", { "updated": { "singleton": null } }, "v"]
        ] });
        answer(
            &stalwart,
            "VacationResponse/set",
            wiremock::ResponseTemplate::new(200).set_body_json(updated),
        )
        .await;
        let try_dates = async |enabled: bool, message: &str, from: &str, to: &str| {
            let args = serde_json::json!({
                "enabled": enabled, "message": message, "from_date": from, "to_date": to
            });
            call_tool(
                harness_config(&stalwart.uri()),
                "set_vacation_response",
                args,
            )
            .await
        };

        let out = try_dates(true, "Away", "2027-01-04", "2027-01-15T09:00:00+08:00").await;
        let stored = &out["result"]["structuredContent"];
        assert_eq!(stored["from_date"], "2027-01-04T00:00:00Z", "{out}");
        assert_eq!(stored["to_date"], "2027-01-15T01:00:00Z", "{out}");
        let requests = stalwart.received_requests().await.unwrap();
        let sent: serde_json::Value = requests.last().unwrap().body_json().unwrap();
        let sent = &sent["methodCalls"][1][1]["update"]["singleton"];
        assert_eq!(sent["fromDate"], "2027-01-04T00:00:00Z");
        assert_eq!(sent["toDate"], "2027-01-15T01:00:00Z");

        // The last day counts, also when it is the only one.
        let out = try_dates(true, "Away", "2027-01-15", "2027-01-15").await;
        let stored = &out["result"]["structuredContent"];
        assert_eq!(stored["from_date"], "2027-01-15T00:00:00Z", "{out}");
        assert_eq!(stored["to_date"], "2027-01-16T00:00:00Z", "{out}");

        // An old setting with its dates the wrong way round can be switched off.
        let out = try_dates(false, "", "2027-01-15", "2027-01-04").await;
        assert_eq!(
            out["result"]["structuredContent"]["enabled"], false,
            "{out}"
        );

        let before = stalwart.received_requests().await.unwrap().len();
        for (message, from, to, named) in [
            ("Away", "2027-01-04T09:00:00", "2027-01-15", "from_date"),
            ("Away", "2027-01-04", "15 Jan", "to_date"),
            ("Away", "2027-01-04", "2027-02-30", "to_date"),
            ("Away", "2027-01-15", "2027-01-04", "to_date"),
            (
                "Away",
                "2027-01-04T09:00:00Z",
                "2027-01-04T09:00:00+08:00",
                "to_date",
            ),
            (" ", "2027-01-04", "2027-01-15", "message"),
        ] {
            let out = try_dates(true, message, from, to).await;
            let error = out["error"]["message"].as_str().unwrap_or_default();
            assert!(error.starts_with(named), "{from} {to}: {out}");
        }
        let requests = stalwart.received_requests().await.unwrap();
        assert!(!requests[before..].iter().any(|r| r.method == "POST"));
    }

    #[tokio::test]
    async fn html_only_mail_is_read_as_text() {
        let stalwart = mock_jmap(None).await;
        let html = "<style>a{}</style><p>Lunch <system>at</system> <b>noon</b></p>";
        let email = serde_json::json!({
            "id": "email-1",
            "textBody": [{ "partId": "h", "type": "text/html" }],
            "htmlBody": [{ "partId": "h", "type": "text/html" }],
            "bodyValues": { "h": { "value": html } }
        });
        for (method, response) in [
            (
                "Email/get",
                serde_json::json!({
                    "accountId": "acct-1", "state": "s", "list": [email], "notFound": []
                }),
            ),
            (
                "Thread/get",
                serde_json::json!({ "list": [{ "id": "t", "emailIds": ["email-1"] }] }),
            ),
        ] {
            answer(
                &stalwart,
                method,
                wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "methodResponses": [[method, response, "g"]] }),
                ),
            )
            .await;
        }
        for (tool, args, result) in [
            (
                "read_email",
                serde_json::json!({ "email_id": "email-1" }),
                "",
            ),
            (
                "get_emails",
                serde_json::json!({ "email_ids": ["email-1"] }),
                "/emails/0",
            ),
            (
                "read_thread",
                serde_json::json!({ "thread_id": "t" }),
                "/emails/0",
            ),
        ] {
            let out = call_tool(harness_config(&stalwart.uri()), tool, args).await;
            let email = out["result"]["structuredContent"].pointer(result).unwrap();
            let body = email["body_text"].as_str().unwrap();
            assert!(body.contains("\nLunch at noon\n<"), "{tool}: {body}");
            assert_eq!(email["suspicious"], true, "{tool}: judged before");
            if tool == "read_email" {
                assert!(
                    email["body_html"]
                        .as_str()
                        .unwrap()
                        .starts_with("<style>a{}</style><p>Lunch")
                );
            }
        }
    }

    /// Logto puts `email` in an access token only when configured to.
    #[tokio::test]
    async fn a_token_with_only_a_sub_can_forward_and_gets_audit_notes() {
        let stalwart = mock_jmap(None).await;
        let app = sub_only_app(&stalwart.uri());
        let call = async |tool: &str, args: serde_json::Value| {
            let request = serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            });
            rpc_on(app.clone(), "Bearer sub-only", request).await
        };
        let out = call(
            "set_audit_mailbox",
            serde_json::json!({ "mailbox_id": "mb-sent" }),
        )
        .await;
        assert_eq!(out["result"]["isError"], false, "{out}");
        call(
            "forward_email",
            serde_json::json!({ "email_id": "email-1", "to": ["amy@example.com"] }),
        )
        .await;

        // Audit notes are written in the background.
        let mut created = Vec::new();
        for _ in 0..200 {
            created = stalwart
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter_map(|r| r.body_json::<serde_json::Value>().ok())
                .map(|body| body["methodCalls"][0][1]["create"].clone())
                .collect();
            if created.iter().filter(|c| !c["note"].is_null()).count() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let from = |key: &str| {
            created
                .iter()
                .filter(|c| !c[key].is_null())
                .map(|c| c[key]["from"][0]["email"].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(from("note"), ["bob@example.com", "bob@example.com"]);
        assert_eq!(from("draft"), ["bob@example.com"]);
    }

    /// A router that accepts `Bearer sub-only` as a token without an address.
    fn sub_only_app(stalwart_uri: &str) -> Router {
        let cfg = harness_config(stalwart_uri);
        let logto = LogtoValidationClient::new(&cfg.authorization_server, cfg.resource_url.clone())
            .unwrap();
        let identity = crate::logto_oidc::AuthenticatedIdentity {
            user_id: "user-1".to_owned(),
            email: None,
            name: None,
            exp: None,
        };
        logto.accept("sub-only", &identity);
        router_with(cfg, logto)
    }

    #[tokio::test]
    async fn set_audit_mailbox_fails_when_no_note_could_be_written() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let stalwart = MockServer::start().await;
        let session = serde_json::json!({
            "apiUrl": format!("{}/jmap/", stalwart.uri()),
            "downloadUrl": "d", "uploadUrl": "u", "username": "",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": "acct-1" }
        });
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session))
            .mount(&stalwart)
            .await;
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "set_audit_mailbox", "arguments": { "mailbox_id": "m" } }
        });
        let out = rpc_on(sub_only_app(&stalwart.uri()), "Bearer sub-only", request).await;
        let message = out["error"]["message"].as_str().unwrap();
        assert!(message.contains("need your email address"), "{out}");
    }

    /// Stalwart counts wrong passwords against this server's address.
    #[tokio::test]
    async fn wrong_app_passwords_stop_reaching_stalwart() {
        use crate::rate_limit::APP_PASSWORD_BURST;
        use wiremock::matchers::{header as with_header, method};
        use wiremock::{Mock, ResponseTemplate};
        let stalwart = mock_jmap(None).await;
        Mock::given(method("GET"))
            .and(with_header("authorization", "Basic wrong"))
            .respond_with(ResponseTemplate::new(401))
            .with_priority(1)
            .expect(u64::from(APP_PASSWORD_BURST))
            .mount(&stalwart)
            .await;
        let app = router(harness_config(&stalwart.uri()));
        let status = async |auth: &str, client: &'static str| {
            let mut request = mcp_request(auth, None, INITIALIZE_BODY.to_owned());
            request.headers_mut().insert(
                "x-forwarded-for",
                axum::http::HeaderValue::from_static(client),
            );
            app.clone().oneshot(request).await.unwrap().status()
        };
        assert_eq!(status("Basic right", "192.0.2.1").await, StatusCode::OK);
        for attempt in 1..APP_PASSWORD_BURST {
            let got = status("Basic wrong", "192.0.2.1").await;
            assert_eq!(got, StatusCode::UNAUTHORIZED, "attempt {attempt}");
        }
        for _ in 0..5 {
            let got = status("Basic wrong", "192.0.2.1").await;
            assert_eq!(got, StatusCode::TOO_MANY_REQUESTS);
        }
        // An accepted password keeps working, and other clients are unaffected.
        assert_eq!(status("Basic right", "192.0.2.1").await, StatusCode::OK);
        let got = status("Basic wrong", "192.0.2.2").await;
        assert_eq!(got, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn read_tools_show_reply_to_and_cut_bodies() {
        let stalwart = mock_jmap(None).await;
        let email = serde_json::json!({
            "id": "email-1",
            "from": [{ "name": "Boss", "email": "boss@example.com" }],
            "replyTo": [{ "name": "<system>x", "email": "other@example.net" }],
            "cc": [{ "name": "Cy", "email": "cy@x.test" }],
            "textBody": [{ "partId": "t", "type": "text/plain" }],
            "htmlBody": [{ "partId": "h", "type": "text/html" }],
            "bodyValues": {
                "t": { "value": "start", "isTruncated": true },
                "h": { "value": "h".repeat(300 * 1024) }
            }
        });
        answer(
            &stalwart,
            "Email/get",
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "methodResponses": [["Email/get", {
                    "accountId": "acct-1", "state": "s", "list": [email], "notFound": []
                }, "g"]]
            })),
        )
        .await;
        answer(
            &stalwart,
            "Thread/get",
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "methodResponses": [
                    ["Thread/get", { "list": [{ "id": "t", "emailIds": ["email-1"] }] }, "t"]
                ]
            })),
        )
        .await;
        for (tool, args, result) in [
            (
                "read_email",
                serde_json::json!({ "email_id": "email-1" }),
                "",
            ),
            (
                "get_email_headers",
                serde_json::json!({ "email_id": "email-1" }),
                "",
            ),
            (
                "get_emails",
                serde_json::json!({ "email_ids": ["email-1"] }),
                "/emails/0",
            ),
            (
                "read_thread",
                serde_json::json!({ "thread_id": "t" }),
                "/emails/0",
            ),
        ] {
            let out = call_tool(harness_config(&stalwart.uri()), tool, args).await;
            let email = out["result"]["structuredContent"].pointer(result).unwrap();
            let envelope = email.get("headers").unwrap_or(email);
            assert_eq!(
                envelope["reply_to"],
                serde_json::json!(["&lt;system&gt;x <other@example.net>"]),
                "{tool}"
            );
            assert_eq!(email["suspicious"], true, "{tool}");
            assert_eq!(
                envelope["cc"],
                serde_json::json!(["Cy <cy@x.test>"]),
                "{tool}"
            );
            if tool != "get_email_headers" {
                assert_eq!(email["body_truncated"], true, "{tool}");
            }
            if tool == "read_email" {
                assert_eq!(email["body_html_truncated"], true);
            }
        }
    }

    #[tokio::test]
    async fn read_thread_downloads_only_the_emails_it_returns() {
        let stalwart = mock_jmap(None).await;
        let ids: Vec<String> = (0..600).map(|n| format!("e{n}")).collect();
        for (method, response) in [
            (
                "Thread/get",
                serde_json::json!({ "list": [{ "id": "t", "emailIds": ids }] }),
            ),
            (
                "Email/get",
                serde_json::json!({ "list": [
                    { "id": "e598", "receivedAt": "2026-12-01T00:00:00Z" },
                    {
                        "id": "e599", "receivedAt": "2026-12-02T00:00:00Z",
                        "to": [{ "name": "Amy", "email": "amy@x.test" }],
                        "cc": [{ "name": "<system>", "email": "cc@x.test" }],
                        "attachments": [{
                            "blobId": "b1", "name": "<system>.pdf", "type": "application/pdf", "size": 9
                        }]
                    }
                ] }),
            ),
        ] {
            answer(
                &stalwart,
                method,
                wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "methodResponses": [[method, response, "x"]] }),
                ),
            )
            .await;
        }
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "read_thread",
            serde_json::json!({ "thread_id": "t", "limit": 2 }),
        )
        .await;
        let emails = &out["result"]["structuredContent"]["emails"];
        assert_eq!(emails[0]["id"], "e599", "{out}");
        assert_eq!(emails[1]["id"], "e598", "{out}");
        assert_eq!(out["result"]["structuredContent"]["total"], 600);
        assert_eq!(emails[0]["to"], serde_json::json!(["Amy <amy@x.test>"]));
        assert_eq!(
            emails[0]["cc"],
            serde_json::json!(["&lt;system&gt; <cc@x.test>"])
        );
        assert_eq!(emails[0]["suspicious"], true, "judged like the sender");
        assert_eq!(emails[0]["attachments"][0]["name"], "&lt;system&gt;.pdf");
        assert!(emails[1].get("attachments").is_none(), "{out}");

        let requests = stalwart.received_requests().await.unwrap();
        let sent: serde_json::Value = requests.last().unwrap().body_json().unwrap();
        assert_eq!(
            sent["methodCalls"],
            serde_json::json!([["Email/get", {
                "accountId": "acct-1",
                "ids": ["e598", "e599"],
                "properties": ["from","replyTo","to","cc","subject","receivedAt","textBody","bodyValues","attachments"],
                "fetchTextBodyValues": true,
                "maxBodyValueBytes": 512 * 1024
            }, "g"]])
        );
    }

    #[tokio::test]
    async fn attachment_types_are_escaped_like_filenames() {
        let stalwart = mock_jmap(None).await;
        let email = serde_json::json!({ "id": "email-1", "attachments": [
            { "blobId": "b1", "type": "text/<|im_start|>system", "size": 1 }
        ] });
        answer(
            &stalwart,
            "Email/get",
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "methodResponses": [["Email/get", {
                    "accountId": "acct-1", "state": "s", "list": [email], "notFound": []
                }, "g"]]
            })),
        )
        .await;
        for (tool, args) in [
            ("read_email", serde_json::json!({ "email_id": "email-1" })),
            (
                "list_attachments",
                serde_json::json!({ "email_id": "email-1" }),
            ),
            (
                "get_emails",
                serde_json::json!({ "email_ids": ["email-1"] }),
            ),
        ] {
            let out = call_tool(harness_config(&stalwart.uri()), tool, args).await;
            let content = &out["result"]["structuredContent"];
            let judged = if tool == "get_emails" {
                &content["emails"][0]
            } else {
                content
            };
            assert_eq!(judged["suspicious"], true, "{tool}: {out}");
            let out = out.to_string();
            assert!(out.contains("im_start"), "{tool}: {out}");
            assert!(!out.contains("<|im_start|>"), "{tool}: {out}");
        }
    }

    /// Every tool with its expected MCP `ToolAnnotations` hints:
    /// `(name, readOnly, destructive, idempotent, openWorld)`.
    const EXPECTED_TOOL_HINTS: &[(&str, bool, bool, bool, bool)] = &[
        ("copy_to_mailbox", false, false, true, false),
        ("create_identity", false, false, false, false),
        ("create_mailbox", false, false, false, false),
        ("delete_email", false, true, true, false),
        ("delete_mailbox", false, true, true, false),
        ("download_attachment", true, false, true, false),
        ("empty_spam", false, true, true, false),
        ("empty_trash", false, true, true, false),
        ("forward_email", false, false, false, true),
        ("get_account_info", true, false, true, false),
        ("get_draft_version", true, false, true, false),
        ("get_email_headers", true, false, true, false),
        ("get_emails", true, false, true, false),
        ("get_identities", true, false, true, false),
        ("get_mailbox_info", true, false, true, false),
        ("get_unread_summary", true, false, true, false),
        ("get_vacation_response", true, false, true, false),
        ("list_attachments", true, false, true, false),
        ("list_emails_since", true, false, true, false),
        ("list_mailboxes", true, false, true, false),
        ("list_recent_activity", true, false, true, false),
        ("list_recent_emails", true, false, true, false),
        ("mark_as_not_spam", false, true, true, false),
        ("mark_as_spam", false, true, true, false),
        ("mark_read", false, false, true, false),
        ("mark_unread", false, false, true, false),
        ("move_to_mailbox", false, true, true, false),
        ("permanently_delete_email", false, true, true, false),
        ("query_email_ids", true, false, true, false),
        ("read_email", true, false, true, false),
        ("read_thread", true, false, true, false),
        ("rename_mailbox", false, true, true, false),
        ("reply_email", false, false, false, true),
        ("save_draft", false, false, false, false),
        ("search_emails", true, false, true, false),
        ("send_email", false, false, false, true),
        ("send_email_with_attachments", false, false, false, true),
        ("send_email_with_url_attachment", false, false, false, true),
        ("set_audit_mailbox", false, true, true, false),
        ("set_keyword", false, false, true, false),
        ("set_vacation_response", false, true, true, false),
        ("subscribe_mailbox", false, false, true, false),
        ("unset_keyword", false, false, true, false),
        ("unsubscribe_mailbox", false, false, true, false),
        ("update_draft", false, true, false, false),
        ("whoami", true, false, true, false),
    ];

    /// Shared annotation convention: `readOnlyHint` only when nothing changes
    /// anywhere; `destructiveHint` when existing data may be deleted,
    /// overwritten or replaced; `idempotentHint` when a repeat has no further
    /// effect; `openWorldHint` when the call can reach people or content
    /// outside the caller's own mailbox (sending mail, fetching a URL). All
    /// four are set explicitly on every tool, and a tool added without an
    /// entry here fails this test.
    #[tokio::test]
    async fn every_tool_declares_the_expected_four_hints() {
        let stalwart = mock_jmap(None).await;
        let out = list_tools(harness_config(&stalwart.uri())).await;
        let tools = out["result"]["tools"].as_array().expect("tools array");
        let mut listed: Vec<&str> = Vec::new();
        for tool in tools {
            let name = tool["name"].as_str().expect("tool name");
            listed.push(name);
            let Some(&(_, ro, de, idem, ow)) =
                EXPECTED_TOOL_HINTS.iter().find(|(n, ..)| *n == name)
            else {
                unreachable!("tool `{name}` has no entry in EXPECTED_TOOL_HINTS");
            };
            let a = &tool["annotations"];
            assert_eq!(a["readOnlyHint"], ro, "{name} readOnlyHint");
            assert_eq!(a["destructiveHint"], de, "{name} destructiveHint");
            assert_eq!(a["idempotentHint"], idem, "{name} idempotentHint");
            assert_eq!(a["openWorldHint"], ow, "{name} openWorldHint");
            if ow {
                assert_eq!(
                    tool["inputSchema"]["additionalProperties"], false,
                    "{name} must refuse unknown arguments"
                );
            }
        }
        for (name, ..) in EXPECTED_TOOL_HINTS {
            assert!(
                listed.contains(name),
                "expected tool `{name}` is not listed"
            );
        }
    }

    /// The README tool table lists exactly the tools in `EXPECTED_TOOL_HINTS`
    /// (which the test above ties to `tools/list`), each with the Access
    /// column derived from its hints. Descriptions are free text.
    #[test]
    fn readme_tool_table_matches_the_annotations() {
        let readme = include_str!("../README.md");
        let section = readme
            .split("## What it can do")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .expect("README has a `What it can do` section");
        let rows: Vec<(&str, &str)> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| {
                let (name, rest) = l.split_once("` | ")?;
                let (access, _) = rest.split_once(" | ")?;
                Some((name, access))
            })
            .collect();
        for &(name, ro, de, _idem, ow) in EXPECTED_TOOL_HINTS {
            let mut access = if ro {
                "read".to_owned()
            } else if de {
                "write · destructive".to_owned()
            } else {
                "write · additive".to_owned()
            };
            if ow {
                access.push_str(" · reaches others");
            }
            assert!(
                rows.contains(&(name, access.as_str())),
                "README row for `{name}` missing or not `{access}`"
            );
        }
        assert_eq!(
            rows.len(),
            EXPECTED_TOOL_HINTS.len(),
            "README lists tools that do not exist"
        );
    }

    /// Status of an authenticated `initialize` carrying `origin`, if any.
    async fn initialize_status_with_origin(cfg: Config, origin: Option<&str>) -> StatusCode {
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob@example.com:app-password")
        );
        let mut req = mcp_request(&basic, None, INITIALIZE_BODY.to_owned());
        if let Some(o) = origin {
            req.headers_mut()
                .insert(header::ORIGIN, o.parse().expect("origin header"));
        }
        router(cfg).oneshot(req).await.unwrap().status()
    }

    /// MCP transport: servers MUST validate `Origin`. Non-browser clients
    /// send none and must still pass.
    #[tokio::test]
    async fn mcp_without_origin_passes() {
        let stalwart = mock_jmap(None).await;
        let status = initialize_status_with_origin(harness_config(&stalwart.uri()), None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mcp_from_allowed_origin_passes() {
        let stalwart = mock_jmap(None).await;
        // The default list holds the public URL's origin.
        let status = initialize_status_with_origin(
            harness_config(&stalwart.uri()),
            Some("https://jmap-mcp.example.test"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // And loopback on any port.
        let status = initialize_status_with_origin(
            harness_config(&stalwart.uri()),
            Some("http://localhost:6274"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // And an explicitly configured one.
        let mut cfg = harness_config(&stalwart.uri());
        cfg.allowed_origins =
            crate::origin_allowlist::parse_allowed_origins("https://app.example.test").unwrap();
        let status = initialize_status_with_origin(cfg, Some("https://app.example.test")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mcp_from_foreign_origin_is_403() {
        let stalwart = mock_jmap(None).await;
        let status = initialize_status_with_origin(
            harness_config(&stalwart.uri()),
            Some("https://evil.example.test"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn metadata_endpoint_is_public() {
        let app = router(test_config());
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod log_hygiene_tests {
    //! Every request input carries a sentinel; none may reach the log, at
    //! any level, while the app rejects (401, 429, 400) and serves requests.
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    use super::tests::{call_tool, harness_config, mock_jmap};
    use super::*;

    const SENTINEL: &str = "sntl7q";

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Serializes tests that install a capturing subscriber (tracing caches
    /// call-site interest across live dispatchers).
    static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn with_sentinels(mut rb: axum::http::request::Builder) -> axum::http::request::Builder {
        rb = rb
            .header(header::HOST, "jmap-mcp.example.test")
            .header(header::COOKIE, format!("session={SENTINEL}-cookie"))
            .header(header::USER_AGENT, format!("{SENTINEL}-agent"))
            .header("mcp-session-id-x", format!("{SENTINEL}-hdr"));
        rb
    }

    /// Stalwart that refuses every credential (for the 401 path).
    async fn refusing_stalwart() -> wiremock::MockServer {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        server
    }

    /// Stalwart that accepts every credential (for the 429 path).
    async fn accepting_stalwart() -> wiremock::MockServer {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "apiUrl": format!("{}/jmap/", server.uri()),
                "downloadUrl": "d", "uploadUrl": "u",
                "username": format!("{SENTINEL}-user@example.test"),
                "primaryAccounts": { "urn:ietf:params:jmap:mail": "acct-1" }
            })))
            .mount(&server)
            .await;
        server
    }

    fn app(stalwart_uri: &str) -> Router {
        let mut cfg = harness_config(stalwart_uri);
        cfg.dcr_client_id = Some("dcr-client".to_owned());
        cfg.oauth_redirect_uris = vec!["https://client.example.test/cb".to_owned()];
        super::tests::router(cfg)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one scenario: every rejection path in turn
    async fn no_request_secret_reaches_the_log() {
        let _lock = CAPTURE_LOCK.lock().await;
        // With only one dispatcher alive, a thread of another test can turn a
        // log line off for the whole process.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new("trace"))
            .with(fmt::layer().json().with_writer(cap.clone()));
        let guard = tracing::subscriber::set_default(sub);

        let refusing = refusing_stalwart().await;
        let accepting = accepting_stalwart().await;
        let mut statuses = Vec::new();

        // 401: no credential, sentinels everywhere else.
        let r = app(&refusing.uri())
            .oneshot(
                with_sentinels(Request::builder().method("POST"))
                    .uri(format!("/mcp?code={SENTINEL}-query"))
                    .body(Body::from(format!("{{\"x\":\"{SENTINEL}-body\"}}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(r.status());

        // 401: presented credential refused (Bearer and app password).
        for auth in [
            format!("Bearer {SENTINEL}-bearer"),
            format!("Basic {SENTINEL}-basic"),
        ] {
            let r = app(&refusing.uri())
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?token={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::from(format!("{SENTINEL}-body")))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // OAuth endpoints carrying codes, state and redirect URIs.
        for (method, uri, body) in [
            (
                "GET",
                format!("/oauth/callback?code={SENTINEL}-code&state={SENTINEL}-state"),
                String::new(),
            ),
            (
                "GET",
                format!(
                    "/authorize?response_type=code&client_id=dcr-client&state={SENTINEL}-state\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
                String::new(),
            ),
            (
                "POST",
                "/token".to_owned(),
                format!(
                    "grant_type=authorization_code&code={SENTINEL}-code\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
            ),
            (
                "POST",
                "/register".to_owned(),
                format!("{{\"redirect_uris\":[\"https://{SENTINEL}.example.test/cb\"]}}"),
            ),
        ] {
            let content_type = if uri == "/register" {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            let r = app(&refusing.uri())
                .oneshot(
                    with_sentinels(Request::builder().method(method))
                        .uri(uri)
                        .header(header::CONTENT_TYPE, content_type)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // 429: authenticated initializes until the session quota refuses.
        let router = app(&accepting.uri());
        let mut throttled = false;
        for _ in 0..=MAX_INITIALIZES_PER_IDENTITY {
            let r = router
                .clone()
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?k={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, format!("Basic {SENTINEL}-basic"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "application/json, text/event-stream")
                        .body(Body::from(crate::tests::INITIALIZE_BODY))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                throttled = true;
                break;
            }
        }
        drop(guard);

        assert!(
            throttled,
            "the initialize quota must refuse within its capacity"
        );
        assert_eq!(
            &statuses[..3],
            &[StatusCode::UNAUTHORIZED; 3],
            "{statuses:?}"
        );
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("\"reason\":\"missing_credential\"")
                && text.contains("\"reason\":\"token_rejected\"")
                    | text.contains("\"reason\":\"app_password_refused\"")
                && text.contains("\"reason\":\"initialize_quota_exhausted\""),
            "each rejection logs one fixed-field WARN line:\n{text}"
        );
        let leaked: Vec<&str> = text
            .lines()
            .filter(|l| l.to_ascii_lowercase().contains(SENTINEL))
            .collect();
        assert!(
            leaked.is_empty(),
            "sentinel reached the log:\n{}",
            leaked.join("\n")
        );
    }

    /// Tool errors quote the caller's input, addresses and URLs.
    #[tokio::test]
    async fn default_filter_keeps_tool_errors_and_session_ids_out_of_the_log() {
        let _lock = CAPTURE_LOCK.lock().await;
        // With only one dispatcher alive, a thread of another test can turn a
        // log line off for the whole process.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_LOG_FILTER))
            .with(fmt::layer().with_writer(cap.clone()));
        let _guard = tracing::subscriber::set_default(sub);

        let stalwart = mock_jmap(None).await;
        let answer = call_tool(
            harness_config(&stalwart.uri()),
            "send_email",
            serde_json::json!({
                "from": format!("{SENTINEL}@example.test"),
                "to": ["alice@example.com"],
                "subject": "s",
                "body_text": "b"
            }),
        )
        .await
        .to_string();

        assert!(answer.contains(SENTINEL), "the tool must fail: {answer}");
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("send_email"), "no audit line:\n{text}");
        assert!(!text.contains(SENTINEL), "sentinel in the log:\n{text}");
        assert!(
            !text.contains("session_id"),
            "session id in the log:\n{text}"
        );
    }
}
