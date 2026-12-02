// =============================================================================
// NimbusDNS REST API
// =============================================================================
// Axum-based REST API for NimbusDNS administration.
// Endpoints mirror the original API

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use std::net::TcpStream;
use std::time::Duration;

use axum::{
    Router,
    routing::{get, post, delete, patch},
    response::{Json, IntoResponse, Response},
    http::StatusCode,
    extract::{State, Path, Request, Query},
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tower::Service;
use tracing::info;

use nimbus_core::AppState;
use nimbus_core::DnsHandle;

mod auth;
mod ingest;
mod ingest_keys;
mod tls;

/// Path of the client query ingest endpoint. It is authenticated with its own
/// key (see `ingest`), not with an admin session.
const INGEST_PATH: &str = "/api/ingest/client-queries";
/// Collector pairing: exchanges a single-use code for the key (HTTPS only).
const PAIR_PATH: &str = "/api/ingest/pair";

/// Shared application state accessible from API handlers
pub struct ApiState {
    /// Number of queries processed (for stats)
    pub query_count: std::sync::atomic::AtomicU64,
    /// Server start time
    pub start_time: std::time::Instant,
}

impl Default for ApiState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiState {
    pub fn new() -> Self {
        Self {
            query_count: std::sync::atomic::AtomicU64::new(0),
            start_time: std::time::Instant::now(),
        }
    }
}

/// Start the API server
pub async fn serve(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<DnsHandle> {
    let api_state = Arc::new(ApiState::new());
    // Generated collector key lives next to the query database (data volume)
    let key_file = state.config.read().database.nimbus_db.parent()
        .map(|dir| dir.join(ingest_keys::KEY_FILE_NAME));

    let internal_state = Arc::new(InternalState {
        app_state: state.clone(),
        api_state: api_state.clone(),
        auth_rate_limiter: Arc::new(auth::AuthRateLimiter::new(
            state.config.read().webserver.api_rate_limit as usize,
            60, // 1-minute window
        )),
        session_cache: auth::SessionCache::new(),
        ingest: Arc::new(ingest_keys::IngestKeys::load(ingest::key_from_env(), key_file)),
        tls_fingerprint: Arc::new(std::sync::OnceLock::new()),
    });

    let app = build_router(internal_state.clone());

    // Bind and serve - use configured port, listen on all interfaces
    let bind_port = state.config.read().webserver.http_port();
    let addr = SocketAddr::from(([0, 0, 0, 0], bind_port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("API server listening on {}", addr);

    // Optional HTTPS listeners ("NNNNos" ports + tls-cert / tls-key)
    spawn_tls_servers(&internal_state, &app, &shutdown_rx).await;

    serve_rest(app, listener, internal_state, shutdown_rx);
    Ok(DnsHandle::new())
}

/// Build the API + web panel router.
fn build_router(internal_state: Arc<InternalState>) -> Router {
    Router::new()
        // Web panel (public, embedded SPA)
        .route("/", get(web_root))
        .route("/{*path}", get(web_static))

        // Authentication (public)
        .route("/api/auth", post(authenticate))
        .route("/api/auth/setup", post(setup_password))
        .route("/api/auth/session", delete(delete_session))


        // Statistics
        .route("/api/stats", get(get_stats))
        .route("/api/stats/summary", get(get_stats_summary))
        .route("/api/stats/top_clients", get(get_top_clients))
        .route("/api/stats/top_domains", get(get_top_domains))
        .route("/api/stats/top_upstreams", get(get_top_upstreams))
        .route("/api/stats/query_types", get(get_query_types))
        .route("/api/stats/recent_blocked", get(get_recent_blocked))

        // DNS blocking
        .route("/api/dns/benchmark", post(post_dns_benchmark))
        .route("/api/blocking", get(get_blocking_status))
        .route("/api/blocking", post(set_blocking_status))

        // Lists
        .route("/api/allowlist", get(get_allowlist))
        .route("/api/denylist", get(get_denylist))
        .route("/api/allowlist", post(add_to_allowlist))
        .route("/api/denylist", post(add_to_denylist))
        .route("/api/allowlist/{id}", delete(remove_from_allowlist))
        .route("/api/denylist/{id}", delete(remove_from_denylist))

        // Domains
        .route("/api/domains", get(get_domains))

        // Groups
        .route("/api/groups", get(get_groups))
        .route("/api/groups", post(create_group))

        // Clients
        .route("/api/clients", get(get_clients))

        // Adlists
        .route("/api/adlists", get(get_adlists))
        .route("/api/blocklist", get(get_blocklist_status))
        .route("/api/blocklist", post(post_blocklist_add))
        .route("/api/blocklist/entries", get(get_blocklist_entries))
        .route("/api/blocklist/refresh", post(post_blocklist_refresh))
        .route("/api/blocklist/{domain}", delete(delete_blocklist_entry))

        // Database
        .route("/api/database", get(get_database_info))

        // Query log
        .route("/api/queries", get(get_queries))
        .route("/api/queries/suggestions", get(get_queries_suggestions))
        .route("/api/history", get(get_history))

        // Client queries imported from an upstream resolver (e.g. AD DNS)
        .route("/api/client-queries", get(get_client_queries))
        .route("/api/client-queries/top_clients", get(get_client_query_top_clients))
        .route(INGEST_PATH, post(post_ingest_client_queries))
        .route(PAIR_PATH, post(post_ingest_pair))
        .route("/api/ingest/status", get(get_ingest_status))
        .route("/api/ingest/setup", post(post_ingest_setup))
        .route("/api/ingest/rotate", post(post_ingest_rotate))

        // Network
        .route("/api/network", get(get_network))

        // Info / Health
        .route("/api/version", get(get_version))
        .route("/api/info", get(get_info))
        .route("/api/info/system", get(get_system_info))
        .route("/api/health", get(get_health))

        // Config
        .route("/api/config", get(get_config))
        .route("/api/config", patch(update_config))
        .route("/api/config/{element}", get(get_config_element))
        .route("/api/config/_properties", get(get_config_properties))

        // DHCP
        .route("/api/dhcp", get(get_dhcp_status))
        .route("/api/dhcp/leases", get(get_dhcp_leases))

        // Logs
        .route("/api/logs", get(get_logs))

        // Endpoints list
        .route("/api/endpoints", get(get_endpoints))

        .layer(AuthLayer::new(internal_state.clone()))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(internal_state)
}

/// Run the plain-HTTP server and the hourly cleanup task.
fn serve_rest(
    app: Router,
    listener: tokio::net::TcpListener,
    internal_state: Arc<InternalState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    // Clone shutdown receiver for the cleanup task
    let cleanup_shutdown = shutdown_rx.clone();
    // Internal state for the cleanup task (has session_cache)
    let cleanup_state = internal_state;

    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let mut rx = shutdown_rx;
                rx.changed().await.ok();
                info!("API server shutting down...");
            })
            .await
            .ok();
    });

    // -- Background session cleanup + query retention --------------------
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600)); // hourly
        let mut rx = cleanup_shutdown;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    // Clean expired sessions (DB)
                    let db = cleanup_state.app_state.database.nimbus_db.clone();
                    if let Err(e) = tokio::task::spawn_blocking(move || db.cleanup_expired_sessions())
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.map_err(|e| e.to_string()))
                    {
                        tracing::warn!("Session cleanup error: {}", e);
                    }
                    // Clean expired sessions from the in-memory cache too
                    cleanup_state.session_cache.remove_expired(chrono::Utc::now().timestamp());
                    // Delete old queries based on retention config (only if logging is enabled).
                    // Extract values out of the !Send read guard before the `.await` below.
                    let (query_log, retention) = {
                        let cfg = cleanup_state.app_state.config.read();
                        (cfg.dns.query_log, cfg.dns.query_retention)
                    };
                    if query_log && retention > 0 {
                        let db = cleanup_state.app_state.database.nimbus_db.clone();
                        if let Err(e) = tokio::task::spawn_blocking(move || db.delete_old_queries(retention as i64))
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| e.to_string()))
                        {
                            tracing::warn!("Query retention cleanup error: {}", e);
                        }
                    }
                    // Imported client queries follow the same retention period
                    if retention > 0 {
                        let db = cleanup_state.app_state.database.nimbus_db.clone();
                        if let Err(e) = tokio::task::spawn_blocking(move || {
                            db.delete_loopback_client_queries()?;
                            db.delete_old_client_queries(retention as i64)
                        })
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| e.to_string()))
                        {
                            tracing::warn!("Client query retention cleanup error: {}", e);
                        }
                    }
                    // Clean stale overTime client histories
                    cleanup_state.app_state.over_time.cleanup_stale_clients();
                }
                _ = rx.changed() => {
                    tracing::info!("Cleanup task shutting down...");
                    break;
                }
            }
        }
    });
}

/// Serve `app` over TLS on every HTTPS port in `webserver.ports`.
/// Misconfiguration is logged and skipped; plain HTTP keeps working.
async fn spawn_tls_servers(internal: &Arc<InternalState>, app: &Router, shutdown_rx: &watch::Receiver<bool>) {
    let (ports, cert, key) = {
        let cfg = internal.app_state.config.read();
        let ports: Vec<u16> = cfg.webserver.parsed_ports().iter()
            .filter(|p| p.is_tls())
            .map(|p| p.port())
            .collect();
        (ports, cfg.webserver.tls_cert.clone(), cfg.webserver.tls_key.clone())
    };
    if ports.is_empty() {
        return;
    }
    let (Some(cert), Some(key)) = (cert, key) else {
        tracing::warn!("HTTPS port(s) {:?} configured but tls-cert / tls-key are not set; HTTPS disabled", ports);
        return;
    };
    let config = match tls::load_server_config(&cert, &key) {
        Ok((c, fingerprint)) => {
            let _ = internal.tls_fingerprint.set(fingerprint);
            Arc::new(c)
        }
        Err(e) => {
            tracing::error!("HTTPS disabled: {}", e);
            return;
        }
    };
    // Requests that arrived over TLS carry this marker; collector setup and
    // pairing are refused without it.
    let app = app.clone().layer(axum::Extension(ViaTls));
    for port in ports {
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        let tcp = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("HTTPS: cannot bind {}: {}", addr, e);
                continue;
            }
        };
        let listener = match tls::TlsListener::spawn(tcp, config.clone()) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("HTTPS: listener on {} failed: {}", addr, e);
                continue;
            }
        };
        info!("HTTPS API server listening on {}", addr);
        let app = app.clone();
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    rx.changed().await.ok();
                })
                .await
                .ok();
        });
    }
}

// =============================================================================
// Internal state combining app state + API state
// =============================================================================

#[derive(Clone)]
struct InternalState {
    app_state: Arc<AppState>,
    api_state: Arc<ApiState>,
    auth_rate_limiter: Arc<auth::AuthRateLimiter>,
    /// In-memory session cache (avoids SQLite on every authenticated request)
    session_cache: auth::SessionCache,
    /// Collector key, pairing codes and ingest rate limit
    ingest: Arc<ingest_keys::IngestKeys>,
    /// SHA-256 of the HTTPS certificate (set when HTTPS is serving)
    tls_fingerprint: Arc<std::sync::OnceLock<String>>,
}

/// Request extension added by the HTTPS listeners.
#[derive(Clone, Copy)]
struct ViaTls;

// =============================================================================
// API Response helpers
// =============================================================================

fn api_ok<T: Serialize>(data: T) -> (StatusCode, Json<serde_json::Value>) {
    let response = serde_json::json!({
        "data": data,
        "timestamp": chrono::Utc::now().timestamp(),
    });
    (StatusCode::OK, Json(response))
}

fn api_err(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    let error = serde_json::json!({
        "error": msg,
        "code": status.as_u16(),
    });
    (status, Json(error))
}

/// Run a blocking database call on the blocking thread pool so async worker
/// threads (which also serve DNS on the same tokio runtime) are never stalled
/// by synchronous SQLite I/O — rusqlite's `Connection` is a blocking API.
async fn db_blocking<F, T, E>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, E> + Send + 'static,
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct StatsSummary {
    total_queries: i64,
    blocked_queries: i64,
    percent_blocked: f64,
    cached_queries: i64,
    forwarded_queries: i64,
    query_per_second: f64,
    uptime_seconds: u64,
}

#[derive(Serialize)]
struct VersionInfo {
    version: String,
    branch: String,
    hash: String,
    rust_version: String,
}

#[derive(Serialize)]
struct HealthInfo {
    status: String,
    database: bool,
    upstreams: u64,
    cache_entries: usize,
}

// =============================================================================
// Web Panel Handlers (embedded SPA)
// =============================================================================

async fn web_root() -> axum::response::Response {
    nimbus_web::serve_file("index.html")
}

async fn web_static(path: axum::extract::Path<String>) -> axum::response::Response {
    nimbus_web::serve_file(&path.0)
}

// =============================================================================
// Auth Middleware
// =============================================================================

/// Auth middleware as a tower Layer.
/// All routes except `/api/auth*` require a valid session.
#[derive(Clone)]
struct AuthLayer {
    state: Arc<InternalState>,
}

impl AuthLayer {
    fn new(state: Arc<InternalState>) -> Self {
        Self { state }
    }
}

impl<S> tower::Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, service: S) -> Self::Service {
        AuthService {
            inner: service,
            state: self.state.clone(),
        }
    }
}

/// Auth middleware service that wraps inner routes.
#[derive(Clone)]
pub struct AuthService<S> {
    inner: S,
    state: Arc<InternalState>,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for AuthService<S>
where
    S: Service<axum::http::Request<ReqBody>, Response = Response, Error = std::convert::Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        let state = self.state.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let path = req.uri().path().to_string();

            // Only protect /api/* endpoints (web panel is public)
            // Skip auth for /api/auth/* and public info endpoints
            // The ingest endpoint checks its own key in the handler.
            if path.starts_with("/api/") && !path.starts_with("/api/auth/") && path != "/api/auth"
                && path != "/api/info" && path != "/api/version" && path != "/api/health"
                && path != INGEST_PATH && path != PAIR_PATH {
                let password_hash = &state.app_state.config.read().webserver.password_hash;
                if auth::is_auth_enabled(password_hash) {
                    let sid = match auth::extract_sid_from_headers(req.headers()) {
                        Some(s) => s,
                        None => {
                            return Ok(auth::AuthError::Unauthorized.into_response());
                        }
                    };
                    if let Err(e) = state.session_cache.validate(&state.app_state.database.nimbus_db, &sid) {
                        return Ok(e.into_response());
                    }
                }
            }

            inner.call(req).await
        })
    }
}

// =============================================================================
// Route Handlers
// =============================================================================

async fn get_stats(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    // Use the O(1) in-memory atomic counters (overTime) instead of 4 full
    // table COUNT(*) scans on every dashboard load.
    let snap = state.app_state.over_time.get_snapshot();
    let total = snap.total_queries.max(0) as u64;
    let blocked = snap.blocked_queries.max(0) as u64;
    let cached = snap.cached_queries.max(0) as u64;
    let forwarded = snap.forwarded_queries.max(0) as u64;

    let percent = if total > 0 {
        (blocked as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    api_ok(StatsSummary {
        total_queries: total as i64,
        blocked_queries: blocked as i64,
        percent_blocked: percent,
        cached_queries: cached as i64,
        forwarded_queries: forwarded as i64,
        query_per_second: snap.queries_per_second,
        uptime_seconds: snap.uptime_seconds,
    })
}

async fn get_stats_summary(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    let snap = state.app_state.over_time.get_snapshot();
    api_ok(serde_json::json!({
        "total_queries": snap.total_queries,
        "blocked_queries": snap.blocked_queries,
        "cached_queries": snap.cached_queries,
        "forwarded_queries": snap.forwarded_queries,
        "percent_blocked": if snap.total_queries > 0 { snap.blocked_queries as f64 / snap.total_queries as f64 * 100.0 } else { 0.0 },
        "query_per_second": snap.queries_per_second,
        "uptime_seconds": snap.uptime_seconds,
    }))
}

async fn get_top_clients(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_top_clients(10))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_top_domains(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_top_domains(10))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_top_upstreams(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_top_upstreams(10))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_query_types(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_query_type_distribution())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_recent_blocked(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_recent_blocked(20))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

/// POST /api/dns/benchmark - measure TCP latency to a DNS server.
/// Runs on the blocking pool so a slow/unreachable target (up to 3s per
/// attempt) never stalls a tokio worker thread that is also serving DNS.
async fn post_dns_benchmark(
    Json(body): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let port = body.get("port").and_then(|v| v.as_u64()).unwrap_or(853);
    if ip.is_empty() {
        return api_ok(serde_json::json!({"error": "ip required"}));
    }
    let result = tokio::task::spawn_blocking(move || {
        let start = std::time::Instant::now();
        match TcpStream::connect_timeout(
            &format!("{}:{}", ip, port).parse().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
            Duration::from_secs(3),
        ) {
            Ok(_) => Some(start.elapsed().as_millis() as u64),
            Err(_) => None,
        }
    })
    .await
    .unwrap_or(None);

    match result {
        Some(ms) => api_ok(serde_json::json!({"latency_ms": ms})),
        None => api_ok(serde_json::json!({"latency_ms": null, "error": "timeout"})),
    }
}

async fn get_blocking_status(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    let mode = state.app_state.config.read().dns.blocking_mode;
    use nimbus_core::config::BlockingMode;
    api_ok(serde_json::json!({
        "blocking": mode,
        "enabled": mode != BlockingMode::Disabled
    }))
}

/// Request body for adding a domain to a list
#[derive(Debug, Deserialize)]
pub struct AddDomainRequest {
    pub domain: String,
    pub comment: Option<String>,
}

/// Request body for creating a group
#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: Option<String>,
}

async fn get_allowlist(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let items = db_blocking(move || db.get_domainlist(0))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_denylist(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let items = db_blocking(move || db.get_domainlist(1))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

/// Reload the blocking engine after list mutations (spawn_blocking for SQLite)
/// Apply a single-domain mutation to the in-memory blocking lists instead of
/// reloading the entire gravity table (100k+ rows) per API change (C2).
fn apply_blocking_delta(
    state: &InternalState,
    action: BlockingDelta,
    domain: &str,
) {
    if let Some(ref engine) = state.app_state.blocking {
        let engine = engine.clone();
        let domain = domain.to_string();
        tokio::task::spawn_blocking(move || {
            let lists_arc = engine.lists();
            let mut lists = lists_arc.write();
            match action {
                BlockingDelta::AddAllow => lists.add_allow_domain(&domain),
                BlockingDelta::RemoveAllow => lists.remove_allow_domain(&domain),
                BlockingDelta::AddDeny => lists.add_deny_domain(&domain),
                BlockingDelta::RemoveDeny => lists.remove_deny_domain(&domain),
                BlockingDelta::AddGravity => lists.add_gravity_domain(&domain),
                BlockingDelta::RemoveGravity => lists.remove_gravity_domain(&domain),
            }
            tracing::debug!("Blocking delta applied: {:?} {}", action, domain);
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum BlockingDelta {
    AddAllow,
    RemoveAllow,
    AddDeny,
    RemoveDeny,
    AddGravity,
    RemoveGravity,
}

async fn add_to_allowlist(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<AddDomainRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let domain = body.domain.clone();
    let comment = body.comment.clone();
    let id = db_blocking(move || db.add_domainlist(0, &domain, comment.as_deref()))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    apply_blocking_delta(&state, BlockingDelta::AddAllow, &body.domain);
    Ok(api_ok(serde_json::json!({"status": "added", "id": id})))
}

async fn add_to_denylist(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<AddDomainRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let domain = body.domain.clone();
    let comment = body.comment.clone();
    let id = db_blocking(move || db.add_domainlist(1, &domain, comment.as_deref()))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    apply_blocking_delta(&state, BlockingDelta::AddDeny, &body.domain);
    Ok(api_ok(serde_json::json!({"status": "added", "id": id})))
}

async fn remove_from_allowlist(
    State(state): State<Arc<InternalState>>,
    Path(id): Path<i32>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // Resolve the domain from the DB so we can remove it from memory too
    let gravity = state.app_state.database.gravity.clone();
    let domain = db_blocking(move || gravity.get_domainlist(0))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?
        .into_iter().find(|e| e.id == id).map(|e| e.domain);
    let gravity = state.app_state.database.gravity.clone();
    db_blocking(move || gravity.remove_domainlist(id))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    if let Some(d) = domain {
        apply_blocking_delta(&state, BlockingDelta::RemoveAllow, &d);
    }
    Ok(api_ok(serde_json::json!({"status": "removed"})))
}

async fn remove_from_denylist(
    State(state): State<Arc<InternalState>>,
    Path(id): Path<i32>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let gravity = state.app_state.database.gravity.clone();
    let domain = db_blocking(move || gravity.get_domainlist(1))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?
        .into_iter().find(|e| e.id == id).map(|e| e.domain);
    let gravity = state.app_state.database.gravity.clone();
    db_blocking(move || gravity.remove_domainlist(id))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    if let Some(d) = domain {
        apply_blocking_delta(&state, BlockingDelta::RemoveDeny, &d);
    }
    Ok(api_ok(serde_json::json!({"status": "removed"})))
}

async fn get_domains(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // Combine all domainlist types
    let db = state.app_state.database.gravity.clone();
    let all = db_blocking::<_, _, nimbus_core::database::DatabaseError>(move || {
        let mut all = Vec::new();
        for dtype in 0..=3 {
            all.extend(db.get_domainlist(dtype)?);
        }
        Ok(all)
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(all))
}

async fn get_groups(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let items = db_blocking(move || db.get_groups())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn create_group(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let name = body.name.clone();
    let description = body.description.clone();
    let id = db_blocking(move || db.create_group(&name, description.as_deref()))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({"status": "created", "id": id})))
}

async fn get_clients(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let items = db_blocking(move || db.get_clients())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_adlists(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let db = state.app_state.database.gravity.clone();
    let items = db_blocking(move || db.get_adlists())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

async fn get_database_info(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    let cfg = state.app_state.config.read();
    api_ok(serde_json::json!({
        "gravity": cfg.database.gravity_db.display().to_string(),
        "nimbus": cfg.database.nimbus_db.display().to_string(),
    }))
}

/// Query parameters for /api/queries
#[derive(Debug, Default, serde::Deserialize)]
pub struct QueriesParams {
    pub domain: Option<String>,
    pub client: Option<String>,
    pub status: Option<i32>,
    pub from: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

async fn get_queries(
    State(state): State<Arc<InternalState>>,
    Query(params): Query<QueriesParams>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let filter = nimbus_core::database::queries::QueryFilter {
        domain: params.domain,
        client: params.client,
        status: params.status,
        from: params.from,
        until: params.until,
        // Negative limit would become SQLite `LIMIT -5` = unlimited (B11).
        limit: params.limit.unwrap_or(100).clamp(1, 1000),
        offset: params.offset.unwrap_or(0).max(0),
    };

    let db = state.app_state.database.nimbus_db.clone();
    let limit = filter.limit;
    let offset = filter.offset;
    let (entries, total) = db_blocking(move || db.get_queries(&filter))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({
        "entries": entries,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// Query parameters for /api/client-queries
#[derive(Debug, Default, serde::Deserialize)]
pub struct ClientQueriesParams {
    pub client: Option<String>,
    pub domain: Option<String>,
    pub qtype: Option<i32>,
    pub status: Option<String>,
    pub from: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// GET /api/client-queries - client queries imported from an upstream
/// resolver, newest first. Filter by client IP (exact, or prefix) and domain.
async fn get_client_queries(
    State(state): State<Arc<InternalState>>,
    Query(params): Query<ClientQueriesParams>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let filter = nimbus_core::database::client_queries::ClientQueryFilter {
        client: params.client,
        domain: params.domain,
        query_type: params.qtype,
        status: params.status,
        from: params.from,
        until: params.until,
        limit: params.limit.unwrap_or(100).clamp(1, 1000),
        offset: params.offset.unwrap_or(0).max(0),
    };
    let (limit, offset) = (filter.limit, filter.offset);
    let db = state.app_state.database.nimbus_db.clone();
    let (entries, total) = db_blocking(move || db.get_client_queries(&filter))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({
        "entries": entries,
        "total": total,
        "limit": limit,
        "offset": offset,
        "ingest_enabled": state.ingest.current().is_some(),
    })))
}

/// GET /api/client-queries/top_clients - most active real clients (from the
/// collector) in the last 24 hours. The Overview uses it in place of the
/// native top clients, which only see the forwarding DNS server.
async fn get_client_query_top_clients(
    State(state): State<Arc<InternalState>>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let since = chrono::Utc::now().timestamp() - 86_400;
    let db = state.app_state.database.nimbus_db.clone();
    let items = db_blocking(move || db.get_top_client_query_clients(since, 10))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(items))
}

/// POST /api/ingest/client-queries - batch import from a collector.
/// The body is parsed only after the key check, so unauthenticated callers
/// learn nothing about the expected payload.
async fn post_ingest_client_queries(
    State(state): State<Arc<InternalState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let current_key = state.ingest.current();
    ingest::check_key(&headers, current_key.as_deref())
        .map_err(|(status, msg)| api_err(status, msg))?;

    let batch: ingest::IngestBatch = serde_json::from_slice(&body)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &format!("Invalid JSON: {}", e)))?;
    if batch.events.len() > ingest::MAX_EVENTS_PER_BATCH {
        return Err(api_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("At most {} events per request", ingest::MAX_EVENTS_PER_BATCH),
        ));
    }

    let source = ingest::clean_source(batch.source.as_deref());
    let now = chrono::Utc::now().timestamp();
    let received = batch.events.len();
    let mut rows = Vec::with_capacity(received);
    let mut rejected = 0usize;
    let mut skipped = 0usize;
    for event in &batch.events {
        match ingest::validate_event(event, source.as_deref(), now) {
            // The DNS server's own lookups (e.g. an FSSO agent on the DC)
            Ok(row) if ingest::is_own_query(&row.client) => skipped += 1,
            Ok(row) => rows.push(row),
            Err(reason) => {
                rejected += 1;
                tracing::debug!("Rejected client query event {:?}: {}", event.id, reason);
            }
        }
    }
    let valid = rows.len();
    // Bound how fast a key holder can grow the table. The collector keeps its
    // bookmark on 429 and retries, so nothing is lost.
    if !state.ingest.allow_events(received as u64, now) {
        return Err(api_err(StatusCode::TOO_MANY_REQUESTS, "Ingest rate limit reached, retry later"));
    }
    let db = state.app_state.database.nimbus_db.clone();
    let inserted = db_blocking(move || db.insert_client_queries(&rows))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    if rejected > 0 {
        tracing::warn!("Client query ingest from {:?}: {} of {} events rejected", source, rejected, received);
    }
    Ok(api_ok(serde_json::json!({
        "received": received,
        "inserted": inserted,
        "duplicates": valid - inserted,
        "rejected": rejected,
        "skipped": skipped,
    })))
}

/// Why collector setup is not available on this request, if it is not.
/// Setup reveals a pairing code that unlocks the collector key, so it needs a
/// panel password (otherwise anyone on the network is "logged in") and an
/// HTTPS connection (otherwise the code crosses the network in clear text).
fn collector_setup_blocker(state: &InternalState, via_tls: bool) -> Option<&'static str> {
    let password_hash = state.app_state.config.read().webserver.password_hash.clone();
    if !auth::is_auth_enabled(&password_hash) {
        return Some("password");
    }
    if state.tls_fingerprint.get().is_none() {
        return Some("https_off");
    }
    if !via_tls {
        return Some("not_https");
    }
    None
}

/// GET /api/ingest/status - what the panel needs to offer collector setup.
async fn get_ingest_status(
    State(state): State<Arc<InternalState>>,
    req: Request,
) -> (StatusCode, Json<serde_json::Value>) {
    let via_tls = req.extensions().get::<ViaTls>().is_some();
    let https_port = state.app_state.config.read().webserver.parsed_ports().iter()
        .find(|p| p.is_tls())
        .map(|p| p.port());
    api_ok(serde_json::json!({
        "enabled": state.ingest.current().is_some(),
        "from_env": state.ingest.is_from_env(),
        "https_port": https_port,
        "fingerprint": state.tls_fingerprint.get(),
        "blocker": collector_setup_blocker(&state, via_tls),
    }))
}

/// POST /api/ingest/setup - create (if needed) the collector key and a
/// single-use pairing code, and return the one-line install command.
async fn post_ingest_setup(
    State(state): State<Arc<InternalState>>,
    req: Request,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let via_tls = req.extensions().get::<ViaTls>().is_some();
    if let Some(blocker) = collector_setup_blocker(&state, via_tls) {
        return Err(api_err(StatusCode::FORBIDDEN, blocker));
    }
    let host = req.headers().get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(ingest_keys::host_from_header)
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Invalid Host header"))?;
    let port = req.headers().get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(443);
    let keys = state.ingest.clone();
    db_blocking(move || keys.ensure())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let now = chrono::Utc::now().timestamp();
    let (code, expires_at) = state.ingest.new_pairing_code(now);
    let fingerprint = state.tls_fingerprint.get().cloned().unwrap_or_default();
    let (repo, git_ref) = ingest_keys::collector_source();
    let command = ingest_keys::collector_command(&repo, &git_ref, &host, port, &fingerprint, &code);
    Ok(api_ok(serde_json::json!({
        "command": command,
        "expires_at": expires_at,
        "server": format!("https://{}:{}", host, port),
        "fingerprint": fingerprint,
        "source": format!("{}@{}", repo, git_ref),
    })))
}

/// POST /api/ingest/rotate - replace the collector key (HTTPS + password).
async fn post_ingest_rotate(
    State(state): State<Arc<InternalState>>,
    req: Request,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let via_tls = req.extensions().get::<ViaTls>().is_some();
    if let Some(blocker) = collector_setup_blocker(&state, via_tls) {
        return Err(api_err(StatusCode::FORBIDDEN, blocker));
    }
    let keys = state.ingest.clone();
    db_blocking(move || keys.rotate())
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, &e))?;
    Ok(api_ok(serde_json::json!({ "status": "rotated" })))
}

/// POST /api/ingest/pair - collector installer exchanges a pairing code for
/// the key. HTTPS only; no session (the code is the credential).
async fn post_ingest_pair(
    State(state): State<Arc<InternalState>>,
    req: Request,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    if req.extensions().get::<ViaTls>().is_none() {
        return Err(api_err(StatusCode::FORBIDDEN, "Pairing is only available over HTTPS"));
    }
    let body = axum::body::to_bytes(req.into_body(), 4096)
        .await
        .map_err(|_| api_err(StatusCode::BAD_REQUEST, "Invalid body"))?;
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_string))
        .unwrap_or_default();
    match state.ingest.redeem(&code, chrono::Utc::now().timestamp()) {
        Some(key) => Ok(api_ok(serde_json::json!({ "key": &*key }))),
        None => Err(api_err(StatusCode::UNAUTHORIZED, "Invalid or expired pairing code")),
    }
}

/// Query parameters for /api/queries/suggestions
#[derive(Debug, serde::Deserialize)]
pub struct SuggestionsParams {
    pub q: Option<String>,
    pub field: Option<String>,
}

async fn get_queries_suggestions(
    State(state): State<Arc<InternalState>>,
    Query(params): Query<SuggestionsParams>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let query = params.q.unwrap_or_default();
    let field = params.field.as_deref().unwrap_or("domain");
    let limit = 10;

    match field {
        "domain" => {
            let db = state.app_state.database.nimbus_db.clone();
            let items = db_blocking(move || db.get_domain_suggestions(&query, limit))
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
            Ok(api_ok(items))
        }
        "client" => {
            let db = state.app_state.database.nimbus_db.clone();
            let items = db_blocking(move || db.get_client_suggestions(&query, limit))
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
            Ok(api_ok(items))
        }
        _ => Err(api_err(StatusCode::BAD_REQUEST, "field must be 'domain' or 'client'")),
    }
}

async fn get_history(
    State(state): State<Arc<InternalState>>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // Use overTime in-memory data for real-time stats
    let slots = state.app_state.over_time.get_history();
    if !slots.is_empty() {
        return Ok(api_ok(slots));
    }
    // Fallback to DB query if overTime is empty (e.g., fresh start)
    let db = state.app_state.database.nimbus_db.clone();
    let slots = db_blocking(move || db.get_query_history())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(slots))
}

async fn get_network() -> (StatusCode, Json<serde_json::Value>) {
    api_ok(Vec::<String>::new())
}

async fn get_version() -> (StatusCode, Json<serde_json::Value>) {
    api_ok(VersionInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        branch: "main".to_string(),
        hash: "rust-port".to_string(),
        rust_version: "1.96".to_string(),
    })
}

async fn get_info(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    api_ok(serde_json::json!({
        "hostname": nimbus_core::hostname(),
        "uptime_seconds": state.api_state.start_time.elapsed().as_secs(),
        "rust_version": "1.96",
        "features": {
            "dot": true,
            "blocking": true,
        },
        "password_set": state.app_state.config.read().webserver.password_hash.as_ref().is_some_and(|h| !h.is_empty())
    }))
}

/// GET /api/info/system - container resource usage (CPU/RAM via cgroup)
async fn get_system_info() -> (StatusCode, Json<serde_json::Value>) {
    // Read memory and CPU in a blocking task to avoid blocking the async runtime
    let (mem_bytes, mem_limit, cpu_pct) = tokio::task::spawn_blocking(|| {
        let mem_bytes = std::fs::read_to_string("/sys/fs/cgroup/memory.current").ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| {
                std::fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes").ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            });
        let mem_limit = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()
            .and_then(|s| s.trim().to_string().parse::<u64>().ok())
            .or_else(|| {
                std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes").ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            });

        let read_cpu = || -> std::io::Result<u64> {
            let s = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat")?;
            s.lines()
                .find(|l| l.starts_with("usage_usec"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "cpu.stat"))
        };
        let cpu_pct = (|| -> Option<f64> {
            let u1 = read_cpu().ok()?;
            std::thread::sleep(std::time::Duration::from_millis(200));
            let u2 = read_cpu().ok()?;
            let dt = 200_000.0;
            let du = (u2 - u1) as f64;
            Some((du / dt * 100.0).clamp(0.0, 100.0))
        })();

        (mem_bytes, mem_limit, cpu_pct)
    }).await.unwrap_or((None, None, None));

    api_ok(serde_json::json!({
        "memory_bytes": mem_bytes,
        "memory_limit_bytes": mem_limit,
        "cpu_percent": cpu_pct,
    }))
}

async fn get_health(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    // Actually probe the DB instead of always reporting healthy (B9).
    let db = state.app_state.database.nimbus_db.clone();
    let db_ok = db_blocking(move || db.todays_queries()).await.is_ok();
    let status = if db_ok { "healthy" } else { "degraded" };
    api_ok(HealthInfo {
        status: status.to_string(),
        database: db_ok,
        upstreams: state.app_state.config.read().dns.upstreams.len() as u64,
        cache_entries: 0,
    })
}

/// POST /api/auth/setup - set initial password (first-time setup)
async fn setup_password(
    State(state): State<Arc<InternalState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<auth::AuthRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // If password is already set, require a valid session to change it
    // (clone the hash first so the config read guard is dropped before any
    // `.await` — parking_lot guards are !Send, so holding one across an await
    // would make the handler future non-Send and fail to compile).
    let password_hash = state.app_state.config.read().webserver.password_hash.clone();
    if auth::is_auth_enabled(&password_hash) {
        let sid = auth::extract_sid_from_headers(&headers)
            .ok_or_else(|| api_err(StatusCode::UNAUTHORIZED, "Authentication required"))?;
        let db = state.app_state.database.nimbus_db.clone();
        let sid_clone = sid.clone();
        tokio::task::spawn_blocking(move || auth::validate_session(&db, &sid_clone))
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
            .map_err(|_| api_err(StatusCode::UNAUTHORIZED, "Authentication required"))?;
    }
    let password = body.password.as_deref().unwrap_or("").to_string();
    if password.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Password cannot be empty"));
    }
    // Argon2 hashing is memory-hard and takes ~50-100ms — never run it on an
    // async worker thread.
    let hashed = tokio::task::spawn_blocking(move || auth::hash_password(&password))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    // Scoped block: the config write guard is !Send, so it must be dropped
    // before the next `.await` (the spawn_blocking write below).
    let cfg_clone = {
        let mut config = state.app_state.config.write();
        config.webserver.password_hash = Some(hashed);
        config.clone()
    };
    // Write to config file (blocking fs I/O)
    let path = state.app_state.config_path.clone();
    let write_result = tokio::task::spawn_blocking(move || write_config_file(&cfg_clone, &path))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    write_result.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({"status": "password_set"})))
}

async fn authenticate(
    State(state): State<Arc<InternalState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<auth::AuthRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), auth::AuthError> {
    // Get client IP for rate limiting
    let client_ip = headers
        .get("X-Forwarded-For")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers.get("X-Real-IP")
                .and_then(|v| v.to_str().ok())
        })
        .unwrap_or("unknown")
        .to_string();

    // Rate limiting check
    if !state.auth_rate_limiter.check(&client_ip) {
        return Err(auth::AuthError::RateLimited);
    }

    // Verify password (if auth is enabled). Argon2 verification is
    // memory-hard — run it on the blocking pool, not an async worker.
    let password_hash = state.app_state.config.read().webserver.password_hash.clone();
    let password = body.password.as_deref().unwrap_or("").to_string();
    if auth::is_auth_enabled(&password_hash)
        && !tokio::task::spawn_blocking(move || auth::verify_password(&password, &password_hash))
            .await
            .unwrap_or(false)
    {
        return Err(auth::AuthError::InvalidCredentials);
    }

    // Create session (minimum 60 seconds)
    let timeout = state.app_state.config.read().webserver.session_timeout.max(60);
    let db = state.app_state.database.nimbus_db.clone();
    let client_ip_db = client_ip.clone();
    let sid = tokio::task::spawn_blocking(move || {
        auth::create_session(&db, Some(&client_ip_db), None, timeout)
    })
    .await
    .map_err(|e| auth::AuthError::Internal(e.to_string()))??;

    // Cache the new session in memory
    let db = state.app_state.database.nimbus_db.clone();
    let sid_db = sid.clone();
    let session = tokio::task::spawn_blocking(move || db.get_session(&sid_db))
        .await
        .map_err(|e| auth::AuthError::Internal(e.to_string()))?
        .map_err(auth::AuthError::from)?
        .ok_or(auth::AuthError::Unauthorized)?;
    state.session_cache.insert(&session);

    // Clear rate limit on success
    state.auth_rate_limiter.record_success(&client_ip);

    Ok(api_ok(serde_json::json!({
        "session": {
            "sid": sid,
            "valid": true,
        }
    })))
}

async fn delete_session(
    State(state): State<Arc<InternalState>>,
    req: Request,
) -> Result<(StatusCode, Json<serde_json::Value>), auth::AuthError> {
    // Extract SID from request headers
    let sid = auth::extract_sid_from_headers(req.headers())
        .ok_or(auth::AuthError::Unauthorized)?;

    // Validate the session via the cache (also removes from cache on logout)
    let cache = state.session_cache.clone();
    let db = state.app_state.database.nimbus_db.clone();
    let sid_validate = sid.clone();
    tokio::task::spawn_blocking(move || cache.validate(&db, &sid_validate))
        .await
        .map_err(|e| auth::AuthError::Internal(e.to_string()))??;

    // Delete the session
    let db = state.app_state.database.nimbus_db.clone();
    let sid_delete = sid.clone();
    tokio::task::spawn_blocking(move || db.delete_session(&sid_delete))
        .await
        .map_err(|e| auth::AuthError::Internal(e.to_string()))?
        .map_err(auth::AuthError::from)?;
    state.session_cache.remove(&sid);

    Ok(api_ok(serde_json::json!({"status": "logged_out"})))
}

// =============================================================================
// Config Endpoint Helpers
// =============================================================================

/// Recursively deep-merge two JSON values (RFC 7396 JSON Merge Patch).
/// A `null` value in the patch REMOVES the corresponding key from the target.
fn json_merge(a: &mut serde_json::Value, b: &serde_json::Value) {
    match (a, b) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (k, v) in b {
                if v.is_null() {
                    a.remove(k);
                } else {
                    json_merge(a.entry(k.clone()).or_insert(serde_json::Value::Null), v);
                }
            }
        }
        (a, b) => *a = b.clone(),
    }
}

/// Remove secret fields from a config JSON value so they can neither be
/// leaked through the API nor overwritten via PATCH. Only `setup_password`
/// is allowed to change the password hash.
fn strip_secrets_from_config(json: &mut serde_json::Value) {
    if let Some(obj) = json.as_object_mut()
        && let Some(ws) = obj.get_mut("webserver").and_then(|v| v.as_object_mut()) {
            ws.remove("password-hash");
        }
}

/// Serialize the full Config to TOML and write to the config file.
fn write_config_file(config: &nimbus_core::config::Config, path: &std::path::Path) -> Result<(), String> {
    let toml_str = toml::to_string_pretty(config).map_err(|e| format!("TOML serialize: {}", e))?;
    std::fs::write(path, toml_str).map_err(|e| format!("Write {}: {}", path.display(), e))?;
    Ok(())
}

// =============================================================================
// Config Handlers
// =============================================================================

async fn get_config(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    let cfg = &*state.app_state.config.read();
    let mut json = serde_json::to_value(cfg).unwrap_or_default();
    // Redact secrets
    if let Some(obj) = json.as_object_mut()
        && let Some(ws) = obj.get_mut("webserver").and_then(|v| v.as_object_mut()) {
            ws.remove("password-hash");
        }
    api_ok(json)
}

/// PATCH /api/config - partial update via JSON deep-merge
async fn update_config(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // Auth is handled by AuthLayer middleware

    // Never allow the password hash to be set via PATCH — it can only be
    // changed through /api/auth/setup. Without this, a client could
    // overwrite the admin password (or lock everyone out) via config.
    let mut body = body;
    strip_secrets_from_config(&mut body);

    // Deep-merge the body into the current config
    let mut current = serde_json::to_value(&*state.app_state.config.read())
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    json_merge(&mut current, &body);

    // Deserialize merged value back to Config
    let new_config: nimbus_core::config::Config = serde_json::from_value(current)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &format!("Invalid config: {}", e)))?;

    // Validate before persisting — reject configs that would break the
    // server (e.g. empty upstreams, rate_limit = 0) or prevent restart.
    new_config.validate()
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &format!("Invalid config: {}", e)))?;

    // Write to config file (blocking fs I/O — off the async worker)
    let path = state.app_state.config_path.clone();
    let cfg_to_write = new_config.clone();
    let write_result = tokio::task::spawn_blocking(move || write_config_file(&cfg_to_write, &path))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    write_result.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    // Update in-memory config
    let mut config = state.app_state.config.write();

    // Sync DHCP config with running server if available
    if body.get("dhcp").is_some()
        && let Some(ref dhcp_cfg) = state.app_state.dhcp_config {
            *dhcp_cfg.write() = new_config.dhcp.clone();
        }

    // If query-logging is being disabled, purge ALL existing query logs
    if !new_config.dns.query_log {
        let db = state.app_state.database.nimbus_db.clone();
        tokio::task::spawn_blocking(move || {
            // max_age_secs=0 → cutoff = now - 0 = now → delete everything older than now (all)
            if let Err(e) = db.delete_old_queries(0) {
                tracing::warn!("Failed to purge query logs: {}", e);
            } else {
                tracing::info!("Query logs purged (logging disabled)");
            }
        });
    }

    *config = new_config;
    drop(config);

    Ok(api_ok(serde_json::json!({"status": "updated"})))
}

/// GET /api/config/{element} - return a single config section
async fn get_config_element(
    State(state): State<Arc<InternalState>>,
    Path(element): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let config = state.app_state.config.read();
    // Convert config to a JSON object and index by element name
    let mut value = serde_json::to_value(&*config)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    // Redact secrets so e.g. GET /api/config/webserver does not leak the hash
    strip_secrets_from_config(&mut value);

    match value.get(&element) {
        Some(section) => Ok(api_ok(section.clone())),
        None => Err(api_err(StatusCode::NOT_FOUND, &format!("Unknown config section: {}", element))),
    }
}

/// GET /api/config/_properties - return metadata about config sections
async fn get_config_properties() -> (StatusCode, Json<serde_json::Value>) {
    // Return the list of available config sections (with descriptions)
    let properties = serde_json::json!([
        {"name": "dns", "type": "object", "description": "DNS resolver settings"},
        {"name": "webserver", "type": "object", "description": "Web server / API settings"},
        {"name": "database", "type": "object", "description": "Database settings"},
        {"name": "debug", "type": "object", "description": "Debug settings"},
        {"name": "misc", "type": "object", "description": "Miscellaneous settings"},
        {"name": "files", "type": "object", "description": "File path settings"},
    ]);
    api_ok(properties)
}

// =============================================================================
// Remaining Endpoints
// =============================================================================

/// POST /api/blocking - enable/disable/toggle blocking
async fn set_blocking_status(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();

    // Scoped block: the config write guard is !Send, so it must be dropped
    // before the `.await` that persists the file below.
    let (cfg_to_write, mode_str) = {
        let mut config = state.app_state.config.write();
        use nimbus_core::config::BlockingMode;
        let new_mode = match action.as_str() {
            "enable" | "on" => BlockingMode::Null,
            "disable" | "off" => BlockingMode::Disabled,
            "toggle" => match config.dns.blocking_mode {
                BlockingMode::Disabled => BlockingMode::Null,
                _ => BlockingMode::Disabled,
            },
            _ => return Err(api_err(StatusCode::BAD_REQUEST, "action must be 'enable', 'disable', or 'toggle'")),
        };
        config.dns.blocking_mode = new_mode;
        (config.clone(), format!("{:?}", new_mode))
    };

    // Persist to config file so the change survives restart (blocking fs I/O)
    let path = state.app_state.config_path.clone();
    let write_result = tokio::task::spawn_blocking(move || write_config_file(&cfg_to_write, &path))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    write_result.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({"status": "updated", "blocking": mode_str})))
}

/// GET /api/dhcp - DHCP status
async fn get_dhcp_status(State(state): State<Arc<InternalState>>) -> (StatusCode, Json<serde_json::Value>) {
    let cfg = state.app_state.config.read();
    let enabled = cfg.dhcp.enabled;
    let start = cfg.dhcp.pool_start.map(|s| s.to_string()).unwrap_or_default();
    let end = cfg.dhcp.pool_end.map(|e| e.to_string()).unwrap_or_default();
    api_ok(serde_json::json!({"enabled": enabled, "range": format!("{} - {}", start, end)}))
}

/// GET /api/dhcp/leases - DHCP lease list (enriched with vendor info)
async fn get_dhcp_leases(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    match &state.app_state.dhcp_server {
        Some(server) => {
            let mut leases = nimbus_core::dhcp::get_leases(server);
            // Enrich each lease with vendor/manufacturer info from OUI database
            for lease in &mut leases {
                lease.vendor = state.app_state.oui.lookup(&lease.mac).map(String::from);
            }
            Ok(api_ok(leases))
        }
        None => Ok(api_ok(Vec::<String>::new())),
    }
}

/// GET /api/logs - list available log types
async fn get_logs() -> (StatusCode, Json<serde_json::Value>) {
    api_ok(serde_json::json!(["nimbusdns", "access"]))
}

/// GET /api/blocklist - blocklist status info
async fn get_blocklist_status(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let gravity = state.app_state.database.gravity.clone();
    let count = db_blocking(move || gravity.total_blocked())
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let source = state.app_state.config.read().blocking.source_url.clone();
    Ok(api_ok(serde_json::json!({
        "source": source,
        "domains": count,
    })))
}

/// POST /api/blocklist/refresh - trigger blocklist refresh
async fn post_blocklist_refresh(State(state): State<Arc<InternalState>>) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let gravity = state.app_state.database.gravity.clone();
    let url = state.app_state.config.read().blocking.source_url.clone();
    tokio::spawn(async move {
        if let Err(e) = nimbus_core::blocking::fetcher::fetch_and_import(gravity, &url).await {
            tracing::warn!("Blocklist refresh failed: {}", e);
        }
    });
    Ok(api_ok(serde_json::json!({"status": "refresh_started"})))
}

/// POST /api/blocklist - add a custom domain to the blocklist
async fn post_blocklist_add(
    State(state): State<Arc<InternalState>>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
    if domain.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "domain is required"));
    }
    let gravity = state.app_state.database.gravity.clone();
    let domain_db = domain.to_string();
    db_blocking(move || gravity.add_gravity_domain(&domain_db))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    apply_blocking_delta(&state, BlockingDelta::AddGravity, domain);
    Ok(api_ok(serde_json::json!({"status": "added", "domain": domain})))
}

/// DELETE /api/blocklist/{domain} - remove a domain from the blocklist
async fn delete_blocklist_entry(
    State(state): State<Arc<InternalState>>,
    Path(domain): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let gravity = state.app_state.database.gravity.clone();
    let domain_db = domain.clone();
    db_blocking(move || gravity.remove_gravity_domain(&domain_db))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    apply_blocking_delta(&state, BlockingDelta::RemoveGravity, &domain);
    Ok(api_ok(serde_json::json!({"status": "removed", "domain": domain})))
}

/// GET /api/blocklist/entries - get all blocklist entries (paginated)
async fn get_blocklist_entries(
    State(state): State<Arc<InternalState>>,
    Query(params): Query<QueriesParams>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    // `offset` is a row offset (consistent with /api/queries), not a page
    // number — pass it straight through to the DB layer.
    let limit = params.limit.unwrap_or(100).clamp(1, 1000) as usize;
    let offset = params.offset.unwrap_or(0).max(0) as usize;
    let gravity = state.app_state.database.gravity.clone();
    let (domains, total) = db_blocking(move || gravity.get_gravity_entries(offset, limit))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(api_ok(serde_json::json!({
        "entries": domains,
        "total": total,
        "offset": offset,
        "limit": limit,
    })))
}

/// GET /api/endpoints - list all available API endpoints
async fn get_endpoints() -> (StatusCode, Json<serde_json::Value>) {
    let endpoints = vec![
        "/api/auth", "/api/auth/session",
        "/api/stats", "/api/stats/summary", "/api/stats/top_clients",
        "/api/stats/top_domains", "/api/stats/top_upstreams",
        "/api/stats/query_types", "/api/stats/recent_blocked",
        "/api/blocking", "/api/allowlist", "/api/denylist",
        "/api/domains", "/api/groups", "/api/clients", "/api/adlists",
        "/api/database", "/api/queries", "/api/queries/suggestions",
        "/api/client-queries", "/api/client-queries/top_clients",
        "/api/ingest/client-queries", "/api/ingest/pair",
        "/api/ingest/status", "/api/ingest/setup", "/api/ingest/rotate",
        "/api/history", "/api/blocklist", "/api/blocklist/entries",
        "/api/blocklist/refresh", "/api/version", "/api/info",
        "/api/info/system", "/api/health", "/api/config", "/api/config/{element}",
        "/api/config/_properties", "/api/dhcp", "/api/dhcp/leases",
        "/api/logs", "/api/endpoints",
    ];
    api_ok(endpoints)
}

#[cfg(test)]
mod client_query_api_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    const KEY: &str = "test-ingest-key-0123456789abcdef0123";

    fn router(password_hash: Option<String>, key: Option<&str>) -> (Router, Arc<AppState>) {
        let mut config = nimbus_core::config::Config::default();
        config.webserver.password_hash = password_hash;
        let db_cfg = nimbus_core::config::DatabaseConfig {
            gravity_db: ":memory:".into(),
            nimbus_db: ":memory:".into(),
            ..Default::default()
        };
        let database = nimbus_core::database::Database::open(&db_cfg).unwrap();
        let app_state = Arc::new(AppState::new(config, database));
        let internal = Arc::new(InternalState {
            app_state: app_state.clone(),
            api_state: Arc::new(ApiState::new()),
            auth_rate_limiter: Arc::new(auth::AuthRateLimiter::new(10, 60)),
            session_cache: auth::SessionCache::new(),
            ingest: Arc::new(ingest_keys::IngestKeys::load(key.map(str::to_string), None)),
            tls_fingerprint: Arc::new(std::sync::OnceLock::new()),
        });
        (build_router(internal), app_state)
    }

    /// Router with a panel password, HTTPS "serving" (fingerprint set) and no
    /// ingest key yet. Returns (plain-HTTP router, HTTPS router, session id).
    async fn setup_routers() -> (Router, Router, String) {
        let mut config = nimbus_core::config::Config::default();
        config.webserver.password_hash = Some(auth::hash_password("panel-password").unwrap());
        let db_cfg = nimbus_core::config::DatabaseConfig {
            gravity_db: ":memory:".into(),
            nimbus_db: ":memory:".into(),
            ..Default::default()
        };
        let database = nimbus_core::database::Database::open(&db_cfg).unwrap();
        let internal = Arc::new(InternalState {
            app_state: Arc::new(AppState::new(config, database)),
            api_state: Arc::new(ApiState::new()),
            auth_rate_limiter: Arc::new(auth::AuthRateLimiter::new(10, 60)),
            session_cache: auth::SessionCache::new(),
            ingest: Arc::new(ingest_keys::IngestKeys::load(None, None)),
            tls_fingerprint: Arc::new(std::sync::OnceLock::new()),
        });
        internal.tls_fingerprint.set("AB".repeat(32)).unwrap();
        let plain = build_router(internal);
        let tls = plain.clone().layer(axum::Extension(ViaTls));
        let login = HttpRequest::post("/api/auth")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"password":"panel-password"}"#)).unwrap();
        let (status, body) = send(&tls, login).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sid = body["data"]["session"]["sid"].as_str().unwrap().to_string();
        (plain, tls, sid)
    }

    fn authed(method: &str, uri: &str, sid: &str, host: &str, body: &str) -> HttpRequest<Body> {
        HttpRequest::builder().method(method).uri(uri)
            .header("X-API-Key", sid).header("Host", host)
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string())).unwrap()
    }

    fn pair_req(code: &str) -> HttpRequest<Body> {
        HttpRequest::post(PAIR_PATH)
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::json!({ "code": code }).to_string())).unwrap()
    }

    #[tokio::test]
    async fn setup_is_refused_over_plain_http() {
        let (plain, _, sid) = setup_routers().await;
        let (status, body) = send(&plain, authed("POST", "/api/ingest/setup", &sid, "192.0.2.56:8181", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "not_https");
    }

    #[tokio::test]
    async fn setup_is_refused_without_panel_password() {
        let (app, _) = router(None, None);
        let app = app.layer(axum::Extension(ViaTls));
        let req = HttpRequest::post("/api/ingest/setup").header("Host", "192.0.2.56:8443").body(Body::empty()).unwrap();
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "password");
    }

    #[tokio::test]
    async fn setup_requires_a_session() {
        let (_, tls, _) = setup_routers().await;
        let req = HttpRequest::post("/api/ingest/setup").header("Host", "192.0.2.56:8443").body(Body::empty()).unwrap();
        let (status, _) = send(&tls, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn pairing_code_unlocks_the_key_once_and_the_key_works() {
        let (plain, tls, sid) = setup_routers().await;
        let (status, body) = send(&tls, authed("POST", "/api/ingest/setup", &sid, "192.0.2.56:8443", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let command = body["data"]["command"].as_str().unwrap();
        assert!(command.contains("-Server 192.0.2.56 -Port 8443"), "{command}");
        assert!(command.contains(&format!("-Thumbprint {}", "AB".repeat(32))), "{command}");
        assert!(!command.contains("Bearer"), "the key itself is never shown");
        let code = command.split("-PairingCode ").nth(1).unwrap().split_whitespace().next().unwrap().to_string();

        // Over plain HTTP the code is refused (and not consumed)
        let (status, _) = send(&plain, pair_req(&code)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, body) = send(&tls, pair_req(&code)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let key = body["data"]["key"].as_str().unwrap().to_string();
        assert_eq!(key.len(), 64);

        let (status, _) = send(&tls, pair_req(&code)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "a code works only once");

        let (status, body) = send(&tls, ingest_req(Some(&key), batch(vec![event("p|1", "192.0.2.54", "a.com.")]))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["inserted"], 1);
    }

    #[tokio::test]
    async fn rotate_invalidates_the_old_key() {
        let (_, tls, sid) = setup_routers().await;
        let (_, body) = send(&tls, authed("POST", "/api/ingest/setup", &sid, "192.0.2.56:8443", "")).await;
        let command = body["data"]["command"].as_str().unwrap().to_string();
        let code = command.split("-PairingCode ").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
        let (_, body) = send(&tls, pair_req(&code)).await;
        let old_key = body["data"]["key"].as_str().unwrap().to_string();

        let (status, _) = send(&tls, authed("POST", "/api/ingest/rotate", &sid, "192.0.2.56:8443", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = send(&tls, ingest_req(Some(&old_key), batch(vec![event("r|1", "192.0.2.54", "a.com.")]))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    fn ingest_req(auth: Option<&str>, body: serde_json::Value) -> HttpRequest<Body> {
        let mut b = HttpRequest::builder()
            .method("POST")
            .uri(INGEST_PATH)
            .header("Content-Type", "application/json");
        if let Some(a) = auth {
            b = b.header("Authorization", format!("Bearer {a}"));
        }
        b.body(Body::from(body.to_string())).unwrap()
    }

    async fn send(app: &Router, req: HttpRequest<Body>) -> (StatusCode, serde_json::Value) {
        let resp = app.clone().call(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    fn event(id: &str, client: &str, qname: &str) -> serde_json::Value {
        serde_json::json!({ "id": id, "time": "2026-12-01T18:10:05.1234567Z", "client": client, "qname": qname, "qtype": 1 })
    }

    fn batch(events: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({ "source": "DC01", "events": events })
    }

    #[tokio::test]
    async fn two_devices_same_domain_show_two_client_ips() {
        let (app, _) = router(None, Some(KEY));
        let (status, body) = send(&app, ingest_req(Some(KEY), batch(vec![
            event("DC01|1", "192.0.2.54", "www.mynet.com."),
            event("DC01|2", "192.0.2.61", "www.mynet.com."),
        ]))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["inserted"], 2);

        let req = HttpRequest::get("/api/client-queries?domain=mynet").body(Body::empty()).unwrap();
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["total"], 2);
        let mut ips: Vec<String> = body["data"]["entries"].as_array().unwrap().iter()
            .map(|e| e["client"].as_str().unwrap().to_string()).collect();
        ips.sort();
        assert_eq!(ips, ["192.0.2.54", "192.0.2.61"]);
        assert_eq!(body["data"]["entries"][0]["domain"], "www.mynet.com");
    }

    #[tokio::test]
    async fn blocked_answer_is_shown_per_client() {
        let (app, _) = router(None, Some(KEY));
        let mut blocked = event("s|1", "192.0.2.54", "doubleclick.net.");
        blocked["rcode"] = 0.into();
        blocked["zone"] = "..Cache".into();
        blocked["packet"] = "0004818000010001000000000B646F75626C65636C69636B036E65740000010001C00C0001000100000002000400000000".into();
        let mut nx = event("s|2", "192.0.2.61", "nope.example.");
        nx["rcode"] = 3.into();
        send(&app, ingest_req(Some(KEY), batch(vec![blocked, nx, event("s|3", "192.0.2.70", "a.com.")]))).await;

        let req = HttpRequest::get("/api/client-queries?status=blocked").body(Body::empty()).unwrap();
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["total"], 1);
        assert_eq!(body["data"]["entries"][0]["client"], "192.0.2.54");
        assert_eq!(body["data"]["entries"][0]["status"], "blocked");

        let req = HttpRequest::get("/api/client-queries").body(Body::empty()).unwrap();
        let (_, body) = send(&app, req).await;
        let by_client = |ip: &str| body["data"]["entries"].as_array().unwrap().iter()
            .find(|e| e["client"] == ip).unwrap()["status"].clone();
        assert_eq!(by_client("192.0.2.61"), "nxdomain");
        assert!(by_client("192.0.2.70").is_null(), "no rcode sent: status unknown");
    }

    #[tokio::test]
    async fn top_clients_lists_real_clients_not_the_forwarder() {
        let (app, _) = router(None, Some(KEY));
        // Recent events (the fixed fixture time would fall outside 24 h)
        let now = chrono::Utc::now().to_rfc3339();
        let ev = |id: &str, client: &str| serde_json::json!({ "id": id, "time": now, "client": client, "qname": "a.com.", "qtype": 1 });
        send(&app, ingest_req(Some(KEY), batch(vec![ev("t|1", "192.0.2.54"), ev("t|2", "192.0.2.54"), ev("t|3", "192.0.2.61")]))).await;
        let req = HttpRequest::get("/api/client-queries/top_clients").body(Body::empty()).unwrap();
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"][0]["name"], "192.0.2.54");
        assert_eq!(body["data"][0]["count"], 2);
        assert_eq!(body["data"][1]["name"], "192.0.2.61");
    }

    #[tokio::test]
    async fn resending_after_collector_restart_creates_no_duplicates() {
        let (app, _) = router(None, Some(KEY));
        let events = vec![event("DC01|1", "192.0.2.54", "a.com."), event("DC01|2", "192.0.2.54", "b.com.")];
        let (_, first) = send(&app, ingest_req(Some(KEY), batch(events.clone()))).await;
        assert_eq!(first["data"]["inserted"], 2);
        let (status, again) = send(&app, ingest_req(Some(KEY), batch(events))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again["data"]["inserted"], 0);
        assert_eq!(again["data"]["duplicates"], 2);

        let req = HttpRequest::get("/api/client-queries").body(Body::empty()).unwrap();
        let (_, body) = send(&app, req).await;
        assert_eq!(body["data"]["total"], 2);
    }

    #[tokio::test]
    async fn invalid_key_cannot_send() {
        let (app, state) = router(None, Some(KEY));
        let (status, _) = send(&app, ingest_req(Some("wrong-key-wrong-key-wrong-key-wrong"), batch(vec![event("x|1", "10.0.0.1", "a.com")]))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = send(&app, ingest_req(None, batch(vec![event("x|2", "10.0.0.1", "a.com")]))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (rows, total) = state.database.nimbus_db
            .get_client_queries(&nimbus_core::database::client_queries::ClientQueryFilter { limit: 10, ..Default::default() })
            .unwrap();
        assert!(rows.is_empty());
        assert_eq!(total, 0);
    }

    #[tokio::test]
    async fn ingest_disabled_without_key() {
        let (app, _) = router(None, None);
        let (status, _) = send(&app, ingest_req(Some(KEY), batch(vec![event("x|1", "10.0.0.1", "a.com")]))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn admin_session_is_not_needed_for_ingest_but_is_for_reading() {
        // With a panel password set, the ingest key alone is enough to post,
        // while reading the list still requires a session.
        let hash = auth::hash_password("panel-password").unwrap();
        let (app, _) = router(Some(hash), Some(KEY));
        let (status, _) = send(&app, ingest_req(Some(KEY), batch(vec![event("x|1", "10.0.0.1", "a.com")]))).await;
        assert_eq!(status, StatusCode::OK);
        let req = HttpRequest::get("/api/client-queries").body(Body::empty()).unwrap();
        let (status, _) = send(&app, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // The ingest key is not a session key either
        let req = HttpRequest::get("/api/client-queries").header("X-API-Key", KEY).body(Body::empty()).unwrap();
        let (status, _) = send(&app, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn malformed_events_are_skipped_not_fatal() {
        let (app, _) = router(None, Some(KEY));
        let (status, body) = send(&app, ingest_req(Some(KEY), batch(vec![
            event("ok|1", "192.0.2.54", "good.com."),
            event("bad|1", "not-an-ip", "bad.com."),
        ]))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["inserted"], 1);
        assert_eq!(body["data"]["rejected"], 1);
    }

    #[tokio::test]
    async fn dns_server_own_queries_are_skipped() {
        let (app, _) = router(None, Some(KEY));
        let (status, body) = send(&app, ingest_req(Some(KEY), batch(vec![
            event("own|1", "::1", "116.1.18.10.in-addr.arpa."),
            event("own|2", "127.0.0.1", "x.com."),
            event("real|1", "192.0.2.54", "good.com."),
        ]))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["inserted"], 1);
        assert_eq!(body["data"]["skipped"], 2);
        assert_eq!(body["data"]["rejected"], 0);
    }

    #[tokio::test]
    async fn native_query_log_unaffected() {
        let (app, state) = router(None, Some(KEY));
        send(&app, ingest_req(Some(KEY), batch(vec![event("x|1", "10.0.0.1", "a.com")]))).await;
        assert_eq!(state.database.nimbus_db.get_stats().unwrap().total, 0);
        let req = HttpRequest::get("/api/queries").body(Body::empty()).unwrap();
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["total"], 0);
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn test_strip_secrets_removes_password_hash() {
        let mut json = serde_json::json!({
            "webserver": {
                "password-hash": "$argon2id$secret",
                "ports": ["80o"]
            },
            "dns": { "upstreams": [] }
        });
        strip_secrets_from_config(&mut json);
        assert!(json["webserver"].get("password-hash").is_none());
        assert!(json["webserver"]["ports"].is_array());
        assert!(json["dns"].is_object());
    }

    #[test]
    fn test_strip_secrets_no_webserver_is_noop() {
        let mut json = serde_json::json!({ "dns": { "upstreams": [] } });
        strip_secrets_from_config(&mut json);
        assert_eq!(json["dns"]["upstreams"], serde_json::json!([]));
    }

    // -- json_merge RFC 7396 null-delete (B7) -----------------------------

    #[test]
    fn test_json_merge_null_removes_key() {
        let mut base = serde_json::json!({
            "dns": { "upstreams": [{"address": "8.8.8.8", "port": 53}], "rate_limit": 100 }
        });
        let patch = serde_json::json!({
            "dns": { "upstreams": null }
        });
        json_merge(&mut base, &patch);
        assert!(
            base["dns"].get("upstreams").is_none(),
            "null patch must REMOVE the key, got {:?}",
            base
        );
        // Unrelated sibling keys survive
        assert_eq!(base["dns"]["rate_limit"], serde_json::json!(100));
    }

    #[test]
    fn test_json_merge_nested_object_merge() {
        let mut base = serde_json::json!({ "a": { "x": 1, "y": 2 }, "b": 3 });
        let patch = serde_json::json!({ "a": { "y": 20 } });
        json_merge(&mut base, &patch);
        assert_eq!(base["a"]["x"], serde_json::json!(1));
        assert_eq!(base["a"]["y"], serde_json::json!(20));
        assert_eq!(base["b"], serde_json::json!(3));
    }
}
