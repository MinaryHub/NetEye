//! HTTP API + WebSocket + static dashboard (same contract as the original FastAPI service).

use crate::baseline::Mode;
use crate::engine::Engine;
use crate::storage::Store;
use crate::vulns::VulnDb;
use crate::{import_file, Config};
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use crate::account;
use futures_util::StreamExt;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tower_http::services::{ServeDir, ServeFile};

const IDLE_REFRESH_MS: i64 = 10_000;

struct SnapshotCache {
    generation: u64,
    built_at: i64,
    raw: Arc<String>,
    raw_bytes: Bytes,
    gzip: Option<Bytes>,
}

impl Default for SnapshotCache {
    fn default() -> Self {
        SnapshotCache {
            generation: u64::MAX,
            built_at: 0,
            raw: Arc::new(String::new()),
            raw_bytes: Bytes::new(),
            gzip: None,
        }
    }
}

pub struct AppState {
    pub config: Config,
    pub engine: Arc<Mutex<Engine>>,
    pub store: Mutex<Option<Store>>,
    pub sensor: Mutex<Value>,
    pub import: Arc<Mutex<Value>>,
    pub discover: Arc<Mutex<Value>>,
    pub vulndb_state: Mutex<Value>,
    import_running: AtomicBool,
    discover_running: AtomicBool,
    /// The last write to the database failed.
    store_down: AtomicBool,
    /// Live capture: generation (to ignore a stopping thread's last word) and its stop flag.
    capture: Mutex<(u64, Option<Arc<AtomicBool>>)>,
    cache: Mutex<SnapshotCache>,
    pub sessions: crate::auth::Sessions,
    /// Syslog/CEF forwarding to the SIEM, when NETEYE_SYSLOG is set.
    pub siem: Option<crate::siem::Forwarder>,
    pub throttle: crate::auth::Throttle,
    pub updater: Arc<crate::update::UpdateManager>,
}

impl AppState {
    pub fn new(config: Config, engine: Arc<Mutex<Engine>>, store: Option<Store>, vulndb_error: Option<String>) -> Self {
        let data_dir = config.db_path.parent().map(std::path::Path::to_path_buf).unwrap_or_else(|| std::path::PathBuf::from("data"));
        let updater = Arc::new(crate::update::UpdateManager::new(
            crate::update::UpdateConfig::from_env(),
            data_dir,
            config.frontend.clone(),
        ));
        AppState {
            vulndb_state: Mutex::new(json!({"path": config.vulndb_path.display().to_string(), "error": vulndb_error})),
            config,
            engine,
            store: Mutex::new(store),
            sensor: Mutex::new(json!({"enabled": false, "interface": null, "error": null})),
            import: Arc::new(Mutex::new(json!({"running": false, "file": null, "frames": 0, "error": null, "last_result": null}))),
            discover: Arc::new(Mutex::new(json!({"running": false, "cidr": null, "done": 0, "total": 0, "found": 0, "error": null, "last_result": null}))),
            import_running: AtomicBool::new(false),
            discover_running: AtomicBool::new(false),
            store_down: AtomicBool::new(false),
            capture: Mutex::new((0, None)),
            cache: Mutex::new(SnapshotCache::default()),
            sessions: Default::default(),
            siem: None,
            throttle: Default::default(),
            updater,
        }
    }

    /// Snapshot JSON, rebuilt only when engine generation changes or after IDLE_REFRESH_MS
    /// (to refresh online/stale status without wasting CPU on idle networks).
    pub fn snapshot(&self) -> Arc<String> {
        self.snapshot_entry().0
    }

    fn snapshot_entry(&self) -> (Arc<String>, Bytes) {
        let now = now_ms();
        let generation = self.engine.lock().generation;
        {
            let cache = self.cache.lock();
            if cache.generation == generation && now - cache.built_at < IDLE_REFRESH_MS {
                return (cache.raw.clone(), cache.raw_bytes.clone());
            }
        }
        let body = self.engine.lock().snapshot_json(now);
        let mut text = String::with_capacity(body.len() + 640);
        text.push_str(&body[..body.len().saturating_sub(1)]);
        text.push_str(&format!(",\"sensor\":{},\"import\":{},\"discover\":{},\"vulndb_state\":{}}}",
                               self.sensor.lock(), self.import.lock(), self.discover.lock(), self.vulndb_state.lock()));
        let raw_bytes = Bytes::from(text.as_bytes().to_vec());
        let raw = Arc::new(text);
        let mut cache = self.cache.lock();
        cache.generation = generation;
        cache.built_at = now;
        cache.raw = raw.clone();
        cache.raw_bytes = raw_bytes.clone();
        cache.gzip = None;
        (raw, raw_bytes)
    }

    /// Return cached snapshot bytes, lazily gzip-compressing once per generation when accepted.
    pub fn snapshot_http(&self, accept_gzip: bool) -> (Bytes, bool) {
        let (raw, raw_bytes) = self.snapshot_entry();
        if !accept_gzip {
            return (raw_bytes, false);
        }
        {
            let cache = self.cache.lock();
            if Arc::ptr_eq(&cache.raw, &raw)
                && let Some(gz) = &cache.gzip
            {
                return (gz.clone(), true);
            }
        }
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        if encoder.write_all(&raw_bytes).is_ok()
            && let Ok(compressed) = encoder.finish()
        {
            let gz = Bytes::from(compressed);
            let mut cache = self.cache.lock();
            if Arc::ptr_eq(&cache.raw, &raw) {
                cache.gzip = Some(gz.clone());
            }
            return (gz, true);
        }
        (raw_bytes, false)
    }

    pub fn is_snapshot_fresh_for(&self, last: &Arc<String>) -> bool {
        let generation = self.engine.lock().generation;
        let cache = self.cache.lock();
        cache.generation == generation
            && now_ms() - cache.built_at < IDLE_REFRESH_MS
            && Arc::ptr_eq(&cache.raw, last)
    }

    pub fn invalidate(&self) {
        self.cache.lock().generation = u64::MAX;
    }

    /// Last write, then stop the database.
    pub fn close(&self) {
        self.flush();
        self.store.lock().take();
    }

    /// Write what changed to the database. While the database does not answer, changes stay marked
    /// in the engine, and everything is written once it is back.
    pub fn flush(&self) {
        // The store first: two flushes at once must save in the order they took their changes.
        let mut store = self.store.lock();
        let Some(store) = store.as_mut() else {
            self.engine.lock().take_changes();
            return;
        };
        if self.store_down.load(Ordering::Relaxed) {
            if store.recover().is_err() {
                return;
            }
            eprintln!("store: the database is available again");
        }
        let changes = self.engine.lock().take_changes();
        let result = store.save(&changes);
        let failed = result.is_err();
        if let Err(e) = result {
            eprintln!("store: {e}");
            let mut engine = self.engine.lock();
            engine.requeue_all(&changes);
            if !self.store_down.load(Ordering::Relaxed) {
                engine.sensor_alert("high", "Database not available (results are kept in memory only)",
                                    vec![("error".into(), e.into())], now_ms());
            }
        }
        if self.store_down.swap(failed, Ordering::Relaxed) != failed {
            self.sensor.lock()["database_down"] = failed.into();
            self.invalidate();
        }
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn error(status: StatusCode, detail: impl Into<String>) -> Response {
    (status, Json(json!({"detail": detail.into()}))).into_response()
}

pub fn router(state: Arc<AppState>) -> Router {
    let frontend = state.config.frontend.clone();
    Router::new()
        .route_service("/", ServeFile::new(frontend.join("index.html")))
        .route_service("/login.html", ServeFile::new(frontend.join("login.html")))
        .route_service("/manifest.json", ServeFile::new(frontend.join("manifest.json")))
        .route_service("/favicon.ico", ServeFile::new(frontend.join("icon-192.png")))
        .nest_service("/assets", ServeDir::new(frontend))
        .route("/api/snapshot", get(snapshot))
        .route("/api/history", get(history))
        .route("/api/points", get(points))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/ack-all", post(acknowledge_all))
        .route("/api/alerts/{id}/ack", post(acknowledge))
        .route("/api/alerts/{id}/learn", post(learn))
        .route("/api/assets/{id}/manual", post(edit_asset))
        .route("/api/baseline", get(baseline))
        .route("/api/baseline/mode", post(set_mode))
        .route("/api/vulns", get(vulns))
        .route("/api/vulndb", get(vulndb_info).post(upload_vulndb).layer(DefaultBodyLimit::max(128 << 20)))
        .route("/api/pcap", post(upload_pcap).layer(DefaultBodyLimit::disable()))
        .route("/api/discover", get(discover_info).post(start_discover))
        .route("/ws", get(ws))
        .route("/api/login", post(account::login))
        .route("/api/logout", post(account::logout))
        .route("/api/session", get(account::session))
        .route("/api/password", post(account::change_password))
        .route("/api/users", get(account::list_users).post(account::create_user))
        .route("/api/users/{name}", post(account::update_user).delete(account::delete_user))
        .route("/api/audit", get(account::audit_log))
        .route("/api/integrations", get(integrations))
        .route("/api/sensor", get(sensor_settings))
        .route("/api/sensor/capture", post(set_capture_interface))
        .route("/api/version", get(version_info))
        .route("/api/update", get(update_status))
        .route("/api/update/check", post(update_check))
        .route("/api/update/apply", post(update_apply))
        .route("/api/update/settings", post(update_settings))
        // Layers run outermost-last: host/origin guard first, then authentication + audit.
        .layer(axum::middleware::from_fn_with_state(state.clone(), account::middleware))
        .layer(axum::middleware::from_fn_with_state(Arc::new(state.config.allowed_hosts.clone()),
                                                    crate::guard::middleware))
        .with_state(state)
}

/// Capture interfaces available on this machine and the current choice (administrators).
async fn sensor_settings(State(s): State<Arc<AppState>>) -> Json<Value> {
    let devices = tokio::task::spawn_blocking(crate::live::list_devices).await.unwrap();
    let (interfaces, error) = match devices {
        Ok(list) => (list.into_iter().map(|d| json!({"name": d.name, "description": d.description})).collect(), Value::Null),
        Err(e) => (Vec::new(), Value::from(e)),
    };
    Json(json!({
        "interfaces": interfaces, "error": error, "sensor": s.sensor.lock().clone(),
        "config_file": crate::config_file().map(|p| p.display().to_string()),
    }))
}

async fn version_info(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(crate::update::version_summary_json(&s.updater))
}

async fn update_status(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(serde_json::to_value(s.updater.status()).unwrap_or_else(|_| json!({})))
}

async fn update_check(State(s): State<Arc<AppState>>) -> Json<Value> {
    let updater = s.updater.clone();
    let status = tokio::task::spawn_blocking(move || updater.check_now()).await.unwrap();
    Json(serde_json::to_value(status).unwrap_or_else(|_| json!({})))
}

async fn update_apply(State(s): State<Arc<AppState>>) -> Response {
    let updater = s.updater.clone();
    let result = tokio::task::spawn_blocking(move || updater.apply_now()).await.unwrap();
    match result {
        Ok(status) => {
            let s_flush = s.clone();
            let _ = tokio::task::spawn_blocking(move || s_flush.flush()).await;
            Json(serde_json::to_value(status).unwrap_or_else(|_| json!({}))).into_response()
        }
        Err(msg) => error(StatusCode::BAD_REQUEST, msg),
    }
}

#[derive(Deserialize)]
struct UpdateSettingsReq {
    auto_check: Option<bool>,
    auto_apply: Option<bool>,
}

async fn update_settings(State(s): State<Arc<AppState>>, Json(req): Json<UpdateSettingsReq>) -> Json<Value> {
    let status = s.updater.set_settings(req.auto_check, req.auto_apply);
    let mut warning = None;
    if let Some(v) = req.auto_check
        && let Err(e) = crate::save_setting("NETEYE_UPDATE_CHECK", if v { "1" } else { "0" }) {
            warning = Some(format!("Applied in memory, but could not save to config file: {e}"));
        }
    if let Some(v) = req.auto_apply
        && let Err(e) = crate::save_setting("NETEYE_AUTO_UPDATE", if v { "1" } else { "0" }) {
            warning = Some(format!("Applied in memory, but could not save to config file: {e}"));
        }
    let mut out = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
    if let (Some(obj), Some(w)) = (out.as_object_mut(), warning) {
        obj.insert("warning".into(), Value::from(w));
    }
    Json(out)
}

async fn discover_info(State(s): State<Arc<AppState>>) -> Json<Value> {
    let detected = tokio::task::spawn_blocking(|| crate::discover::resolve_target(None)).await.unwrap();
    let (default_cidr, local_ip, detect_error) = match detected {
        Ok(t) => (Value::from(t.cidr), Value::from(t.local_ip.to_string()), Value::Null),
        Err(e) => (Value::Null, Value::Null, Value::from(e)),
    };
    Json(json!({
        "default_cidr": default_cidr,
        "local_ip": local_ip,
        "detect_error": detect_error,
        "state": s.discover.lock().clone(),
    }))
}

#[derive(Deserialize, Default)]
struct DiscoverRequest {
    cidr: Option<String>,
}

async fn start_discover(State(s): State<Arc<AppState>>, body: Option<Json<DiscoverRequest>>) -> Response {
    let req_cidr = body.and_then(|Json(r)| r.cidr);
    let target = match crate::discover::resolve_target(req_cidr.as_deref()) {
        Ok(t) => t,
        Err(e) => return error(StatusCode::BAD_REQUEST, e),
    };
    if s.discover_running.swap(true, Ordering::SeqCst) {
        return error(StatusCode::CONFLICT, "A LAN scan is already running.");
    }
    {
        let mut st = s.discover.lock();
        st["running"] = true.into();
        st["cidr"] = target.cidr.clone().into();
        st["done"] = 0.into();
        st["total"] = target.hosts.len().into();
        st["found"] = 0.into();
        st["error"] = Value::Null;
    }
    s.invalidate();
    let state = s.clone();
    let cidr_arg = Some(target.cidr.clone());
    std::thread::spawn(move || {
        let discover = state.discover.clone();
        let state_cb = state.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::discover::scan_lan(&state.engine, cidr_arg.as_deref(), move |done, total, found| {
                let mut st = discover.lock();
                st["done"] = done.into();
                st["total"] = total.into();
                st["found"] = found.into();
                drop(st);
                state_cb.invalidate();
            })
        })).unwrap_or_else(|_| Err("Internal error during LAN discovery".to_string()));
        {
            let mut st = state.discover.lock();
            match result {
                Ok(summary) => st["last_result"] = summary,
                Err(e) => st["error"] = e.into(),
            }
            st["running"] = false.into();
        }
        state.flush();
        state.invalidate();
        state.discover_running.store(false, Ordering::SeqCst);
    });
    Json(json!({"accepted": true, "cidr": target.cidr, "hosts": target.hosts.len()})).into_response()
}

#[derive(Deserialize)]
struct CaptureRequest {
    interface: Option<String>,
}

/// Switch live capture to another interface (or stop it), and remember the choice.
async fn set_capture_interface(State(s): State<Arc<AppState>>, Json(req): Json<CaptureRequest>) -> Response {
    let interface = req.interface.map(|i| i.trim().to_string()).filter(|i| !i.is_empty());
    if let Some(name) = &interface {
        let known = tokio::task::spawn_blocking(crate::live::list_devices).await.unwrap()
            .map(|list| list.iter().any(|d| &d.name == name)).unwrap_or(false);
        if !known {
            return error(StatusCode::BAD_REQUEST, "unknown capture interface");
        }
    }
    let saved = crate::save_setting("NETEYE_INTERFACE", interface.as_deref().unwrap_or(""));
    s.set_capture(interface);
    s.invalidate();
    match saved {
        Ok(path) => Json(json!({"ok": true, "config_file": path.display().to_string()})).into_response(),
        Err(e) => Json(json!({"ok": true, "warning": format!("Capture switched, but failed to save config file: {e}")})).into_response(),
    }
}

async fn integrations(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({"syslog": s.siem.as_ref().map(|f| f.status())}))
}

impl AppState {
    /// Start live capture on `interface` (stopping any running capture first), or just stop it.
    pub fn set_capture(self: &Arc<Self>, interface: Option<String>) {
        let (generation, stop) = {
            let mut capture = self.capture.lock();
            if let Some(old) = capture.1.take() {
                old.store(true, Ordering::Relaxed);
            }
            capture.0 += 1;
            let stop = interface.as_ref().map(|_| Arc::new(AtomicBool::new(false)));
            capture.1 = stop.clone();
            (capture.0, stop)
        };
        {
            let mut sensor = self.sensor.lock();
            sensor["interface"] = interface.clone().map(Value::from).unwrap_or(Value::Null);
            sensor["enabled"] = false.into();
            sensor["error"] = Value::Null;
            for key in ["received", "dropped", "last_packet", "silent", "link_down"] {
                sensor[key] = Value::Null;
            }
        }
        if let (Some(interface), Some(stop)) = (interface, stop) {
            start_live_capture(self.clone(), interface, stop, generation);
        }
        self.invalidate();
    }

    fn capture_current(&self, generation: u64) -> bool {
        self.capture.lock().0 == generation
    }

    /// Moves new/re-opened alerts from the engine to the SIEM forwarder (non-blocking queues).
    pub fn forward_events(&self) {
        if let Some(siem) = &self.siem {
            let events = self.engine.lock().take_events();
            for event in &events {
                siem.send(event);
            }
        }
    }
}

async fn snapshot(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let accept_gzip = headers
        .get(axum::http::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));
    let (bytes, gzipped) = tokio::task::spawn_blocking(move || s.snapshot_http(accept_gzip)).await.unwrap();
    if gzipped {
        (
            [
                (axum::http::header::CONTENT_TYPE, "application/json"),
                (axum::http::header::VARY, "Accept-Encoding"),
                (axum::http::header::CONTENT_ENCODING, "gzip"),
            ],
            bytes,
        ).into_response()
    } else {
        (
            [
                (axum::http::header::CONTENT_TYPE, "application/json"),
                (axum::http::header::VARY, "Accept-Encoding"),
            ],
            bytes,
        ).into_response()
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    /// The last so many milliseconds by the sensor's clock, or from a time on (to another).
    last: Option<i64>,
    from: Option<i64>,
    to: Option<i64>,
}

/// Chart columns: enough for a wide screen with a few pixels each.
const HISTORY_COLUMNS: i64 = 180;

async fn history(State(s): State<Arc<AppState>>, Query(q): Query<HistoryQuery>) -> Json<Value> {
    let now = now_ms();
    let (from, to) = match (q.from, q.to) {
        (Some(from), to) => (from, to.unwrap_or(now)),
        _ => (now.saturating_sub(q.last.unwrap_or(3_600_000).max(60_000)), now),
    };
    Json(s.engine.lock().history.view(from, to, HISTORY_COLUMNS, now))
}

#[derive(Deserialize)]
struct PointsQuery {
    asset: String,
}

async fn points(State(s): State<Arc<AppState>>, Query(q): Query<PointsQuery>) -> Response {
    let Some(key) = crate::engine::AssetKey::parse(&q.asset) else {
        return error(StatusCode::BAD_REQUEST, "unknown asset address");
    };
    Json(s.engine.lock().trends_json(key)).into_response()
}

#[derive(Deserialize)]
struct StatusQuery {
    status: Option<String>,
}

async fn alerts(State(s): State<Arc<AppState>>, Query(q): Query<StatusQuery>) -> Json<Value> {
    Json(s.engine.lock().alerts_json(q.status.as_deref()))
}

#[derive(Deserialize, Default)]
struct AckAllRequest {
    source: Option<String>,
    severity: Option<String>,
}

async fn acknowledge_all(State(s): State<Arc<AppState>>, body: Option<Json<AckAllRequest>>) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let source = req.source.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let severity = req.severity.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let count = s.engine.lock().acknowledge_matching(source, severity);
    if count > 0 {
        s.invalidate();
        let state = s.clone();
        let _ = tokio::task::spawn_blocking(move || state.flush()).await;
    }
    Json(json!({"ok": true, "acknowledged": count})).into_response()
}

async fn acknowledge(State(s): State<Arc<AppState>>, Path(id): Path<u64>) -> Response {
    if !s.engine.lock().acknowledge(id) {
        return error(StatusCode::NOT_FOUND, "alert not found");
    }
    s.invalidate();
    Json(json!({"ok": true})).into_response()
}

async fn learn(State(s): State<Arc<AppState>>, Path(id): Path<u64>) -> Response {
    if !s.engine.lock().learn_alert(id) {
        return error(StatusCode::NOT_FOUND, "alert not found");
    }
    s.invalidate();
    Json(json!({"ok": true})).into_response()
}

/// Operator-entered asset details (name, type, identity, location, owner, criticality, notes).
async fn edit_asset(State(s): State<Arc<AppState>>, Extension(user): Extension<account::CurrentUser>,
                    Path(id): Path<String>, Json(info): Json<crate::engine::ManualInfo>) -> Response {
    let result = s.engine.lock().set_manual(&id, info, &user.username, now_ms());
    match result {
        Ok(()) => {
            s.invalidate();
            Json(json!({"ok": true})).into_response()
        }
        Err(e) if e == "asset not found" => error(StatusCode::NOT_FOUND, e),
        Err(e) => error(StatusCode::BAD_REQUEST, e),
    }
}

async fn baseline(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(s.engine.lock().baseline_status())
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: String,
    hours: Option<f64>,
    #[serde(default)]
    reset: bool,
}

async fn set_mode(State(s): State<Arc<AppState>>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<ModeRequest>(&body) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "expected {\"mode\": \"learning\"|\"detecting\"}");
    };
    let Some(mode) = Mode::parse(&req.mode) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "mode must be learning or detecting");
    };
    if req.hours.is_some_and(|h| !(h > 0.0 && h <= 24.0 * 90.0)) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "hours must be in (0, 2160]");
    }
    let status = s.engine.lock().set_mode(mode, req.hours, req.reset);
    let state = s.clone();
    tokio::task::spawn_blocking(move || state.flush()).await.unwrap();
    s.invalidate();
    Json(status).into_response()
}

async fn vulns(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(s.engine.lock().vulns_json())
}

async fn vulndb_info(State(s): State<Arc<AppState>>) -> Json<Value> {
    let engine = s.engine.lock();
    let mut info = json!({"loaded": engine.vulndb.is_some()});
    if let (Some(db), Some(obj)) = (&engine.vulndb, info.as_object_mut())
        && let Value::Object(meta) = db.info() {
            obj.extend(meta);
        }
    if let (Value::Object(state), Some(obj)) = (s.vulndb_state.lock().clone(), info.as_object_mut()) {
        obj.extend(state);
    }
    Json(info)
}

async fn upload_vulndb(State(s): State<Arc<AppState>>, body: Bytes) -> Response {
    let parsed = tokio::task::spawn_blocking({
        let body = body.clone();
        move || VulnDb::from_json(&body)
    }).await.unwrap();
    let db = match parsed {
        Ok(db) => Arc::new(db),
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("invalid vulnerability database: {e}")),
    };
    let path = s.config.vulndb_path.clone();
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let temp = path.with_extension("tmp");
    if let Err(e) = tokio::fs::write(&temp, &body).await.and(tokio::fs::rename(&temp, &path).await) {
        return error(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot save database: {e}"));
    }
    let info = db.info();
    let state = s.clone();
    tokio::task::spawn_blocking(move || state.engine.lock().set_vulndb(Some(db))).await.unwrap();
    s.vulndb_state.lock()["error"] = Value::Null;
    s.invalidate();
    let mut result = json!({"ok": true});
    if let (Some(obj), Value::Object(meta)) = (result.as_object_mut(), info) {
        obj.extend(meta);
    }
    Json(result).into_response()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let Some(b) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn upload_pcap(State(s): State<Arc<AppState>>, headers: HeaderMap, body: Body) -> Response {
    if s.import_running.swap(true, Ordering::SeqCst) {
        return error(StatusCode::CONFLICT, "another import is running");
    }
    let raw_name = headers.get("x-filename").and_then(|v| v.to_str().ok()).unwrap_or("upload.pcap");
    let decoded = percent_decode(raw_name);
    let name = std::path::Path::new(&decoded).file_name().map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "upload.pcap".into());
    let temp = std::env::temp_dir().join(format!("neteye-{}-{}.pcap", std::process::id(), now_ms()));
    let written = async {
        let mut file = tokio::fs::File::create(&temp).await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let mut stream = body.into_data_stream();
        let mut size = 0usize;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            size += chunk.len();
            if size > s.config.max_pcap_bytes {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "capture file too large".to_string()));
            }
            file.write_all(&chunk).await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
        file.flush().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok(size)
    }.await;
    let size = match written {
        Ok(size) => size,
        Err((status, msg)) => {
            let _ = tokio::fs::remove_file(&temp).await;
            s.import_running.store(false, Ordering::SeqCst);
            return error(status, msg);
        }
    };
    {
        let mut st = s.import.lock();
        st["running"] = true.into();
        st["file"] = name.clone().into();
        st["frames"] = 0.into();
        st["error"] = Value::Null;
    }
    s.invalidate();
    let state = s.clone();
    std::thread::spawn(move || {
        let import = state.import.clone();
        // A parser bug on a hostile capture must not leave the import slot stuck as "running".
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            import_file(&state.engine, &temp, move |n| { import.lock()["frames"] = n.into(); })
        })).unwrap_or_else(|_| Err(std::io::Error::other("Internal error while analyzing capture file (corrupted file)")));
        {
            let mut st = state.import.lock();
            match result {
                Ok(stats) => st["last_result"] = json!({"file": name, "frames": stats.frames, "skipped": stats.skipped,
                                                         "incomplete": stats.incomplete, "finished": now_ms()}),
                Err(e) => st["error"] = format!("{name}: {e}").into(),
            }
            st["running"] = false.into();
            st["file"] = Value::Null;
        }
        let _ = std::fs::remove_file(&temp);
        state.flush();
        state.invalidate();
        state.import_running.store(false, Ordering::SeqCst);
    });
    Json(json!({"accepted": true, "bytes": size})).into_response()
}

async fn ws(State(s): State<Arc<AppState>>, Extension(user): Extension<account::CurrentUser>,
            upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(move |socket| stream(socket, s, user.token))
}

async fn stream(mut socket: WebSocket, s: Arc<AppState>, token: String) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut last: Option<Arc<String>> = None;
    loop {
        tick.tick().await;
        // Logout, expiry, password change or account removal ends the live feed too.
        if s.sessions.get(&token).is_none_or(|session| session.must_change_password) {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        // Fast path: unchanged generation & within idle refresh window — skip spawn_blocking entirely.
        if last.as_ref().is_some_and(|prev| s.is_snapshot_fresh_for(prev)) {
            continue;
        }
        let state = s.clone();
        let text = tokio::task::spawn_blocking(move || state.snapshot()).await.unwrap();
        // Unchanged state is not resent, so an idle network costs the browser nothing.
        if last.as_ref().is_some_and(|prev| Arc::ptr_eq(prev, &text) || prev.as_str() == text.as_str()) {
            last = Some(text);
            continue;
        }
        if socket.send(Message::Text(text.as_str().into())).await.is_err() {
            return;
        }
        last = Some(text);
    }
}

/// Without a single packet for this long, the mirror port or cable is suspect.
const SILENT_AFTER: Duration = Duration::from_secs(60);
/// The same when the system reports that the link is down (short: a switch restarting its port).
const LINK_DOWN_AFTER: Duration = Duration::from_secs(5);
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Share of packets lost over a reporting period that deserves an alert.
const DROP_ALERT_PERCENT: u64 = 1;
const DROP_PERIOD: Duration = Duration::from_secs(30);

/// Copies packets into a batch arena, applies each batch under one engine lock, and keeps the
/// sensor status up to date.
struct CaptureSink {
    state: Arc<AppState>,
    interface: String,
    generation: u64,
    arena: Vec<u8>,
    batch: Vec<(usize, usize, i64)>,
    last_flush: Instant,
    started: bool,
    /// When the last packet arrived, by the sensor's own clock.
    last_packet: Instant,
    last_packet_ms: i64,
    any_packet: bool,
    silent: bool,
    /// Packets came since the engine was last told that no more are coming.
    unfinished: bool,
    last_look: Instant,
    link_down: bool,
    last_touch: Instant,
    /// Counters published last, and at the start of the current drop period.
    published: (u32, u32),
    period: (Instant, u32, u32),
}

impl CaptureSink {
    fn new(state: Arc<AppState>, interface: String, generation: u64) -> Self {
        let now = Instant::now();
        CaptureSink {
            state, interface, generation, arena: Vec::with_capacity(4 << 20), batch: Vec::with_capacity(1024),
            last_flush: now, started: false, last_packet: now, last_packet_ms: 0, any_packet: false, silent: false, unfinished: false, last_look: now,
            link_down: false, last_touch: now,
            published: (0, 0), period: (now, 0, 0),
        }
    }

    fn flush(&mut self) {
        if self.batch.is_empty() {
            return;
        }
        let mut engine = self.state.engine.lock();
        for (start, len, ts) in self.batch.drain(..) {
            engine.process_raw(&self.arena[start..start + len], ts);
        }
        drop(engine);
        self.arena.clear();
        self.last_packet = Instant::now();
        self.last_packet_ms = now_ms();
        self.any_packet = true;
        self.unfinished = true;
        if self.silent {
            self.silent = false;
            self.status(|s| s["silent"] = false.into());
        }
    }

    /// A capture that was replaced in the meantime must not overwrite the new status.
    fn status(&self, change: impl FnOnce(&mut Value)) {
        if self.state.capture_current(self.generation) {
            change(&mut self.state.sensor.lock());
            self.state.invalidate();
        }
    }

    fn alert(&self, severity: &'static str, title: &str, mut details: Vec<(String, Value)>) {
        if self.state.capture_current(self.generation) {
            details.insert(0, ("interface".into(), self.interface.clone().into()));
            self.state.engine.lock().sensor_alert(severity, title, details, now_ms());
        }
    }

    fn failed(&mut self, error: &crate::live::CaptureError) {
        self.flush();
        eprintln!("capture: {}: {}", self.interface, error.message);
        self.status(|s| {
            s["enabled"] = false.into();
            s["error"] = error.message.clone().into();
        });
        if std::mem::take(&mut self.started) {
            self.alert("high", "Live capture interrupted", vec![("error".into(), error.message.clone().into())]);
        }
    }
}

impl crate::live::Sink for CaptureSink {
    fn started(&mut self) {
        self.started = true;
        (self.published, self.period) = ((0, 0), (Instant::now(), 0, 0));
        (self.last_packet, self.silent) = (Instant::now(), false);
        self.status(|s| {
            s["enabled"] = true.into();
            s["error"] = Value::Null;
            s["silent"] = false.into();
        });
    }

    fn packet(&mut self, data: &[u8], ts_ms: i64) {
        self.batch.push((self.arena.len(), data.len(), ts_ms));
        self.arena.extend_from_slice(data);
        if self.batch.len() >= 1024 || self.last_flush.elapsed() >= Duration::from_millis(20) {
            self.flush();
            self.last_flush = Instant::now();
        }
    }

    fn idle(&mut self) {
        self.flush();
        let quiet = self.last_packet.elapsed();
        if self.unfinished && quiet >= LINK_DOWN_AFTER {
            self.unfinished = false;
            self.state.engine.lock().finish_streams();
        }
        // A quiet network is an observation too; an interface without a link observes nothing.
        if !(self.silent && self.link_down) && self.last_touch.elapsed() >= Duration::from_secs(2) {
            self.last_touch = Instant::now();
            self.state.engine.lock().history.touch(now_ms());
        }
        if self.silent || quiet < LINK_DOWN_AFTER || self.last_look.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_look = Instant::now();
        let link_down = crate::live::link_down(&self.interface);
        if link_down || quiet >= SILENT_AFTER {
            (self.silent, self.link_down) = (true, link_down);
            self.status(|s| {
                s["silent"] = true.into();
                s["link_down"] = link_down.into();
            });
            // An interface that never delivered anything is a matter of setup, shown as status only.
            if self.any_packet {
                self.alert("high", "No traffic on the capture interface", vec![
                    ("cause".into(), if link_down { "link down" } else { "no packets" }.into()),
                    ("silent_seconds".into(), quiet.as_secs().into()),
                    ("last_packet".into(), crate::engine::iso(self.last_packet_ms).into())]);
            }
        }
    }

    fn counters(&mut self, received: u32, dropped: u32) {
        if (received, dropped) != self.published {
            self.published = (received, dropped);
            self.status(|s| {
                (s["received"], s["dropped"]) = (received.into(), dropped.into());
                s["last_packet"] = if self.any_packet { crate::engine::iso(self.last_packet_ms).into() } else { Value::Null };
            });
        }
        let (since, r0, d0) = self.period;
        if since.elapsed() >= DROP_PERIOD {
            self.period = (Instant::now(), received, dropped);
            let (received, dropped) = (received.wrapping_sub(r0) as u64, dropped.wrapping_sub(d0) as u64);
            if dropped > 0 && dropped * 100 >= received * DROP_ALERT_PERCENT {
                self.alert("medium", "Packets lost during capture (sensor overloaded)", vec![
                    ("received".into(), received.into()), ("dropped".into(), dropped.into()),
                    ("period_seconds".into(), DROP_PERIOD.as_secs().into())]);
            }
        }
    }
}

/// Capture thread. An interface that fails or is not there yet is tried again until it works.
fn start_live_capture(state: Arc<AppState>, interface: String, stop: Arc<AtomicBool>, generation: u64) {
    std::thread::Builder::new().name("capture".into()).spawn(move || {
        let mut sink = CaptureSink::new(state, interface.clone(), generation);
        let mut wait = RETRY_FIRST;
        while let Err(error) = crate::live::capture(&interface, &stop, &mut sink) {
            if sink.started {
                wait = RETRY_FIRST;
            }
            sink.failed(&error);
            if !error.retry {
                return;
            }
            let until = Instant::now() + wait;
            while Instant::now() < until {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            wait = (wait * 2).min(RETRY_MAX);
        }
        sink.flush();
        sink.status(|s| s["enabled"] = false.into());
    }).expect("spawn capture thread");
}
