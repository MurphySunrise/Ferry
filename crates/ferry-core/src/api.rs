//! The control API: Clash-compatible endpoints plus `/ferry/*`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;

use crate::core::{Core, CoreError};
use crate::dispatcher::Mode;
use crate::logbus::level_rank;
use crate::profiles::rfc3339;
use crate::proxies::{Registry, DEFAULT_TEST_URL, GLOBAL};

type App = Arc<Core>;

/// Largest request body accepted, which bounds the size of an imported profile.
const MAX_BODY: usize = 64 * 1024 * 1024;

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "message": self.1 }))).into_response()
    }
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        let status = match &e {
            CoreError::BadRequest(_) => StatusCode::BAD_REQUEST,
            CoreError::NotFound(_) => StatusCode::NOT_FOUND,
            CoreError::Forbidden(_) => StatusCode::FORBIDDEN,
            CoreError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.message().to_string())
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message.into())
}

pub fn router(core: App) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/configs", get(get_configs).patch(patch_configs))
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy).put(select_proxy))
        .route("/proxies/{name}/delay", get(proxy_delay))
        .route("/group/{name}/delay", get(group_delay))
        .route("/rules", get(get_rules))
        .route("/connections", get(get_connections).delete(close_all_connections))
        .route("/connections/{id}", delete(close_connection))
        .route("/traffic", get(traffic))
        .route("/memory", get(memory))
        .route("/logs", get(logs))
        .route("/ferry/status", get(status))
        .route("/ferry/sysproxy", put(set_sysproxy))
        .route("/ferry/tun", put(set_tun))
        .route("/ferry/autoupdate", put(set_auto_update))
        .route("/ferry/rules", get(get_custom_rules).put(set_custom_rules))
        .route("/ferry/profiles", get(list_profiles).post(import_profile))
        .route("/ferry/profiles/{id}", delete(delete_profile))
        .route("/ferry/profiles/{id}/activate", put(activate_profile))
        .route("/ferry/profiles/{id}/update", axum::routing::post(update_profile))
        // The default limit is 2 MB; a profile with its rules inline can be
        // several times that when imported as a file.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(core.clone(), guard))
        .with_state(core)
}

/// Serves the API on an already bound listener.
pub fn serve(core: App, listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
    let app = router(core);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("控制接口停止：{e}");
        }
    })
}

/// Checks the secret and adds the CORS headers a web dashboard needs.
async fn guard(State(core): State<App>, request: Request, next: Next) -> Response {
    let mut response = if request.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let bearer = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_string);
        let query_token = request.uri().query().and_then(|q| {
            q.split('&').find_map(|pair| pair.strip_prefix("token=").map(|t| percent_decode(t)))
        });
        let authorized = [bearer, query_token].into_iter().flatten().any(|t| constant_time_eq(&t, &core.secret));
        if authorized {
            next.run(request).await
        } else {
            ApiError(StatusCode::UNAUTHORIZED, "密钥不对".into()).into_response()
        }
    };
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization, Content-Type"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    response
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn percent_decode(s: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------- basics

async fn version() -> Json<Value> {
    Json(json!({ "version": env!("CARGO_PKG_VERSION"), "ferry": true }))
}

async fn get_configs(State(core): State<App>) -> Json<Value> {
    let s = core.settings();
    Json(json!({
        "mixed-port": s.mixed_port,
        "allow-lan": s.allow_lan,
        "mode": core.dispatcher.mode().as_str(),
        "log-level": s.log_level,
        "tun": { "enable": core.tun_status().enabled },
    }))
}

async fn patch_configs(State(core): State<App>, Json(body): Json<Value>) -> ApiResult<StatusCode> {
    if let Some(mode) = body.get("mode").and_then(Value::as_str) {
        let mode = Mode::parse(mode).ok_or_else(|| bad_request("mode 只能是 rule、global 或 direct"))?;
        core.set_mode(mode);
    }
    if let Some(level) = body.get("log-level").and_then(Value::as_str) {
        core.set_log_level(level)?;
    }
    let port = match body.get("mixed-port") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|p| (1..=65_535).contains(p))
                .ok_or_else(|| bad_request("mixed-port 要在 1 到 65535 之间"))? as u16,
        ),
    };
    let allow_lan = body.get("allow-lan").and_then(Value::as_bool);
    if port.is_some() || allow_lan.is_some() {
        core.set_inbound(port, allow_lan).await?;
    }
    if let Some(enable) = body.get("tun").and_then(|t| t.get("enable")).and_then(Value::as_bool) {
        core.set_tun(enable).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- proxies

fn proxy_json(registry: &Registry, name: &str) -> Option<Value> {
    if let Some(group) = registry.group(name) {
        let history = registry
            .resolve(name)
            .map(|(node, _)| node.history())
            .unwrap_or_default();
        return Some(json!({
            "name": group.name,
            "type": group.kind.as_str(),
            "udp": true,
            "now": registry.resolve(name).and_then(|(_, chain)| chain.iter().rev().nth(1).cloned()).unwrap_or_else(|| group.now()),
            "all": group.members,
            "history": history_json(&history),
        }));
    }
    let node = registry.node(name)?;
    let mut value = json!({
        "name": node.name,
        "type": node.outbound.kind(),
        "udp": node.outbound.supports_udp(),
        "history": history_json(&node.history()),
    });
    // Ferry extension: the server's addresses as last tested, best first, and
    // the one new connections go to.
    if let Some(server) = node.server() {
        value["server"] = json!(server);
        value["address"] = json!(node.chosen_address().map(|ip| ip.to_string()));
        let addresses: Vec<Value> =
            node.addresses().iter().map(|a| json!({ "ip": a.ip.to_string(), "delay": a.delay })).collect();
        value["addresses"] = Value::Array(addresses);
    }
    Some(value)
}

fn history_json(history: &[crate::proxies::DelayRecord]) -> Value {
    Value::Array(history.iter().map(|r| json!({ "time": rfc3339(r.time), "delay": r.delay })).collect())
}

async fn get_proxies(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let registry = &rt.registry;
    let mut all = serde_json::Map::new();
    let names = std::iter::once(GLOBAL.to_string())
        .chain(registry.group_order.iter().cloned())
        .chain(registry.node_order.iter().cloned());
    for name in names {
        if let Some(value) = proxy_json(registry, &name) {
            all.insert(name, value);
        }
    }
    Json(json!({ "proxies": all }))
}

async fn get_proxy(State(core): State<App>, Path(name): Path<String>) -> ApiResult<Json<Value>> {
    let rt = core.dispatcher.runtime.load();
    proxy_json(&rt.registry, &name)
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("没有名为 {name} 的代理")))
}

#[derive(Deserialize)]
struct SelectBody {
    name: String,
}

async fn select_proxy(
    State(core): State<App>,
    Path(group): Path<String>,
    Json(body): Json<SelectBody>,
) -> ApiResult<StatusCode> {
    core.select(&group, &body.name)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DelayQuery {
    url: Option<String>,
    timeout: Option<u64>,
}

impl DelayQuery {
    fn url(&self) -> &str {
        self.url.as_deref().filter(|u| !u.is_empty()).unwrap_or(DEFAULT_TEST_URL)
    }
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout.unwrap_or(5000).clamp(500, 30_000))
    }
}

async fn proxy_delay(
    State(core): State<App>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> ApiResult<Json<Value>> {
    let rt = core.dispatcher.runtime.load_full();
    if !rt.registry.contains(&name) {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("没有名为 {name} 的代理")));
    }
    let result = rt.registry.test(&name, q.url(), q.timeout()).await;
    core.save_addresses();
    match result {
        Ok(delay) => Ok(Json(json!({ "delay": delay }))),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            Err(ApiError(StatusCode::REQUEST_TIMEOUT, "测速超时".into()))
        }
        Err(e) => Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("测速失败：{e}"))),
    }
}

async fn group_delay(
    State(core): State<App>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> ApiResult<Json<Value>> {
    let rt = core.dispatcher.runtime.load_full();
    let group = rt
        .registry
        .group(&name)
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("没有名为 {name} 的代理组")))?;
    let delays: HashMap<String, u16> = rt.registry.test_group(&group, q.url(), q.timeout()).await;
    core.save_addresses();
    Ok(Json(json!(delays)))
}

async fn get_rules(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let rules: Vec<Value> = rt
        .rules
        .rules()
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut rule = json!({ "type": &*r.kind, "payload": r.payload, "proxy": &*r.target });
            if i < rt.custom_rules {
                rule["custom"] = json!(true);
            }
            rule
        })
        .collect();
    Json(json!({ "rules": rules }))
}

async fn get_custom_rules(State(core): State<App>) -> Json<Value> {
    let (rules, skipped) = core.custom_rules();
    Json(json!({ "rules": rules, "skipped": skipped }))
}

#[derive(Deserialize)]
struct CustomRules {
    rules: Vec<String>,
}

async fn set_custom_rules(State(core): State<App>, Json(body): Json<CustomRules>) -> ApiResult<Json<Value>> {
    let skipped = core.set_custom_rules(body.rules).await?;
    Ok(Json(json!({ "skipped": skipped })))
}

// ---------------------------------------------------------------- connections

fn connections_json(core: &Core) -> Value {
    let (up, down) = core.stats.totals();
    let connections: Vec<Value> = core
        .stats
        .snapshot()
        .iter()
        .map(|c| {
            let destination_ip = c
                .session
                .target
                .socket_addr()
                .map(|a| a.ip())
                .or(c.session.resolved_ip)
                .map(|ip| ip.to_string())
                .unwrap_or_default();
            json!({
                "id": c.id.to_string(),
                "metadata": {
                    "network": c.session.network.as_str(),
                    "type": c.session.inbound.as_str(),
                    "sourceIP": c.session.source.ip().to_string(),
                    "sourcePort": c.session.source.port().to_string(),
                    "destinationIP": destination_ip,
                    "destinationPort": c.session.target.port.to_string(),
                    "host": c.host,
                    "process": c.session.process.clone().unwrap_or_default(),
                    "processPath": c.session.process_path.clone().unwrap_or_default(),
                    "processOrigin": c.session.process_origin.as_ref().map(|(name, _)| name.clone()).unwrap_or_default(),
                    "sniffHost": c.session.sniffed_host.clone().unwrap_or_default(),
                },
                "upload": c.upload.load(std::sync::atomic::Ordering::Relaxed),
                "download": c.download.load(std::sync::atomic::Ordering::Relaxed),
                "start": rfc3339(c.start),
                "chains": c.chains,
                "rule": c.rule,
                "rulePayload": c.rule_payload,
            })
        })
        .collect();
    json!({ "uploadTotal": up, "downloadTotal": down, "connections": connections })
}

type MaybeWs = Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>;

async fn get_connections(State(core): State<App>, ws: MaybeWs) -> Response {
    match ws {
        Ok(upgrade) => upgrade.on_upgrade(move |socket| every_second(socket, move || connections_json(&core))),
        Err(_) => Json(connections_json(&core)).into_response(),
    }
}

async fn close_all_connections(State(core): State<App>) -> StatusCode {
    core.stats.close_all();
    StatusCode::NO_CONTENT
}

async fn close_connection(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| bad_request("连接编号格式不对"))?;
    core.stats.close(&id);
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- streams

/// Sends `produce()` once a second until the client goes away.
async fn every_second(mut socket: WebSocket, mut produce: impl FnMut() -> Value) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if socket.send(Message::Text(produce().to_string().into())).await.is_err() {
                    return;
                }
            }
            incoming = socket.recv() => {
                if !matches!(incoming, Some(Ok(_))) {
                    return;
                }
            }
        }
    }
}

fn need_ws(ws: MaybeWs) -> Result<WebSocketUpgrade, Response> {
    ws.map_err(|_| bad_request("这个地址只支持 WebSocket").into_response())
}

async fn traffic(State(core): State<App>, ws: MaybeWs) -> Response {
    let upgrade = match need_ws(ws) {
        Ok(u) => u,
        Err(r) => return r,
    };
    upgrade.on_upgrade(move |socket| {
        let mut last = core.stats.totals();
        every_second(socket, move || {
            let now = core.stats.totals();
            let rate = json!({ "up": now.0.saturating_sub(last.0), "down": now.1.saturating_sub(last.1) });
            last = now;
            rate
        })
    })
}

/// Physical memory footprint of this process, the figure Activity Monitor shows.
pub fn memory_in_use() -> u64 {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: the buffer is a zeroed rusage_info_v2, which is what flavor
        // RUSAGE_INFO_V2 writes; the call only fills it.
        unsafe {
            let mut info: libc::rusage_info_v2 = std::mem::zeroed();
            let ptr = &mut info as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t;
            if libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V2, ptr) == 0 {
                return info.ri_phys_footprint;
            }
        }
    }
    0
}

async fn memory(ws: MaybeWs) -> Response {
    match need_ws(ws) {
        Ok(upgrade) => upgrade.on_upgrade(|socket| every_second(socket, || json!({ "inuse": memory_in_use() }))),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct LogQuery {
    level: Option<String>,
}

async fn logs(State(core): State<App>, Query(q): Query<LogQuery>, ws: MaybeWs) -> Response {
    let upgrade = match need_ws(ws) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let min = q.level.as_deref().and_then(level_rank).unwrap_or(1);
    upgrade.on_upgrade(move |mut socket| async move {
        let mut rx = core.logs.subscribe();
        loop {
            tokio::select! {
                line = rx.recv() => match line {
                    Ok(line) => {
                        if level_rank(line.level).unwrap_or(1) < min {
                            continue;
                        }
                        let text = json!({ "type": line.level, "payload": line.message }).to_string();
                        if socket.send(Message::Text(text.into())).await.is_err() {
                            return;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return,
                },
                incoming = socket.recv() => {
                    if !matches!(incoming, Some(Ok(_))) {
                        return;
                    }
                }
            }
        }
    })
}

// ---------------------------------------------------------------- ferry

async fn status(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let settings = core.settings();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime": core.started.elapsed().as_secs(),
        "privileged": core.privileged,
        "sysProxy": core.sysproxy_on(),
        "tun": core.tun_status(),
        "mixedPort": settings.mixed_port,
        "listenError": core.listener_error(),
        "profile": settings.active_profile,
        "autoUpdate": settings.auto_update,
        "groups": rt.registry.group_order,
        "connections": core.stats.count(),
        "memory": memory_in_use(),
    }))
}

#[derive(Deserialize)]
struct Toggle {
    enable: bool,
}

async fn set_sysproxy(State(core): State<App>, Json(body): Json<Toggle>) -> ApiResult<StatusCode> {
    core.set_sysproxy(body.enable).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_auto_update(State(core): State<App>, Json(body): Json<Toggle>) -> StatusCode {
    core.set_auto_update(body.enable);
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
struct TunBody {
    enable: Option<bool>,
    strict: Option<bool>,
}

async fn set_tun(State(core): State<App>, Json(body): Json<TunBody>) -> ApiResult<StatusCode> {
    // Strict first, so that turning both on starts the tunnel only once.
    if let Some(strict) = body.strict {
        core.set_tun_strict(strict).await?;
    }
    if let Some(enable) = body.enable {
        core.set_tun(enable).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn profile_json(core: &Core, meta: &crate::profiles::ProfileMeta) -> Value {
    let mut value = serde_json::to_value(meta).unwrap_or_default();
    value["active"] = json!(core.active_profile().as_deref() == Some(meta.id.as_str()));
    value
}

async fn list_profiles(State(core): State<App>) -> Json<Value> {
    Json(Value::Array(core.profiles.list().iter().map(|m| profile_json(&core, m)).collect()))
}

#[derive(Deserialize)]
struct ImportBody {
    name: Option<String>,
    url: Option<String>,
    content: Option<String>,
}

async fn import_profile(State(core): State<App>, Json(body): Json<ImportBody>) -> ApiResult<Json<Value>> {
    let meta = core.import_profile(body.name, body.url, body.content).await?;
    Ok(Json(profile_json(&core, &meta)))
}

async fn update_profile(State(core): State<App>, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let meta = core.update_profile(&id).await?;
    Ok(Json(profile_json(&core, &meta)))
}

async fn activate_profile(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    core.activate_profile(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_profile(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    core.delete_profile(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert_eq!(percent_decode("a%2Fb%20c"), "a/b c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("%a\u{e9}"), "%a\u{e9}", "must not split a multi-byte character");
        assert_eq!(percent_decode("%E4%B8%AD"), "\u{4e2d}");
    }
}
