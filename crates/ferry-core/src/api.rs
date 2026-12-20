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
use crate::dispatcher::{Mode, RuntimeState};
use crate::logbus::level_rank;
use crate::profiles::rfc3339;
use crate::proxies::{OnFailure, Registry, DEFAULT_TEST_URL, GLOBAL};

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
            CoreError::Conflict(_) => StatusCode::CONFLICT,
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
        .route("/ferry/connections/closed", get(get_closed_connections).delete(clear_closed_connections))
        .route("/traffic", get(traffic))
        .route("/memory", get(memory))
        .route("/logs", get(logs))
        .route("/ferry/status", get(status))
        .route("/ferry/dns", get(get_dns))
        .route("/ferry/dns/flush", axum::routing::post(flush_dns))
        .route("/ferry/sysproxy", get(get_sysproxy).put(set_sysproxy))
        .route("/ferry/tun", put(set_tun))
        .route("/ferry/app-exits", get(get_exits).put(set_exit))
        .route("/ferry/tun/strict-scope", get(get_strict_scope).put(set_strict_scope))
        .route("/ferry/autoupdate", put(set_auto_update))
        .route("/ferry/rules", get(get_custom_rules).put(set_custom_rules))
        .route("/ferry/groups/{name}/failure", put(set_group_failure))
        .route("/ferry/listeners", get(get_listeners))
        .route("/ferry/listeners/{name}", put(set_listener))
        .route("/ferry/profiles", get(list_profiles).post(import_profile))
        .route("/ferry/profiles/check", axum::routing::post(check_profile))
        .route("/ferry/profiles/{id}", delete(delete_profile))
        .route("/ferry/profiles/{id}/activate", put(activate_profile))
        .route("/ferry/profiles/{id}/update", axum::routing::post(update_profile))
        .route("/ferry/profiles/{id}/held", get(held_update).post(apply_held_update).delete(discard_held_update))
        // Proxy providers: Clash's /providers/proxies and /ferry/providers.
        .merge(crate::providers::routes())
        // The default limit is 2 MB; a profile with its rules inline can be
        // several times that when imported as a file.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(core.clone(), guard))
        .with_state(core)
}

/// Serves the API on an already bound listener.
pub fn serve(core: App, listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
    let dispatcher = core.dispatcher.clone();
    let app = router(core);
    tokio::spawn(async move {
        let stop = async move { dispatcher.until_stop().await };
        if let Err(e) = axum::serve(listener, app).with_graceful_shutdown(stop).await {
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
        if authorized && core.dispatcher.stopping() {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        } else if authorized {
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

// A listener move can already have completed when a later OS operation
// fails. Never claim a rollback or hide which settings are actually live.
async fn patch_configs(State(core): State<App>, Json(body): Json<Value>)
    -> Result<StatusCode, (StatusCode, Json<Value>)>
{
    let Json(before) = get_configs(State(core.clone())).await;
    match apply_configs(&core, body).await {
        Ok(status) => Ok(status),
        Err(ApiError(status, mut message)) => {
            let Json(current) = get_configs(State(core.clone())).await;
            let changed: Vec<_> = current.as_object().unwrap().keys()
                .filter(|k| before[*k] != current[*k]).cloned().collect();
            if !changed.is_empty() {
                message.push_str(&format!("。配置已部分变更（{}），请核对当前设置", changed.join("、")));
            }
            Err((status, Json(json!({"message":message, "changed":changed, "current":current}))))
        }
    }
}

async fn apply_configs(core: &App, body: Value) -> ApiResult<StatusCode> {
    // Validate every option before applying a mode that can permit DIRECT.
    let mode = match body.get("mode") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().and_then(Mode::parse).ok_or_else(|| bad_request("mode 只能是 rule、global 或 direct"))?),
    };
    let level = match body.get("log-level") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().filter(|l| level_rank(l).is_some()).ok_or_else(|| bad_request("日志级别无效"))?),
    };
    if body.get("allow-lan").is_some_and(|v| !v.is_null() && !v.is_boolean())
        || body.get("tun").is_some_and(|v| !v.is_null() && !v.is_object())
        || body.pointer("/tun/enable").is_some_and(|v| !v.is_null() && !v.is_boolean()) {
        return Err(bad_request("allow-lan 和 tun.enable 必须为布尔值"));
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
    core.save_mode_and_level(mode, level)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- proxies

fn proxy_json(registry: &Registry, name: &str) -> Option<Value> {
    if let Some(group) = registry.group(name) {
        // One lookup answers everything, and it changes nothing (a
        // load-balancing group keeps its turn; P5 item 10).
        let status = registry.group_status(name)?;
        let history = registry.node(&status.exit).map(|node| node.history()).unwrap_or_default();
        let unavailable: Vec<Value> =
            group.unavailable.iter().map(|(name, reason)| json!({ "name": name, "reason": reason })).collect();
        return Some(json!({
            "name": group.name,
            "type": group.kind.as_str(),
            "udp": true,
            "now": status.now,
            "all": group.members,
            "history": history_json(&history),
            // Ferry extensions. `state` is `ok` or why the group cannot
            // carry a connection (`empty`, `all-dead`, `member-failed`,
            // `needs-choice`, `loop`), `reason` says it for the user, and
            // `exit` is what a connection sent here gets right now: a
            // node's name, `REJECT`, or `DIRECT` with `exitByPolicy` when
            // only the failure policy allows it. `wanted` is the member
            // that was asked for and is not in use (a saved choice that is
            // no longer a member, a first member that is unusable): with
            // `state` `ok` the group stands in for it with `now`, with
            // `needs-choice` it waits for the user to pick.
            "state": status.state,
            "reason": status.reason,
            "exit": status.exit,
            "exitByPolicy": status.by_policy,
            "wanted": status.wanted.as_ref().map(|(name, _)| name),
            "wantedReason": status.wanted.as_ref().map(|(_, why)| why),
            "onFailure": group.on_failure().as_str(),
            "onFailureFrom": group.policy_source().as_str(),
            "unavailable": unavailable,
        }));
    }
    // A node of the profile that could not be built: listed, never used.
    if let Some(reason) = registry.unavailable(name) {
        return Some(json!({
            "name": name,
            "type": "Unavailable",
            "udp": false,
            "history": [],
            "state": "unavailable",
            "reason": reason,
        }));
    }
    let node = registry.node(name)?;
    let mut value = json!({
        "name": node.name,
        "type": node.outbound.kind(),
        "udp": node.outbound.supports_udp(),
        "history": history_json(&node.history()),
    });
    // Ferry extension: the server's addresses, the one new connections go
    // to and why (see `proxies::address_fields`).
    if let Some(server) = node.server() {
        value["server"] = json!(server);
        for (key, field) in crate::proxies::address_fields(node) {
            value[key] = field;
        }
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
    // Kept out of `proxies`, where Clash dashboards expect only what can be
    // used: the profile's nodes and groups that could not be built.
    let unavailable: serde_json::Map<String, Value> = registry
        .unavailable_order
        .iter()
        .filter_map(|name| registry.unavailable(name).map(|reason| (name.clone(), json!(reason))))
        .collect();
    Json(json!({ "proxies": all, "unavailable": unavailable, "reloading":core.reloading() }))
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
    if let Some(reason) = rt.registry.unavailable(&name) {
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, format!("{name} 不可用：{reason}")));
    }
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
    // Thousands of rules share a handful of policies; look each up once.
    let mut problems: HashMap<&str, Option<String>> = HashMap::new();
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
            // Ferry extension: the rule is in force but its policy does not
            // exist or could not be built, so what it matches is refused.
            let problem = problems.entry(&*r.target).or_insert_with(|| rt.registry.target_problem(&r.target));
            if let Some(problem) = problem {
                rule["refuses"] = json!(problem);
            }
            rule
        })
        .collect();
    Json(json!({ "rules": rules }))
}

#[derive(Deserialize)]
struct FailureBody {
    policy: String,
}

async fn set_group_failure(
    State(core): State<App>,
    Path(group): Path<String>,
    Json(body): Json<FailureBody>,
) -> ApiResult<StatusCode> {
    let policy = OnFailure::parse(&body.policy).ok_or_else(|| bad_request("policy 只能是 reject 或 direct"))?;
    core.set_group_failure(&group, policy).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Observed connections, never inferred from a switch or a selected name.
/// Do not expose peer addresses, process paths or per-connection identifiers.
#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ExitActivity {
    active: usize,
    tun: usize,
    udp: usize,
    replied_udp: usize,
    target_only: usize,
    upload: u64,
    download: u64,
    nodes: std::collections::BTreeSet<String>,
}

fn exit_activity(core: &Core, exits: &crate::exits::Exits, registry: &Registry) -> Value {
    use crate::exits::App as Kind;
    use ferry_common::{Network, InboundKind};
    use std::sync::atomic::Ordering::Relaxed;
    let (mut claude, mut skydive) = (ExitActivity::default(), ExitActivity::default());
    if exits.enabled() {
        for c in core.stats.snapshot() {
            if c.rule != "AppExit" || c.is_closed() || !c.is_connected() {
                continue;
            }
            let Some((app, pin)) = exits.matched(&c.session) else { continue };
            let Some(node) = c.chains.first() else { continue };
            if c.rule_payload != app.label() || c.chains.last() != Some(&pin.name)
                || !registry.exit_ids.get(node).is_some_and(|id| pin.members.contains(id)) {
                continue;
            }
            let a = match app { Kind::Claude => &mut claude, Kind::Skydive => &mut skydive };
            let up = c.upload.load(Relaxed);
            let down = c.download.load(Relaxed);
            a.active += 1;
            a.nodes.insert(node.clone());
            a.upload = a.upload.saturating_add(up);
            a.download = a.download.saturating_add(down);
            a.tun += usize::from(c.session.inbound == InboundKind::Tun);
            if c.session.network == Network::Udp {
                a.udp += 1;
                a.replied_udp += usize::from(up > 0 && down > 0);
                a.target_only += usize::from(app == Kind::Skydive && !crate::exits::program(&c.session, app));
            }
        }
    }
    json!({"claude": claude, "skydive": skydive})
}

async fn get_exits(State(core): State<App>) -> Json<Value> {
    use crate::exits::{App as Kind, Pin};
    let rt = core.dispatcher.runtime.load();
    let r = &rt.registry;
    let exits = core.dispatcher.app_exits.load();
    let describe = |app, saved: &Option<Pin>| {
        let choices: Vec<_> = r.group_order.iter().chain(&r.node_order)
            .filter(|n| Pin::create(r, n, app).is_ok()).collect();
        json!({
            "choices": choices,
            "name": saved.as_ref().map(|p| &p.name),
            "verified": saved.as_ref().is_some_and(|p| p.valid(r, app)),
        })
    };
    Json(json!({
        "revision": r.revision(),
        "activity": exit_activity(&core, &exits, r),
        "claude": describe(Kind::Claude, &exits.claude),
        "skydive": describe(Kind::Skydive, &exits.skydive),
        "udpTarget": exits.udp_target
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExitRequest {
    restore: Option<crate::exits::Pin>,
    revision: String,
    app: String,
    name: String,
    udp_target: Option<std::net::SocketAddr>,
}

async fn set_exit(State(core): State<App>, Json(body): Json<ExitRequest>) -> ApiResult<Json<Value>> {
    let app = match body.app.as_str() {
        "claude" => crate::exits::App::Claude,
        "skydive" => crate::exits::App::Skydive,
        _ => return Err(bad_request("未知应用")),
    };
    core.set_exit(app, body.name, body.udp_target, &body.revision, body.restore).await?;
    Ok(get_exits(State(core)).await)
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

/// The family of the address the application connected to: the
/// destination's when it is an address, otherwise (a fake address turned
/// back into its name) the family TUN received the connection in.
fn ip_version(session: &ferry_common::Session) -> &'static str {
    let family = |ip: std::net::IpAddr| if ip.to_canonical().is_ipv4() { "IPv4" } else { "IPv6" };
    if let Some(addr) = session.target.socket_addr() {
        return family(addr.ip());
    }
    if session.inbound == ferry_common::InboundKind::Tun {
        return family(session.source.ip());
    }
    session.resolved_ip.map(family).unwrap_or("")
}

/// One entry of the connection list in Clash's shape, with Ferry's
/// additions (all of them under `metadata`, except `association` and the
/// fields of ended entries).
fn conn_json(c: &crate::stats::ConnView<'_>) -> Value {
    let s = c.session;
    let destination_ip =
        s.target.socket_addr().map(|a| a.ip()).or(s.resolved_ip).map(|ip| ip.to_string()).unwrap_or_default();
    // What the application asked for: the packet's destination under TUN
    // (a fake address stays one here), the request's target otherwise.
    let original = match s.addressed {
        Some(addr) => addr.to_string(),
        None => s.target.to_string(),
    };
    let mut entry = json!({
        "id": c.id.to_string(),
        "metadata": {
            "network": s.network.as_str(),
            "type": s.inbound.as_str(),
            // Ferry extension: the address family the application
            // used, `IPv4` or `IPv6` (empty when not known: a name
            // asked for through the mixed port).
            "ipVersion": ip_version(s),
            "sourceIP": s.source.ip().to_string(),
            "sourcePort": s.source.port().to_string(),
            "destinationIP": destination_ip,
            "destinationPort": s.target.port.to_string(),
            "host": c.host,
            "process": s.process.clone().unwrap_or_default(),
            "processPath": s.process_path.clone().unwrap_or_default(),
            "processOrigin": s.process_origin.as_ref().map(|(name, _)| name.clone()).unwrap_or_default(),
            "sniffHost": s.sniffed_host.clone().unwrap_or_default(),
            // As mihomo: where the way out was actually dialled (the proxy
            // server's address, or the destination's for a direct
            // connection); empty until connected or when not known.
            "remoteDestination": c.dialled.map(|d| d.addr.to_string()).unwrap_or_default(),
            // Ferry extensions. `processState`: `ok`, `unknown` (no
            // socket matched), `ambiguous` (sockets of several
            // programs matched; `processCandidates` lists them, and
            // program rules match none), `denied` (another user's
            // process, without root) or `skipped` (not looked up).
            "processState": s.process_state.as_str(),
            "processCandidates": match &s.process_state {
                ferry_common::ProcessState::Ambiguous(all) => all.clone(),
                _ => Vec::new(),
            },
            "processPid": s.process_pid,
            "processOriginPath": s.process_origin.as_ref().map(|(_, path)| path.clone()).unwrap_or_default(),
            "inboundName": s.inbound_name.clone().unwrap_or_default(),
            "specialProxy": s.special_proxy.clone().unwrap_or_default(),
            // `mixed` (the mixed port: by the system proxy or set by hand,
            // which cannot be told apart), `listener`, `tun` (by the
            // routes), `tun-strict` (by strict mode's firewall rule) or
            // `tun-unknown`.
            "takeover": s.takeover().as_str(),
            "inboundAddress": s.inbound_addr.map(|a| a.to_string()).unwrap_or_default(),
            "controlSource": s.control_source.map(|a| a.to_string()).unwrap_or_default(),
            "originalDestination": original,
            // `connecting` until the way out is open, then `open`.
            "phase": if c.connected { "open" } else { "connecting" },
            // The session was an existing one (a pooled AnyTLS session).
            "remoteReused": c.dialled.is_some_and(|d| d.reused),
            // Set when the exit is DIRECT only by a group's failure
            // policy: what failed.
            "fallback": c.fallback.unwrap_or_default(),
        },
        "upload": c.upload,
        "download": c.download,
        "start": rfc3339(c.start),
        "chains": c.chains,
        "rule": c.rule,
        "rulePayload": c.rule_payload,
        // Ferry extension: the UDP association this destination
        // belongs to; one association is listed once per destination.
        "association": c.association.map(|id| id.to_string()),
    });
    if let Some((end, outcome, reason)) = c.ended {
        entry["end"] = json!(rfc3339(end));
        entry["outcome"] = json!(outcome.as_str());
        entry["reason"] = json!(reason);
    }
    entry
}

fn connections_json(core: &Core) -> Value {
    let (up, down) = core.stats.totals();
    let connections: Vec<Value> = core.stats.snapshot().iter().map(|c| conn_json(&c.view())).collect();
    json!({ "uploadTotal": up, "downloadTotal": down, "connections": connections })
}

/// Ferry extension: the connections that ended recently, the last to end
/// first, each with `end`, `outcome` (`closed`, `closedByRequest`, `error`,
/// `failed`, `refused`, `rejected`) and `reason`. Bounded: see `stats`.
fn closed_connections_json(core: &Core) -> Value {
    let connections: Vec<Value> = core.stats.recent().iter().map(|c| conn_json(&c.view())).collect();
    json!({ "connections": connections })
}

async fn get_closed_connections(State(core): State<App>) -> Json<Value> {
    Json(closed_connections_json(&core))
}

async fn clear_closed_connections(State(core): State<App>) -> StatusCode {
    core.stats.clear_recent();
    StatusCode::NO_CONTENT
}

type MaybeWs = Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>;

async fn get_connections(State(core): State<App>, ws: MaybeWs) -> Response {
    match ws {
        Ok(upgrade) => upgrade.on_upgrade(move |socket| until_shutdown(core.clone(), every_second(socket, move || connections_json(&core)))),
        Err(_) => Json(connections_json(&core)).into_response(),
    }
}

async fn close_all_connections(State(core): State<App>) -> StatusCode {
    core.stats.close_all_by_user();
    StatusCode::NO_CONTENT
}

async fn close_connection(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| bad_request("连接编号格式不对"))?;
    core.stats.close(&id);
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- streams

async fn until_shutdown(core: App, stream: impl std::future::Future<Output = ()>) {
    tokio::select! {
        _ = core.dispatcher.until_stop() => {},
        _ = stream => {},
    }
}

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
        until_shutdown(core.clone(), every_second(socket, move || {
            let now = core.stats.totals();
            let rate = json!({ "up": now.0.saturating_sub(last.0), "down": now.1.saturating_sub(last.1) });
            last = now;
            rate
        }))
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
    upgrade.on_upgrade(move |mut socket| until_shutdown(core.clone(), async move {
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
    }))
}

// ---------------------------------------------------------------- ferry

async fn status(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let settings = core.settings();
    // What is actually running, as opposed to what the settings ask for:
    // `ok` (a profile), `none` (no profile selected: everything passes
    // through directly) or `blocked` (nothing valid could be loaded: every
    // connection is refused, and the system proxy and TUN are held back).
    let (state, reason) = match &rt.state {
        RuntimeState::Profile => ("ok", None),
        RuntimeState::NoProfile => ("none", None),
        RuntimeState::Blocked(why) => ("blocked", Some(why.clone())),
    };
    let (held_sysproxy, held_tun) = core.held();
    let config = json!({
        "profilesRecovered": core.profiles.recovered(),
        "state": state,
        "reason": reason,
        // The last load that failed, when none has succeeded since. Unless
        // `state` is `blocked`, the configuration from before it is running.
        "error": core.load_error(),
        "held": { "sysProxy": held_sysproxy, "tun": held_tun },
        // Subscription updates that were downloaded and wait for the user
        // (they bring new risks): what is stored and running is the version
        // before them. See `/ferry/profiles/{id}/held`.
        "heldUpdates": core.held_updates(),
        "refused": core.dispatcher.refused(),
        // What in the running configuration does not take effect as
        // written (the DNS section, for now), for the user.
        "warnings": core.dns_warnings(),
    });
    Json(json!({
        "config": config,
        // Per feature: what was asked for (`configured`) and what was
        // observed (`state`: off, running, effective, degraded, failed,
        // recovering), never the second from the first. See `features`.
        "features": core.features(),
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

#[derive(Deserialize)]
struct SysProxyBody {
    enable: bool,
    /// Take over services another program holds (after a 409).
    #[serde(default)]
    force: bool,
}

/// 409 when another program holds the system proxy: nothing was changed,
/// and the message says which services; send again with `force` to take
/// them over anyway.
async fn set_sysproxy(State(core): State<App>, Json(body): Json<SysProxyBody>) -> ApiResult<StatusCode> {
    core.set_sysproxy(body.enable, body.force).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What the system really does, read from it service by service (a few
/// dozen commands: on demand only, never in the regular poll).
async fn get_sysproxy(State(core): State<App>) -> Json<Value> {
    let status = core.sysproxy_status().await;
    let mut body = serde_json::to_value(&status).unwrap_or_default();
    body["on"] = json!(core.sysproxy_on());
    body["port"] = json!(core.mixed_port());
    Json(body)
}

#[derive(Deserialize)]
struct StrictScopeBody {
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    targets: Vec<crate::strict::TargetSetting>,
}

fn strict_scope_json(apps: Vec<String>, targets: Vec<crate::strict::TargetSetting>) -> Json<Value> {
    Json(json!({ "apps": apps, "targets": targets }))
}

async fn get_strict_scope(State(core): State<App>) -> Json<Value> {
    let (apps, targets) = core.strict_scope();
    strict_scope_json(apps, targets)
}

/// Replaces strict mode's programs and targets; answers with them as saved.
async fn set_strict_scope(State(core): State<App>, Json(body): Json<StrictScopeBody>) -> ApiResult<Json<Value>> {
    let (apps, targets) = core.set_strict_scope(body.apps, body.targets)?;
    Ok(strict_scope_json(apps, targets))
}

async fn set_auto_update(State(core): State<App>, Json(body): Json<Toggle>) -> ApiResult<StatusCode> {
    core.set_auto_update(body.enable)?;
    Ok(StatusCode::NO_CONTENT)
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
    // Bookkeeping of the update check, of no use to a client.
    if let Some(fields) = value.as_object_mut() {
        fields.remove("fingerprint");
        fields.remove("accepted");
        fields.remove("dismissed");
    }
    value
}

async fn list_profiles(State(core): State<App>) -> Json<Value> {
    Json(Value::Array(core.profiles.list().iter().map(|m| profile_json(&core, m)).collect()))
}

#[derive(Deserialize)]
struct ImportBody {
    transfer: Option<crate::profiles::Transfer>,
    name: Option<String>,
    url: Option<String>,
    content: Option<String>,
    /// The token of a profile checked with `/ferry/profiles/check`: import
    /// exactly that. A profile with warnings then needs `accept`.
    stage: Option<String>,
    #[serde(default)]
    accept: bool,
}

/// The profile, with the compatibility report of what was stored.
fn profile_with_report(core: &Core, meta: &crate::profiles::ProfileMeta, report: &crate::compat::Report) -> Json<Value> {
    let mut value = profile_json(core, meta);
    value["report"] = report.to_json();
    Json(value)
}

async fn import_profile(State(core): State<App>, Json(body): Json<ImportBody>) -> ApiResult<Json<Value>> {
    let (meta, report) = match &body.stage {
        Some(token) => core.import_staged(token, body.name, body.accept).await?,
        None => core.import_transfer(body.name, body.url, body.content, body.transfer).await?,
    };
    Ok(profile_with_report(&core, &meta, &report))
}

/// Checks a profile without storing or applying it: `{content}`, `{url}`,
/// `{id}` (the stored one) or `{id, update: true}` (its subscription as an
/// update). Answers with the report and, unless it is refused, a `stage`
/// token for importing or updating with exactly what was checked.
async fn check_profile(
    State(core): State<App>,
    Json(body): Json<crate::core::CheckRequest>,
) -> ApiResult<Json<Value>> {
    let checked = core.check_profile(body).await?;
    Ok(Json(json!({ "report": checked.report.to_json(), "stage": checked.stage })))
}

#[derive(Deserialize, Default)]
struct UpdateBody {
    stage: Option<String>,
    #[serde(default)]
    accept: bool,
}

/// Downloads and applies the subscription, or, with `{stage}`, applies what
/// `/ferry/profiles/check` downloaded (`accept` for new problems). The body
/// may be empty; nobody has seen the report then, so an update that brings
/// new risks is not applied: it is held (`/ferry/profiles/{id}/held`, and
/// `held` in the profile list) and the answer is 409.
async fn update_profile(State(core): State<App>, Path(id): Path<String>, body: axum::body::Bytes) -> ApiResult<Json<Value>> {
    let body: UpdateBody = if body.iter().all(u8::is_ascii_whitespace) {
        UpdateBody::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| bad_request(format!("请求内容无法解析：{e}")))?
    };
    let (meta, report) = match &body.stage {
        Some(token) => core.update_staged(&id, token, body.accept).await?,
        None => core.update_profile_checked(&id).await?,
    };
    Ok(profile_with_report(&core, &meta, &report))
}

/// The update held for a profile: when it was downloaded, why it is held
/// (`reasons`) and its whole compatibility report as of now.
async fn held_update(State(core): State<App>, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let (held, checked) = core.held_report(&id).await?;
    Ok(Json(json!({ "held": held, "report": checked.report.to_json(), "stage": checked.stage })))
}

fn held_field(body: &[u8], key: &str) -> ApiResult<String> {
    let value: Value = serde_json::from_slice(body).unwrap_or_default();
    value[key].as_str().filter(|s| !s.is_empty()).map(str::to_owned)
        .ok_or_else(|| CoreError::Conflict("请重新查看待确认的更新".into()).into())
}

async fn apply_held_update(State(core): State<App>, Path(id): Path<String>, body: axum::body::Bytes) -> ApiResult<Json<Value>> {
    let (meta, report) = core.apply_held(&id, &held_field(&body, "stage")?).await?;
    Ok(profile_with_report(&core, &meta, &report))
}

async fn discard_held_update(State(core): State<App>, Path(id): Path<String>, body: axum::body::Bytes) -> ApiResult<Json<Value>> {
    let meta = core.discard_held(&id, &held_field(&body, "fingerprint")?).await?;
    Ok(Json(profile_json(&core, &meta)))
}

async fn activate_profile(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    core.activate_profile(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- listeners

async fn get_listeners(State(core): State<App>) -> Json<Value> {
    Json(core.listeners_json())
}

#[derive(Deserialize)]
struct ListenerBody {
    /// `true` or `false`; `null` goes back to what the profile says.
    enable: Option<bool>,
}

async fn set_listener(State(core): State<App>, Path(name): Path<String>, Json(body): Json<ListenerBody>) -> ApiResult<Json<Value>> {
    core.set_listener_enabled(&name, body.enable).await?;
    Ok(Json(core.listeners_json()))
}

async fn delete_profile(State(core): State<App>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    core.delete_profile(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn application_exit_pins_survive_restart_but_not_a_same_name_replacement() {
        use crate::core::testing::{seed, start, TempDir};
        let dir = TempDir::new("exit-pins");
        let yaml = "proxies:\n  - {name: fixed, type: http, server: 127.0.0.1, port: 18001}\n  - {name: voice, type: socks5, server: 127.0.0.1, port: 18002, udp: true}\nrules:\n  - MATCH,DIRECT\n";
        let id = seed(&dir, yaml);
        let core = start(&dir, json!({"activeProfile": id})).await;
        let Json(first) = get_exits(State(core.clone())).await;
        let request = |app: &str, name: &str| Json(ExitRequest {
            revision: first["revision"].as_str().unwrap().into(), restore: None,
            app: app.into(), name: name.into(),
            udp_target: (app == "skydive").then(|| "192.0.2.9:3478".parse().unwrap()),
        });
        assert!(set_exit(State(core.clone()),request("claude","DIRECT")).await.is_err());
        assert!(set_exit(State(core.clone()),request("skydive","fixed")).await.is_err());
        let Json(state) = set_exit(State(core.clone()),request("claude","fixed")).await.ok().unwrap();
        assert_eq!(state["claude"]["verified"],true);
        let Json(state) = set_exit(State(core.clone()),request("skydive","voice")).await.ok().unwrap();
        assert_eq!(state["skydive"]["verified"],true);
        assert_eq!(state["udpTarget"],"192.0.2.9:3478");
        assert!(!state.to_string().contains("members"));
        let status = core.tun_status();
        assert!(status.strict.apps >= 2 && status.strict.target_count == 1);
        core.shutdown().await;
        let core = Core::start(dir.0.clone(), crate::logbus::LogBus::new(), None).await.unwrap();
        let Json(state) = get_exits(State(core.clone())).await;
        assert_eq!(state["claude"]["verified"],true);
        assert_eq!(state["skydive"]["verified"],true);
        assert!(set_exit(State(core.clone()),request("claude","")).await.is_err());
        core.profiles.replace(&id, &yaml.replace("18001","18003"), &Default::default()).unwrap();
        core.activate_profile(&id).await.unwrap();
        let Json(state) = get_exits(State(core.clone())).await;
        assert_eq!(state["claude"]["verified"],false);
        assert_eq!(state["claude"]["name"],"fixed");
        assert_eq!(state["skydive"]["verified"],true);
        core.shutdown().await;
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn p54_exit_activity_only_counts_open_matching_flows() {
        use crate::core::testing::{seed, start, TempDir};
        use ferry_common::{InboundKind, Network, Session, Target};
        let dir = TempDir::new("exit-activity");
        let id = seed(&dir, "proxies:\n  - {name: voice, type: socks5, server: 127.0.0.1, port: 18002, udp: true}\nrules:\n  - MATCH,DIRECT\n");
        let core = start(&dir, json!({"activeProfile": id})).await;
        let revision = get_exits(State(core.clone())).await.0["revision"].as_str().unwrap().to_owned();
        core.set_exit(crate::exits::App::Skydive, "voice".into(),
            Some("192.0.2.9:3478".parse().unwrap()), &revision, None).await.unwrap();
        let mut s = Session::new(Network::Udp, InboundKind::Tun,
            "192.0.2.8:41004".parse().unwrap(), Target::from_host_port("192.0.2.9", 3478));
        let track = |s, kind: &str| core.stats.track(s, vec!["voice".into()], kind.into(), "Skydive".into());
        let ordinary = track(s.clone(), "MATCH");
        ordinary.set_connected(None);
        let target = track(s.clone(), "AppExit");
        s.process = Some("Skydive".into());
        let process = track(s, "AppExit");
        let activity = || async { get_exits(State(core.clone())).await.0["activity"]["skydive"].clone() };
        assert_eq!(activity().await["active"], 0);
        target.set_connected(None);
        target.add_upload(121);
        let live = activity().await;
        assert_eq!(live["active"], 1);
        assert_eq!(live["udp"], 1);
        assert_eq!(live["targetOnly"], 1);
        assert_eq!(live["repliedUdp"], 0);
        process.set_connected(None);
        process.add_upload(3);
        process.add_download(4);
        let live = activity().await;
        assert_eq!(live["active"], 2);
        assert_eq!(live["repliedUdp"], 1);
        assert_eq!(live["upload"], 124);
        assert_eq!(live["download"], 4);
        assert_eq!(live["tun"], 2);
        assert_eq!(live["nodes"], json!(["voice"]));
        assert!(!live.to_string().contains("192.0.2."));
        target.close();
        process.close();
        assert_eq!(activity().await["active"], 0);
        core.shutdown().await;
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn p54_strict_settings_reject_combined_overflow_in_either_order() {
        use crate::core::testing::{seed, start, TempDir};
        use crate::strict::{TargetSetting, MAX_TARGETS};
        let dir = TempDir::new("scope-limit");
        let id = seed(&dir, "proxies:\n  - {name: voice, type: socks5, server: 127.0.0.1, port: 18002, udp: true}\nrules:\n  - MATCH,DIRECT\n");
        let core = start(&dir, json!({"activeProfile": id})).await;
        let all: Vec<_> = (1..=MAX_TARGETS).map(|n| TargetSetting {
            proto: "udp".into(), ports: vec![n.to_string()], networks: vec![],
        }).collect();
        let revision = get_exits(State(core.clone())).await.0["revision"].as_str().unwrap().to_owned();
        let pin = || core.set_exit(crate::exits::App::Skydive, "voice".into(),
            Some("192.0.2.9:3478".parse().unwrap()), &revision, None);
        core.set_strict_scope(vec![], all.clone()).unwrap();
        assert!(pin().await.is_err());
        core.set_strict_scope(vec![], vec![]).unwrap();
        pin().await.unwrap();
        let saved = std::fs::read(dir.0.join("settings.json")).unwrap();
        assert!(core.set_strict_scope(vec![], all).is_err());
        assert_eq!(core.tun_status().strict.target_count, 1);
        assert_eq!(saved, std::fs::read(dir.0.join("settings.json")).unwrap());
        core.shutdown().await;
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn p54_strict_settings_do_not_acknowledge_a_failed_write() {
        use crate::core::testing::{start, TempDir};
        let dir = TempDir::new("scope-write");
        let core = start(&dir, json!({})).await;
        let file = dir.0.join("settings.json");
        std::fs::rename(&file, dir.0.join("old-settings")).unwrap();
        std::fs::create_dir(&file).unwrap();
        let before = core.strict_scope();
        let rejected = core.set_strict_scope(vec!["demo".into()], vec![]).is_err();
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(dir.0.join("old-settings"), file).unwrap();
        assert!(rejected);
        assert_eq!(before, core.strict_scope());
        core.shutdown().await;
    }

    #[tokio::test]
    async fn p55_patch_reports_committed_fields_on_runtime_failure() {
        use crate::core::testing::{start, TempDir};
        let dir = TempDir::new("partial-patch");
        let core = start(&dir, json!({"mode":"rule"})).await;
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let file = dir.0.join("settings.json");
        // Test the response using a rejected TUN change on an unprivileged core.
        assert!(!core.privileged);
        let (_, Json(error)) = patch_configs(State(core.clone()), Json(json!({
            "mixed-port": port, "tun":{"enable":true}, "mode":"direct"
        }))).await.unwrap_err();
        assert_eq!(error["current"]["mixed-port"], port);
        assert_eq!(error["current"]["mode"], "rule");
        assert!(error["changed"].as_array().unwrap().contains(&json!("mixed-port")));
        assert_eq!(error["current"], get_configs(State(core.clone())).await.0);
        assert!(file.is_file());
        core.shutdown().await;
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn p54_rejected_config_must_not_switch_to_direct() {
        use crate::core::testing::{start, TempDir};
        let dir = TempDir::new("rejected-patch");
        let core = start(&dir, json!({"mode":"rule","logLevel":"info"})).await;
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for bad in [
            json!({"mode":"direct","log-level":"error","mixed-port":0}),
            json!({"mode":"direct","log-level":"invalid"}),
            json!({"mode":"direct","mixed-port":busy.local_addr().unwrap().port()}),
        ] {
            assert!(patch_configs(State(core.clone()),Json(bad)).await.is_err());
            assert_eq!(core.dispatcher.mode().as_str(), "rule");
            assert_eq!(core.settings().log_level, "info");
        }
        let file = dir.0.join("settings.json");
        std::fs::rename(&file, dir.0.join("good")).unwrap();
        std::fs::create_dir(&file).unwrap();
        let failed = patch_configs(State(core.clone()),Json(json!({"mode":"direct"}))).await.is_err();
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(dir.0.join("good"), file).unwrap();
        assert!(failed);
        assert_eq!(core.dispatcher.mode().as_str(), "rule");
        assert!(patch_configs(State(core.clone()),Json(json!({"mode":"global","log-level":"warning"}))).await.is_ok());
        assert_eq!(core.dispatcher.mode().as_str(), "global");
        assert_eq!(core.settings().log_level, "warning");
        core.shutdown().await;
    }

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

    /// P5 item 03: what the proxies page is told about a selector whose
    /// saved choice is gone: standing in for it (`wanted`, state `ok`), or
    /// waiting for the user (`needs-choice`), as it is at that moment.
    #[tokio::test]
    async fn the_api_says_when_a_group_stands_in_for_a_choice_or_waits_for_one() {
        use crate::core::testing::{seed, start, TempDir};

        let dir = TempDir::new("api-wanted");
        let yaml = "proxy-groups:\n  - {name: BLOCK, type: select, proxies: [REJECT, DIRECT]}\n\
                    \x20 - {name: STAND-IN, type: select, proxies: [BLOCK, DIRECT]}\n\
                    \x20 - {name: WAITING, type: select, proxies: [DIRECT, BLOCK]}\n\
                    \x20 - {name: CHOSEN, type: select, proxies: [BLOCK, DIRECT]}\n\
                    rules:\n  - MATCH,STAND-IN\n";
        let id = seed(&dir, yaml);
        let saved = json!({ id.clone(): { "STAND-IN": "gone-1", "WAITING": "gone-2", "CHOSEN": "DIRECT" } });
        let core = start(&dir, json!({ "activeProfile": id, "selected": saved })).await;
        let view = |body: &Value, name: &str| {
            let g = &body["proxies"][name];
            let text = |key: &str| g[key].as_str().map(str::to_string);
            (text("state"), text("now"), text("exit"), text("wanted"))
        };
        let some = |s: &str| Some(s.to_string());

        let Json(body) = get_proxies(State(core.clone())).await;
        // Standing in with its first member, which leads to REJECT.
        assert_eq!(view(&body, "STAND-IN"), (some("ok"), some("BLOCK"), some("REJECT"), some("gone-1")));
        let stand_in = &body["proxies"]["STAND-IN"];
        assert!(stand_in["reason"].as_str().unwrap().contains("gone-1"), "{stand_in}");
        assert!(stand_in["wantedReason"].as_str().unwrap().contains("不是这个组的成员"), "{stand_in}");
        // Its first member is DIRECT: it waits on the name that is gone.
        assert_eq!(view(&body, "WAITING"), (some("needs-choice"), some("gone-2"), some("REJECT"), some("gone-2")));
        let waiting = &body["proxies"]["WAITING"];
        assert_eq!(waiting["all"], json!(["DIRECT", "BLOCK"]));
        assert_eq!(waiting["unavailable"][0]["name"], json!("gone-2"));
        assert!(waiting["reason"].as_str().unwrap().contains("直连需要你自己选"), "{waiting}");
        // A saved choice that is there, DIRECT included, is just that.
        assert_eq!(view(&body, "CHOSEN"), (some("ok"), some("DIRECT"), some("DIRECT"), None));
        assert!(body["proxies"]["CHOSEN"]["wanted"].is_null() && body["proxies"]["CHOSEN"]["reason"].is_null());

        // The stand-in turns to DIRECT: the group that nobody put there waits.
        let select = |group: &str, name: &str| {
            select_proxy(State(core.clone()), Path(group.to_string()), Json(SelectBody { name: name.to_string() }))
        };
        assert_eq!(select("BLOCK", "DIRECT").await.ok(), Some(StatusCode::NO_CONTENT));
        let Json(body) = get_proxies(State(core.clone())).await;
        assert_eq!(view(&body, "STAND-IN"), (some("needs-choice"), some("BLOCK"), some("REJECT"), some("gone-1")));
        assert_eq!(body["proxies"]["STAND-IN"]["exitByPolicy"], json!(false));
        // A name that is not a member cannot be chosen, gone or not.
        assert!(select("WAITING", "gone-2").await.is_err());
        // Choosing ends both states.
        assert_eq!(select("STAND-IN", "BLOCK").await.ok(), Some(StatusCode::NO_CONTENT));
        assert_eq!(select("WAITING", "DIRECT").await.ok(), Some(StatusCode::NO_CONTENT));
        let Json(body) = get_proxies(State(core.clone())).await;
        assert_eq!(view(&body, "STAND-IN"), (some("ok"), some("BLOCK"), some("DIRECT"), None));
        assert_eq!(view(&body, "WAITING"), (some("ok"), some("DIRECT"), some("DIRECT"), None));
        core.shutdown().await;
    }

    #[tokio::test]
    async fn the_api_says_what_is_failing_and_where_traffic_really_goes() {
        use crate::core::testing::{seed, start, TempDir};

        let dir = TempDir::new("api");
        let core = start(&dir, json!({})).await;
        let yaml = "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                    proxy-groups:\n  - {name: PROXY, type: select, proxies: [AUTO, odd, DIRECT]}\n\
                    \x20 - {name: AUTO, type: url-test, proxies: [odd]}\n  - {name: OPEN, type: select, proxies: [DIRECT]}\n\
                    rules:\n  - DOMAIN,x.test,odd\n  - DOMAIN,d.test,OPEN\n  - MATCH,PROXY\n";
        core.import_profile(None, None, Some(yaml.into())).await.unwrap();

        let Json(body) = get_proxies(State(core.clone())).await;
        let auto = &body["proxies"]["AUTO"];
        assert_eq!((auto["state"].as_str(), auto["exit"].as_str()), (Some("empty"), Some("REJECT")), "{auto}");
        assert_eq!(auto["exitByPolicy"], json!(false));
        assert_eq!((auto["onFailure"].as_str(), auto["onFailureFrom"].as_str()), (Some("reject"), Some("default")));
        assert!(auto["reason"].as_str().unwrap().contains("没有可用成员"), "{auto}");
        assert_eq!(auto["all"], json!([]));
        assert_eq!(auto["unavailable"][0]["name"], json!("odd"));
        assert!(auto["unavailable"][0]["reason"].as_str().unwrap().contains("made-up-protocol"));
        // A group whose selected member is failing does not look healthy.
        let proxy = &body["proxies"]["PROXY"];
        assert_eq!((proxy["state"].as_str(), proxy["now"].as_str(), proxy["exit"].as_str()), (Some("member-failed"), Some("AUTO"), Some("REJECT")));
        assert_eq!(proxy["all"], json!(["AUTO", "DIRECT"]));
        // A healthy one: nothing to explain, and DIRECT is what the profile wrote.
        let open = &body["proxies"]["OPEN"];
        assert_eq!((open["state"].as_str(), open["exit"].as_str(), open["reason"].is_null()), (Some("ok"), Some("DIRECT"), true));
        assert_eq!(open["exitByPolicy"], json!(false));
        // The unusable node is listed with its reason, apart from the usable ones.
        assert!(body["proxies"].get("odd").is_none());
        assert!(body["unavailable"]["odd"].as_str().unwrap().contains("made-up-protocol"));
        let Json(odd) = get_proxy(State(core.clone()), Path("odd".to_string())).await.ok().unwrap();
        assert_eq!((odd["type"].as_str(), odd["state"].as_str()), (Some("Unavailable"), Some("unavailable")));

        // The failure policy over the API.
        let set = |group: &str, policy: &str| {
            set_group_failure(State(core.clone()), Path(group.to_string()), Json(FailureBody { policy: policy.to_string() }))
        };
        assert_eq!(set("AUTO", "direct").await.ok(), Some(StatusCode::NO_CONTENT));
        assert_eq!(set("AUTO", "sideways").await.err().unwrap().0, StatusCode::BAD_REQUEST);
        assert_eq!(set("NOPE", "direct").await.err().unwrap().0, StatusCode::NOT_FOUND);
        let Json(body) = get_proxies(State(core.clone())).await;
        let auto = &body["proxies"]["AUTO"];
        assert_eq!((auto["state"].as_str(), auto["exit"].as_str()), (Some("empty"), Some("DIRECT")), "still failing, and says so");
        assert_eq!(auto["exitByPolicy"], json!(true));
        assert_eq!((auto["onFailure"].as_str(), auto["onFailureFrom"].as_str()), (Some("direct"), Some("user")));
        let proxy = &body["proxies"]["PROXY"];
        assert_eq!((proxy["state"].as_str(), proxy["exit"].as_str()), (Some("member-failed"), Some("DIRECT")));
        assert_eq!(proxy["exitByPolicy"], json!(true));
        assert_eq!(set("AUTO", "reject").await.ok(), Some(StatusCode::NO_CONTENT));

        // Rules that are in force but refuse are marked.
        let Json(rules) = get_rules(State(core.clone())).await;
        assert!(rules["rules"][0]["refuses"].as_str().unwrap().contains("odd"));
        assert!(rules["rules"][1].get("refuses").is_none() && rules["rules"][2].get("refuses").is_none());

        let Json(body) = status(State(core.clone())).await;
        assert_eq!(body["config"]["state"], json!("ok"));
        assert!(body["config"]["reason"].is_null() && body["config"]["error"].is_null());
        assert_eq!(body["config"]["held"], json!({ "sysProxy": false, "tun": false }));
        core.shutdown().await;

        // No profile, and a first load that failed.
        let dir = TempDir::new("api-none");
        let core = start(&dir, json!({})).await;
        let Json(body) = status(State(core.clone())).await;
        assert_eq!(body["config"]["state"], json!("none"));
        core.shutdown().await;

        let dir = TempDir::new("api-blocked");
        let id = seed(&dir, "not a profile {{{");
        let core = start(&dir, json!({ "activeProfile": id, "sysProxy": true })).await;
        let Json(body) = status(State(core.clone())).await;
        assert_eq!(body["config"]["state"], json!("blocked"));
        assert!(body["config"]["reason"].as_str().unwrap().contains("启动时订阅没能载入"));
        assert_eq!(body["config"]["error"]["profile"], json!(id));
        assert_eq!(body["config"]["held"]["sysProxy"], json!(true));
        assert_eq!(body["sysProxy"], json!(false), "what is running, not what was asked for");
        let Json(body) = get_proxies(State(core.clone())).await;
        assert_eq!(body["proxies"], json!({}), "a blocked core has no outbound at all");
        core.shutdown().await;
    }

    #[tokio::test]
    async fn system_proxy_and_strict_scope_routes() {
        use crate::core::testing::{held_by_other, script_sysproxy, start, TempDir};
        use crate::strict::TargetSetting;

        let dir = TempDir::new("api-sys");
        let core = start(&dir, json!({})).await;
        script_sysproxy(&dir, |s| s.take_over.push_back(Err(held_by_other())));
        let body = |enable, force| Json(SysProxyBody { enable, force });
        let err = set_sysproxy(State(core.clone()), body(true, false)).await.err().unwrap();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(err.1.contains("强制接管"), "{}", err.1);
        let Json(status_body) = status(State(core.clone())).await;
        assert_eq!(status_body["sysProxy"], json!(false));
        assert_eq!(set_sysproxy(State(core.clone()), body(true, true)).await.ok(), Some(StatusCode::NO_CONTENT));
        let force: SysProxyBody = serde_json::from_value(json!({ "enable": true })).unwrap();
        assert!(!force.force, "absent means no force");

        let Json(real) = get_sysproxy(State(core.clone())).await;
        assert_eq!((real["on"].as_bool(), real["port"].as_u64()), (Some(true), Some(core.mixed_port() as u64)));
        assert!(real["services"].is_array() && real.get("effective").is_some(), "{real}");

        // Strict mode's scope: checked, saved tidied up, read back.
        let put = |value: Value| {
            let body: StrictScopeBody = serde_json::from_value(value).unwrap();
            set_strict_scope(State(core.clone()), Json(body))
        };
        let err = put(json!({ "apps": ["zoom.us"], "targets": [{ "proto": "udp" }] })).await.err().unwrap();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("第 1 个目标") && err.1.contains("既没有限定网段也没有限定端口"), "{}", err.1);
        let err = put(json!({ "targets": [{ "proto": "sctp", "ports": ["1"] }] })).await.err().unwrap();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(core.settings().strict_apps.is_empty(), "nothing saved from a refused request");

        let Json(saved) = put(json!({
            "apps": [" zoom.us ", "ZOOM.US", ""],
            "targets": [{ "proto": "UDP", "networks": ["20.222.121.0/24"], "ports": ["3478", "50000-60000"] }],
        }))
        .await
        .ok()
        .unwrap();
        assert_eq!(saved["apps"], json!(["zoom.us"]));
        assert_eq!(saved["targets"], json!([{ "proto": "udp", "networks": ["20.222.121.0/24"], "ports": ["3478", "50000-60000"] }]));
        let Json(read) = get_strict_scope(State(core.clone())).await;
        assert_eq!(read, saved);
        assert_eq!(core.settings().strict_targets[0], TargetSetting {
            proto: "udp".into(),
            networks: vec!["20.222.121.0/24".into()],
            ports: vec!["3478".into(), "50000-60000".into()],
        });

        // The status shows the switch apart from what pf does, and never
        // calls a switch that is on "in effect" by itself.
        let Json(body) = status(State(core.clone())).await;
        let strict = &body["tun"]["strict"];
        assert_eq!(strict["enabled"], json!(false));
        assert_eq!(strict["inEffect"], json!(false));
        assert_eq!((strict["apps"].as_u64(), strict["targetCount"].as_u64()), (Some(1), Some(1)));
        assert!(body["tun"].get("rulesLoaded").is_none());
        let mut settings = core.settings();
        settings.tun_strict = true;
        std::fs::write(dir.0.join("settings.json"), serde_json::to_vec(&settings).unwrap()).unwrap();
        core.shutdown().await;
        let core = Core::start(dir.0.clone(), crate::logbus::LogBus::new(), None).await.unwrap();
        let Json(body) = status(State(core.clone())).await;
        assert_eq!((body["tun"]["strict"]["enabled"].as_bool(), body["tun"]["strict"]["inEffect"].as_bool()), (Some(true), Some(false)));
        assert_eq!(core.settings().strict_apps, ["zoom.us"], "kept across a restart");
        core.shutdown().await;
    }

    /// P5 item 10: the read-only endpoints (the proxies page, one group,
    /// one node, the status, the rules page) leave a load-balancing group's
    /// turn alone, nested in a selector or not; only a connection takes it.
    /// (The nodes are SOCKS5 ones, which the minimal build does not have.)
    #[cfg(feature = "full")]
    #[tokio::test]
    async fn reading_the_api_does_not_move_a_load_balancer_on() {
        use crate::core::testing::{seed, start, TempDir};
        use std::sync::atomic::Ordering;

        let dir = TempDir::new("api-lb");
        let yaml = "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, port: 18101}\n\
                    \x20 - {name: n2, type: socks5, server: 127.0.0.1, port: 18102}\n\
                    proxy-groups:\n  - {name: LB, type: load-balance, proxies: [n1, n2]}\n\
                    \x20 - {name: SEL, type: select, proxies: [LB, DIRECT]}\n\
                    rules:\n  - MATCH,SEL\n";
        let id = seed(&dir, yaml);
        let core = start(&dir, json!({ "activeProfile": id })).await;
        let turn = || core.dispatcher.runtime.load().registry.group("LB").unwrap().round_robin.load(Ordering::Relaxed);
        let before = turn();
        for _ in 0..20 {
            let _ = get_proxies(State(core.clone())).await;
            for name in ["LB", "SEL", "GLOBAL", "n1"] {
                let _ = get_proxy(State(core.clone()), Path(name.to_string())).await;
            }
            let _ = status(State(core.clone())).await;
            let _ = get_rules(State(core.clone())).await;
        }
        assert_eq!(turn(), before, "reading the API took the load balancer's turn");
        assert!(core.dispatcher.runtime.load().registry.route("SEL").is_ok());
        assert_eq!(turn(), before + 1, "a connection takes it");
        core.shutdown().await;
    }

    /// 8.8 and the listener routes: how the program was (not) found is in
    /// every connection, and listeners can be listed and switched.
    #[tokio::test]
    async fn connections_carry_the_process_state_and_listeners_have_routes() {
        use crate::core::testing::{start, TempDir};
        use ferry_common::{InboundKind, Network, ProcessState, Session, Target};

        let dir = TempDir::new("api-listeners");
        let core = start(&dir, json!({})).await;
        let mut session = Session::new(Network::Udp, InboundKind::Socks5, "127.0.0.1:5000".parse().unwrap(), Target::from_host_port("9.9.9.9", 53));
        session.process_state = ProcessState::Ambiguous(vec!["a (1)".into(), "b (2)".into()]);
        session.inbound_name = Some("work".into());
        session.special_proxy = Some("Office".into());
        let association = uuid::Uuid::new_v4();
        let _entry = core.stats.track_flow(session, vec!["DIRECT".into()], "Listener".into(), "work".into(), association, Arc::new(tokio::sync::Notify::new()));
        let mut plain = Session::new(Network::Tcp, InboundKind::Http, "127.0.0.1:5001".parse().unwrap(), Target::domain("a.test", 443));
        plain.process_state = ProcessState::Denied;
        plain.process = Some("nobodyd".into());
        let _plain = core.stats.track(plain, vec!["DIRECT".into()], "Match".into(), String::new());
        let body = connections_json(&core);
        let all = body["connections"].as_array().unwrap();
        let udp = all.iter().find(|c| c["metadata"]["network"] == "udp").unwrap();
        assert_eq!(udp["metadata"]["processState"], json!("ambiguous"));
        assert_eq!(udp["metadata"]["processCandidates"], json!(["a (1)", "b (2)"]));
        assert_eq!((udp["metadata"]["inboundName"].as_str(), udp["metadata"]["specialProxy"].as_str()), (Some("work"), Some("Office")));
        assert_eq!(udp["association"], json!(association.to_string()));
        let tcp = all.iter().find(|c| c["metadata"]["network"] == "tcp").unwrap();
        assert_eq!((tcp["metadata"]["processState"].as_str(), tcp["metadata"]["process"].as_str()), (Some("denied"), Some("nobodyd")));
        assert_eq!(tcp["metadata"]["processCandidates"], json!([]));
        assert!(tcp["association"].is_null());
        // 12.x: takeover, the destination as asked, and the way out.
        assert_eq!((udp["metadata"]["takeover"].as_str(), tcp["metadata"]["takeover"].as_str()), (Some("listener"), Some("mixed")));
        assert_eq!(tcp["metadata"]["originalDestination"], json!("a.test:443"));
        assert_eq!((tcp["metadata"]["phase"].as_str(), tcp["metadata"]["remoteDestination"].as_str()), (Some("connecting"), Some("")));
        _plain.set_connected(Some(ferry_common::DialNote { addr: "[2001:db8::7]:8443".parse().unwrap(), reused: true }));
        let body = connections_json(&core);
        let tcp = body["connections"].as_array().unwrap().iter().find(|c| c["metadata"]["network"] == "tcp").unwrap().clone();
        assert_eq!((tcp["metadata"]["phase"].as_str(), tcp["metadata"]["remoteDestination"].as_str()), (Some("open"), Some("[2001:db8::7]:8443")));
        assert_eq!(tcp["metadata"]["remoteReused"], json!(true));
        assert!(tcp.get("outcome").is_none(), "live entries have no outcome");
        // Ended ones are listed apart, with how they ended; the shape of
        // `/connections` is unchanged.
        _plain.finish(crate::stats::Outcome::Error, "传输中断：reset");
        drop(_plain);
        let Json(closed) = get_closed_connections(State(core.clone())).await;
        let ended = &closed["connections"][0];
        assert_eq!((ended["outcome"].as_str(), ended["reason"].as_str()), (Some("error"), Some("传输中断：reset")));
        assert_eq!(ended["metadata"]["remoteDestination"], json!("[2001:db8::7]:8443"));
        assert!(ended["end"].is_string() && ended["start"].is_string());
        assert_eq!(connections_json(&core)["connections"].as_array().unwrap().len(), 1);
        assert_eq!(clear_closed_connections(State(core.clone())).await, StatusCode::NO_CONTENT);
        let Json(closed) = get_closed_connections(State(core.clone())).await;
        assert_eq!(closed["connections"], json!([]));

        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let yaml = format!("proxy-groups:\n  - {{name: OPEN, type: select, proxies: [DIRECT]}}\nlisteners:\n  - {{name: work, type: http, port: {port}, proxy: OPEN}}\nrules:\n  - MATCH,REJECT\n");
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        core.sync_listeners().await;
        let Json(list) = get_listeners(State(core.clone())).await;
        assert_eq!(list["listeners"][0]["state"], json!("running"), "{list}");
        assert_eq!(list["listeners"][0]["type"], json!("http"));
        assert_eq!(list["mixedPort"], json!(core.mixed_port()));
        let off: ListenerBody = serde_json::from_value(json!({ "enable": false })).unwrap();
        let Json(list) = set_listener(State(core.clone()), Path("work".into()), Json(off)).await.ok().unwrap();
        assert_eq!(list["listeners"][0]["state"], json!("disabled"));
        let back: ListenerBody = serde_json::from_value(json!({ "enable": null })).unwrap();
        let Json(list) = set_listener(State(core.clone()), Path("work".into()), Json(back)).await.ok().unwrap();
        assert_eq!((list["listeners"][0]["state"].as_str(), list["listeners"][0]["enabledByUser"].is_null()), (Some("running"), true));
        let missing = ListenerBody { enable: Some(true) };
        assert_eq!(set_listener(State(core.clone()), Path("nope".into()), Json(missing)).await.err().unwrap().0, StatusCode::NOT_FOUND);
        core.shutdown().await;
    }
}

// ---------------------------------------------------------------- DNS

/// `GET /ferry/dns`: the DNS configuration in force, what in it does not
/// take effect, and the cache and fake-IP counters.
async fn get_dns(State(core): State<App>) -> ApiResult<Json<Value>> {
    #[cfg(feature = "full")]
    return Ok(Json(core.dns_view()));
    #[cfg(not(feature = "full"))]
    {
        let _ = core;
        Err(ApiError(StatusCode::NOT_IMPLEMENTED, "这个构建不包含 DNS 模块".into()))
    }
}

/// `POST /ferry/dns/flush`: drops every cached answer, as a network change
/// does (fake-IP mappings stay). Answers with the new state.
async fn flush_dns(State(core): State<App>) -> ApiResult<Json<Value>> {
    #[cfg(feature = "full")]
    {
        core.network_changed("按用户要求");
        return Ok(Json(core.dns_view()));
    }
    #[cfg(not(feature = "full"))]
    {
        let _ = core;
        Err(ApiError(StatusCode::NOT_IMPLEMENTED, "这个构建不包含 DNS 模块".into()))
    }
}

#[cfg(feature = "full")]
fn cache_json(stats: &ferry_dns::CacheStats) -> Value {
    json!({
        "entries": stats.entries,
        "capacity": stats.capacity,
        "hits": stats.hits,
        "staleHits": stats.stale_hits,
        "misses": stats.misses,
        "insertions": stats.insertions,
        "negativeInsertions": stats.negative_insertions,
        "evictions": stats.evictions,
        "expired": stats.expired,
        "coalesced": stats.coalesced,
        "upstreamQueries": stats.upstream_queries,
    })
}

#[cfg(feature = "full")]
pub(crate) fn dns_json(
    dns: &ferry_dns::Dns,
    cfg: Option<&ferry_dns::DnsConfig>,
    findings: &[ferry_dns::DnsProblem],
    error: Option<&str>,
    fake_range: &str,
) -> Value {
    let policy = |entries: &[ferry_dns::PolicyEntry]| -> Vec<Value> {
        entries.iter().map(|e| json!({ "key": e.key, "servers": e.servers })).collect()
    };
    // `ipv6Policy` keeps the vocabulary older clients know, in which the
    // AAAA-only mode was called "disabled". `ipv6` says what the policy
    // does, under its real name.
    let policy6 = dns.ipv6_policy();
    let ipv6 = match policy6 {
        ferry_dns::Ipv6Policy::Proxy => "proxy",
        ferry_dns::Ipv6Policy::Direct => "direct",
        ferry_dns::Ipv6Policy::Disabled => "disabled",
        ferry_dns::Ipv6Policy::Block => "block",
    };
    let ipv6_detail = json!({
        "mode": policy6.as_str(),
        // AAAA questions get an empty answer.
        "aaaaSuppressed": !policy6.answers_aaaa(),
        // What TUN does with IPv6 packets under this policy, when it runs.
        "tun": match policy6 {
            ferry_dns::Ipv6Policy::Proxy | ferry_dns::Ipv6Policy::Direct => "capture",
            ferry_dns::Ipv6Policy::Disabled => "untouched",
            ferry_dns::Ipv6Policy::Block => "block",
        },
        // What happens to an IPv6 destination that reaches Ferry.
        "destinations": match policy6 {
            ferry_dns::Ipv6Policy::Proxy | ferry_dns::Ipv6Policy::Disabled => "rules",
            ferry_dns::Ipv6Policy::Direct => "direct",
            ferry_dns::Ipv6Policy::Block => "refused",
        },
    });
    let config = cfg.map(|cfg| {
        json!({
            "nameserver": cfg.nameservers,
            "defaultNameserver": cfg.default_nameservers,
            "fallback": cfg.fallback,
            "fallbackFilter": {
                "geoip": cfg.fallback_filter.geoip,
                "geoipCode": cfg.fallback_filter.geoip_code,
                "ipcidr": cfg.fallback_filter.ipcidr,
                "domain": cfg.fallback_filter.domain,
                "geosite": cfg.fallback_filter.geosite,
            },
            "nameserverPolicy": policy(&cfg.nameserver_policy),
            "proxyServerNameserver": cfg.proxy_server_nameservers,
            "proxyServerNameserverPolicy": policy(&cfg.proxy_server_nameserver_policy),
            "respectRules": cfg.respect_rules,
            "onPolicyUnavailable": cfg.on_policy_unavailable.as_str(),
            "fakeIpFilterMode": match cfg.fake_ip_filter_mode {
                ferry_dns::FakeIpFilterMode::Blacklist => "blacklist",
                ferry_dns::FakeIpFilterMode::Whitelist => "whitelist",
            },
            "fakeIpFilter": cfg.fake_ip_filter.len(),
            "preferIpv6": cfg.prefer_ipv6,
            "cache": {
                "size": cfg.cache.size,
                "minTtl": cfg.cache.min_ttl,
                "maxTtl": cfg.cache.max_ttl,
                "negativeTtl": cfg.cache.negative_ttl,
            },
        })
    });
    let stats = dns.stats();
    json!({
        "config": config,
        // Ranges in use, which may differ from the configuration's until
        // the next start (see `fake-ip-range-kept`).
        "fakeIpRange": fake_range,
        "fakeIpRange6": dns.fake_range6().map(|(net, prefix)| format!("{net}/{prefix}")),
        "ipv6Policy": ipv6,
        "ipv6": ipv6_detail,
        "findings": findings
            .iter()
            .map(|p| json!({ "code": p.code, "message": crate::dns::describe(p), "detail": p.message }))
            .collect::<Vec<_>>(),
        "error": error,
        // Policies that cannot be evaluated right now (a rule set that is
        // not loaded or does not exist, GEOSITE data that is missing), what
        // happens to the names that may belong to them, and how many
        // queries were not sent to any server because of it.
        "policy": {
            "onUnavailable": dns.on_policy_unavailable().as_str(),
            "unavailableSets": dns.unavailable_sets(),
            "withheld": stats.withheld,
            "lastWithheld": dns.last_withheld(),
        },
        "stats": {
            "main": cache_json(&stats.main),
            "proxyServer": stats.proxy_server.as_ref().map(cache_json),
            "fakeIpv4": stats.fake_ipv4,
            "fakeIpv6": stats.fake_ipv6,
            "networkChanges": stats.network_changes,
        },
    })
}
