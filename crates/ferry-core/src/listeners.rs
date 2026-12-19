//! The profile's `listeners:` (Clash/mihomo format): extra HTTP, SOCKS5 and
//! mixed ports, each with its own address, users, and proxy.
//!
//! ```yaml
//! listeners:
//!   - name: work
//!     type: mixed          # http | socks | mixed
//!     port: 18101
//!     listen: 127.0.0.1    # default 127.0.0.1
//!     proxy: Office        # a node or group; everything goes there, past the rules
//!     users:               # HTTP Basic and SOCKS5 user/password (RFC 1929)
//!       - {username: me, password: secret}
//!     udp: true            # SOCKS5 UDP (socks, mixed)
//! ```
//!
//! What is not supported is reported and that listener is not started: other
//! types (redir, tproxy, tun, shadowsocks, …), a `rule:` (sub-rules: running
//! the port under the main rules instead would send its traffic somewhere
//! the profile did not say), TLS settings. Unknown keys are reported and
//! ignored.
//!
//! Each listener stands alone: one that cannot run (its port is the mixed
//! port, another listener's, or held by another program; the system refuses
//! it) is reported and the others are not affected. A reload restarts only
//! the listeners whose address changed; the others keep their socket and
//! their connections, and take a new proxy, users or protocol set for their
//! next connection. The user can turn each one off and on; that choice is
//! kept in `listeners.json` and wins over the profile.
//!
//! Addresses follow the main port's "allow LAN" switch: a listener asks for
//! a LAN-reachable address (`0.0.0.0`, `::`, an interface address) and gets
//! it only while allow-LAN is on; otherwise it listens on loopback only.
//! Without `listen` it is loopback only, whatever the switch says. A
//! listener reachable from the LAN without users gets a warning.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferry_common::InboundHandler;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use tracing::{error, info, warn};

use crate::core::{Core, CoreError, CoreResult};
use crate::inbound::{self, Credential, InboundOptions, MixedListener};
use crate::stats::Stats;

/// The file that keeps the user's on/off choices.
pub const OVERRIDES_FILE: &str = "listeners.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    Socks,
    Mixed,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Socks => "socks",
            Kind::Mixed => "mixed",
        }
    }
}

/// One entry of `listeners:` as the profile has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub name: String,
    /// The type as written.
    pub kind_text: String,
    pub kind: Option<Kind>,
    /// The address as written; `None` when not given.
    pub listen: Option<IpAddr>,
    pub port: u16,
    pub proxy: Option<String>,
    pub users: Vec<Credential>,
    pub udp: bool,
    /// Why this listener cannot run at all, as written.
    pub problem: Option<String>,
    /// Settings that were ignored.
    pub notes: Vec<String>,
}

/// The `listeners:` section of a profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub specs: Vec<Spec>,
    /// About the section as a whole (not a list, an entry without a name).
    pub warnings: Vec<String>,
}

const KNOWN_KEYS: &[&str] = &["name", "type", "port", "listen", "proxy", "users", "udp", "rule"];
/// Keys that change what the port is (encryption): a plain port in their
/// place would not be what the profile asks for.
const REFUSED_KEYS: &[(&str, &str)] = &[
    ("certificate", "TLS 证书"),
    ("private-key", "TLS 私钥"),
    ("ech-key", "ECH"),
    ("reality-config", "REALITY"),
];

/// Reads `listeners:` from profile text. Cheap for profiles without one.
pub fn parse(text: &str) -> Section {
    if !text.contains("listeners") {
        return Section::default();
    }
    match crate::config::yaml_to_json(text) {
        Ok(doc) => parse_value(doc.get("listeners")),
        // The profile as a whole is checked elsewhere; nothing to add here.
        Err(_) => Section::default(),
    }
}

fn parse_value(value: Option<&Value>) -> Section {
    let mut section = Section::default();
    let items = match value {
        None | Some(Value::Null) => return section,
        Some(Value::Array(items)) => items,
        Some(_) => {
            section.warnings.push("listeners 不是列表，已忽略".into());
            return section;
        }
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        let Some(map) = item.as_object() else {
            section.warnings.push(format!("第 {} 个监听器不是键值表，已忽略", i + 1));
            continue;
        };
        let name = map.get("name").and_then(scalar).unwrap_or_default();
        if name.is_empty() {
            section.warnings.push(format!("第 {} 个监听器没有名字，已忽略", i + 1));
            continue;
        }
        let mut spec = Spec {
            name: name.clone(),
            kind_text: map.get("type").and_then(scalar).unwrap_or_default().to_ascii_lowercase(),
            kind: None,
            listen: None,
            port: 0,
            proxy: map.get("proxy").and_then(scalar).filter(|p| !p.is_empty()),
            users: Vec::new(),
            udp: map.get("udp").and_then(Value::as_bool).unwrap_or(true),
            problem: None,
            notes: Vec::new(),
        };
        let mut problems: Vec<String> = Vec::new();
        if let Some(first) = seen.get(&name) {
            problems.push(format!("和第 {} 个监听器重名", first + 1));
        } else {
            seen.insert(name.clone(), i);
        }
        spec.kind = match spec.kind_text.as_str() {
            "http" => Some(Kind::Http),
            "socks" | "socks5" => Some(Kind::Socks),
            "mixed" => Some(Kind::Mixed),
            "" => {
                problems.push("没有写类型（type）".into());
                None
            }
            other => {
                problems.push(format!("暂不支持 {other} 类型的监听器，只支持 http、socks、mixed"));
                None
            }
        };
        match map.get("port").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))) {
            Some(port @ 1..=65_535) => spec.port = port as u16,
            _ => problems.push("端口（port）要在 1 到 65535 之间".into()),
        }
        match map.get("listen").and_then(scalar) {
            None => {}
            Some(text) if text.is_empty() => {}
            Some(text) => match text.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                Ok(ip) => spec.listen = Some(ip),
                Err(_) if text.eq_ignore_ascii_case("localhost") => spec.listen = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Err(_) => problems.push(format!("监听地址（listen）{text} 不是 IP 地址")),
            },
        }
        match map.get("users") {
            None | Some(Value::Null) => {}
            Some(Value::Array(users)) => {
                for (j, user) in users.iter().enumerate() {
                    let pair = match user {
                        Value::Object(u) => u
                            .get("username")
                            .and_then(scalar)
                            .zip(u.get("password").and_then(scalar)),
                        // The top-level `authentication:` form, "user:password".
                        Value::String(s) => s.split_once(':').map(|(u, p)| (u.to_string(), p.to_string())),
                        _ => None,
                    };
                    match pair {
                        Some((username, password)) if !username.is_empty() && username.len() <= 255 && password.len() <= 255 => {
                            spec.users.push(Credential { username, password })
                        }
                        // Running without the users the profile asked for
                        // would open the port to anyone.
                        _ => problems.push(format!("第 {} 个用户写法不对（要有 username 和 password，各不超过 255 字节）", j + 1)),
                    }
                }
            }
            Some(_) => problems.push("users 要写成列表".into()),
        }
        if let Some(rule) = map.get("rule").and_then(scalar).filter(|r| !r.is_empty()) {
            problems.push(format!("子规则（rule: {rule}）暂不支持；为了不让这个端口的流量按主规则走到别处，它没有启动"));
        }
        for (key, what) in REFUSED_KEYS {
            if map.contains_key(*key) {
                problems.push(format!("{what}（{key}）暂不支持；不加密地开放这个端口不是配置要的，它没有启动"));
            }
        }
        for key in map.keys() {
            if !KNOWN_KEYS.contains(&key.as_str()) && !REFUSED_KEYS.iter().any(|(k, _)| k == key) {
                spec.notes.push(format!("不认识的设置 {key}，已忽略"));
            }
        }
        if spec.kind == Some(Kind::Http) && map.contains_key("udp") {
            spec.notes.push("HTTP 监听器没有 UDP，udp 已忽略".into());
        }
        spec.problem = (!problems.is_empty()).then(|| problems.join("；"));
        section.specs.push(spec);
    }
    section
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// What a listener will be, given the profile, the user's choices and the
/// main port's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub spec: Spec,
    /// Where it listens; `None` when it does not run.
    pub addr: Option<SocketAddr>,
    pub enabled: bool,
    /// The user's own choice, when there is one.
    pub by_user: Option<bool>,
    /// Why it does not run: `(state, reason)` with state `unsupported`,
    /// `disabled` or `conflict`.
    pub blocked: Option<(&'static str, String)>,
    pub warnings: Vec<String>,
}

/// Whether other machines could reach `ip`.
fn lan_reachable(ip: IpAddr) -> bool {
    !ip.to_canonical().is_loopback()
}

/// Decides each listener's address and whether it runs. Pure: see the
/// module docs for the rules. Earlier listeners win a port.
pub fn plan(specs: &[Spec], overrides: &BTreeMap<String, bool>, mixed_port: u16, allow_lan: bool) -> Vec<Plan> {
    let mut taken: HashMap<u16, String> = HashMap::new();
    specs
        .iter()
        .map(|spec| {
            let by_user = overrides.get(&spec.name).copied();
            let enabled = by_user.unwrap_or(true);
            let mut plan = Plan { spec: spec.clone(), addr: None, enabled, by_user, blocked: None, warnings: spec.notes.clone() };
            if let Some(problem) = &spec.problem {
                plan.blocked = Some(("unsupported", problem.clone()));
                return plan;
            }
            if !enabled {
                plan.blocked = Some(("disabled", "已停用".into()));
                return plan;
            }
            let ip = match spec.listen {
                None => IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some(ip) if lan_reachable(ip) && !allow_lan => {
                    let loopback = if ip.is_ipv4() || ip.to_canonical().is_ipv4() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    };
                    plan.warnings.push(format!("配置要监听 {ip}，但「允许局域网连接」没有打开，所以只监听本机地址 {loopback}"));
                    loopback
                }
                Some(ip) => ip,
            };
            if lan_reachable(ip) && spec.users.is_empty() {
                plan.warnings.push(format!("监听在 {ip} 上且没有设置用户名和密码：局域网里的任何设备都能通过它上网"));
            }
            if spec.port == mixed_port {
                plan.blocked = Some(("conflict", format!("端口 {} 是混合端口，已被占用", spec.port)));
                return plan;
            }
            if let Some(first) = taken.get(&spec.port) {
                plan.blocked = Some(("conflict", format!("端口 {} 已被监听器「{first}」使用", spec.port)));
                return plan;
            }
            taken.insert(spec.port, spec.name.clone());
            plan.addr = Some(SocketAddr::new(ip, spec.port));
            plan
        })
        .collect()
}

impl Plan {
    fn options(&self) -> InboundOptions {
        let kind = self.spec.kind.unwrap_or(Kind::Mixed);
        InboundOptions {
            name: Some(self.spec.name.clone()),
            http: kind != Kind::Socks,
            socks: kind != Kind::Http,
            udp: kind != Kind::Http && self.spec.udp,
            users: self.spec.users.clone(),
            proxy: self.spec.proxy.clone(),
        }
    }
}

/// One listener that is running.
struct Live {
    addr: SocketAddr,
    listener: MixedListener,
    options: Arc<ArcSwap<InboundOptions>>,
    since: String,
    /// Changes each time the port is (re)bound; tests use it to see that a
    /// listener was left alone.
    instance: u64,
}

/// A listener's state for the API.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// As the profile wrote it; empty when not given (loopback).
    pub listen: String,
    pub port: u16,
    /// Where it really listens, while it runs.
    pub address: Option<String>,
    pub proxy: Option<String>,
    pub users: usize,
    pub udp: bool,
    pub enabled: bool,
    /// The user's own choice, overriding the profile; `None` when there is none.
    pub enabled_by_user: Option<bool>,
    /// `running`, `disabled`, `conflict` (the port is taken), `error` (the
    /// system refused it) or `unsupported` (the profile asks for something
    /// this core cannot do).
    pub state: &'static str,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub since: Option<String>,
    pub instance: Option<u64>,
}

/// The listeners of the running profile.
pub struct Listeners {
    path: PathBuf,
    overrides: Mutex<BTreeMap<String, bool>>,
    section: Mutex<Section>,
    live: tokio::sync::Mutex<HashMap<String, Live>>,
    report: Mutex<Vec<Status>>,
    instances: AtomicU64,
}

impl Listeners {
    pub fn new(dir: &Path) -> Listeners {
        let path = dir.join(OVERRIDES_FILE);
        let overrides = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|v| serde_json::from_value::<BTreeMap<String, bool>>(v.get("enabled").cloned().unwrap_or(Value::Null)).ok())
            .unwrap_or_default();
        Listeners {
            path,
            overrides: Mutex::new(overrides),
            section: Mutex::new(Section::default()),
            live: tokio::sync::Mutex::new(HashMap::new()),
            report: Mutex::new(Vec::new()),
            instances: AtomicU64::new(0),
        }
    }

    /// The listeners of a profile that was just made the running one. They
    /// take effect with the next [`Listeners::apply`].
    pub fn set_profile(&self, section: Section) {
        for warning in &section.warnings {
            warn!("监听器：{warning}");
        }
        *self.section.lock() = section;
    }

    /// The user's on/off choices, by listener name.
    pub fn overrides(&self) -> BTreeMap<String, bool> {
        self.overrides.lock().clone()
    }

    pub fn has(&self, name: &str) -> bool {
        self.section.lock().specs.iter().any(|s| s.name == name)
    }

    /// Records the user's choice for one listener (`None`: follow the
    /// profile) and saves it.
    pub fn set_override(&self, name: &str, enable: Option<bool>) -> std::io::Result<()> {
        let snapshot = {
            let mut overrides = self.overrides.lock();
            match enable {
                Some(on) => {
                    overrides.insert(name.to_string(), on);
                }
                None => {
                    overrides.remove(name);
                }
            }
            overrides.clone()
        };
        let bytes = serde_json::to_vec_pretty(&json!({ "enabled": snapshot })).unwrap_or_default();
        crate::fsutil::write(&self.path, &bytes)
    }

    /// Brings the running listeners in line with the profile, the user's
    /// choices and the main port's settings. Listeners whose address is the
    /// same keep running (with their new options); the rest are stopped and
    /// started. A listener that stops running has its connections closed.
    pub async fn apply(&self, handler: Arc<dyn InboundHandler>, stats: &Stats, mixed_port: u16, allow_lan: bool) {
        let mut live = self.live.lock().await;
        let (specs, overrides) = (self.section.lock().specs.clone(), self.overrides.lock().clone());
        let plans = plan(&specs, &overrides, mixed_port, allow_lan);

        // Stop what no longer runs, or runs elsewhere.
        let names: Vec<String> = live.keys().cloned().collect();
        for name in names {
            let keep = plans.iter().any(|p| p.spec.name == name && p.addr == Some(live[&name].addr));
            if keep {
                continue;
            }
            let Some(old) = live.remove(&name) else { continue };
            let addr = old.addr;
            old.listener.stop().await;
            if !plans.iter().any(|p| p.spec.name == name && p.addr.is_some()) {
                stats.close_where(|c| c.session.inbound_name.as_deref() == Some(name.as_str()));
                info!("监听器「{name}」已停止（{addr}）");
            }
        }

        let mut report = Vec::with_capacity(plans.len());
        for plan in &plans {
            let name = &plan.spec.name;
            let mut status = Status {
                name: name.clone(),
                kind: plan.spec.kind.map(|k| k.as_str().to_string()).unwrap_or_else(|| plan.spec.kind_text.clone()),
                listen: plan.spec.listen.map(|ip| ip.to_string()).unwrap_or_default(),
                port: plan.spec.port,
                address: None,
                proxy: plan.spec.proxy.clone(),
                users: plan.spec.users.len(),
                udp: plan.spec.kind != Some(Kind::Http) && plan.spec.udp,
                enabled: plan.enabled,
                enabled_by_user: plan.by_user,
                state: "running",
                error: None,
                warnings: plan.warnings.clone(),
                since: None,
                instance: None,
            };
            if let Some((state, why)) = &plan.blocked {
                status.state = state;
                status.error = Some(why.clone());
                if *state != "disabled" {
                    warn!("监听器「{name}」没有启动：{why}");
                }
                report.push(status);
                continue;
            }
            let Some(addr) = plan.addr else { continue };
            if let Some(running) = live.get(name) {
                // Same address: the socket and its connections stay; the
                // next connection gets the new options.
                running.options.store(Arc::new(plan.options()));
                status.address = Some(running.listener.addr.to_string());
                status.since = Some(running.since.clone());
                status.instance = Some(running.instance);
                report.push(status);
                continue;
            }
            // Bound already, by anything (another program, the control
            // API, …): the system might even let the bind through.
            let holders = crate::process::tcp_port_holders(addr);
            if let Some(holder) = holders.first() {
                let who = if holder.pid == std::process::id() {
                    "Ferry 自己的其他端口（比如控制接口）".to_string()
                } else if holder.name.is_empty() {
                    format!("进程 {}", holder.pid)
                } else {
                    format!("「{}」（进程 {}）", holder.name, holder.pid)
                };
                let why = format!("端口 {} 已被 {who} 占用（{}）", addr.port(), holder.local);
                warn!("监听器「{name}」没有启动：{why}");
                status.state = "conflict";
                status.error = Some(why);
                report.push(status);
                continue;
            }
            let options = Arc::new(ArcSwap::from_pointee(plan.options()));
            match inbound::start_with(addr, handler.clone(), options.clone()).await {
                Ok(listener) => {
                    let instance = self.instances.fetch_add(1, Ordering::Relaxed) + 1;
                    let since = crate::profiles::now_rfc3339();
                    let via = plan.spec.proxy.as_deref().map(|p| format!("，全部交给「{p}」")).unwrap_or_default();
                    let auth = if plan.spec.users.is_empty() { "" } else { "，需要用户名和密码" };
                    info!("监听器「{name}」已监听 {}（{}{via}{auth}）", listener.addr, plan.spec.kind.map(|k| k.as_str()).unwrap_or(""));
                    for warning in &plan.warnings {
                        warn!("监听器「{name}」：{warning}");
                    }
                    status.address = Some(listener.addr.to_string());
                    status.since = Some(since.clone());
                    status.instance = Some(instance);
                    live.insert(name.clone(), Live { addr, listener, options, since, instance });
                }
                Err(e) => {
                    let why = if e.kind() == std::io::ErrorKind::AddrInUse {
                        format!("端口 {} 已被占用：{e}", addr.port())
                    } else {
                        format!("无法监听 {addr}：{e}")
                    };
                    error!("监听器「{name}」没有启动：{why}");
                    status.state = if e.kind() == std::io::ErrorKind::AddrInUse { "conflict" } else { "error" };
                    status.error = Some(why);
                }
            }
            report.push(status);
        }
        *self.report.lock() = report;
    }

    /// Stops every listener (at shutdown).
    pub async fn stop_all(&self) {
        let mut live = self.live.lock().await;
        for (_, running) in live.drain() {
            running.listener.stop().await;
        }
    }

    pub fn statuses(&self) -> Vec<Status> {
        self.report.lock().clone()
    }

    pub fn section_warnings(&self) -> Vec<String> {
        self.section.lock().warnings.clone()
    }
}

impl Core {
    /// See [`Listeners::apply`].
    pub async fn sync_listeners(&self) {
        let settings = self.settings();
        self.listeners.apply(self.dispatcher.clone(), &self.stats, settings.mixed_port, settings.allow_lan).await;
    }

    /// Turns one of the profile's listeners on or off (`None`: as the
    /// profile says), remembered across restarts and profile updates.
    pub async fn set_listener_enabled(&self, name: &str, enable: Option<bool>) -> CoreResult<()> {
        if !self.listeners.has(name) {
            return Err(CoreError::NotFound(format!("当前配置里没有名为 {name} 的监听器")));
        }
        self.listeners
            .set_override(name, enable)
            .map_err(|e| CoreError::Internal(format!("监听器的开关没能保存：{e}")))?;
        match enable {
            Some(true) => info!("监听器「{name}」已启用"),
            Some(false) => info!("监听器「{name}」已停用"),
            None => info!("监听器「{name}」恢复为按配置文件"),
        }
        self.sync_listeners().await;
        Ok(())
    }

    /// The listeners for the API, with their live numbers: open connections
    /// and whether their proxy can carry anything right now.
    pub fn listeners_json(&self) -> Value {
        let rt = self.dispatcher.runtime.load();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for conn in self.stats.snapshot() {
            if let Some(name) = &conn.session.inbound_name {
                *counts.entry(name.clone()).or_default() += 1;
            }
        }
        let list: Vec<Value> = self
            .listeners
            .statuses()
            .into_iter()
            .map(|status| {
                let proxy_problem = status.proxy.as_deref().and_then(|proxy| {
                    rt.registry.target_problem(proxy).or_else(|| {
                        rt.registry.group_status(proxy).filter(|g| g.state != "ok").and_then(|g| g.reason)
                    })
                });
                let mut value = serde_json::to_value(&status).unwrap_or_default();
                value["connections"] = json!(counts.get(&status.name).copied().unwrap_or(0));
                value["proxyProblem"] = json!(proxy_problem);
                value
            })
            .collect();
        let settings = self.settings();
        json!({
            "listeners": list,
            "warnings": self.listeners.section_warnings(),
            "allowLan": settings.allow_lan,
            "mixedPort": settings.mixed_port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, port: u16) -> Spec {
        Spec {
            name: name.into(),
            kind_text: "mixed".into(),
            kind: Some(Kind::Mixed),
            listen: None,
            port,
            proxy: None,
            users: Vec::new(),
            udp: true,
            problem: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn parses_mihomo_listeners_and_reports_what_it_cannot_do() {
        let yaml = r#"
listeners:
  - name: a
    type: mixed
    port: 18101
    proxy: PROXY
    users:
      - {username: u, password: p}
  - {name: b, type: socks, port: "18102", listen: 0.0.0.0, udp: false}
  - {name: c, type: http, port: 18103, listen: "::1", udp: true, sniffer: x}
  - {name: d, type: tproxy, port: 18104}
  - {name: e, type: mixed, port: 18105, rule: sub1}
  - {name: f, type: mixed, port: 70000}
  - {name: g, type: mixed, port: 18107, users: [{username: x}]}
  - {name: a, type: mixed, port: 18108}
  - {name: h, type: mixed, port: 18109, listen: somewhere}
  - {name: i, type: mixed, port: 18110, certificate: c.pem, private-key: k.pem}
  - {type: mixed, port: 18111}
  - {name: j, type: socks5, port: 18112, users: ["me:pw"]}
"#;
        let section = parse(yaml);
        let by = |name: &str| section.specs.iter().find(|s| s.name == name).unwrap();
        let a = by("a");
        assert_eq!((a.kind, a.port, a.proxy.as_deref(), a.problem.as_ref()), (Some(Kind::Mixed), 18101, Some("PROXY"), None));
        assert_eq!(a.users, [Credential { username: "u".into(), password: "p".into() }]);
        let b = by("b");
        assert_eq!((b.kind, b.port, b.listen, b.udp), (Some(Kind::Socks), 18102, Some("0.0.0.0".parse().unwrap()), false));
        let c = by("c");
        assert_eq!(c.listen, Some("::1".parse().unwrap()));
        assert!(c.notes.iter().any(|n| n.contains("sniffer")) && c.notes.iter().any(|n| n.contains("udp")), "{:?}", c.notes);
        assert!(by("d").problem.as_ref().unwrap().contains("tproxy"));
        assert!(by("e").problem.as_ref().unwrap().contains("子规则"));
        assert!(by("f").problem.as_ref().unwrap().contains("端口"));
        assert!(by("g").problem.as_ref().unwrap().contains("用户"), "a user without a password must not leave the port open");
        assert_eq!(section.specs.iter().filter(|s| s.name == "a").count(), 2);
        assert!(section.specs[7].problem.as_ref().unwrap().contains("重名"));
        assert!(by("h").problem.as_ref().unwrap().contains("不是 IP"));
        assert!(by("i").problem.as_ref().unwrap().contains("TLS"));
        assert_eq!(by("j").users, [Credential { username: "me".into(), password: "pw".into() }]);
        assert_eq!(by("j").kind, Some(Kind::Socks));
        assert!(section.warnings.iter().any(|w| w.contains("第 11 个") && w.contains("没有名字")));

        assert_eq!(parse("proxies: []\nrules: []\n"), Section::default());
        assert!(parse("listeners: 5\n").warnings[0].contains("不是列表"));
    }

    #[test]
    fn plans_addresses_conflicts_and_switches() {
        let mut lan = spec("lan", 18102);
        lan.listen = Some("0.0.0.0".parse().unwrap());
        let mut lan_auth = spec("lan-auth", 18103);
        lan_auth.listen = Some("0.0.0.0".parse().unwrap());
        lan_auth.users = vec![Credential { username: "u".into(), password: "p".into() }];
        let mut v6 = spec("v6", 18104);
        v6.listen = Some("::".parse().unwrap());
        let mut broken = spec("broken", 18106);
        broken.problem = Some("暂不支持".into());
        let specs = vec![
            spec("plain", 18101),
            lan,
            lan_auth,
            v6,
            spec("on-mixed", 7890),
            broken,
            spec("second", 18101),
            spec("off", 18107),
        ];
        let overrides = BTreeMap::from([("off".to_string(), false), ("plain".to_string(), true)]);

        // 6.8: allow-LAN off: everything on loopback, LAN wishes noted.
        let plans = plan(&specs, &overrides, 7890, false);
        let at = |plans: &[Plan], name: &str| plans.iter().find(|p| p.spec.name == name).unwrap().clone();
        assert_eq!(at(&plans, "plain").addr, Some("127.0.0.1:18101".parse().unwrap()));
        assert_eq!(at(&plans, "plain").by_user, Some(true));
        let lan = at(&plans, "lan");
        assert_eq!(lan.addr, Some("127.0.0.1:18102".parse().unwrap()));
        assert!(lan.warnings[0].contains("允许局域网连接"), "{:?}", lan.warnings);
        assert_eq!(at(&plans, "v6").addr, Some("[::1]:18104".parse().unwrap()));
        assert!(at(&plans, "plain").warnings.is_empty());
        // 6.6: the mixed port and an earlier listener win their ports.
        let on_mixed = at(&plans, "on-mixed");
        assert_eq!((on_mixed.addr, on_mixed.blocked.as_ref().map(|b| b.0)), (None, Some("conflict")));
        let second = at(&plans, "second");
        assert!(second.addr.is_none() && second.blocked.as_ref().unwrap().1.contains("「plain」"));
        assert_eq!(at(&plans, "broken").blocked.as_ref().map(|b| b.0), Some("unsupported"));
        // 6.7: the user's switch.
        let off = at(&plans, "off");
        assert_eq!((off.addr, off.enabled, off.by_user, off.blocked.as_ref().map(|b| b.0)), (None, false, Some(false), Some("disabled")));

        // Allow-LAN on: the address as written, and a warning without users.
        let plans = plan(&specs, &overrides, 7890, true);
        let lan = at(&plans, "lan");
        assert_eq!(lan.addr, Some("0.0.0.0:18102".parse().unwrap()));
        assert!(lan.warnings.iter().any(|w| w.contains("没有设置用户名和密码")), "{:?}", lan.warnings);
        let lan_auth = at(&plans, "lan-auth");
        assert_eq!(lan_auth.addr, Some("0.0.0.0:18103".parse().unwrap()));
        assert!(lan_auth.warnings.is_empty());
        assert_eq!(at(&plans, "plain").addr, Some("127.0.0.1:18101".parse().unwrap()), "no listen: loopback even with allow-LAN");
        // The mixed port moving onto a listener's port takes it.
        let plans = plan(&specs, &overrides, 18101, true);
        assert!(at(&plans, "plain").addr.is_none());
        assert!(at(&plans, "second").blocked.as_ref().unwrap().1.contains("混合端口"));
        assert_eq!(at(&plans, "on-mixed").addr, Some("127.0.0.1:7890".parse().unwrap()), "7890 is free now");
    }

    #[test]
    fn options_follow_the_type() {
        let mut p = plan(&[spec("m", 1000)], &BTreeMap::new(), 7890, false).remove(0);
        assert_eq!((p.options().http, p.options().socks, p.options().udp), (true, true, true));
        p.spec.kind = Some(Kind::Http);
        assert_eq!((p.options().http, p.options().socks, p.options().udp), (true, false, false));
        p.spec.kind = Some(Kind::Socks);
        p.spec.udp = false;
        assert_eq!((p.options().http, p.options().socks, p.options().udp), (false, true, false));
        assert_eq!(p.options().name.as_deref(), Some("m"));
    }
}

/// Real listeners on loopback, in a whole core.
#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::core::testing::{start, Probe, Subscription, TempDir};
    use serde_json::json;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// An echo server on loopback that stays open: a long-lived destination.
    async fn echo_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    fn basic(user: &str, password: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let raw = format!("{user}:{password}").into_bytes();
        let mut out = String::new();
        for chunk in raw.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// HTTP CONNECT to 127.0.0.1:`target` through `port`: the status code
    /// and the stream, when the proxy answered.
    async fn connect_http(port: u16, target: u16, auth: Option<(&str, &str)>) -> (u16, Option<TcpStream>) {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await else { return (0, None) };
        let auth = auth.map(|(u, p)| format!("Proxy-Authorization: Basic {}\r\n", basic(u, p))).unwrap_or_default();
        let req = format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n{auth}\r\n");
        if s.write_all(req.as_bytes()).await.is_err() {
            return (0, None);
        }
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut byte)).await {
                Ok(Ok(1)) => head.push(byte[0]),
                _ => return (0, None),
            }
        }
        let code = String::from_utf8_lossy(&head[9..12]).parse().unwrap_or(0);
        (code, Some(s))
    }

    /// What a stream says before it closes (at most 5 s).
    async fn drain(mut s: TcpStream) -> String {
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    /// SOCKS5 CONNECT to 127.0.0.1:`target`: `Err` with the step that failed.
    async fn connect_socks(port: u16, target: u16, auth: Option<(&str, &str)>) -> Result<TcpStream, &'static str> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(|_| "connect")?;
        let method = if auth.is_some() { 2 } else { 0 };
        s.write_all(&[5, 1, method]).await.map_err(|_| "greeting")?;
        let mut reply = [0u8; 2];
        s.read_exact(&mut reply).await.map_err(|_| "method reply")?;
        if reply != [5, method] {
            return Err("method refused");
        }
        if let Some((user, password)) = auth {
            let mut msg = vec![1, user.len() as u8];
            msg.extend_from_slice(user.as_bytes());
            msg.push(password.len() as u8);
            msg.extend_from_slice(password.as_bytes());
            s.write_all(&msg).await.map_err(|_| "auth")?;
            s.read_exact(&mut reply).await.map_err(|_| "auth reply")?;
            if reply != [1, 0] {
                return Err("auth refused");
            }
        }
        let p = target.to_be_bytes();
        s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]]).await.map_err(|_| "request")?;
        let mut r = [0u8; 10];
        s.read_exact(&mut r).await.map_err(|_| "request reply")?;
        if r[1] != 0 {
            return Err("request refused");
        }
        Ok(s)
    }

    fn status_of(core: &Core, name: &str) -> Value {
        let all = core.listeners_json();
        all["listeners"].as_array().unwrap().iter().find(|l| l["name"] == name).cloned().unwrap_or(Value::Null)
    }

    async fn settle(core: &Arc<Core>) {
        // The listeners of a fresh profile are started by a task of their own.
        core.sync_listeners().await;
    }

    /// 6.1–6.4, 6.6: real ports on loopback.
    #[tokio::test]
    async fn listeners_have_their_own_port_policy_and_users() {
        let probe = Probe::new().await;
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let [open, shut, by_rules, auth, gone, dup, http_only, socks_only] = std::array::from_fn(|_| free_port());
        let dir = TempDir::new("listeners");
        let core = start(&dir, json!({})).await;
        let mixed = core.mixed_port();
        let yaml = format!(
            "proxy-groups:\n  - {{name: OPEN, type: select, proxies: [DIRECT]}}\n  - {{name: SHUT, type: select, proxies: [REJECT]}}\n\
             listeners:\n\
             \x20 - {{name: open, type: mixed, port: {open}, proxy: OPEN}}\n\
             \x20 - {{name: shut, type: mixed, port: {shut}, proxy: SHUT}}\n\
             \x20 - {{name: rules, type: mixed, port: {by_rules}}}\n\
             \x20 - {{name: auth, type: mixed, port: {auth}, proxy: OPEN, users: [{{username: u, password: s3cret}}]}}\n\
             \x20 - {{name: gone, type: mixed, port: {gone}, proxy: NOWHERE}}\n\
             \x20 - {{name: on-mixed, type: mixed, port: {mixed}, proxy: OPEN}}\n\
             \x20 - {{name: dup, type: http, port: {open}, proxy: OPEN}}\n\
             \x20 - {{name: busy, type: http, port: {busy_port}, proxy: OPEN}}\n\
             \x20 - {{name: tp, type: tproxy, port: {dup}}}\n\
             \x20 - {{name: sub, type: mixed, port: {dup}, rule: sub1}}\n\
             \x20 - {{name: http-only, type: http, port: {http_only}, proxy: OPEN}}\n\
             \x20 - {{name: socks-only, type: socks, port: {socks_only}, proxy: OPEN}}\n\
             rules:\n  - DST-PORT,{},DIRECT\n  - MATCH,REJECT\n",
            probe.port
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        settle(&core).await;

        for (name, state) in [
            ("open", "running"),
            ("shut", "running"),
            ("rules", "running"),
            ("auth", "running"),
            ("gone", "running"),
            ("on-mixed", "conflict"),
            ("dup", "conflict"),
            ("busy", "conflict"),
            ("tp", "unsupported"),
            ("sub", "unsupported"),
        ] {
            assert_eq!(status_of(&core, name)["state"], json!(state), "{name}: {}", status_of(&core, name));
        }
        assert!(status_of(&core, "dup")["error"].as_str().unwrap().contains("「open」"));
        assert!(status_of(&core, "busy")["error"].as_str().unwrap().contains("占用"));
        assert!(status_of(&core, "on-mixed")["error"].as_str().unwrap().contains("混合端口"));
        assert_eq!(status_of(&core, "open")["address"], json!(format!("127.0.0.1:{open}")), "6.8: loopback by default");
        assert!(status_of(&core, "gone")["proxyProblem"].as_str().unwrap().contains("NOWHERE"));
        assert!(status_of(&core, "open")["proxyProblem"].is_null());

        // 6.3: each listener's own policy, past the rules both ways.
        let hit = |port| async move {
            match connect_http(port, probe.port, None).await {
                (200, Some(s)) => drain(s).await,
                (code, _) => format!("status {code}"),
            }
        };
        assert_eq!(hit(open).await, "HIT", "OPEN → DIRECT");
        assert_eq!(hit(shut).await, "", "SHUT → REJECT, although the rules would let it through");
        assert_eq!(hit(by_rules).await, "HIT", "no proxy: the rules decide");
        assert_eq!(hit(gone).await, "", "a proxy that does not exist refuses, it does not fall back");
        let before = probe.hits();
        // The main port follows the rules: the probe's port is allowed, the rest refused.
        assert_eq!(hit(mixed).await, "HIT");
        assert_eq!(probe.hits(), before + 1);

        // 6.4: HTTP Basic.
        assert_eq!(connect_http(auth, probe.port, None).await.0, 407);
        assert_eq!(connect_http(auth, probe.port, Some(("u", "wrong"))).await.0, 407);
        assert_eq!(connect_http(auth, probe.port, Some(("U", "s3cret"))).await.0, 407);
        let (code, stream) = connect_http(auth, probe.port, Some(("u", "s3cret"))).await;
        assert_eq!(code, 200);
        assert_eq!(drain(stream.unwrap()).await, "HIT");
        // 6.4: SOCKS5, RFC 1929.
        assert_eq!(connect_socks(auth, probe.port, None).await.err(), Some("method refused"));
        assert_eq!(connect_socks(auth, probe.port, Some(("u", "nope"))).await.err(), Some("auth refused"));
        let s = connect_socks(auth, probe.port, Some(("u", "s3cret"))).await.unwrap();
        assert_eq!(drain(s).await, "HIT");
        // A port without users does not ask for them.
        let s = connect_socks(open, probe.port, None).await.unwrap();
        assert_eq!(drain(s).await, "HIT");

        // Types: an HTTP listener does not speak SOCKS5 and the other way round.
        assert!(connect_socks(http_only, probe.port, None).await.is_err());
        assert_eq!(hit(http_only).await, "HIT");
        assert_eq!(connect_http(socks_only, probe.port, None).await.0, 0);
        assert_eq!(drain(connect_socks(socks_only, probe.port, None).await.unwrap()).await, "HIT");

        // The connection list says which listener a connection came through.
        let (code, held) = connect_http(open, echo_server().await, None).await;
        assert_eq!(code, 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(core.stats.snapshot().iter().any(|c| c.session.inbound_name.as_deref() == Some("open")
            && c.session.special_proxy.as_deref() == Some("OPEN")
            && c.rule == "Listener"));
        assert_eq!(status_of(&core, "open")["connections"], json!(1));
        drop(held);
        drop(busy);
        core.shutdown().await;
        // Shut down: the ports are free again.
        assert!(TcpStream::connect(("127.0.0.1", open)).await.is_err());
    }

    /// 6.5 and 6.7: a reload restarts only what changed; the user's switch
    /// stops and starts one listener and is remembered.
    #[tokio::test]
    async fn reload_keeps_unchanged_listeners_and_the_switch_is_remembered() {
        let echo = echo_server().await;
        let [keep, moved, moved_to, dropped] = std::array::from_fn(|_| free_port());
        let profile = |moved_port: u16, with_dropped: bool| {
            let dropped = if with_dropped { format!("\x20 - {{name: dropped, type: mixed, port: {dropped}, proxy: OPEN}}\n") } else { String::new() };
            format!(
                "proxy-groups:\n  - {{name: OPEN, type: select, proxies: [DIRECT]}}\n\
                 listeners:\n\
                 \x20 - {{name: keep, type: mixed, port: {keep}, proxy: OPEN}}\n\
                 \x20 - {{name: moved, type: mixed, port: {moved_port}, proxy: OPEN}}\n{dropped}\
                 rules:\n  - MATCH,REJECT\n"
            )
        };
        let sub = Subscription::new(&profile(moved, true)).await;
        let dir = TempDir::new("listeners-reload");
        let core = start(&dir, json!({})).await;
        let meta = core.import_profile(None, Some(sub.url.clone()), None).await.unwrap();
        settle(&core).await;
        let instance = status_of(&core, "keep")["instance"].clone();
        assert!(instance.is_u64());

        // A long-lived connection through the listener that will not change.
        let (code, stream) = connect_http(keep, echo, None).await;
        assert_eq!(code, 200);
        let mut stream = stream.unwrap();
        stream.write_all(b"one").await.unwrap();
        let mut buf = [0u8; 3];
        stream.read_exact(&mut buf).await.unwrap();
        // And one through the listener that will go away.
        let (_, doomed) = connect_http(dropped, echo, None).await;
        let mut doomed = doomed.unwrap();

        sub.serve(200, &profile(moved_to, false));
        core.update_profile(&meta.id).await.unwrap();
        settle(&core).await;

        assert_eq!(status_of(&core, "keep")["instance"], instance, "not restarted");
        stream.write_all(b"two").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"two", "its connection is still open");
        assert_eq!(status_of(&core, "moved")["address"], json!(format!("127.0.0.1:{moved_to}")));
        assert!(TcpStream::connect(("127.0.0.1", moved)).await.is_err(), "the old port is closed");
        assert!(TcpStream::connect(("127.0.0.1", moved_to)).await.is_ok());
        assert!(status_of(&core, "dropped").is_null());
        assert!(TcpStream::connect(("127.0.0.1", dropped)).await.is_err());
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(2), doomed.read_to_end(&mut rest)).await;
        assert!(matches!(ended, Ok(Ok(0)) | Ok(Err(_))), "the removed listener's connection was closed");

        // 6.7: off, and its connections with it.
        core.set_listener_enabled("keep", Some(false)).await.unwrap();
        let s = status_of(&core, "keep");
        assert_eq!((s["state"].as_str(), s["enabled"].as_bool(), s["enabledByUser"].as_bool()), (Some("disabled"), Some(false), Some(false)));
        assert!(TcpStream::connect(("127.0.0.1", keep)).await.is_err());
        let ended = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        assert!(matches!(ended, Ok(Ok(0)) | Ok(Err(_))), "its connection was closed");
        assert_eq!(status_of(&core, "moved")["state"], json!("running"), "the others are not affected");
        assert!(matches!(core.set_listener_enabled("nope", Some(false)).await, Err(CoreError::NotFound(_))));
        core.shutdown().await;

        // Remembered across a restart and a profile update.
        let core = Core::start(dir.0.clone(), crate::logbus::LogBus::new(), None).await.unwrap();
        settle(&core).await;
        assert_eq!(status_of(&core, "keep")["state"], json!("disabled"));
        core.set_listener_enabled("keep", Some(true)).await.unwrap();
        assert_eq!(status_of(&core, "keep")["state"], json!("running"));
        let (code, s) = connect_http(keep, echo, None).await;
        assert_eq!(code, 200);
        drop(s);
        core.set_listener_enabled("keep", None).await.unwrap();
        assert_eq!(status_of(&core, "keep")["enabledByUser"], Value::Null);
        core.shutdown().await;
    }

    /// The main port moving onto a listener's port takes it over; the
    /// listener says why it stopped.
    #[tokio::test]
    async fn the_mixed_port_wins_its_port() {
        let port = free_port();
        let dir = TempDir::new("listeners-mixed");
        let core = start(&dir, json!({})).await;
        let yaml = format!(
            "proxy-groups:\n  - {{name: OPEN, type: select, proxies: [DIRECT]}}\nlisteners:\n  - {{name: l, type: mixed, port: {port}, proxy: OPEN}}\nrules:\n  - MATCH,REJECT\n"
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        settle(&core).await;
        assert_eq!(status_of(&core, "l")["state"], json!("running"));
        core.set_inbound(Some(port), None).await.unwrap();
        assert_eq!(core.listener_error(), None, "the mixed port got it");
        assert_eq!(status_of(&core, "l")["state"], json!("conflict"));
        core.shutdown().await;
    }
}
