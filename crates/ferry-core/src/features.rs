//! What each major feature is really doing, for `features` in
//! `GET /ferry/status` (task 14.4 and 14.5).
//!
//! Every feature reports two things that are kept apart on purpose:
//! `configured`, what the user (or the profile) asked for, and `state`,
//! what Ferry has observed. A state is never derived from the switch alone.
//! The six states:
//!
//! | state        | 界面       | meaning |
//! |--------------|------------|---------|
//! | `off`        | 未开启     | Not asked for, and nothing of it is active. |
//! | `running`    | 正在运行   | Started and alive inside Ferry, but what it changed in the system has not been read back (yet, or recently enough, or at all because the read needs rights Ferry lacks). Never claims effectiveness. |
//! | `effective`  | 实际生效   | Read back from the system (or, for what lives inside Ferry, observed directly) and doing what was asked; see each feature for what exactly was read. |
//! | `degraded`   | 部分失效   | Running, but a read-back shows part of it not in force. |
//! | `failed`     | 启动失败   | Asked for and not in force, and nothing retries it by itself: the user has to act. |
//! | `recovering` | 等待恢复   | Asked for and not in force now; Ferry retries by itself, or starts it as soon as a condition clears (a valid configuration, a network). |
//!
//! What "effective" means, per feature:
//!
//! * **System proxy** — the last read-back of the system (`networksetup` for
//!   every service, `scutil --proxy` for what the system uses), at most
//!   [`STALE_SYSPROXY`] old, shows every enabled, non-tunnel network service
//!   with all three proxies on `127.0.0.1:<mixed port>`, and the system's
//!   effective proxy is that address. The read-back runs with the periodic
//!   check while Ferry holds the proxy, and whenever the GUI asks for the
//!   real state (`GET /ferry/sysproxy`). Needs no special rights.
//! * **TUN** — the device is up (the stack runs) and the last read-back, at
//!   most [`STALE_TUN`] old, found every split route Ferry added in the
//!   routing table on that device (`netstat -rn`) and the taken-over
//!   service's DNS still exactly the tunnel's address (`networksetup
//!   -getdnsservers`). TUN only runs as root, so whenever it runs the
//!   read-back can run; it has never been exercised on a real utun here.
//! * **Strict mode** — pf, asked with `pfctl` (root), holds and acts on
//!   exactly the rules the scope calls for (`StrictView::in_effect`), as of
//!   a look at most [`STALE_STRICT`] old, with TUN running.
//! * **Configuration** — the selected profile is the configuration the
//!   router uses (it lives in Ferry, so this is observed directly), its last
//!   load did not fail, and every proxy group in it can carry a connection.
//! * **Listeners** — the mixed port and every enabled `listeners:` entry are
//!   bound (the system accepted the bind; the address shown is the socket's
//!   own), and the policy each forwards to can be used.
//! * **DNS** — Ferry's resolver runs the profile's `dns:` section as written
//!   (no part of it reported as not taking effect, no reconfiguration
//!   error) and has answered at least one query since it was loaded.
//!   Whether applications ask it depends on TUN, which says so there.
//! * **IPv6** — this is the leak prevention (`dns.ipv6-policy: block`), not
//!   "IPv6 handling" in general: `configured` is that the profile asks for
//!   `block`. Effective means all of: the DNS layer runs `block` (read from
//!   the resolver in use, so AAAA answers are empty), the router refuses
//!   IPv6 destinations (read from the router), the tunnel was started in
//!   block mode, and the last TUN read-back, at most [`STALE_TUN`] old,
//!   found both IPv6 split routes (`::/1`, `8000::/1`) in the routing table
//!   on the device (`netstat -rn -f inet6`). Without TUN it is at best
//!   `degraded`: only what is sent to Ferry's ports is stopped. With any
//!   other policy the state is `off` and `detail` says what that policy
//!   does and does not do; `suppress-aaaa` (old name `disabled`) is never
//!   reported as IPv6 being off.
//! * **Proxy providers** — every provider of the running configuration has
//!   usable nodes and its last update did not fail.
//! * **Privileged service** — this core runs as root (`geteuid() == 0`),
//!   i.e. it is the installed service.

use serde::Serialize;

use crate::strict::StrictView;
use crate::sysproxy::{ServiceState, SysProxyStatus};

/// A system proxy read-back older than this (seconds) proves nothing any
/// more. The periodic check reads every 30 s while Ferry holds the proxy.
pub const STALE_SYSPROXY: u64 = 75;
/// The TUN read-back runs every 10 s while the tunnel is up.
pub const STALE_TUN: u64 = 35;
/// pf is asked every few seconds while strict mode runs.
pub const STALE_STRICT: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Off,
    Running,
    Effective,
    Degraded,
    Failed,
    Recovering,
}

/// One feature's state, as `/ferry/status` reports it under `features`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureState {
    /// Asked for: the user's switch, or for the profile's parts, that the
    /// profile has them. Says nothing about whether it works.
    pub configured: bool,
    pub state: Phase,
    /// Why it is not effective (or not running), in the user's language.
    pub reason: Option<String>,
    /// What the state rests on: what was read back and what it showed.
    pub detail: Option<String>,
    /// Seconds since that read-back; `None` when nothing was read back.
    pub checked_ago: Option<u64>,
}

impl FeatureState {
    fn new(configured: bool, state: Phase) -> FeatureState {
        FeatureState { configured, state, reason: None, detail: None, checked_ago: None }
    }
    fn reason(mut self, reason: impl Into<String>) -> FeatureState {
        self.reason = Some(reason.into());
        self
    }
    fn detail(mut self, detail: impl Into<String>) -> FeatureState {
        self.detail = Some(detail.into());
        self
    }
    fn ago(mut self, seconds: Option<u64>) -> FeatureState {
        self.checked_ago = seconds;
        self
    }
}

/// Every feature, keyed as the GUI reads them.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Features {
    pub config: FeatureState,
    pub sys_proxy: FeatureState,
    pub tun: FeatureState,
    pub strict: FeatureState,
    pub listeners: FeatureState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<FeatureState>,
    /// IPv6 leak prevention; `None` in builds without DNS and TUN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<FeatureState>,
    pub providers: FeatureState,
    pub service: FeatureState,
}

fn quoted(names: &[String]) -> String {
    names.iter().map(|n| format!("「{n}」")).collect::<Vec<_>>().join("、")
}

// ---------------------------------------------------------------- system proxy

/// The last read-back of the system's proxy settings.
pub struct Seen<'a> {
    pub age: u64,
    pub status: &'a SysProxyStatus,
}

pub struct SysProxyInputs<'a> {
    /// The saved settings ask for the system proxy.
    pub wanted: bool,
    /// Ferry holds the takeover (each field was read back when written).
    pub holding: bool,
    /// Wanted, but held back while there is no valid configuration.
    pub held_back: bool,
    /// Why the last attempt to turn it on (or keep it on) failed.
    pub error: Option<&'a str>,
    /// The mixed port is not listening.
    pub listener_error: Option<&'a str>,
    pub seen: Option<Seen<'a>>,
    pub port: u16,
}

pub fn sys_proxy(i: &SysProxyInputs) -> FeatureState {
    let configured = i.wanted || i.held_back || i.error.is_some();
    if i.held_back && !i.holding {
        return FeatureState::new(true, Phase::Recovering)
            .reason("现在没有可用的配置，接管系统代理只会让所有程序断网；配置恢复后自动开启");
    }
    if !i.holding {
        return match (i.error, i.wanted) {
            (Some(error), _) => FeatureState::new(true, Phase::Failed).reason(error),
            (None, true) => FeatureState::new(true, Phase::Failed).reason("设置要求开启，但 Ferry 现在没有接管系统代理"),
            (None, false) => FeatureState::new(configured, Phase::Off),
        };
    }
    if let Some(error) = i.listener_error {
        return FeatureState::new(true, Phase::Failed)
            .reason(format!("系统代理指向的本地端口没有在监听，经系统代理的程序都连不上：{error}"));
    }
    let address = format!("127.0.0.1:{}", i.port);
    let Some(seen) = &i.seen else {
        return FeatureState::new(true, Phase::Running)
            .reason("已接管，每项设置写入后都读回核对过；还没有重新读取系统的整体状态");
    };
    let st = seen.status;
    let base = FeatureState::new(true, Phase::Running).ago(Some(seen.age));
    if seen.age > STALE_SYSPROXY {
        return base.reason(format!("上次读取系统设置是 {} 秒前，已不能说明现在的状态", seen.age));
    }
    if let Some(error) = &st.error {
        return base.reason(format!("读不出系统的代理设置，无法确认：{error}"));
    }
    let active: Vec<_> = st.services.iter().filter(|s| !matches!(s.state, ServiceState::Disabled | ServiceState::Tunnel)).collect();
    if active.is_empty() {
        return FeatureState { state: Phase::Degraded, ..base }.reason("系统里没有启用的网络服务，系统代理不起作用");
    }
    let names = |want: &[ServiceState]| -> Vec<String> {
        active.iter().filter(|s| want.contains(&s.state)).map(|s| s.service.clone()).collect()
    };
    let ours = names(&[ServiceState::Ours]);
    let detail = format!("读回：{}/{} 个启用的网络服务指向 {address}", ours.len(), active.len());
    if ours.len() == active.len() {
        return if st.effective {
            FeatureState { state: Phase::Effective, ..base }.detail(format!("{detail}；系统当前使用的代理也是它"))
        } else {
            FeatureState { state: Phase::Degraded, ..base }
                .detail(detail)
                .reason(format!("各网络服务都指向 Ferry，但系统当前使用的代理不是 {address}（可能是排在前面的服务另有设置）"))
        };
    }
    let mut problems = Vec::new();
    for (states, what) in [
        (&[ServiceState::Other][..], "被其他程序占用"),
        (&[ServiceState::Partial][..], "只有部分代理指向 Ferry"),
        (&[ServiceState::Off][..], "代理已被关掉"),
        (&[ServiceState::Unknown][..], "读不出来"),
    ] {
        let list = names(states);
        if !list.is_empty() {
            problems.push(format!("{}{what}", quoted(&list)));
        }
    }
    let phase = if ours.is_empty() && !st.effective { Phase::Failed } else { Phase::Degraded };
    let lead = if phase == Phase::Failed { "已不再指向 Ferry（被其他程序或手动改掉了）：" } else { "" };
    FeatureState { state: phase, ..base }.detail(detail).reason(format!("{lead}{}", problems.join("；")))
}

// ---------------------------------------------------------------- TUN

/// The last read-back of the tunnel's routes and DNS.
pub struct TunSeen<'a> {
    pub age: u64,
    pub check: Result<&'a TunFacts, &'a str>,
}

/// What the TUN read-back found (`ferry_tun::TunCheck`), kept here so that
/// builds without the TUN crate share this module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunFacts {
    pub installed: bool,
    pub routes_present: Vec<String>,
    pub routes_missing: Vec<String>,
    pub dns_service: Option<String>,
    pub dns_ours: Option<bool>,
}

pub struct TunInputs<'a> {
    /// The saved settings ask for TUN.
    pub wanted: bool,
    pub privileged: bool,
    /// Wanted, but held back while there is no valid configuration.
    pub held_back: bool,
    /// The device is up and the stack runs.
    pub running: bool,
    pub device: Option<&'a str>,
    /// Why the last start failed.
    pub error: Option<&'a str>,
    /// Ferry tries again by itself (every 10 s).
    pub retrying: bool,
    pub seen: Option<TunSeen<'a>>,
}

pub fn tun(i: &TunInputs) -> FeatureState {
    let configured = i.wanted || i.held_back;
    if !configured && !i.running {
        let off = FeatureState::new(false, Phase::Off);
        return if i.privileged { off } else { off.reason("需要管理员权限：先在设置里安装服务") };
    }
    if !i.running {
        if i.held_back {
            return FeatureState::new(true, Phase::Recovering)
                .reason("现在没有可用的配置，接管全部流量只会让所有程序断网；配置恢复后自动开启");
        }
        if !i.privileged {
            return FeatureState::new(true, Phase::Failed).reason("TUN 模式需要管理员权限：请先在设置里安装服务");
        }
        let why = i.error.unwrap_or("虚拟网卡没有运行");
        return if i.retrying {
            FeatureState::new(true, Phase::Recovering).reason(format!("{why}；每 10 秒自动重试"))
        } else {
            FeatureState::new(true, Phase::Failed).reason(why)
        };
    }
    let device = i.device.unwrap_or("虚拟网卡");
    let Some(seen) = &i.seen else {
        return FeatureState::new(configured, Phase::Running).reason(format!("{device} 已创建；路由和 DNS 还没有从系统读回确认"));
    };
    let base = FeatureState::new(configured, Phase::Running).ago(Some(seen.age));
    if seen.age > STALE_TUN {
        return base.reason(format!("上次从系统读回路由是 {} 秒前，已不能说明现在的状态", seen.age));
    }
    let check = match seen.check {
        Ok(check) => check,
        Err(error) => return base.reason(format!("读不回路由表或 DNS 设置，无法确认：{error}")),
    };
    if !check.installed {
        return base.reason("没有由 Ferry 添加的路由（自动路由关闭），无法确认流量是否进入虚拟网卡");
    }
    let mut problems = Vec::new();
    if !check.routes_missing.is_empty() {
        problems.push(format!("路由 {} 不在 {device} 上了", check.routes_missing.join("、")));
    }
    if check.routes_present.is_empty() && check.routes_missing.is_empty() {
        problems.push("没有一条接管路由".to_string());
    }
    if let (Some(service), Some(false)) = (&check.dns_service, check.dns_ours) {
        problems.push(format!("「{service}」的 DNS 已不再指向 Ferry"));
    }
    let mut detail = format!("读回：{} 条接管路由在 {device} 上", check.routes_present.len());
    match (&check.dns_service, check.dns_ours) {
        (Some(service), Some(true)) => detail.push_str(&format!("，「{service}」的 DNS 指向 Ferry")),
        (None, _) => detail.push_str("；没有找到默认网卡对应的网络服务，系统 DNS 没有改"),
        _ => {}
    }
    let state = if problems.is_empty() { Phase::Effective } else { Phase::Degraded };
    let out = FeatureState { state, ..base }.detail(detail);
    if problems.is_empty() { out } else { out.reason(problems.join("；")) }
}

// ---------------------------------------------------------------- IPv6

/// The IPv6 policy in force, under its configuration name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Choice {
    Proxy,
    Direct,
    /// `suppress-aaaa`, formerly `disabled`: AAAA answers are empty and
    /// nothing else is done about IPv6.
    SuppressAaaa,
    Block,
}

/// What a running tunnel does with IPv6 (`ferry_tun::Ipv6Mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunIpv6 {
    Untouched,
    Capture,
    Block,
}

/// The two routes that take all of IPv6 into the tunnel.
pub const IPV6_ROUTES: [&str; 2] = ["::/1", "8000::/1"];

pub struct Ipv6Inputs<'a> {
    /// The policy the resolver in use runs with.
    pub policy: Ipv6Choice,
    /// Whether the router refuses IPv6 destinations, as read from it.
    pub router_blocks: bool,
    pub tun_wanted: bool,
    pub tun_running: bool,
    /// What the running tunnel was started to do with IPv6.
    pub tun_mode: Option<TunIpv6>,
    pub device: Option<&'a str>,
    pub seen: Option<TunSeen<'a>>,
}

/// What stays outside whatever the policy: said wherever `block` is shown.
pub const IPV6_LIMITS: &str = "管不到的：TUN 启动前和停止后的流量、链路本地（fe80::/10）和组播地址、自己绑定网卡的程序（包括部分系统服务和以 root 运行的程序）、其他 VPN 更具体的 IPv6 路由、配置里直接写成 IPv6 地址的节点服务器和 DNS 服务器（Ferry 自己会去连）";

pub fn ipv6(i: &Ipv6Inputs) -> FeatureState {
    let device = i.device.unwrap_or("虚拟网卡");
    // The routes as last read back: `Ok(missing)` when the read is usable.
    let routes = || -> Result<Vec<&str>, String> {
        let Some(seen) = &i.seen else { return Err("IPv6 路由还没有从系统读回确认".into()) };
        if seen.age > STALE_TUN {
            return Err(format!("上次从系统读回路由是 {} 秒前，已不能说明现在的状态", seen.age));
        }
        let check = seen.check.map_err(|error| format!("读不回路由表，无法确认：{error}"))?;
        if !check.installed {
            return Err("没有由 Ferry 添加的路由（自动路由关闭），无法确认 IPv6 是否进入虚拟网卡".into());
        }
        Ok(IPV6_ROUTES.into_iter().filter(|route| !check.routes_present.iter().any(|r| r == route)).collect())
    };
    let captured = i.tun_running && matches!(i.tun_mode, Some(TunIpv6::Capture | TunIpv6::Block));
    match i.policy {
        Ipv6Choice::SuppressAaaa => FeatureState::new(false, Phase::Off).detail(
            "suppress-aaaa（旧名 disabled）：只是不应答 AAAA 查询。IPv6 没有进入隧道，也没有被阻止：直接写 IPv6 地址、用之前缓存的地址或自带解析器（如 DoH）的程序，仍会绕过 Ferry 直接从网卡出去。要阻止请用 dns.ipv6-policy: block",
        ),
        Ipv6Choice::Proxy | Ipv6Choice::Direct => {
            let how = if i.policy == Ipv6Choice::Proxy { "按规则分流" } else { "直接发出" };
            let detail = if !captured {
                format!("TUN 没有接管 IPv6：只有发到 Ferry 端口的 IPv6 连接经过 Ferry（{how}），其余 IPv6 流量不经过 Ferry")
            } else {
                match routes() {
                    Ok(missing) if missing.is_empty() => format!("读回：IPv6 路由 ::/1、8000::/1 在 {device} 上，IPv6 进入隧道后{how}"),
                    Ok(missing) => format!("IPv6 路由 {} 不在 {device} 上了：这部分 IPv6 不经过 Ferry", missing.join("、")),
                    Err(why) => format!("IPv6 应进入隧道后{how}；{why}"),
                }
            };
            FeatureState::new(false, Phase::Off).detail(detail).ago(i.seen.as_ref().map(|s| s.age))
        }
        Ipv6Choice::Block => {
            if !i.router_blocks {
                return FeatureState::new(true, Phase::Failed).reason("配置要求阻止 IPv6，但路由层没有在拒绝 IPv6 目的地址");
            }
            let inside = "发到 Ferry 端口的 IPv6 目的地址会被拒绝，AAAA 查询不应答";
            if !i.tun_running {
                let why = if i.tun_wanted { "TUN 现在没有运行" } else { "TUN 没有开启" };
                return FeatureState::new(true, Phase::Degraded)
                    .detail(inside)
                    .reason(format!("{why}：不经过 Ferry 端口的 IPv6 流量照常从网卡出去，Ferry 拦不到。打开 TUN 才能阻止"));
            }
            if i.tun_mode != Some(TunIpv6::Block) {
                return FeatureState::new(true, Phase::Recovering)
                    .detail(inside)
                    .reason(format!("{device} 还在按之前的 IPv6 策略运行，正在按 block 重新启动"));
            }
            let base = FeatureState::new(true, Phase::Running).ago(i.seen.as_ref().map(|s| s.age));
            match routes() {
                Err(why) => base.detail(inside).reason(why),
                Ok(missing) if !missing.is_empty() => FeatureState { state: Phase::Degraded, ..base }
                    .detail(inside)
                    .reason(format!("IPv6 路由 {} 不在 {device} 上了：这部分 IPv6 会绕过 Ferry 直接出去", missing.join("、"))),
                Ok(_) => FeatureState { state: Phase::Effective, ..base }.detail(format!(
                    "读回：IPv6 路由 ::/1、8000::/1 在 {device} 上；进入隧道的 IPv6 连接立即被拒绝（TCP 复位、UDP 回 ICMPv6 不可达），{inside}。{IPV6_LIMITS}"
                )),
            }
        }
    }
}

// ---------------------------------------------------------------- strict mode

pub struct StrictInputs<'a> {
    /// The saved settings ask for strict mode.
    pub wanted: bool,
    /// The TUN feature as evaluated above.
    pub tun: &'a FeatureState,
    pub view: &'a StrictView,
    /// Setting strict mode up failed when TUN was started; not retried.
    pub start_failed: bool,
}

pub fn strict(i: &StrictInputs) -> FeatureState {
    let v = i.view;
    if let Some(why) = &v.switched_off {
        return FeatureState::new(false, Phase::Failed).reason(format!("已自动关闭：{why}"));
    }
    // Ferry tried to take its rules out of pf and could not finish: that
    // has to be seen whether strict mode is still wanted or not.
    if let Some(why) = &v.cleanup {
        return FeatureState::new(i.wanted, Phase::Failed).reason(why.clone());
    }
    if !i.wanted {
        return if v.leftover {
            FeatureState::new(false, Phase::Degraded)
                .reason("上次留下的严格模式防火墙规则还在，但虚拟网卡没有运行，这些流量可能发不出去；关闭 TUN 可以移除")
        } else {
            FeatureState::new(false, Phase::Off)
        };
    }
    if !i.tun.configured {
        return FeatureState::new(true, Phase::Off).reason("TUN 开启后才会起作用");
    }
    if i.start_failed {
        return FeatureState::new(true, Phase::Failed).reason(v.error.clone().unwrap_or_else(|| "严格模式没能设置，TUN 没有开启".into()));
    }
    let leftover = if v.leftover { "；上次的防火墙规则还在，这些流量可能发不出去" } else { "" };
    match i.tun.state {
        Phase::Recovering => {
            return FeatureState::new(true, Phase::Recovering).reason(format!("TUN 没有运行，恢复后再生效{leftover}"));
        }
        Phase::Off | Phase::Failed => {
            return FeatureState::new(true, Phase::Failed).reason(format!("TUN 没有运行{leftover}"));
        }
        _ => {}
    }
    let base = FeatureState::new(true, Phase::Running).ago(v.checked_ago);
    let Some(age) = v.checked_ago else {
        return base.reason("正在向系统防火墙确认规则…");
    };
    if !v.in_effect {
        // Every round hands the scope to the tunnel again, which retries a
        // load that failed.
        let error = v.error.clone().unwrap_or_else(|| "系统防火墙没有确认这些规则".into());
        return FeatureState { state: Phase::Recovering, ..base }.reason(format!("{error}；每秒重试"));
    }
    if age > STALE_STRICT {
        return base.reason(format!("上次向系统防火墙确认是 {age} 秒前，已不能说明现在的状态"));
    }
    let detail = if v.rules == 0 {
        "pf 读回一致；现在没有要导入的流量".to_string()
    } else {
        format!("pf 读回一致：{} 条规则，{} 个连接端口", v.rules, v.sockets.len())
    };
    FeatureState { state: Phase::Effective, ..base }.detail(detail)
}

// ---------------------------------------------------------------- configuration

pub enum Running<'a> {
    /// A profile runs.
    Profile,
    /// No profile selected: everything passes through directly.
    NoProfile,
    /// Nothing valid could be loaded: every connection is refused.
    Blocked(&'a str),
}

pub struct ConfigInputs<'a> {
    pub selected: bool,
    pub running: Running<'a>,
    /// The last load failed; what was running before still is.
    pub load_error: Option<&'a str>,
    /// Groups none of whose members can be used now: the name, and whether
    /// it refuses connections (`false`: its failure policy sends them direct).
    pub failing_groups: Vec<(String, bool)>,
}

pub fn config(i: &ConfigInputs) -> FeatureState {
    match i.running {
        Running::NoProfile => FeatureState::new(i.selected, Phase::Off).reason("还没有选择订阅：所有连接都直连"),
        Running::Blocked(why) => FeatureState::new(i.selected, Phase::Failed).reason(format!("没有可用的配置，所有连接都会被拒绝：{why}")),
        Running::Profile => {
            let mut problems = Vec::new();
            if let Some(error) = i.load_error {
                problems.push(format!("最近一次载入失败，仍在使用之前的配置：{error}"));
            }
            let pick = |refusing: bool| -> Vec<String> {
                i.failing_groups.iter().filter(|(_, r)| *r == refusing).map(|(n, _)| n.clone()).collect()
            };
            let (refusing, direct) = (pick(true), pick(false));
            if !refusing.is_empty() {
                problems.push(format!("代理组{}现在没有可用的节点，经过的连接会被拒绝", quoted(&refusing)));
            }
            if !direct.is_empty() {
                problems.push(format!("代理组{}没有可用的节点，按失败策略改为直连", quoted(&direct)));
            }
            let out = FeatureState::new(i.selected, if problems.is_empty() { Phase::Effective } else { Phase::Degraded })
                .detail("内核正按这份配置分流");
            if problems.is_empty() { out } else { out.reason(problems.join("；")) }
        }
    }
}

// ---------------------------------------------------------------- listeners

pub struct ListenerInputs<'a> {
    pub mixed_error: Option<&'a str>,
    pub port: u16,
    /// Each `listeners:` entry: name, enabled, state, error, proxy problem.
    pub listeners: Vec<ListenerFact<'a>>,
}

pub struct ListenerFact<'a> {
    pub name: &'a str,
    pub enabled: bool,
    pub state: &'a str,
    pub error: Option<&'a str>,
    pub proxy_problem: Option<String>,
}

pub fn listeners(i: &ListenerInputs) -> FeatureState {
    if let Some(error) = i.mixed_error {
        return FeatureState::new(true, Phase::Failed).reason(format!("混合端口没有起来：{error}"));
    }
    // "error" while not enabled: held back because the record of the
    // user's switches could not be read; that is a problem to show too.
    let enabled: Vec<_> = i.listeners.iter().filter(|l| l.enabled || matches!(l.state, "unsupported" | "error")).collect();
    let mut problems = Vec::new();
    let mut bound = 0;
    for l in &enabled {
        match l.state {
            "running" => {
                bound += 1;
                if let Some(problem) = &l.proxy_problem {
                    problems.push(format!("「{}」的代理现在不能用（{problem}），连接会被拒绝", l.name));
                }
            }
            _ => problems.push(format!("「{}」没有启动：{}", l.name, l.error.unwrap_or(l.state))),
        }
    }
    let detail = if enabled.is_empty() {
        format!("混合端口 {} 已绑定", i.port)
    } else {
        format!("混合端口 {} 和 {bound}/{} 个独立端口已绑定", i.port, enabled.len())
    };
    let out = FeatureState::new(true, if problems.is_empty() { Phase::Effective } else { Phase::Degraded }).detail(detail);
    if problems.is_empty() { out } else { out.reason(problems.join("；")) }
}

// ---------------------------------------------------------------- DNS

pub struct DnsInputs<'a> {
    /// What in the section does not take effect as written.
    pub findings: Vec<String>,
    /// The last reconfiguration failed; the one before it is in force.
    pub error: Option<&'a str>,
    /// Answers received or served since start (cache insertions + hits).
    pub answered: u64,
    /// The `geosite:` / `rule-set:` keys of the section that cannot be
    /// evaluated right now (no such set, or its data is not loaded).
    pub unavailable: Vec<String>,
    /// `on-policy-unavailable` in force: what happens to names that may
    /// belong to such a set.
    pub on_unavailable: &'a str,
    /// Queries not sent to any server because of such a set.
    pub withheld: u64,
}

pub fn dns(i: &DnsInputs) -> FeatureState {
    let mut problems = Vec::new();
    if let Some(error) = i.error {
        problems.push(format!("DNS 设置没能更新，仍在用之前的：{error}"));
    }
    if !i.findings.is_empty() {
        problems.push(format!("{} 项 DNS 设置没有按写的生效", i.findings.len()));
    }
    if !i.unavailable.is_empty() {
        let sets = i.unavailable.join("、");
        problems.push(match i.on_unavailable {
            "policy" => format!("{sets} 现在无法判断（不存在或还没有载入），可能属于它的域名按“属于”处理，发给该条目的服务器（on-policy-unavailable: policy）"),
            "skip" => format!("{sets} 现在无法判断（不存在或还没有载入），其中的域名会发给其他 DNS 服务器（on-policy-unavailable: skip）"),
            _ => format!(
                "{sets} 现在无法判断（不存在或还没有载入），可能属于它的域名暂不解析，也不发给其他 DNS 服务器；已有 {} 次查询因此没有发出",
                i.withheld
            ),
        });
    }
    if !problems.is_empty() {
        return FeatureState::new(true, Phase::Degraded).reason(problems.join("；"));
    }
    if i.answered == 0 {
        return FeatureState::new(true, Phase::Running).reason("设置已载入，还没有处理过查询");
    }
    FeatureState::new(true, Phase::Effective).detail("按订阅的 dns 设置工作，已在应答查询")
}

// ---------------------------------------------------------------- providers

pub struct ProviderFact<'a> {
    pub name: &'a str,
    /// `http`, `file` or `inline`.
    pub kind: &'a str,
    pub usable: usize,
    pub nodes: usize,
    /// An update is scheduled (http with an interval) or running.
    pub will_retry: bool,
    /// Why the last update failed, while older content is in use.
    pub last_error: Option<&'a str>,
    pub load_error: Option<&'a str>,
}

pub fn providers(list: &[ProviderFact]) -> FeatureState {
    if list.is_empty() {
        return FeatureState::new(false, Phase::Off);
    }
    let empty: Vec<&ProviderFact> = list.iter().filter(|p| p.usable == 0).collect();
    let stale: Vec<&ProviderFact> = list.iter().filter(|p| p.usable > 0 && p.last_error.is_some()).collect();
    let usable: usize = list.iter().map(|p| p.usable).sum();
    let detail = format!("{} 个节点集，共 {usable} 个可用节点", list.len());
    let why = |p: &ProviderFact| p.last_error.or(p.load_error).unwrap_or(if p.nodes == 0 { "没有内容" } else { "节点都不可用" }).to_string();
    if empty.len() == list.len() {
        let reason = list.iter().map(|p| format!("「{}」{}", p.name, why(p))).collect::<Vec<_>>().join("；");
        let phase = if list.iter().any(|p| p.will_retry && p.kind == "http") { Phase::Recovering } else { Phase::Failed };
        return FeatureState::new(true, phase).detail(detail).reason(format!("所有节点集都没有可用节点：{reason}"));
    }
    let mut problems: Vec<String> = empty.iter().map(|p| format!("「{}」没有可用节点（{}）", p.name, why(p))).collect();
    problems.extend(stale.iter().map(|p| format!("「{}」最近一次更新失败，在用之前的内容", p.name)));
    let out = FeatureState::new(true, if problems.is_empty() { Phase::Effective } else { Phase::Degraded }).detail(detail);
    if problems.is_empty() { out } else { out.reason(problems.join("；")) }
}

// ---------------------------------------------------------------- privileged service

pub fn service(installed: bool, privileged: bool) -> FeatureState {
    match (installed, privileged) {
        (_, true) => FeatureState::new(true, Phase::Effective).detail("内核正以管理员权限运行（就是已安装的系统服务）"),
        (true, false) => FeatureState::new(true, Phase::Failed)
            .reason("系统服务已安装，但现在应答的内核没有管理员权限：服务可能没有在运行，可以卸载后重新安装"),
        (false, false) => FeatureState::new(false, Phase::Off),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysproxy::ServiceStatus;

    fn service_status(name: &str, state: ServiceState) -> ServiceStatus {
        ServiceStatus { service: name.into(), state, detail: String::new(), recorded: true }
    }

    fn sys<'a>(f: impl FnOnce(&mut SysProxyInputs<'a>)) -> FeatureState {
        let mut i = SysProxyInputs { wanted: true, holding: true, held_back: false, error: None, listener_error: None, seen: None, port: 7890 };
        f(&mut i);
        sys_proxy(&i)
    }

    /// 14.5: the switch alone never makes the system proxy "effective";
    /// only a fresh read-back of every service does.
    #[test]
    fn system_proxy_states_come_from_the_read_back() {
        // Off, and off-but-wanted-and-refused.
        let off = sys(|i| {
            i.wanted = false;
            i.holding = false;
        });
        assert_eq!((off.configured, off.state), (false, Phase::Off));
        let refused = sys(|i| {
            i.wanted = false;
            i.holding = false;
            i.error = Some("系统代理已被其他程序占用");
        });
        assert_eq!((refused.configured, refused.state), (true, Phase::Failed));
        assert!(refused.reason.unwrap().contains("占用"));
        // Held back while blocked: waiting, not failed, not running.
        let held = sys(|i| {
            i.holding = false;
            i.held_back = true;
        });
        assert_eq!(held.state, Phase::Recovering);

        // Holding, nothing read back yet: running, never effective.
        assert_eq!(sys(|_| {}).state, Phase::Running);

        let all_ours = SysProxyStatus {
            effective: true,
            services: vec![
                service_status("Wi-Fi", ServiceState::Ours),
                service_status("USB LAN", ServiceState::Ours),
                service_status("Bridge", ServiceState::Disabled),
                service_status("utun", ServiceState::Tunnel),
            ],
            ..Default::default()
        };
        let effective = sys(|i| i.seen = Some(Seen { age: 3, status: &all_ours }));
        assert_eq!(effective.state, Phase::Effective);
        assert_eq!(effective.checked_ago, Some(3));
        assert!(effective.detail.unwrap().contains("2/2"));
        // The same read-back, too old: running again.
        let stale = sys(|i| i.seen = Some(Seen { age: STALE_SYSPROXY + 1, status: &all_ours }));
        assert_eq!(stale.state, Phase::Running);

        // Every service ours, but the system uses another proxy.
        let not_used = SysProxyStatus { effective: false, ..all_ours.clone() };
        assert_eq!(sys(|i| i.seen = Some(Seen { age: 1, status: &not_used })).state, Phase::Degraded);

        // One service taken by another program: partly failing, named.
        let mut partial = all_ours.clone();
        partial.services[1].state = ServiceState::Other;
        let degraded = sys(|i| i.seen = Some(Seen { age: 1, status: &partial }));
        assert_eq!(degraded.state, Phase::Degraded);
        assert!(degraded.reason.as_deref().unwrap().contains("「USB LAN」被其他程序占用"));

        // None left pointing at Ferry: not working at all.
        let mut gone = all_ours.clone();
        gone.effective = false;
        gone.services[0].state = ServiceState::Off;
        gone.services[1].state = ServiceState::Other;
        assert_eq!(sys(|i| i.seen = Some(Seen { age: 1, status: &gone })).state, Phase::Failed);

        // A read-back that failed confirms nothing.
        let unreadable = SysProxyStatus { error: Some("networksetup 出错".into()), ..Default::default() };
        assert_eq!(sys(|i| i.seen = Some(Seen { age: 1, status: &unreadable })).state, Phase::Running);
        // Holding, but the port it points at is dead.
        assert_eq!(sys(|i| i.listener_error = Some("端口被占用")).state, Phase::Failed);
    }

    fn tun_with<'a>(f: impl FnOnce(&mut TunInputs<'a>)) -> FeatureState {
        let mut i = TunInputs {
            wanted: true,
            privileged: true,
            held_back: false,
            running: true,
            device: Some("utun7"),
            error: None,
            retrying: true,
            seen: None,
        };
        f(&mut i);
        tun(&i)
    }

    fn ipv6_with<'a>(f: impl FnOnce(&mut Ipv6Inputs<'a>)) -> FeatureState {
        let mut i = Ipv6Inputs {
            policy: Ipv6Choice::Block,
            router_blocks: true,
            tun_wanted: true,
            tun_running: true,
            tun_mode: Some(TunIpv6::Block),
            device: Some("utun7"),
            seen: None,
        };
        f(&mut i);
        ipv6(&i)
    }

    /// P5 item 06: "IPv6 blocked" is claimed only on a read-back of both
    /// IPv6 routes; a policy that only suppresses AAAA is never "off IPv6".
    #[test]
    fn ipv6_block_is_effective_only_with_its_routes_read_back() {
        let with_routes = |routes: &[&str]| TunFacts {
            installed: true,
            routes_present: routes.iter().map(|r| r.to_string()).collect(),
            ..Default::default()
        };
        let all = with_routes(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        let effective = ipv6_with(|i| i.seen = Some(TunSeen { age: 3, check: Ok(&all) }));
        assert_eq!((effective.configured, effective.state, effective.checked_ago), (true, Phase::Effective, Some(3)));
        let detail = effective.detail.unwrap();
        assert!(detail.contains("::/1、8000::/1 在 utun7 上") && detail.contains("管不到的"), "{detail}");

        // One of the two routes gone: half of IPv6 goes round the tunnel.
        let half = with_routes(&["0.0.0.0/1", "128.0.0.0/1", "::/1"]);
        let degraded = ipv6_with(|i| i.seen = Some(TunSeen { age: 3, check: Ok(&half) }));
        assert_eq!(degraded.state, Phase::Degraded);
        assert!(degraded.reason.unwrap().contains("8000::/1"));
        // A tunnel without IPv6 routes at all (started under another policy
        // and the read-back says so) is not a block either.
        let v4_only = with_routes(&["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(ipv6_with(|i| i.seen = Some(TunSeen { age: 3, check: Ok(&v4_only) })).state, Phase::Degraded);

        // Nothing read back, read too long ago, a read that failed, routes
        // Ferry did not add: running, never effective.
        assert_eq!(ipv6_with(|_| {}).state, Phase::Running);
        assert_eq!(ipv6_with(|i| i.seen = Some(TunSeen { age: STALE_TUN + 1, check: Ok(&all) })).state, Phase::Running);
        assert_eq!(ipv6_with(|i| i.seen = Some(TunSeen { age: 1, check: Err("netstat failed") })).state, Phase::Running);
        let not_installed = TunFacts { installed: false, ..all.clone() };
        assert_eq!(ipv6_with(|i| i.seen = Some(TunSeen { age: 1, check: Ok(&not_installed) })).state, Phase::Running);

        // The tunnel still runs the previous policy: waiting for its restart.
        let stale_mode = ipv6_with(|i| {
            i.tun_mode = Some(TunIpv6::Untouched);
            i.seen = Some(TunSeen { age: 1, check: Ok(&all) });
        });
        assert_eq!(stale_mode.state, Phase::Recovering);
        // No tunnel: only Ferry's own ports are covered, and it says so.
        for wanted in [true, false] {
            let no_tun = ipv6_with(|i| {
                i.tun_wanted = wanted;
                i.tun_running = false;
                i.tun_mode = None;
            });
            assert_eq!((no_tun.configured, no_tun.state), (true, Phase::Degraded));
            assert!(no_tun.reason.unwrap().contains("照常从网卡出去"));
        }
        // The router not refusing is a failure whatever the routes say.
        let open = ipv6_with(|i| {
            i.router_blocks = false;
            i.seen = Some(TunSeen { age: 1, check: Ok(&all) });
        });
        assert_eq!(open.state, Phase::Failed);
    }

    #[test]
    fn the_other_ipv6_policies_say_what_they_do_and_do_not_do() {
        let all = TunFacts { installed: true, routes_present: vec!["::/1".into(), "8000::/1".into()], ..Default::default() };
        // AAAA suppression: not configured as a block, and described as
        // what it is, with or without a tunnel.
        for running in [true, false] {
            let suppress = ipv6_with(|i| {
                i.policy = Ipv6Choice::SuppressAaaa;
                i.router_blocks = false;
                i.tun_running = running;
                i.tun_mode = running.then_some(TunIpv6::Untouched);
                i.seen = Some(TunSeen { age: 1, check: Ok(&all) });
            });
            assert_eq!((suppress.configured, suppress.state), (false, Phase::Off));
            let detail = suppress.detail.unwrap();
            assert!(detail.contains("只是不应答 AAAA") && detail.contains("没有被阻止") && detail.contains("block"), "{detail}");
        }
        for (policy, how) in [(Ipv6Choice::Proxy, "按规则分流"), (Ipv6Choice::Direct, "直接发出")] {
            let captured = ipv6_with(|i| {
                i.policy = policy;
                i.router_blocks = false;
                i.tun_mode = Some(TunIpv6::Capture);
                i.seen = Some(TunSeen { age: 1, check: Ok(&all) });
            });
            assert_eq!((captured.configured, captured.state), (false, Phase::Off));
            assert!(captured.detail.as_deref().unwrap().contains(how) && captured.detail.as_deref().unwrap().contains("读回"), "{captured:?}");
            let no_tun = ipv6_with(|i| {
                i.policy = policy;
                i.router_blocks = false;
                i.tun_running = false;
                i.tun_mode = None;
            });
            assert!(no_tun.detail.unwrap().contains("不经过 Ferry"));
        }
    }

    #[test]
    fn tun_states_come_from_the_device_and_the_routing_table() {
        let off = tun_with(|i| {
            i.wanted = false;
            i.running = false;
            i.privileged = false;
        });
        assert_eq!((off.configured, off.state), (false, Phase::Off));
        assert!(off.reason.unwrap().contains("管理员"));
        // Wanted without rights: failed, says why.
        let no_rights = tun_with(|i| {
            i.running = false;
            i.privileged = false;
        });
        assert_eq!(no_rights.state, Phase::Failed);
        // A start that failed and is retried: waiting; one that is not: failed.
        let retrying = tun_with(|i| {
            i.running = false;
            i.error = Some("TUN 启动失败：no default route");
        });
        assert_eq!(retrying.state, Phase::Recovering);
        assert!(retrying.reason.unwrap().contains("no default route"));
        assert_eq!(tun_with(|i| { i.running = false; i.retrying = false; }).state, Phase::Failed);
        assert_eq!(tun_with(|i| { i.running = false; i.held_back = true; }).state, Phase::Recovering);

        // Up, but nothing read back: running only.
        assert_eq!(tun_with(|_| {}).state, Phase::Running);
        let good = TunFacts {
            installed: true,
            routes_present: vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()],
            dns_service: Some("Wi-Fi".into()),
            dns_ours: Some(true),
            ..Default::default()
        };
        let effective = tun_with(|i| i.seen = Some(TunSeen { age: 2, check: Ok(&good) }));
        assert_eq!(effective.state, Phase::Effective);
        assert!(effective.detail.unwrap().contains("2 条接管路由在 utun7 上"));
        assert_eq!(tun_with(|i| i.seen = Some(TunSeen { age: STALE_TUN + 1, check: Ok(&good) })).state, Phase::Running);
        assert_eq!(tun_with(|i| i.seen = Some(TunSeen { age: 1, check: Err("netstat failed") })).state, Phase::Running);

        let mut broken = good.clone();
        broken.routes_present.truncate(1);
        broken.routes_missing = vec!["128.0.0.0/1".into()];
        broken.dns_ours = Some(false);
        let degraded = tun_with(|i| i.seen = Some(TunSeen { age: 1, check: Ok(&broken) }));
        assert_eq!(degraded.state, Phase::Degraded);
        let reason = degraded.reason.unwrap();
        assert!(reason.contains("128.0.0.0/1") && reason.contains("「Wi-Fi」的 DNS"), "{reason}");
    }

    #[test]
    fn strict_mode_is_effective_only_as_pf_says() {
        let running_tun = FeatureState::new(true, Phase::Effective);
        let mut view = StrictView { enabled: true, ..Default::default() };
        let eval = |wanted: bool, tun: &FeatureState, view: &StrictView, start_failed: bool| {
            strict(&StrictInputs { wanted, tun, view, start_failed })
        };
        assert_eq!(eval(false, &running_tun, &StrictView::default(), false).state, Phase::Off);
        // Switched on, TUN not asked for: configured, not running.
        let no_tun = eval(true, &FeatureState::new(false, Phase::Off), &view, false);
        assert_eq!((no_tun.configured, no_tun.state), (true, Phase::Off));
        // Not yet asked of pf.
        assert_eq!(eval(true, &running_tun, &view, false).state, Phase::Running);
        view.checked_ago = Some(2);
        view.error = Some("pf is disabled".into());
        let retrying = eval(true, &running_tun, &view, false);
        assert_eq!(retrying.state, Phase::Recovering);
        assert!(retrying.reason.unwrap().contains("pf is disabled"));
        view.error = None;
        view.in_effect = true;
        view.rules = 3;
        assert_eq!(eval(true, &running_tun, &view, false).state, Phase::Effective);
        view.checked_ago = Some(STALE_STRICT + 5);
        assert_eq!(eval(true, &running_tun, &view, false).state, Phase::Running);
        // TUN waiting / failed, and strict mode's own failures.
        assert_eq!(eval(true, &FeatureState::new(true, Phase::Recovering), &view, false).state, Phase::Recovering);
        assert_eq!(eval(true, &FeatureState::new(true, Phase::Failed), &view, false).state, Phase::Failed);
        assert_eq!(eval(true, &FeatureState::new(true, Phase::Failed), &view, true).state, Phase::Failed);
        let switched = StrictView { switched_off: Some("Ferry 自己的连接被导入了虚拟网卡".into()), ..Default::default() };
        let failed = eval(false, &running_tun, &switched, false);
        assert_eq!((failed.configured, failed.state), (false, Phase::Failed));
        let leftover = StrictView { leftover: true, ..Default::default() };
        assert_eq!(eval(false, &FeatureState::new(false, Phase::Off), &leftover, false).state, Phase::Degraded);
        // A removal that did not finish: failed, with its reason, switched
        // on or not.
        let unfinished = StrictView { leftover: true, cleanup: Some("严格模式的防火墙规则只清理了一部分：…".into()), ..Default::default() };
        for wanted in [false, true] {
            let state = eval(wanted, &FeatureState::new(false, Phase::Off), &unfinished, false);
            assert_eq!((state.configured, state.state), (wanted, Phase::Failed));
            assert!(state.reason.unwrap().contains("只清理了一部分"));
        }
    }

    #[test]
    fn configuration_listeners_dns_providers_and_service() {
        let ok = ConfigInputs { selected: true, running: Running::Profile, load_error: None, failing_groups: vec![] };
        assert_eq!(config(&ok).state, Phase::Effective);
        let stale = ConfigInputs { load_error: Some("下载到的是网页"), ..ok };
        assert_eq!(config(&stale).state, Phase::Degraded);
        let groups = ConfigInputs { failing_groups: vec![("德国自动".into(), true), ("欧洲备用".into(), false)], load_error: None, ..stale };
        let reason = config(&groups).reason.unwrap();
        assert!(reason.contains("「德国自动」现在没有可用的节点") && reason.contains("「欧洲备用」没有可用的节点，按失败策略改为直连"), "{reason}");
        let blocked = ConfigInputs { running: Running::Blocked("订阅没能载入"), failing_groups: vec![], ..groups };
        assert_eq!(config(&blocked).state, Phase::Failed);
        let none = ConfigInputs { selected: false, running: Running::NoProfile, ..blocked };
        assert_eq!((config(&none).configured, config(&none).state), (false, Phase::Off));

        let fact = |name, enabled, state, problem: Option<&str>| ListenerFact {
            name,
            enabled,
            state,
            error: None,
            proxy_problem: problem.map(String::from),
        };
        let all = ListenerInputs { mixed_error: None, port: 7890, listeners: vec![fact("办公", true, "running", None), fact("停用", false, "disabled", None)] };
        assert_eq!(listeners(&all).state, Phase::Effective);
        let some = ListenerInputs { listeners: vec![fact("办公", true, "running", None), fact("冲突", true, "conflict", None)], ..all };
        assert_eq!(listeners(&some).state, Phase::Degraded);
        let dead = ListenerInputs { listeners: vec![fact("旧节点", true, "running", Some("没有这个节点"))], ..some };
        assert_eq!(listeners(&dead).state, Phase::Degraded);
        let mixed = ListenerInputs { mixed_error: Some("端口 7890 无法监听"), ..dead };
        assert_eq!(listeners(&mixed).state, Phase::Failed);

        let inputs = |findings: Vec<String>, answered: u64| DnsInputs {
            findings,
            error: None,
            answered,
            unavailable: vec![],
            on_unavailable: "reject",
            withheld: 0,
        };
        assert_eq!(dns(&inputs(vec![], 0)).state, Phase::Running);
        assert_eq!(dns(&inputs(vec![], 4)).state, Phase::Effective);
        assert_eq!(dns(&inputs(vec!["x".into()], 4)).state, Phase::Degraded);
        // A policy that cannot be evaluated right now: degraded, with the
        // set and what happens to its names (P5 item 05).
        let withheld = dns(&DnsInputs { unavailable: vec!["rule-set:corp".into()], withheld: 3, ..inputs(vec![], 4) });
        assert_eq!(withheld.state, Phase::Degraded);
        let reason = withheld.reason.clone().unwrap_or_default();
        assert!(reason.contains("rule-set:corp") && reason.contains("3 次") && reason.contains("不发给其他 DNS 服务器"), "{reason}");
        let skipped = dns(&DnsInputs { unavailable: vec!["geosite:cn".into()], on_unavailable: "skip", ..inputs(vec![], 4) });
        assert!(skipped.reason.unwrap_or_default().contains("on-policy-unavailable: skip"));

        let p = |name, usable, last_error, will_retry| ProviderFact { name, kind: "http", usable, nodes: 3, will_retry, last_error, load_error: None };
        assert_eq!(providers(&[]).state, Phase::Off);
        assert_eq!(providers(&[p("a", 3, None, true)]).state, Phase::Effective);
        assert_eq!(providers(&[p("a", 3, Some("404"), true)]).state, Phase::Degraded);
        assert_eq!(providers(&[p("a", 3, None, true), p("b", 0, Some("404"), true)]).state, Phase::Degraded);
        assert_eq!(providers(&[p("b", 0, Some("404"), true)]).state, Phase::Recovering);
        assert_eq!(providers(&[p("b", 0, Some("404"), false)]).state, Phase::Failed);

        assert_eq!(service(false, false).state, Phase::Off);
        assert_eq!(service(true, true).state, Phase::Effective);
        assert_eq!(service(true, false).state, Phase::Failed);
    }

    #[test]
    fn states_serialize_as_the_gui_reads_them() {
        let value = serde_json::to_value(FeatureState::new(true, Phase::Recovering).reason("x").ago(Some(4))).unwrap();
        assert_eq!(value, serde_json::json!({ "configured": true, "state": "recovering", "reason": "x", "detail": null, "checkedAgo": 4 }));
    }
}
