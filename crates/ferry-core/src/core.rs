//! The running core: owns settings, the active profile, the listener, system
//! proxy state and TUN, and exposes the operations the API calls.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferry_common::Dialer;
use futures_util::StreamExt;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

#[cfg(feature = "full")]
use crate::config::Profile;
use crate::dispatcher::{Dispatcher, Mode, Names, Runtime, RuntimeState};
use crate::geoip::GeoIp;
use crate::inbound::{self, MixedListener};
use crate::loader::{self, LoadContext, Loaded, PendingSet};
use crate::logbus::LogBus;
use crate::profiles::{download_any, download_any_with_info, ProfileMeta, ProfileStore, SubscriptionInfo};
use crate::proxies::{Group, GroupKind, OnFailure, PolicySource};
use crate::stats::Stats;
use crate::strict::{StrictView, TargetSetting};
use crate::sysproxy::{HeldByOther, RestoreReport, SysProxyStatus, TakeoverReport};
use crate::fsutil;

pub const DEFAULT_API_ADDR: &str = "127.0.0.1:9790";

const GEOIP_URLS: &[&str] = &[
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
    pub sys_proxy: bool,
    pub tun: bool,
    /// Strict mode: with TUN on, also steer into the tunnel what the scope
    /// below names and would otherwise leave around it (sockets bound to a
    /// physical interface's address). With an empty scope it steers nothing.
    pub tun_strict: bool,
    /// Strict mode's programs: names as the connections list shows them
    /// (compared like `PROCESS-NAME`) or full paths. Their sockets bound to
    /// a physical interface's IPv4 address are steered.
    pub strict_apps: Vec<String>,
    pub app_exits: crate::exits::Exits,
    /// Strict mode's static destinations, steered for every program.
    pub strict_targets: Vec<TargetSetting>,
    /// The user's own rules, placed before the active profile's.
    pub custom_rules: Vec<String>,
    pub active_profile: Option<String>,
    /// A deletion prepared before the profile index was committed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removing_profile: Option<String>,
    /// Re-download subscriptions on their own schedule.
    pub auto_update: bool,
    /// Profile id -> group name -> chosen member.
    pub selected: HashMap<String, HashMap<String, String>>,
    /// Profile id -> group name -> what the group does when it has no usable
    /// member: `reject` or `direct`. Absent means the profile's own
    /// `on-failure`, else `reject`.
    pub on_failure: HashMap<String, HashMap<String, String>>,
}

impl Settings {
    fn effective_scope(&self) -> (Vec<String>, Vec<TargetSetting>) {
        let (mut apps, mut targets) = (self.strict_apps.clone(), self.strict_targets.clone());
        self.app_exits.extend_scope(&mut apps, &mut targets);
        (apps, targets)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            mixed_port: 7890,
            allow_lan: false,
            mode: "rule".into(),
            log_level: "info".into(),
            sys_proxy: false,
            tun: false,
            tun_strict: false,
            strict_apps: Vec::new(),
            app_exits: Default::default(),
            strict_targets: Vec::new(),
            custom_rules: Vec::new(),
            active_profile: None,
            removing_profile: None,
            auto_update: true,
            selected: HashMap::new(),
            on_failure: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TunStatus {
    /// What the user asked for.
    pub enabled: bool,
    /// Whether the device is actually up.
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Strict mode: the switch, and what pf really does (as of the last
    /// look, at most a few seconds old).
    pub strict: StrictView,
}

/// A load that failed while the configuration before it kept running.
#[derive(Clone, Debug, Serialize)]
pub struct LoadError {
    /// The profile that was being loaded, if it has an id yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub message: String,
    pub time: String,
}

/// Where a configuration to build comes from.
enum Source<'a> {
    /// No profile: the pass-through configuration.
    None,
    /// The stored profile with this id.
    Stored(&'a str),
    /// Profile text that is not stored yet: a new import (no id), or the
    /// new content of the profile with this id.
    Text { id: Option<&'a str>, text: &'a str },
}

/// What [`Core::check_profile`] is asked to check.
#[derive(Default, Debug, serde::Deserialize)]
pub struct CheckRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    /// With `id`: check the subscription as it is now, as an update.
    #[serde(default)]
    pub update: bool,
}

/// What [`Core::check_profile`] found.
pub struct Checked {
    pub report: crate::compat::Report,
    /// The token to import (or update with) exactly what was checked;
    /// `None` when it is refused, or for a stored profile.
    pub stage: Option<String>,
}

/// Who stands behind an update of a stored profile (`Core::replace_content`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Consent {
    /// The user saw the report and wants the update.
    Accepted,
    /// Approved a snapshot from the held-update report.
    Held,
    /// The user is there and has not seen the report: new risks are
    /// answered with 409, the GUI shows the report and asks.
    Ask,
    /// Nobody is there: new risks hold the update. `background`: the
    /// automatic update, which leaves alone what the user discarded.
    Nobody { background: bool },
}

/// What became of an update nobody confirmed (`Core::update_unconfirmed`).
#[derive(Debug)]
pub(crate) enum Updated {
    /// Stored and, for the profile in use, running.
    Applied(ProfileMeta, crate::compat::Report),
    /// It brings new risks: kept as the profile's held update, nothing
    /// stored or running changed.
    Held(ProfileMeta, crate::compat::Report),
    /// It is the content the user discarded: left alone.
    Skipped(ProfileMeta, crate::compat::Report),
}

impl Updated {
    /// For the paths that never hold (the user is there).
    fn into_applied(self) -> (ProfileMeta, crate::compat::Report) {
        match self {
            Updated::Applied(meta, report) | Updated::Held(meta, report) | Updated::Skipped(meta, report) => (meta, report),
        }
    }
}

fn stage_gone() -> CoreError {
    CoreError::BadRequest("检查结果与操作不匹配或已过期（保留 15 分钟），请核对订阅".into())
}

/// A complete configuration, built and checked, that is not running yet.
struct Prepared {
    loaded: Loaded,
    /// Where the profile wants its GeoIP database from.
    geox: Option<String>,
    node_count: usize,
    /// The profile's `listeners:`.
    listeners: crate::listeners::Section,
    /// The DNS configuration that goes with it, already validated with the
    /// hooks it will run with.
    #[cfg(feature = "full")]
    dns: PreparedDns,
}

#[cfg(feature = "full")]
struct PreparedDns {
    cfg: ferry_dns::DnsConfig,
    hooks: ferry_dns::DnsHooks,
    /// The section's notes and the validation warnings, for the load report.
    findings: Vec<ferry_dns::DnsProblem>,
}

/// The DNS configuration in force, as the API reports it.
#[cfg(feature = "full")]
#[derive(Default)]
struct DnsState {
    /// The configuration swapped in last.
    cfg: Option<ferry_dns::DnsConfig>,
    /// What the load found that does not take effect (section notes and
    /// validation warnings), in the DNS layer's terms.
    findings: Vec<ferry_dns::DnsProblem>,
    /// Set when the last swap could not reconfigure the DNS layer, which
    /// then kept the configuration before it.
    error: Option<String>,
}

#[derive(Debug)]
pub enum CoreError {
    BadRequest(String),
    NotFound(String),
    Forbidden(String),
    /// The request clashes with the state of something else: the system
    /// proxy is held by another program.
    Conflict(String),
    Internal(String),
}

impl CoreError {
    pub fn message(&self) -> &str {
        match self {
            CoreError::BadRequest(m)
            | CoreError::NotFound(m)
            | CoreError::Forbidden(m)
            | CoreError::Conflict(m)
            | CoreError::Internal(m) => m,
        }
    }
}

impl From<anyhow::Error> for CoreError {
    fn from(e: anyhow::Error) -> Self {
        CoreError::Internal(format!("{e:#}"))
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

pub struct Core {
    pub dir: PathBuf,
    pub secret: String,
    pub started: Instant,
    /// Running as root, which TUN mode needs.
    pub privileged: bool,
    pub dispatcher: Arc<Dispatcher>,
    pub stats: Arc<Stats>,
    pub logs: Arc<LogBus>,
    pub profiles: ProfileStore,
    /// The profile's extra ports (`listeners:`).
    pub listeners: Arc<crate::listeners::Listeners>,
    settings: Mutex<Settings>,
    /// One dialer for the whole run: it remembers which address of each
    /// proxy server works best, and that must survive profile reloads.
    dialer: Dialer,
    geoip: Mutex<Option<Arc<GeoIp>>>,
    listener: tokio::sync::Mutex<Option<MixedListener>>,
    listener_error: Mutex<Option<String>>,
    /// Health checks and downloads belonging to the current runtime.
    background: Mutex<Vec<JoinHandle<()>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    shutdown_done: tokio::sync::Mutex<bool>,
    #[cfg(feature = "full")]
    tun_turn: tokio::sync::Mutex<()>,
    reload_lock: tokio::sync::Mutex<()>,
    sysproxy_on: AtomicBool,
    /// Taken by everything that changes the system proxy (turning it on or
    /// off, a port change, the periodic check, shutdown), so that one never
    /// acts on what another is halfway through changing.
    sysproxy_turn: tokio::sync::Mutex<()>,
    /// The last read-back of the system's proxy settings while Ferry held
    /// them, and when; cleared whenever Ferry changes them. See `features`.
    sysproxy_seen: Mutex<Option<(Instant, SysProxyStatus)>>,
    /// Why the last attempt to turn the system proxy on (or keep it on)
    /// failed; cleared by turning it off or by a takeover that works.
    sysproxy_error: Mutex<Option<String>>,
    /// The last read-back of the running tunnel's routes and DNS, and when.
    tun_check: Mutex<Option<(Instant, Result<crate::features::TunFacts, String>)>>,
    tun_status: Mutex<TunStatus>,
    /// The user's own rules that the last load could not use, with reasons.
    custom_skipped: Mutex<Vec<String>>,
    /// The last load that failed; cleared by the next one that succeeds.
    load_error: Mutex<Option<LoadError>>,
    /// The saved settings ask for the system proxy (or TUN), but it was not
    /// turned on because there is no valid configuration to send traffic
    /// through. It is turned on when one loads.
    held_sysproxy: AtomicBool,
    held_tun: AtomicBool,
    /// What the system proxy seam ([`Core::sys`]) was asked to do, in
    /// order. Tests read it.
    #[cfg(test)]
    system_proxy_calls: Mutex<Vec<SysCall>>,
    /// Why strict mode switched itself off; cleared when it is turned on again.
    strict_error: Mutex<Option<String>>,
    /// Removing strict mode's pf rules did not finish, and why (for the
    /// user); retried by the strict mode loop until it does.
    strict_cleanup: Mutex<Option<String>>,
    /// Setting up strict mode failed when TUN was started, so TUN is off.
    /// Not retried by itself (each try would bring the tunnel up and down
    /// again); cleared when the user changes strict mode or starts TUN.
    strict_start_failed: AtomicBool,
    /// When pf was last asked whether strict mode is in effect.
    strict_checked: Mutex<Option<Instant>>,
    /// Wakes the strict mode loop at once (scope changed, TUN started).
    strict_wake: tokio::sync::Notify,
    #[cfg(feature = "full")]
    dns: Arc<ferry_dns::Dns>,
    /// Carries DNS queries that respect the rules; see `dns::RuleDialer`.
    #[cfg(feature = "full")]
    dns_dialer: Arc<crate::dns::RuleDialer>,
    #[cfg(feature = "full")]
    dns_state: Mutex<DnsState>,
    /// The dialer of DIRECT: destinations are resolved with the ordinary
    /// resolver. (`dialer` is the proxy nodes', for their servers' names.)
    direct_dialer: Dialer,
    /// The TUN device lives in the same network as the fake-IP pool.
    #[cfg(feature = "full")]
    fake_ip_range: String,
    /// In an `Arc` so that a blocking task can hold the lock while pfctl runs.
    #[cfg(feature = "full")]
    tun: Arc<tokio::sync::Mutex<Option<ferry_tun::TunHandle>>>,
}

/// One call on the system's proxy settings, as the core makes it through
/// [`Core::sys`]. A test build records these instead of running anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SysCall {
    Recover,
    TakeOver { port: u16, force: bool },
    Restore,
    Reconcile { port: u16 },
    Status { port: u16 },
}

/// What a [`SysCall`] came back with.
pub(crate) enum SysAnswer {
    Recovered(anyhow::Result<Option<RestoreReport>>),
    /// From a takeover or a reconcile.
    Held(anyhow::Result<TakeoverReport>),
    Restored(anyhow::Result<RestoreReport>),
    Status(SysProxyStatus),
}

/// How often the system proxy is checked while Ferry holds it: services
/// that appeared since are taken over, and a takeover that was cleared from
/// outside is redone.
#[cfg_attr(test, allow(dead_code))]
const RECONCILE_EVERY: Duration = Duration::from_secs(30);

/// How long shutdown may spend putting the system proxy back. The desktop
/// shell waits 10 s for the core to exit; what is not done by then stays in
/// the record and is finished at the next start.
const SHUTDOWN_SYSPROXY: Duration = Duration::from_secs(8);

fn names(services: &[String]) -> String {
    services.iter().map(|s| format!("「{s}」")).collect::<Vec<_>>().join("、")
}

fn notes(notes: &[crate::sysproxy::ServiceNote]) -> String {
    notes.iter().map(|n| format!("「{}」{}", n.service, n.reason)).collect::<Vec<_>>().join("；")
}

#[cfg(feature = "full")]
impl crate::dispatcher::FakeIp for ferry_dns::Dns {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        ferry_dns::Dns::is_fake_ip(self, ip)
    }
    /// The TUN device takes the first host of the fake range (see the TUN
    /// options in `set_tun`). Strict mode steers IPv4 sockets only, so an
    /// IPv6 source is always the device's own.
    fn is_tunnel_address(&self, ip: IpAddr) -> Option<bool> {
        Some(match ip.to_canonical() {
            IpAddr::V4(v4) => v4 == self.fake_gateway(),
            IpAddr::V6(_) => true,
        })
    }
    fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
        ferry_dns::Dns::fake_to_domain(self, ip)
    }
}

/// Creates the DNS layer, once per process: the fake-IP pools have to
/// outlive profile reloads, because applications keep using the fake
/// addresses they were already given. The pools' ranges come from the
/// profile the core starts with; everything else is set (and later reset)
/// by `Dns::reload` when a configuration is swapped in (see `commit`).
#[cfg(feature = "full")]
fn make_dns(profile: Option<&Profile>, dialer: &Arc<crate::dns::RuleDialer>) -> (Arc<ferry_dns::Dns>, String) {
    let first = crate::dns::plan(profile).map(|plan| plan.cfg).unwrap_or_default();
    let hooks = ferry_dns::DnsHooks { dialer: Some(dialer.clone()), ..Default::default() };
    let pools = ferry_dns::DnsConfig {
        fake_ip_range: first.fake_ip_range.clone(),
        fake_ip_range6: first.fake_ip_range6.clone(),
        ipv6_policy: Some(first.effective_ipv6_policy()),
        ..Default::default()
    };
    let range = pools.fake_ip_range.clone();
    match ferry_dns::Dns::with_hooks(pools, hooks.clone()) {
        Ok(dns) => (dns, range),
        Err(e) => {
            warn!("订阅里的 fake-ip 网段无法使用（{e}），改用默认网段");
            let fallback = ferry_dns::DnsConfig::default();
            let range = fallback.fake_ip_range.clone();
            (ferry_dns::Dns::with_hooks(fallback, hooks).expect("the default DNS configuration is valid"), range)
        }
    }
}

fn load_settings(dir: &std::path::Path) -> anyhow::Result<Settings> {
    match std::fs::read(dir.join("settings.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| anyhow::anyhow!("设置损坏，无法确认应用出口，已停止启动：{e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(e.into()),
    }
}

/// The API secret. It is rewritten on every start so that its owner and mode
/// are right even if they were changed, or the service was reinstalled for
/// another user.
fn load_or_create_secret(dir: &std::path::Path, owner: Option<u32>) -> anyhow::Result<String> {
    let path = dir.join("secret");
    use std::os::unix::fs::MetadataExt;
    // Only reuse a private, regular file held by the intended user. Merely
    // changing ownership would leave the previous user's copy valid.
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = owner.unwrap_or_else(|| unsafe { libc::geteuid() });
    let secret = std::fs::symlink_metadata(&path).ok()
        .filter(|m| m.is_file() && m.uid() == uid && m.mode() & 0o077 == 0 && m.nlink() == 1 && m.len() <= 4096)
        .and_then(|_| std::fs::read_to_string(&path).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 16 && s.bytes().all(|b| b.is_ascii_graphic()))
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    fsutil::write_private_for(&path, secret.as_bytes(), owner)?;
    Ok(secret)
}

impl Core {
    /// `owner_uid` matters only when running as root: the user the API secret
    /// is handed to.
    pub async fn start(dir: PathBuf, logs: Arc<LogBus>, owner_uid: Option<u32>) -> anyhow::Result<Arc<Core>> {
        Self::start_observing(dir, logs, owner_uid, &AtomicBool::new(false)).await
    }

    /// A termination request never drops an in-progress OS operation. At
    /// safe boundaries, skip further takeovers and return the core for shutdown.
    pub async fn start_observing(
        dir: PathBuf, logs: Arc<LogBus>, owner_uid: Option<u32>, quitting: &AtomicBool,
    ) -> anyhow::Result<Arc<Core>> {
        fsutil::create_dir_all(&dir)?;
        // SAFETY: geteuid has no preconditions.
        let privileged = unsafe { libc::geteuid() } == 0;
        if privileged && !fsutil::root_only_dir(&dir)? {
            anyhow::bail!(
                "以管理员权限运行时，数据目录 {} 必须归 root 所有且别人不可写；否则其他程序可以借它让内核改写系统文件。请用「安装服务」来启用管理员模式",
                dir.display()
            );
        }
        let mut settings = load_settings(&dir)?;
        let secret = load_or_create_secret(&dir, owner_uid.filter(|_| privileged))?;
        logs.set_level(&settings.log_level);
        let profiles = ProfileStore::open(&dir.join("profiles"))?;
        if let Some(id) = settings.removing_profile.take() {
            if profiles.get(&id).is_none() {
                if settings.active_profile.as_ref() == Some(&id) {
                    settings.active_profile = None;
                }
                settings.selected.remove(&id);
                settings.on_failure.remove(&id);
            }
            fsutil::write_private(&dir.join("settings.json"), &serde_json::to_vec_pretty(&settings)?)?;
        }
        let stats = Arc::new(Stats::default());

        #[cfg(feature = "full")]
        let dns_dialer = crate::dns::RuleDialer::new();
        #[cfg(feature = "full")]
        let (dns, fake_ip_range) = {
            let first = settings
                .active_profile
                .as_ref()
                .and_then(|id| profiles.read(id).ok())
                .and_then(|text| Profile::parse(&text).ok());
            make_dns(first.as_ref(), &dns_dialer)
        };
        #[cfg(feature = "full")]
        let names = Names { resolver: dns.clone(), fake: Some(dns.clone()) };
        #[cfg(not(feature = "full"))]
        let names = Names { resolver: Arc::new(ferry_common::SystemResolver), fake: None };

        // Proxy nodes find their servers through the proxy-server resolver
        // (`proxy-server-nameserver`, always direct); DIRECT finds its
        // destinations through the ordinary one.
        #[cfg(feature = "full")]
        let dialer = Dialer::new(dns.proxy_server_resolver());
        #[cfg(not(feature = "full"))]
        let dialer = Dialer::new(names.resolver.clone());
        let direct_dialer = Dialer::new(names.resolver.clone());
        // What was learned about proxy servers' addresses (either format of
        // addresses.json). A restored choice keeps what is left of its half
        // hour, or until a connection to it fails.
        if let Ok(bytes) = std::fs::read(dir.join("addresses.json")) {
            if let Err(e) = dialer.import_state(&bytes) {
                warn!("addresses.json 无法读取，服务器地址从头评估：{e}");
            }
        }
        #[cfg(feature = "full")]
        {
            let policy = dns.ipv6_policy();
            dialer.set_ipv6(policy.answers_aaaa());
            dialer.block_ipv6(policy == ferry_dns::Ipv6Policy::Block);
            direct_dialer.block_ipv6(policy == ferry_dns::Ipv6Policy::Block);
        }
        let dispatcher = Arc::new(Dispatcher::new(names, stats.clone()));
        dispatcher.app_exits.store(Arc::new(settings.app_exits.clone()));
        dispatcher.set_mode(Mode::parse(&settings.mode).unwrap_or(Mode::Rule));
        #[cfg(feature = "full")]
        dns_dialer.attach(&dispatcher);

        let want_sysproxy = settings.sys_proxy;
        let want_tun = settings.tun;
        let active = settings.active_profile.clone();
        let listeners = Arc::new(crate::listeners::Listeners::new(&dir));
        let core = Arc::new(Core {
            dir,
            secret,
            started: Instant::now(),
            privileged,
            dispatcher,
            stats,
            logs,
            listeners,
            profiles,
            custom_skipped: Mutex::new(Vec::new()),
            load_error: Mutex::new(None),
            held_sysproxy: AtomicBool::new(false),
            held_tun: AtomicBool::new(false),
            #[cfg(test)]
            system_proxy_calls: Mutex::new(Vec::new()),
            strict_error: Mutex::new(None),
            strict_cleanup: Mutex::new(None),
            strict_start_failed: AtomicBool::new(false),
            strict_checked: Mutex::new(None),
            strict_wake: tokio::sync::Notify::new(),
            tun_status: Mutex::new(TunStatus { enabled: want_tun, ..Default::default() }),
            settings: Mutex::new(settings),
            dialer,
            direct_dialer,
            geoip: Mutex::new(None),
            listener: tokio::sync::Mutex::new(None),
            listener_error: Mutex::new(None),
            background: Mutex::new(Vec::new()),
            workers: Mutex::new(Vec::new()),
            shutdown_done: tokio::sync::Mutex::new(false),
            #[cfg(feature = "full")]
            tun_turn: tokio::sync::Mutex::new(()),
            reload_lock: tokio::sync::Mutex::new(()),
            sysproxy_on: AtomicBool::new(false),
            sysproxy_turn: tokio::sync::Mutex::new(()),
            sysproxy_seen: Mutex::new(None),
            sysproxy_error: Mutex::new(None),
            tun_check: Mutex::new(None),
            #[cfg(feature = "full")]
            dns,
            #[cfg(feature = "full")]
            dns_dialer,
            #[cfg(feature = "full")]
            dns_state: Mutex::new(DnsState::default()),
            #[cfg(feature = "full")]
            fake_ip_range,
            #[cfg(feature = "full")]
            tun: Arc::new(tokio::sync::Mutex::new(None)),
        });

        // A takeover record left behind means the last run ended while
        // holding the system proxy (or with a restore unfinished). Put the
        // user's settings back first, whatever happens next: the profile may
        // not load, and then the proxy must not keep pointing at a core that
        // refuses everything. If the settings still ask for the system
        // proxy, it is taken over again further down.
        match core.sys_recover().await {
            Ok(Some(report)) => {
                info!("上次运行没有正常退出，已按记录恢复系统代理");
                core.log_restore(&report);
            }
            Ok(None) => {}
            Err(e) => warn!("上次运行留下的系统代理设置没能完全恢复，下次启动会再试：{e:#}"),
        }

        #[cfg(feature = "full")]
        if let Err(e) = ferry_tun::recover(&core.dir) {
            warn!("上次运行留下的 TUN 网络设置没能恢复：{e}");
        }
        // Strict mode's firewall rules survive a crash, so that traffic is
        // steered again the moment TUN is back and reloads them. They are
        // removed here if the settings no longer ask for strict mode.
        #[cfg(feature = "full")]
        if core.privileged {
            if want_tun && core.settings.lock().tun_strict {
                // pf is asked too: rules whose record was lost count.
                core.tun_status.lock().strict.leftover =
                    ferry_tun::strict_active(&core.dir) || ferry_tun::strict_loaded().unwrap_or(false);
            } else {
                core.clear_strict_rules();
            }
        }

        // There is no earlier configuration to keep when the very first load
        // fails. Running without one must not mean running open: the core
        // then refuses every connection, and does not take over the system's
        // network (below) even though the saved settings ask for it.
        if let Err(e) = core.apply_profile(active, false).await {
            let reason = format!("启动时订阅没能载入（{}）", e.message());
            error!("{reason}。所有连接都会被拒绝，系统代理和 TUN 不会自动开启；请更新、更换或删除这个订阅");
            core.block(reason);
        }
        if quitting.load(Ordering::Acquire) {
            return Ok(core);
        }
        core.restart_listener().await;
        let owner = core.clone();
        core.worker(async move {
            tokio::select! {
                _ = owner.dispatcher.until_stop() => {},
                _ = auto_update(owner.clone()) => {},
            }
        });
        core.worker(trim_memory(core.clone()));
        #[cfg(feature = "full")]
        core.worker(keep_tun_up(core.clone()));
        #[cfg(feature = "full")]
        core.worker(watch_self_capture(core.clone()));
        #[cfg(feature = "full")]
        core.worker(drive_strict(core.clone()));
        #[cfg(feature = "full")]
        core.worker(watch_network(core.clone()));
        core.worker(keep_sysproxy(core.clone()));
        // Both calls hold back by themselves while the core is blocked: the
        // wish stays saved and is acted on once a configuration loads.
        if want_sysproxy && !quitting.load(Ordering::Acquire) {
            if let Err(e) = core.set_sysproxy(true, false).await {
                warn!("恢复系统代理失败：{}", e.message());
            }
        }
        if want_tun && !quitting.load(Ordering::Acquire) {
            if let Err(e) = core.set_tun(true).await {
                warn!("恢复 TUN 模式失败：{}", e.message());
            }
        }
        Ok(core)
    }

    pub(crate) async fn listener_change(&self) -> CoreResult<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self.reload_lock.lock().await;
        self.running()?;
        Ok(guard)
    }

    fn running(&self) -> CoreResult<()> {
        if self.dispatcher.stopping() {
            return Err(CoreError::Conflict("内核正在退出".into()));
        }
        Ok(())
    }

    // Register before releasing the lock so shutdown cannot miss a late worker.
    fn worker(&self, work: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut workers = self.workers.lock();
        if !self.dispatcher.stopping() {
            workers.retain(|h| !h.is_finished());
            workers.push(tokio::spawn(work));
        }
    }

    async fn wait_or_stop(&self, duration: Duration) -> bool {
        tokio::select! {
            biased;
            _ = self.dispatcher.until_stop() => true,
            _ = tokio::time::sleep(duration) => false,
        }
    }

    // ------------------------------------------------------------ settings

    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    // Serialize snapshots and their writes together. Otherwise a slower
    // writer can overwrite a newer port or active profile on disk.
    fn save_settings(&self, change: impl FnOnce(&mut Settings)) -> CoreResult<()> {
        self.save_checked(change, |_| Ok(()))
    }

    fn save_scope_settings(&self, change: impl FnOnce(&mut Settings)) -> CoreResult<()> {
        // Validate the merged, prospective scope under the same lock as the
        // write. Manual scopes and pins can be changed by different clients.
        self.save_checked(change, |s| {
            let (apps, targets) = s.effective_scope();
            crate::strict::check_apps(&apps).map_err(CoreError::BadRequest)?;
            crate::strict::check_targets(&targets).map_err(CoreError::BadRequest)?;
            Ok(())
        })
    }

    fn save_checked(&self, change: impl FnOnce(&mut Settings), check: impl FnOnce(&Settings) -> CoreResult<()>) -> CoreResult<()> {
        let mut current = self.settings.lock();
        let mut next = current.clone();
        change(&mut next);
        check(&next)?;
        self.write_settings(&next)?;
        *current = next;
        Ok(())
    }

    fn write_settings(&self, settings: &Settings) -> CoreResult<()> {
        let bytes = serde_json::to_vec_pretty(settings)
            .map_err(|e| CoreError::Internal(format!("设置没能保存：{e}")))?;
        fsutil::write_private(&self.dir.join("settings.json"), &bytes)
            .map_err(|e| CoreError::Internal(format!("设置没能保存：{e}")))?;
        if self.privileged {
            // Keep the GUI crash guard working without granting read
            // access to private settings or profile metadata.
            let guard = serde_json::json!({"mixedPort":settings.mixed_port,"sysProxy":settings.sys_proxy});
            if let Err(e) = fsutil::write(&self.dir.join("proxy-guard.json"), guard.to_string().as_bytes()) {
                warn!("代理恢复提示未能更新：{e}");
            }
        }
        Ok(())
    }

    // A request to stop capture must work even if the disk is full. Make
    // that choice effective in memory and tell the caller if it is temporary.
    fn disable_capture(&self, change: impl FnOnce(&mut Settings)) -> CoreResult<()> {
        let mut current = self.settings.lock();
        change(&mut current);
        self.write_settings(&current).map_err(|e| CoreError::Internal(format!(
            "关闭请求已执行，但重启后可能恢复旧设置：{}", e.message()
        )))
    }

    pub fn mixed_port(&self) -> u16 {
        self.settings.lock().mixed_port
    }

    pub fn set_mode(&self, mode: Mode) {
        if let Err(e) = self.save_mode_and_level(Some(mode), None) {
            warn!("{}", e.message());
        }
    }

    pub(crate) fn save_mode_and_level(&self, mode: Option<Mode>, level: Option<&str>) -> CoreResult<()> {
        if mode.is_none() && level.is_none() {
            return Ok(());
        }
        let mut current = self.settings.lock();
        let mut next = current.clone();
        if let Some(level) = level {
            if crate::logbus::level_rank(level).is_none() {
                return Err(CoreError::BadRequest("不认识的日志级别".into()));
            }
            next.log_level = level.to_ascii_lowercase();
        }
        if let Some(mode) = mode {
            next.mode = mode.as_str().into();
        }
        self.write_settings(&next)?;
        *current = next;
        if let Some(level) = level {
            self.logs.set_level(level);
        }
        if let Some(mode) = mode {
            self.dispatcher.set_mode(mode);
            drop(current);
            self.stats.close_all();
            info!("模式切换为 {}", mode.as_str());
        }
        Ok(())
    }

    pub async fn set_exit(&self, app: crate::exits::App, name: String, target: Option<SocketAddr>, revision: &str, restore: Option<crate::exits::Pin>) -> CoreResult<()> {
        use crate::exits::{App, Pin};
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        let rt = self.dispatcher.runtime.load_full();
        if rt.registry.revision() != revision {
            return Err(CoreError::Conflict("配置已更新，请刷新并重新核对出口".into()));
        }
        let mut exits = self.settings().app_exits;
        // On transfer to a fresh service, retain the exact old pin even
        // before profiles exist. No connection can use it until verified.
        let choice = if let Some(saved) = restore {
            if !self.privileged || !self.profiles.list().is_empty() || saved.name.is_empty()
                || saved.name != name || saved.members.is_empty() || saved.members.len() > 4096 {
                return Err(CoreError::BadRequest("不能恢复此应用的出口记录".into()));
            }
            Some(saved)
        } else if name.is_empty() {
            None
        } else {
            Some(Pin::create(&rt.registry, &name, app).map_err(|e| CoreError::BadRequest(e.into()))?)
        };
        if let Some(addr) = target {
            if app != App::Skydive || choice.is_none() || !addr.is_ipv4() || addr.port() == 0 || crate::geoip::is_lan(addr.ip()) {
                return Err(CoreError::BadRequest("仅可给已指定出口的 Skydive 设置公网 IPv4 和 UDP 端口".into()));
            }
        }
        match app {
            App::Claude => exits.claude = choice,
            App::Skydive => {
                exits.skydive = choice;
                exits.udp_target = target;
            }
        }
        self.save_scope_settings(|s| s.app_exits = exits.clone())?;
        let old = self.dispatcher.app_exits.swap(Arc::new(exits.clone()));
        if *old != exits {
            self.stats.close_where(|conn| {
                old.matched(&conn.session).is_some_and(|(a,_)| a == app)
                    || exits.matched(&conn.session).is_some_and(|(a,_)| a == app)
            });
            self.strict_wake.notify_one();
        }
        Ok(())
    }

    pub fn auto_update(&self) -> bool {
        self.settings.lock().auto_update
    }

    /// The user's own rules and, of those, the ones not in effect right now.
    pub fn custom_rules(&self) -> (Vec<String>, Vec<String>) {
        (self.settings.lock().custom_rules.clone(), self.custom_skipped.lock().clone())
    }

    /// Replaces the user's own rules and reloads. Returns the ones that could
    /// not be used (unknown type, a policy the active profile does not have).
    /// Those are kept all the same: they may fit another profile.
    pub async fn set_custom_rules(self: &Arc<Self>, lines: Vec<String>) -> CoreResult<Vec<String>> {
        let lines: Vec<String> = lines
            .iter()
            .map(|line| line.trim().trim_start_matches("- ").trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        if lines.len() > 5000 {
            return Err(CoreError::BadRequest("自定义规则最多 5000 条，更多的请放进订阅或规则集".into()));
        }
        if let Some(long) = lines.iter().find(|line| line.len() > 1024) {
            let head: String = long.chars().take(40).collect();
            return Err(CoreError::BadRequest(format!("这条规则太长了：{head}…")));
        }
        // The configuration with the new rules is built first; the rules are
        // saved and take effect together, or not at all.
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        let active = self.active_profile();
        let source = match &active {
            Some(id) => Source::Stored(id),
            None => Source::None,
        };
        match self.prepare(source, Some(&lines)) {
            Ok(prepared) => {
                self.save_settings(|s| s.custom_rules = lines)?;
                self.commit(active, prepared, false);
                Ok(self.custom_skipped.lock().clone())
            }
            Err(e) if self.blocked().is_some() => {
                // Nothing is running that the new rules could replace. Keep
                // them for when a configuration loads.
                self.save_settings(|s| s.custom_rules = lines)?;
                Err(CoreError::BadRequest(format!("规则已保存，但当前没有可用的配置，它们还没有生效：{}", e.message())))
            }
            Err(e) => {
                self.note_load_failure(active, &e);
                Err(e)
            }
        }
    }

    pub fn set_auto_update(&self, enable: bool) -> CoreResult<()> {
        self.save_settings(|s| s.auto_update = enable)
    }

    pub fn set_log_level(&self, level: &str) -> CoreResult<()> {
        self.save_mode_and_level(None, Some(level))
    }

    pub async fn set_inbound(self: &Arc<Self>, port: Option<u16>, allow_lan: Option<bool>) -> CoreResult<()> {
        if port == Some(0) {
            return Err(CoreError::BadRequest("端口不能是 0".into()));
        }
        // A client dropping the API request must not cancel a move halfway.
        let core = self.clone();
        tokio::spawn(async move { core.switch_inbound(port, allow_lan).await }).await
            .map_err(|e| CoreError::Internal(format!("切换监听器的任务失败：{e}")))?
    }

    async fn bind_mixed(&self, addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
        #[cfg(test)]
        if let Some(kind) = testing::bind_fault(&self.dir) {
            return Err(std::io::Error::new(kind, "注入的监听失败"));
        }
        // A wildcard listener must not share the system proxy's loopback
        // port with an existing, more specific listener.
        if addr.ip().is_unspecified() {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.set_reuseaddr(false)?;
            socket.bind(addr)?;
            return socket.listen(1024);
        }
        tokio::net::TcpListener::bind(addr).await
    }

    async fn rebind_mixed(&self, addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
        let mut result = self.bind_mixed(addr).await;
        for _ in 0..10 {
            if !matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            result = self.bind_mixed(addr).await;
        }
        result
    }

    async fn switch_inbound(&self, port: Option<u16>, allow_lan: Option<bool>) -> CoreResult<()> {
        let mut slot = self.listener.lock().await;
        self.running()?;
        let old = self.settings();
        let port = port.unwrap_or(old.mixed_port);
        let lan = allow_lan.unwrap_or(old.allow_lan);
        let ip = if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
        let addr = SocketAddr::new(ip.into(), port);
        let prior = slot.as_ref().map(|l| l.addr);
        if prior == Some(addr) {
            return Ok(());
        }
        if let Some(l) = self.listeners.statuses().iter().find(|l| l.port == port && l.address.is_some()) {
            return Err(CoreError::Conflict(format!("端口 {port} 已被独立监听器「{}」占用", l.name)));
        }
        if crate::process::tcp_port_holders(addr).iter().any(|h| {
            h.pid != std::process::id() || Some(h.local) != prior
        }) {
            return Err(CoreError::Conflict(format!("监听地址 {addr} 已被占用")));
        }

        let _turn = self.sysproxy_turn.lock().await;
        let mut bound = self.bind_mixed(addr).await;
        if prior.is_some_and(|a| a.port() == port)
            && matches!(&bound, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse)
        {
            if let Some(previous) = slot.take() {
                previous.stop().await;
            }
            bound = self.rebind_mixed(addr).await;
        }
        let moving = self.sysproxy_on() && old.mixed_port != port && bound.is_ok();
        // Bind first, but only start accepting (especially on LAN) once
        // proxy and settings both succeed.
        let result = async {
            let socket = bound.map_err(|e| CoreError::Internal(format!("无法监听 {addr}（可能被占用）：{e}")))?;
            if moving {
                self.redirect_proxy(port).await?;
            }
            self.save_settings(|s| {
                s.mixed_port = port;
                s.allow_lan = lan;
            })?;
            Ok::<_, CoreError>(socket)
        }.await;

        match result {
            Ok(socket) => {
                let next = inbound::serve_bound(socket, addr, self.dispatcher.clone());
                if let Some(previous) = slot.replace(next) {
                    previous.stop().await;
                }
                *self.listener_error.lock() = None;
                drop(_turn);
                self.sync_listeners().await;
                Ok(())
            }
            Err(failure) => {
                if let Some(previous) = prior.filter(|_| slot.is_none()) {
                    match self.rebind_mixed(previous).await {
                        Ok(socket) => *slot = Some(inbound::serve_bound(socket, previous, self.dispatcher.clone())),
                        Err(e) => {
                            let mut msg = format!("{}。旧端口 {previous} 也无法恢复：{e}", failure.message());
                            if self.sysproxy_on.swap(false, Ordering::Relaxed) {
                                self.forget_sysproxy_reading();
                                if let Err(err) = self.sys_restore().await {
                                    msg.push_str(&format!("。恢复系统代理失败：{err:#}"));
                                }
                                *self.sysproxy_error.lock() = Some(msg.clone());
                            }
                            *self.listener_error.lock() = Some(msg.clone());
                            return Err(CoreError::Internal(msg));
                        }
                    }
                }
                if !moving {
                    return Err(failure);
                }
                let status = match self.redirect_proxy(old.mixed_port).await {
                    Ok(()) => format!("已保留原端口 {}，系统代理仍指向它", old.mixed_port),
                    Err(e) => {
                        self.sysproxy_on.store(false, Ordering::Relaxed);
                        let msg = format!("系统代理没有指向 Ferry，恢复失败：{}", e.message());
                        *self.sysproxy_error.lock() = Some(msg.clone());
                        msg
                    }
                };
                Err(CoreError::Internal(format!("{}。{status}", failure.message())))
            }
        }
    }

    // Caller holds sysproxy_turn for the entire switch and rollback.
    async fn redirect_proxy(&self, port: u16) -> CoreResult<()> {
        self.forget_sysproxy_reading();
        let report = self.sys_take_over(port, false).await
            .map_err(|e| CoreError::Internal(format!("系统代理没能切换到端口 {port}：{e:#}")))?;
        if !report.holding {
            return Err(CoreError::Internal(format!("系统代理没有接管端口 {port}")));
        }
        self.log_takeover(&report);
        *self.sysproxy_error.lock() = None;
        Ok(())
    }

    // ------------------------------------------------------------ listener

    pub fn listener_error(&self) -> Option<String> {
        self.listener_error.lock().clone()
    }

    pub async fn restart_listener(self: &Arc<Self>) {
        // First the listeners: one on the mixed port's new number gives it up.
        self.sync_listeners().await;
        let (port, allow_lan) = {
            let s = self.settings.lock();
            (s.mixed_port, s.allow_lan)
        };
        let ip = if allow_lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        let mut slot = self.listener.lock().await;
        if self.running().is_err() { return; }
        if let Some(old) = slot.take() { old.stop().await; }
        let mut result = inbound::start(addr, self.dispatcher.clone()).await;
        for _ in 0..10 {
            if result.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            result = inbound::start(addr, self.dispatcher.clone()).await;
        }
        match result {
            Ok(listener) => {
                info!("混合端口已监听 {}（HTTP 与 SOCKS5）", listener.addr);
                *slot = Some(listener);
                *self.listener_error.lock() = None;
            }
            Err(e) => {
                let message = format!("端口 {port} 无法监听：{e}（可能被别的代理软件占用）");
                error!("{message}");
                *self.listener_error.lock() = Some(message);
            }
        }
    }

    // ------------------------------------------------------------ profile

    fn dialer(&self) -> Dialer {
        self.dialer.clone()
    }

    /// Saves what was learned about each proxy server's addresses (choice,
    /// measurements, recent tests; bounded), so a restart does not begin
    /// from the first address DNS happens to return.
    pub fn save_addresses(&self) {
        let bytes = self.dialer.export_state();
        if let Err(e) = fsutil::write(&self.dir.join("addresses.json"), &bytes) {
            warn!("服务器地址优选结果没能保存：{e}");
        }
    }

    fn geoip(&self) -> Option<Arc<GeoIp>> {
        let mut slot = self.geoip.lock();
        if slot.is_none() {
            let path = self.dir.join("Country.mmdb");
            if path.exists() {
                match GeoIp::open(&path) {
                    Ok(db) => *slot = Some(Arc::new(db)),
                    Err(e) => warn!("Country.mmdb 打不开：{e:#}"),
                }
            }
        }
        slot.clone()
    }

    /// Builds the complete configuration for `source` and checks it, without
    /// touching anything that is running or stored. `rules` stands in for
    /// the user's own rules when they are the thing being changed.
    ///
    /// It fails when the text is not a profile, and when the profile could
    /// carry nothing at all (see `Loaded::blocking`). Everything short of
    /// that loads, with what cannot be routed refused and reported.
    fn prepare(&self, source: Source<'_>, rules: Option<&[String]>) -> CoreResult<Prepared> {
        self.prepare_with(source, rules, None)
    }

    /// [`prepare`] with provider and rule-set content downloaded for this
    /// load (`providers::prefetch`), written to the cache only by `commit`.
    ///
    /// [`prepare`]: Core::prepare
    fn prepare_with(
        &self,
        source: Source<'_>,
        rules: Option<&[String]>,
        fetched: Option<&crate::providers::Fetched>,
    ) -> CoreResult<Prepared> {
        self.examine(source, rules, fetched, false)?.1
    }

    /// [`prepare_with`], and the compatibility report of what it built
    /// (`compat`), also when the configuration is refused. The outer error
    /// is for a stored profile that cannot be read; the inner result is the
    /// configuration, or why it is refused (every blocking finding of the
    /// report is one of those reasons). `probe_ports`: also look at which
    /// ports are taken on this machine (a read of the socket table), for a
    /// check the user asked for.
    ///
    /// [`prepare_with`]: Core::prepare_with
    fn examine(
        &self,
        source: Source<'_>,
        rules: Option<&[String]>,
        fetched: Option<&crate::providers::Fetched>,
        probe_ports: bool,
    ) -> CoreResult<(crate::compat::Report, CoreResult<Prepared>)> {
        use crate::compat::Report;
        let (id, text) = match source {
            Source::None => (None, None),
            Source::Stored(id) => {
                let text = self.profiles.read(id).map_err(|e| CoreError::NotFound(format!("{e:#}")))?;
                (Some(id), Some(std::borrow::Cow::Owned(text)))
            }
            Source::Text { id, text } => (id, Some(std::borrow::Cow::Borrowed(text))),
        };
        let (selected, on_failure, saved_rules) = {
            let settings = self.settings.lock();
            let of = |map: &HashMap<String, HashMap<String, String>>| {
                id.and_then(|id| map.get(id).cloned()).unwrap_or_default()
            };
            let rules = if rules.is_some() { Vec::new() } else { settings.custom_rules.clone() };
            (of(&settings.selected), of(&settings.on_failure), rules)
        };
        let running = self.dispatcher.runtime.load_full();
        let profile = match &text {
            Some(text) => match crate::profiles::validate(text) {
                Ok(profile) => Some(profile),
                Err(e) => {
                    let why = explain_profile_error(text, &e);
                    return Ok((Report::unreadable(&why), Err(CoreError::BadRequest(why))));
                }
            },
            None => None,
        };
        // A DNS section that cannot be read refuses the profile; the rest is
        // still built, for the report.
        #[cfg(feature = "full")]
        let dns_plan = crate::dns::plan(profile.as_ref());
        #[cfg(feature = "full")]
        let dns_geosite = dns_plan.as_ref().map(|p| p.geosite.as_slice()).unwrap_or(&[]);
        #[cfg(not(feature = "full"))]
        let dns_geosite: &[String] = &[];
        let geoip = self.geoip();
        let ctx = LoadContext {
            dir: &self.dir,
            dialer: self.dialer(),
            direct_dialer: Some(self.direct_dialer.clone()),
            dns_geosite,
            geoip: geoip.clone(),
            selected: &selected,
            extra_rules: rules.unwrap_or(&saved_rules),
            on_failure: &on_failure,
            fetched,
            // Reloading the profile that is running: test results, choices
            // and provider history carry over.
            previous: (id.is_some() && self.active_profile().as_deref() == id).then_some(&running.registry),
        };
        let (mut loaded, geox, node_count, listeners) = match (&profile, &text) {
            (Some(profile), Some(text)) => {
                let loaded = loader::load(profile, &ctx);
                (loaded, profile.geox_url.mmdb.clone(), profile.proxies.len(), crate::listeners::parse(text))
            }
            _ => (loader::passthrough(&ctx), None, 0, Default::default()),
        };
        let mut report = std::mem::take(&mut loaded.report);
        if let Some(profile) = &profile {
            report.extend(crate::compat::listener_refs(&listeners, &loaded.runtime.registry));
            if probe_ports {
                let settings = self.settings();
                let overrides = self.listeners.overrides();
                let running: Vec<(String, std::net::SocketAddr)> = self
                    .listeners
                    .statuses()
                    .into_iter()
                    .filter_map(|s| Some((s.name, s.address?.parse().ok()?)))
                    .collect();
                let ports = crate::compat::PortContext {
                    mixed_port: settings.mixed_port,
                    allow_lan: settings.allow_lan,
                    overrides: &overrides,
                    running: &running,
                    pid: std::process::id(),
                };
                report.extend(crate::compat::ports(profile, &listeners, &ports, &crate::process::tcp_port_holders));
            }
        }
        // The reasons to refuse, in the order they were always checked.
        #[cfg(feature = "full")]
        let dns_plan = match dns_plan {
            Ok(plan) => plan,
            Err(why) => {
                report.block(crate::compat::Category::Dns, &why);
                return Ok((report, Err(CoreError::BadRequest(why))));
            }
        };
        if let Some(why) = &loaded.blocking {
            return Ok((report, Err(CoreError::BadRequest(why.clone()))));
        }
        #[cfg(feature = "full")]
        let dns = match self.prepare_dns(dns_plan, &loaded, geoip) {
            Ok(dns) => {
                report.extend(dns.findings.iter().map(|p| crate::compat::dns_finding(p, false)));
                dns
            }
            Err((why, blocking)) => {
                report.extend(blocking.iter().map(|p| crate::compat::dns_finding(p, true)));
                return Ok((report, Err(CoreError::BadRequest(why))));
            }
        };
        Ok((
            report,
            Ok(Prepared {
                loaded,
                geox,
                node_count,
                listeners,
                #[cfg(feature = "full")]
                dns,
            }),
        ))
    }

    /// The DNS half of [`prepare`](Core::prepare): the hooks backed by the
    /// configuration being built, and the check that the DNS layer can run
    /// the section with them. Blocking findings (a configuration the DNS
    /// layer cannot be built from at all: no usable nameserver, an unusable
    /// fake-IP range, a nameserver inside it, respect-rules without
    /// proxy-server-nameserver, no usable proxy-server-nameserver) refuse
    /// the profile, like any other configuration that cannot run; falling
    /// back to other servers would send queries where the profile does not
    /// say. Everything else is a warning in the load report.
    #[cfg(feature = "full")]
    fn prepare_dns(
        &self,
        plan: crate::dns::Plan,
        loaded: &Loaded,
        geoip: Option<Arc<GeoIp>>,
    ) -> Result<PreparedDns, (String, Vec<ferry_dns::DnsProblem>)> {
        let hooks = ferry_dns::DnsHooks {
            dialer: Some(self.dns_dialer.clone()),
            domain_sets: Some(Arc::new(crate::dns::Sets::new(&plan, &loaded.rule_sets, &loaded.geosite))),
            geoip: geoip.map(|db| Arc::new(crate::dns::Countries(db)) as Arc<dyn ferry_dns::GeoIp>),
        };
        let report = plan.cfg.validate(&hooks);
        if !report.is_usable() {
            let reasons: Vec<String> = report.blocking.iter().map(crate::dns::describe).collect();
            let why = format!("DNS 设置无法使用，这份配置不会启用：{}", reasons.join("；"));
            return Err((why, report.blocking));
        }
        let pending = crate::dns::pending_notes(&plan, &loaded.rule_sets, loaded.geosite_missing);
        let mut findings = plan.notes;
        findings.extend(pending.iter().cloned());
        findings.extend(crate::dns::without_explained(report.warnings, &pending));
        Ok(PreparedDns { cfg: plan.cfg, hooks, findings })
    }

    /// Puts a prepared DNS configuration in force. The fake-IP mappings
    /// stay. It was validated with these very hooks, so this does not fail
    /// short of something like TLS setup failing; if it does, the DNS layer
    /// keeps the configuration before it and the error is reported.
    #[cfg(feature = "full")]
    fn commit_dns(self: &Arc<Self>, prepared: PreparedDns) {
        let PreparedDns { cfg, hooks, mut findings } = prepared;
        let policy = cfg.effective_ipv6_policy();
        match self.dns.reload(cfg.clone(), hooks) {
            Ok(report) => {
                // Findings only the swap can make (a fake range kept).
                for problem in report.warnings {
                    if !findings.contains(&problem) && problem.code == "fake-ip-range-kept" {
                        findings.push(problem);
                    }
                }
                for problem in &findings {
                    warn!("{}", crate::dns::describe(problem));
                }
                self.dispatcher.set_ipv6_direct(policy == ferry_dns::Ipv6Policy::Direct);
                // `block`: no IPv6 destination is carried, from any entry.
                self.dispatcher.set_ipv6_block(policy == ferry_dns::Ipv6Policy::Block);
                // Proxy servers' IPv6 addresses only while AAAA is answered.
                self.dialer.block_ipv6(policy == ferry_dns::Ipv6Policy::Block);
                self.direct_dialer.block_ipv6(policy == ferry_dns::Ipv6Policy::Block);
                self.dialer.set_ipv6(policy.answers_aaaa());
                *self.dns_state.lock() = DnsState { cfg: Some(cfg), findings, error: None };
            }
            Err(e) => {
                let message = format!("DNS 设置没能生效，仍用之前的 DNS 设置：{e}");
                error!("{message}");
                self.dns_state.lock().error = Some(message);
            }
        }
        // A tunnel running with the other IPv6 mode is restarted.
        let core = self.clone();
        self.worker(async move { core.follow_ipv6_policy().await });
    }

    /// What TUN does with IPv6 under the policy in force.
    #[cfg(feature = "full")]
    fn tun_ipv6_mode(&self) -> ferry_tun::Ipv6Mode {
        match self.dns.ipv6_policy() {
            // Only AAAA answers are suppressed: IPv6 packets are left alone.
            ferry_dns::Ipv6Policy::Disabled => ferry_tun::Ipv6Mode::Untouched,
            ferry_dns::Ipv6Policy::Proxy | ferry_dns::Ipv6Policy::Direct => ferry_tun::Ipv6Mode::Capture,
            ferry_dns::Ipv6Policy::Block => ferry_tun::Ipv6Mode::Block,
        }
    }

    /// Restarts a running tunnel whose IPv6 capture no longer matches the
    /// IPv6 policy (a reload changed it).
    #[cfg(feature = "full")]
    async fn follow_ipv6_policy(self: &Arc<Self>) {
        let _turn = self.tun_turn.lock().await;
        if self.running().is_err() || !self.settings.lock().tun { return; }
        let wanted = self.tun_ipv6_mode();
        let mismatch = {
            let slot = self.tun.lock().await;
            slot.as_ref().is_some_and(|handle| handle.is_running() && handle.ipv6_mode() != wanted)
        };
        if !mismatch {
            return;
        }
        let what = match wanted {
            ferry_tun::Ipv6Mode::Untouched => "不进入隧道，也不阻止",
            ferry_tun::Ipv6Mode::Capture => "进入隧道",
            ferry_tun::Ipv6Mode::Block => "进入隧道后拒绝",
        };
        info!("IPv6 策略变了，重新启动 TUN（IPv6 {what}）");
        if let Some(handle) = self.tun.lock().await.take() {
            if let Err(e) = handle.shutdown().await {
                warn!("重启 TUN 时恢复网络设置出错：{e}");
            }
        }
        if let Err(e) = self.change_tun(true).await {
            warn!("TUN 没能按新的 IPv6 策略重新启动：{}", e.message());
        }
    }

    /// The machine's network changed (or the user asked to start afresh):
    /// the DNS layer drops its answers and its servers' connections and
    /// resolved addresses; the fake-IP mappings stay.
    #[cfg(feature = "full")]
    pub fn network_changed(&self, why: &str) {
        self.dns.on_network_change();
        // Which address of a server is best depends on the network: start
        // over (measurements kept, marked stale; see health_checks).
        self.dialer.on_network_change();
        self.direct_dialer.on_network_change();
        info!("{why}，DNS 缓存和服务器地址选择已清空");
    }

    /// The DNS configuration in force, its findings and counters, for the API.
    #[cfg(feature = "full")]
    pub fn dns_view(&self) -> serde_json::Value {
        let state = self.dns_state.lock();
        // A rule set that has loaded since is no longer "not loaded yet".
        let unavailable = self.dns.unavailable_sets();
        let findings: Vec<_> = state.findings.iter().filter(|p| crate::dns::still_true(p, &unavailable)).cloned().collect();
        crate::api::dns_json(&self.dns, state.cfg.as_ref(), &findings, state.error.as_deref(), &self.fake_ip_range)
    }

    /// The DNS findings of the configuration in force, in the user's
    /// language, for the load report.
    pub fn dns_warnings(&self) -> Vec<String> {
        #[cfg(feature = "full")]
        {
            let state = self.dns_state.lock();
            let unavailable = self.dns.unavailable_sets();
            let mut out: Vec<String> =
                state.findings.iter().filter(|p| crate::dns::still_true(p, &unavailable)).map(crate::dns::describe).collect();
            out.extend(state.error.clone());
            out
        }
        #[cfg(not(feature = "full"))]
        Vec::new()
    }

    /// Makes a prepared configuration the running one. The router sees the
    /// old configuration or the new, whole, never a mixture: the swap is a
    /// single pointer store. Nothing in here can fail. The caller holds
    /// `reload_lock`.
    fn commit(self: &Arc<Self>, id: Option<String>, prepared: Prepared, close_connections: bool) {
        #[cfg(feature = "full")]
        let Prepared { loaded, geox, listeners, dns, .. } = prepared;
        #[cfg(not(feature = "full"))]
        let Prepared { loaded, geox, listeners, .. } = prepared;
        #[cfg(feature = "full")]
        self.commit_dns(dns);
        // Listeners follow the new profile: changed ones restart, the rest
        // keep their ports and connections.
        self.listeners.set_profile(listeners);
        {
            let core = self.clone();
            self.worker(async move { core.sync_listeners().await });
        }
        *self.custom_skipped.lock() = loaded.custom_skipped;
        for warning in &loaded.warnings {
            warn!("{warning}");
        }

        let runtime = Arc::new(loaded.runtime);
        let old_tasks: Vec<JoinHandle<()>> = self.background.lock().drain(..).collect();
        for task in old_tasks {
            task.abort();
        }
        self.dispatcher.runtime.store(runtime.clone());
        if close_connections {
            self.stats.close_all();
        } else {
            let exits = self.dispatcher.app_exits.load();
            if exits.enabled() {
                self.stats.close_where(|c| exits.matched(&c.session)
                    .is_some_and(|(app, pin)| !pin.valid(&runtime.registry, app)));
            }
        }
        debug_assert_eq!(self.active_profile(), id);
        *self.load_error.lock() = None;
        match id.as_ref().and_then(|id| self.profiles.get(id)) {
            Some(meta) => info!(
                "已载入订阅「{}」：{} 个节点可用，{} 个不可用，{} 个代理组，{} 条规则",
                meta.name,
                runtime.registry.node_order.len().saturating_sub(3),
                runtime.registry.unavailable_order.len(),
                runtime.registry.group_order.len(),
                runtime.rules.rules().len()
            ),
            None => info!("当前没有订阅，所有连接直连"),
        }

        // Parsing a large profile allocates several times what the result
        // keeps; hand the difference back to the system instead of holding it.
        release_free_memory();
        // The caller (an import or update request) still holds the profile
        // text at this point; ask again once it has let go.
        let deferred_trim = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            release_free_memory();
        });

        // Proxy providers: what this configuration was built from is cached
        // now that it runs; updates and health checks start (see providers).
        crate::providers::persist(&loaded.cache_writes);
        let provider_tasks = crate::providers::spawn(self, &runtime, loaded.plan);
        let mut tasks = vec![deferred_trim, tokio::spawn(health_checks(self.clone(), runtime))];
        tasks.extend(provider_tasks);
        if !loaded.pending_sets.is_empty() || loaded.wants_geoip {
            tasks.push(tokio::spawn(fetch_assets(self.clone(), self.dispatcher.runtime.load_full(), loaded.pending_sets, loaded.wants_geoip, geox)));
        }
        *self.background.lock() = tasks;

        // With a configuration running again, do what the saved settings
        // asked for and a failed first load had held back.
        let sysproxy = self.held_sysproxy.swap(false, Ordering::Relaxed) && self.settings.lock().sys_proxy;
        let tun = self.held_tun.swap(false, Ordering::Relaxed) && self.settings.lock().tun;
        if sysproxy || tun {
            let core = self.clone();
            self.worker(async move {
                if sysproxy {
                    match core.change_sysproxy(true, false, true).await {
                        Ok(()) => info!("配置已恢复，系统代理按之前的设置开启"),
                        Err(e) => warn!("配置已恢复，但系统代理没能开启：{}", e.message()),
                    }
                }
                if tun {
                    match core.resume_tun().await {
                        Ok(()) => info!("配置已恢复，TUN 模式按之前的设置开启"),
                        Err(e) => warn!("配置已恢复，但 TUN 模式没能开启：{}", e.message()),
                    }
                }
            });
        }
    }

    /// Runs the configuration that refuses everything. Only for when there
    /// is nothing valid to run instead.
    fn block(&self, reason: String) {
        let old_tasks: Vec<JoinHandle<()>> = self.background.lock().drain(..).collect();
        for task in old_tasks {
            task.abort();
        }
        self.dispatcher.runtime.store(Arc::new(Runtime::blocked(reason)));
        self.stats.close_all();
    }

    /// Why every connection is being refused, when there is no valid
    /// configuration running.
    pub fn blocked(&self) -> Option<String> {
        match &self.dispatcher.runtime.load().state {
            RuntimeState::Blocked(why) => Some(why.clone()),
            _ => None,
        }
    }

    /// The last load that failed, if none has succeeded since.
    pub fn load_error(&self) -> Option<LoadError> {
        self.load_error.lock().clone()
    }

    /// Whether the system proxy and TUN are wanted but held back for lack
    /// of a configuration.
    pub fn held(&self) -> (bool, bool) {
        (self.held_sysproxy.load(Ordering::Relaxed), self.held_tun.load(Ordering::Relaxed))
    }

    /// Remembers and logs a load that failed. What was running before it
    /// still is.
    fn note_load_failure(&self, id: Option<String>, error: &CoreError) {
        let name = id.as_ref().and_then(|id| self.profiles.get(id)).map(|m| m.name);
        match (&name, self.blocked()) {
            (Some(name), None) => error!("订阅「{name}」没能载入，继续使用之前的配置：{}", error.message()),
            (None, None) => error!("配置没能载入，继续使用之前的配置：{}", error.message()),
            (_, Some(_)) => error!("配置没能载入，仍然没有可用的配置：{}", error.message()),
        }
        *self.load_error.lock() =
            Some(LoadError { profile: id, message: error.message().to_string(), time: crate::profiles::now_rfc3339() });
    }

    /// Loads profile `id` (or the pass-through configuration for `None`)
    /// and makes it the running one. The new configuration is built and
    /// checked in full first; if that fails, nothing changes: what was
    /// running keeps running and the error is returned and remembered.
    pub async fn apply_profile(self: &Arc<Self>, id: Option<String>, close_connections: bool) -> CoreResult<()> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        let source = match &id {
            Some(id) => Source::Stored(id),
            None => Source::None,
        };
        let fetched = tokio::select! {
            biased;
            _ = self.dispatcher.until_stop() => return Err(CoreError::Conflict("内核正在退出".into())),
            fetched = self.prefetch_stored(id.as_deref()) => fetched,
        };
        match self.prepare_with(source, None, Some(&fetched)) {
            Ok(prepared) => {
                if self.active_profile() != id {
                    self.save_settings(|s| s.active_profile = id.clone())?;
                }
                self.commit(id, prepared, close_connections);
                Ok(())
            }
            Err(e) => {
                self.note_load_failure(id, &e);
                Err(e)
            }
        }
    }

    /// The port downloads may fall back to going through, if it is up.
    fn download_port(&self) -> Option<u16> {
        self.listener_error().is_none().then(|| self.mixed_port())
    }

    /// Downloads what the stored profile `id` needs and has never had
    /// (`providers::prefetch`).
    async fn prefetch_stored(&self, id: Option<&str>) -> crate::providers::Fetched {
        match id.map(|id| self.profiles.read(id)) {
            Some(Ok(text)) => crate::providers::prefetch(&self.dir, &text, self.download_port()).await,
            _ => Default::default(),
        }
    }

    /// Builds the active profile again with proxy-provider content that was
    /// just downloaded and checked, and swaps it in; or, if the result does
    /// not pass, changes nothing (see `providers`).
    pub(crate) async fn reload_staged(self: &Arc<Self>, original: &Arc<Runtime>, fetched: crate::providers::Fetched) -> CoreResult<()> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        if !Arc::ptr_eq(original, &self.dispatcher.runtime.load_full()) {
            return Err(CoreError::Conflict("下载期间配置已切换，已放弃旧结果".into()));
        }
        let id = self.active_profile().ok_or_else(|| CoreError::BadRequest("当前没有在用的订阅".into()))?;
        let prepared = self.prepare_with(Source::Stored(&id), None, Some(&fetched))?;
        self.commit(Some(id), prepared, false);
        Ok(())
    }

    pub fn active_profile(&self) -> Option<String> {
        self.settings.lock().active_profile.clone()
    }

    pub async fn import_profile(
        self: &Arc<Self>,
        name: Option<String>,
        url: Option<String>,
        content: Option<String>,
    ) -> CoreResult<ProfileMeta> {
        self.import_profile_checked(name, url, content).await.map(|(meta, _)| meta)
    }

    /// [`import_profile`], answering with the compatibility report as well.
    /// A profile with warnings is imported, as it always was; the GUI asks
    /// the user first, through [`check_profile`] and [`import_staged`].
    ///
    /// [`import_profile`]: Core::import_profile
    /// [`check_profile`]: Core::check_profile
    /// [`import_staged`]: Core::import_staged
    pub async fn import_profile_checked(
        self: &Arc<Self>,
        name: Option<String>,
        url: Option<String>,
        content: Option<String>,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        self.import_transfer(name, url, content, None).await
    }

    pub(crate) async fn import_transfer(
        self: &Arc<Self>,
        name: Option<String>,
        url: Option<String>,
        content: Option<String>,
        transfer: Option<crate::profiles::Transfer>,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        let url = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        let (content, info) = match (content, &url) {
            (Some(text), _) => (text, SubscriptionInfo::default()),
            (None, Some(url)) => self.download_profile(url).await?,
            (None, None) => return Err(CoreError::BadRequest("需要订阅地址或配置内容".into())),
        };
        let fetched = crate::providers::prefetch(&self.dir, &content, self.download_port()).await;
        self.store_new(name, url, &content, &info, &fetched, false, transfer).await
    }

    /// Checks profile text and stores it as a new profile. Checked before it
    /// is stored: text that is not a profile, or a profile that could carry
    /// nothing, leaves no file behind. `confirm`: refuse (409) a profile the
    /// report has warnings about; the caller asks the user and sends it again.
    async fn store_new(
        self: &Arc<Self>,
        name: Option<String>,
        url: Option<String>,
        content: &str,
        info: &SubscriptionInfo,
        fetched: &crate::providers::Fetched,
        confirm: bool,
        transfer: Option<crate::profiles::Transfer>,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        let (report, prepared) = self.examine(Source::Text { id: None, text: content }, None, Some(fetched), true)?;
        let prepared = prepared?;
        if confirm && report.verdict() == "warning" {
            return Err(CoreError::Conflict(format!(
                "这份配置有 {} 处兼容性问题，确认后才能导入",
                report.count(crate::compat::Severity::Warning)
            )));
        }
        let meta = self
            .profiles
            .add_transfer(name, url, content, info, prepared.node_count, transfer)
            .map_err(|e| CoreError::Internal(format!("订阅没能保存：{e:#}")))?;
        // The first profile is put to use at once, and so is one imported
        // while nothing valid is running.
        if self.active_profile().is_none() || self.blocked().is_some() {
            if let Err(e) = self.save_settings(|s| s.active_profile = Some(meta.id.clone())) {
                if let Err(undo) = self.profiles.remove(&meta.id) {
                    return Err(CoreError::Internal(format!("{}。已保存订阅但未启用，回滚失败：{undo}", e.message())));
                }
                return Err(e);
            }
            self.commit(Some(meta.id.clone()), prepared, true);
        }
        Ok((meta, report))
    }

    /// Checks a profile without storing or applying anything, and keeps
    /// what was checked for [`import_staged`] / [`update_staged`] (the
    /// returned token), unless it is refused. What is checked:
    /// - `content` or `url`: a new import (the URL is downloaded);
    /// - `id` with `update`: the profile's subscription as it is now, as an
    ///   update; findings the stored version does not have are marked new;
    /// - `id` alone: the stored profile.
    ///
    /// [`import_staged`]: Core::import_staged
    /// [`update_staged`]: Core::update_staged
    pub async fn check_profile(self: &Arc<Self>, request: CheckRequest) -> CoreResult<Checked> {
        let url = request.url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        let (content, info, url, target) = match (request.id, request.update) {
            (Some(id), true) => {
                let meta = self.profiles.get(&id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
                let url = meta.url.ok_or_else(|| CoreError::BadRequest("这个订阅是从本地文件导入的，没有地址可更新".into()))?;
                let (content, info) = self.download_profile(&url).await?;
                (content, info, Some(url), Some(id))
            }
            (Some(id), false) => {
                if self.profiles.get(&id).is_none() {
                    return Err(CoreError::NotFound("没有这个订阅".into()));
                }
                let fetched = self.prefetch_stored(Some(&id)).await;
                let _guard = self.reload_lock.lock().await;
                self.running()?;
                let (report, _) = self.examine(Source::Stored(&id), None, Some(&fetched), true)?;
                return Ok(Checked { report, stage: None });
            }
            (None, _) => match (request.content, &url) {
                (Some(text), _) => (text, SubscriptionInfo::default(), url.clone(), None),
                (None, Some(url)) => {
                    let (content, info) = self.download_profile(url).await?;
                    (content, info, Some(url.clone()), None)
                }
                (None, None) => return Err(CoreError::BadRequest("需要订阅地址、配置内容或订阅 id".into())),
            },
        };
        let fetched = crate::providers::prefetch(&self.dir, &content, self.download_port()).await;
        let report = {
            let _guard = self.reload_lock.lock().await;
            self.running()?;
            let source = Source::Text { id: target.as_deref(), text: &content };
            let (mut report, _) = self.examine(source, None, Some(&fetched), true)?;
            if let Some(id) = &target {
                self.check_update(id, &content, &mut report);
            }
            report
        };
        let stage = (!report.is_blocking()).then(|| {
            let staged = crate::profiles::Staged::new(content, info, url, request.name, target, fetched);
            self.profiles.stage(staged)
        });
        Ok(Checked { report, stage })
    }

    /// The report of the stored profile `id` as it is (from the caches, no
    /// downloads; ports looked at as for the new content, so that the two
    /// compare); empty when it cannot be read.
    fn stored_report(&self, id: &str) -> crate::compat::Report {
        self.examine(Source::Stored(id), None, None, true).map(|(report, _)| report).unwrap_or_default()
    }

    /// Preview, held reports and unattended updates must make the same decision.
    fn check_update(&self, id: &str, content: &str, report: &mut crate::compat::Report) {
        report.mark_new_given(&self.stored_report(id), &self.accepted(id));
        if let Ok(old) = self.profiles.read(id) {
            if old != content {
                crate::compat::check_transition(&old, content, report);
            }
        }
    }

    /// Imports a profile [`check_profile`] kept. `accept`: the user saw the
    /// report and wants it anyway; without it a profile with warnings is
    /// refused (409) and stays staged.
    ///
    /// [`check_profile`]: Core::check_profile
    pub async fn import_staged(
        self: &Arc<Self>,
        token: &str,
        name: Option<String>,
        accept: bool,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        let staged = self.profiles.take_staged(token, None, false).ok_or_else(stage_gone)?;
        let name = name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).or_else(|| staged.name.clone());
        let result =
            self.store_new(name, staged.url.clone(), &staged.content, &staged.info, &staged.fetched, !accept, None).await;
        if matches!(result, Err(CoreError::Conflict(_))) {
            self.profiles.restage(token, staged);
        }
        result
    }

    async fn download_profile(&self, url: &str) -> CoreResult<(String, SubscriptionInfo)> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(CoreError::BadRequest("订阅地址要以 http:// 或 https:// 开头".into()));
        }
        let via = self.listener_error().is_none().then(|| self.mixed_port());
        let downloaded = download_any_with_info(url, via, Duration::from_secs(20))
            .await
            .map_err(|e| CoreError::Internal(format!("订阅下载失败：{e:#}")))?;
        let text = String::from_utf8_lossy(&downloaded.body).trim_start_matches('\u{feff}').to_string();
        Ok((text, downloaded.info))
    }

    /// The findings the user accepted for profile `id` (see `profiles`).
    fn accepted(&self, id: &str) -> Vec<String> {
        self.profiles.get(id).map(|meta| meta.accepted).unwrap_or_default()
    }

    pub async fn update_profile(self: &Arc<Self>, id: &str) -> CoreResult<ProfileMeta> {
        self.update_profile_checked(id).await.map(|(meta, _)| meta)
    }

    /// [`update_profile`], answering with the compatibility report as well.
    /// Nobody has seen the report of what this downloads, so it is an
    /// update without consent ([`update_unconfirmed`]): one that brings new
    /// risks is held, not applied, and the answer is 409.
    ///
    /// [`update_profile`]: Core::update_profile
    /// [`update_unconfirmed`]: Core::update_unconfirmed
    pub async fn update_profile_checked(
        self: &Arc<Self>,
        id: &str,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        match self.update_unconfirmed(id, false).await? {
            Updated::Applied(meta, report) => Ok((meta, report)),
            Updated::Held(_, report) | Updated::Skipped(_, report) => Err(CoreError::Conflict(format!(
                "这次更新带来 {} 处新的风险，没有应用，仍在使用原来的版本；更新已暂存，在订阅页确认后才会生效",
                report.new_risks().count()
            ))),
        }
    }

    /// Downloads the subscription of profile `id` and applies it without
    /// anyone having seen it: the automatic update (`background`) and the
    /// plain update call. It goes through the same check as an update in
    /// the GUI ([`replace_content`]); where the GUI would ask, the update is
    /// kept as the profile's held update and what is stored and running
    /// stays as it is. `background`: content the user already discarded is
    /// not held again.
    ///
    /// [`replace_content`]: Core::replace_content
    pub(crate) async fn update_unconfirmed(self: &Arc<Self>, id: &str, background: bool) -> CoreResult<Updated> {
        let meta = self.profiles.get(id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
        let url = meta.url.ok_or_else(|| CoreError::BadRequest("这个订阅是从本地文件导入的，没有地址可更新".into()))?;
        // In this order, so that a failure at any step leaves both the stored
        // file and the running configuration exactly as they were: download,
        // build and check the new configuration, replace the file (one
        // rename), swap the configuration in (cannot fail).
        let (content, info) = self.download_profile(&url).await?;
        let fetched = crate::providers::prefetch(&self.dir, &content, self.download_port()).await;
        self.replace_content(id, &content, &info, &fetched, Consent::Nobody { background }).await
    }

    /// Updates profile `id` with content [`check_profile`] kept. `accept`:
    /// the user saw the report; without it an update that brings problems
    /// the stored version does not have is refused (409) and stays staged.
    ///
    /// [`check_profile`]: Core::check_profile
    pub async fn update_staged(
        self: &Arc<Self>,
        id: &str,
        token: &str,
        accept: bool,
    ) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        let staged = self.profiles.take_staged(token, Some(id), false).ok_or_else(stage_gone)?;
        let consent = if accept { Consent::Accepted } else { Consent::Ask };
        let result = self.replace_content(id, &staged.content, &staged.info, &staged.fetched, consent).await;
        if matches!(result, Err(CoreError::Conflict(_))) {
            self.profiles.restage(token, staged);
        }
        result.map(Updated::into_applied)
    }

    /// The update held for profile `id` (see [`update_unconfirmed`]): its
    /// compatibility report as of now, the new findings marked.
    ///
    /// [`update_unconfirmed`]: Core::update_unconfirmed
    pub async fn held_report(self: &Arc<Self>, id: &str) -> CoreResult<(crate::profiles::HeldUpdate, Checked)> {
        let content = self.held_content(id)?;
        let fetched = crate::providers::prefetch(&self.dir, &content, self.download_port()).await;
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        if self.held_content(id)? != content {
            return Err(CoreError::Conflict("待确认的更新已经变化，请重新查看".into()));
        }
        let held = self.profiles.get(id).and_then(|m| m.held)
            .ok_or_else(|| CoreError::Conflict("这份更新已经失效".into()))?;
        let (mut report, _) = self.examine(Source::Text { id: Some(id), text: &content }, None, Some(&fetched), true)?;
        self.check_update(id, &content, &mut report);
        let stage = (!report.is_blocking()).then(|| {
            let mut staged = crate::profiles::Staged::new(content, SubscriptionInfo::default(), None, None, Some(id.into()), fetched);
            staged.from_held = true;
            self.profiles.stage(staged)
        });
        Ok((held, Checked { report, stage }))
    }

    fn held_content(&self, id: &str) -> CoreResult<String> {
        if self.profiles.get(id).is_none() {
            return Err(CoreError::NotFound("没有这个订阅".into()));
        }
        self.profiles.held_content(id).map_err(|e| CoreError::Conflict(format!("{e:#}")))
    }

    /// Applies the update held for profile `id`: the user saw why it was
    /// held and wants it. What it brings is remembered as accepted.
    pub async fn apply_held(self: &Arc<Self>, id: &str, token: &str) -> CoreResult<(ProfileMeta, crate::compat::Report)> {
        let staged = self.profiles.take_staged(token, Some(id), true)
            .ok_or_else(|| CoreError::Conflict("请重新查看待确认的更新后再应用".into()))?;
        self.replace_content(id, &staged.content, &staged.info, &staged.fetched, Consent::Held).await.map(Updated::into_applied)
    }

    /// Drops the update held for profile `id`: the user does not want it.
    /// The automatic update leaves the same content alone from then on; a
    /// different version is checked like any other.
    pub async fn discard_held(self: &Arc<Self>, id: &str, fingerprint: &str) -> CoreResult<ProfileMeta> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        let meta = self.profiles.get(id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
        if meta.held.as_ref().is_none_or(|v| v.fingerprint != fingerprint) {
            return Err(CoreError::Conflict("待确认的更新已经变化，请重新查看".into()));
        }
        self.profiles.discard_held(id, true).map_err(|e| CoreError::Internal(format!("没能保存：{e:#}")))
    }

    /// The profiles with an update that waits for the user, for the status.
    pub fn held_updates(&self) -> Vec<serde_json::Value> {
        let held = |meta: ProfileMeta| {
            let update = meta.held?;
            Some(serde_json::json!({ "profile": meta.id, "name": meta.name, "at": update.at, "risks": update.reasons.len() }))
        };
        self.profiles.list().into_iter().filter_map(held).collect()
    }

    /// Checks new content for profile `id`, replaces the stored file and,
    /// when it is the one in use, swaps the configuration in. This is the
    /// one place an update goes through, whoever asked for it; `consent`
    /// says what happens when the content brings risks the stored version
    /// does not have and the user has not accepted before (`compat`):
    /// applied and remembered as accepted, refused (409), or held.
    async fn replace_content(
        self: &Arc<Self>,
        id: &str,
        content: &str,
        info: &SubscriptionInfo,
        fetched: &crate::providers::Fetched,
        consent: Consent,
    ) -> CoreResult<Updated> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        // Atomic with the replacement, even if another download ran while
        // the user was reading the report. Never fetch the providers again.
        if consent == Consent::Held && self.held_content(id)? != content {
            return Err(CoreError::Conflict("待确认的更新已经变化，请重新查看".into()));
        }
        let (mut report, prepared) = self.examine(Source::Text { id: Some(id), text: content }, None, Some(fetched), true)?;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                if self.active_profile().as_deref() == Some(id) {
                    self.note_load_failure(Some(id.to_string()), &e);
                }
                return Err(e);
            }
        };
        let meta = self.profiles.get(id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
        // The same text as the stored one brings nothing: whatever its
        // report says now is what restarting with the stored file would do.
        let unchanged = self.profiles.read(id).is_ok_and(|stored| stored == content);
        if !unchanged {
            self.check_update(id, content, &mut report);
        }
        let mut accepted = Vec::new();
        if report.has_new_problems() {
            let risks = report.new_risks().count();
            match consent {
                Consent::Accepted | Consent::Held => accepted = report.new_risks().map(crate::compat::Finding::identity).collect(),
                Consent::Ask => {
                    return Err(CoreError::Conflict(format!("这次更新带来 {risks} 处新的兼容性问题，确认后才能更新")));
                }
                Consent::Nobody { background } => {
                    let print = crate::profiles::fingerprint(content);
                    if background && meta.dismissed.as_deref() == Some(print.as_str()) {
                        let meta = self.profiles.note_checked(id, info).unwrap_or(meta);
                        return Ok(Updated::Skipped(meta, report));
                    }
                    let meta = self
                        .profiles
                        .hold(id, content, info, prepared.node_count, report.new_risks_json())
                        .map_err(|e| CoreError::Internal(format!("更新没有应用，也没能暂存：{e:#}")))?;
                    return Ok(Updated::Held(meta, report));
                }
            }
        }
        let meta = self
            .profiles
            .replace_accepting(id, content, info, prepared.node_count, &accepted)
            .map_err(|e| CoreError::Internal(format!("订阅没能保存：{e:#}")))?;
        if self.active_profile().as_deref() == Some(id) {
            self.commit(Some(id.to_string()), prepared, false);
        }
        Ok(Updated::Applied(meta, report))
    }

    pub async fn activate_profile(self: &Arc<Self>, id: &str) -> CoreResult<()> {
        if self.profiles.get(id).is_none() {
            return Err(CoreError::NotFound("没有这个订阅".into()));
        }
        self.apply_profile(Some(id.to_string()), true).await
    }

    pub async fn delete_profile(self: &Arc<Self>, id: &str) -> CoreResult<()> {
        let _guard = self.reload_lock.lock().await;
        self.running()?;
        if self.profiles.get(id).is_none() {
            return Err(CoreError::NotFound("没有这个订阅".into()));
        }
        let active = self.active_profile().as_deref() == Some(id);
        let prepared = if active { Some(self.prepare(Source::None, None)?) } else { None };
        {
            // No other settings writer can observe an intermediate state.
            let mut current = self.settings.lock();
            let mut next = current.clone();
            next.selected.remove(id);
            next.on_failure.remove(id);
            if active { next.active_profile = None; }
            let mut pending = current.clone();
            pending.removing_profile = Some(id.to_owned());
            self.write_settings(&pending)?;
            if let Err(e) = self.profiles.remove(id) {
                self.write_settings(&current)?;
                return Err(CoreError::Internal(format!("订阅删除失败：{e:#}")));
            }
            if let Err(e) = self.write_settings(&next) {
                warn!("订阅已删除，启动时将完成设置清理：{}", e.message());
            }
            *current = next;
        }
        if let Some(prepared) = prepared {
            self.commit(None, prepared, true);
        }
        Ok(())
    }

    // ------------------------------------------------------------ proxies

    pub(crate) fn reloading(&self) -> bool {
        self.reload_lock.try_lock().is_err()
    }

    /// Chooses a member of a selector group and remembers the choice.
    pub fn select(&self, group: &str, member: &str) -> CoreResult<()> {
        let _guard = self.reload_lock.try_lock()
            .map_err(|_| CoreError::Conflict("配置正在更新，请稍后重试".into()))?;
        self.running()?;
        let rt = self.dispatcher.runtime.load();
        let g = rt.registry.group(group).ok_or_else(|| CoreError::NotFound(format!("没有名为 {group} 的代理组")))?;
        if g.kind != GroupKind::Selector {
            return Err(CoreError::BadRequest(format!("{group} 是自动选择的代理组，不能手动切换")));
        }
        if !g.members.iter().any(|name| name == member) {
            return Err(CoreError::BadRequest(format!("{group} 里没有 {member}")));
        }
        if let Some(profile) = self.active_profile() {
            self.save_settings(|s| {
                s.selected.entry(profile).or_default().insert(group.to_string(), member.to_string());
            })?;
        }
        // Membership is immutable in this runtime. Publish only after saving.
        g.select(member);
        // Connections already going through the group keep their old node
        // otherwise, which makes a switch look like it did nothing.
        self.stats.close_where(|c| c.chains.iter().any(|name| name == group));
        Ok(())
    }

    /// Sets what a group does when it has no usable member, and remembers
    /// it for this profile. It takes effect for the next connection.
    pub async fn set_group_failure(&self, group: &str, policy: OnFailure) -> CoreResult<()> {
        // Never queue an old page's selection behind a profile change.
        let _guard = self.reload_lock.try_lock()
            .map_err(|_| CoreError::Conflict("配置正在更新，请刷新后再选择失败策略".into()))?;
        self.running()?;
        let rt = self.dispatcher.runtime.load_full();
        let g = rt.registry.group(group).ok_or_else(|| CoreError::NotFound(format!("没有名为 {group} 的代理组")))?;
        if let Some(profile) = self.active_profile() {
            self.save_settings(|s| {
                s.on_failure.entry(profile).or_default().insert(group.to_string(), policy.as_str().to_string());
            })?;
        }
        g.set_on_failure(policy, PolicySource::User);
        // What already went out under the old policy must not outlive it.
        self.stats.close_where(|c| c.chains.iter().any(|name| name == group));
        match policy {
            OnFailure::Reject => info!("代理组 {group} 的失败策略设为拒绝连接"),
            OnFailure::Direct => warn!("代理组 {group} 的失败策略设为直连：它没有可用成员时，连接会不经代理直接发出"),
        }
        Ok(())
    }

    // ------------------------------------------------------------ system proxy

    /// The seam for everything the core does to the system's proxy settings:
    /// the one place they are read or changed. A test build runs nothing; it
    /// records the call and answers from a script (see
    /// `testing::script_sysproxy`), because a test must never change, or
    /// even depend on, the settings of the machine it happens to run on.
    async fn sys(&self, call: SysCall) -> SysAnswer {
        #[cfg(test)]
        {
            self.system_proxy_calls.lock().push(call.clone());
            testing::sysproxy_answer(&self.dir, &call)
        }
        #[cfg(not(test))]
        {
            use crate::sysproxy as sp;
            match call {
                SysCall::Recover => SysAnswer::Recovered(sp::recover(&self.dir).await),
                SysCall::TakeOver { port, force } => {
                    SysAnswer::Held(sp::take_over_with(&self.dir, port, force, self.tunnel_range().as_deref()).await)
                }
                SysCall::Restore => SysAnswer::Restored(sp::restore(&self.dir).await),
                SysCall::Reconcile { port } => SysAnswer::Held(sp::reconcile(&self.dir, port).await),
                SysCall::Status { port } => SysAnswer::Status(sp::status(&self.dir, port).await),
            }
        }
    }

    /// The fake-address range, which the system proxy's bypass list covers.
    #[cfg_attr(test, allow(dead_code))]
    fn tunnel_range(&self) -> Option<String> {
        #[cfg(feature = "full")]
        return Some(self.fake_ip_range.clone());
        #[cfg(not(feature = "full"))]
        None
    }

    async fn sys_recover(&self) -> anyhow::Result<Option<RestoreReport>> {
        match self.sys(SysCall::Recover).await {
            SysAnswer::Recovered(result) => result,
            _ => unreachable!("recover answers with a restore report"),
        }
    }

    async fn sys_take_over(&self, port: u16, force: bool) -> anyhow::Result<TakeoverReport> {
        match self.sys(SysCall::TakeOver { port, force }).await {
            SysAnswer::Held(result) => result,
            _ => unreachable!("a takeover answers with a takeover report"),
        }
    }

    async fn sys_restore(&self) -> anyhow::Result<RestoreReport> {
        match self.sys(SysCall::Restore).await {
            SysAnswer::Restored(result) => result,
            _ => unreachable!("restore answers with a restore report"),
        }
    }

    async fn sys_reconcile(&self, port: u16) -> anyhow::Result<TakeoverReport> {
        match self.sys(SysCall::Reconcile { port }).await {
            SysAnswer::Held(result) => result,
            _ => unreachable!("reconcile answers with a takeover report"),
        }
    }

    /// What the system really does with its proxy settings, service by
    /// service, read from the system. Runs a few dozen short commands: for
    /// on-demand use, not for the regular status poll.
    pub async fn sysproxy_status(&self) -> SysProxyStatus {
        let status = match self.sys(SysCall::Status { port: self.mixed_port() }).await {
            SysAnswer::Status(status) => status,
            _ => unreachable!("status answers with a status"),
        };
        // Kept for `features`, as what the system showed while Ferry held it.
        if self.sysproxy_on.load(Ordering::Relaxed) {
            *self.sysproxy_seen.lock() = Some((Instant::now(), status.clone()));
        }
        status
    }

    /// Reads the system proxy back while Ferry holds it, for `features`:
    /// the periodic check calls this after each reconcile.
    async fn observe_sysproxy(&self) {
        if !self.sysproxy_on.load(Ordering::Relaxed) {
            return;
        }
        let _turn = self.sysproxy_turn.lock().await;
        if self.sysproxy_on.load(Ordering::Relaxed) {
            self.sysproxy_status().await;
        }
    }

    /// Ferry is about to change the system proxy: what was read back before
    /// says nothing about what comes after.
    fn forget_sysproxy_reading(&self) {
        *self.sysproxy_seen.lock() = None;
    }

    fn log_takeover(&self, report: &TakeoverReport) {
        if !report.applied.is_empty() {
            info!("系统代理已指向 127.0.0.1:{}：{}", self.mixed_port(), names(&report.applied));
        }
        if !report.skipped.is_empty() {
            warn!("这些网络服务没有接管：{}", notes(&report.skipped));
        }
        for warning in &report.warnings {
            warn!("{warning}");
        }
    }

    fn log_restore(&self, report: &RestoreReport) {
        if !report.restored.is_empty() {
            info!("已恢复原来的代理设置：{}", names(&report.restored));
        }
        if !report.left_alone.is_empty() {
            warn!("这些设置在 Ferry 接管期间被别的程序或用户改过，保持现状没有恢复：{}", notes(&report.left_alone));
        }
        if !report.notes.is_empty() {
            info!("{}", notes(&report.notes));
        }
        if !report.pending.is_empty() {
            info!("这些网络服务现在不在，等它们回来时再恢复：{}", names(&report.pending));
        }
    }

    /// While there is no valid configuration, every connection is refused,
    /// so taking over the system's traffic (system proxy, TUN) would only
    /// cut the machine off. This marks `what` as wanted but held back and
    /// returns what to tell the user; `None` when there is nothing to wait for.
    fn hold_while_blocked(&self, held: &AtomicBool, what: &str) -> Option<String> {
        let why = self.blocked()?;
        held.store(true, Ordering::Relaxed);
        Some(format!("现在没有可用的配置（{why}），{what}先不开启；配置恢复后会自动开启"))
    }

    pub fn sysproxy_on(&self) -> bool {
        self.sysproxy_on.load(Ordering::Relaxed)
    }

    /// Turns the system proxy on (a takeover with a record of what was
    /// there, see [`crate::sysproxy`]) or off (an exact restore from that
    /// record). `force` takes over services another program holds; without
    /// it such a service makes this a [`CoreError::Conflict`] and nothing is
    /// changed.
    pub async fn set_sysproxy(&self, enable: bool, force: bool) -> CoreResult<()> {
        self.change_sysproxy(enable, force, false).await
    }

    async fn change_sysproxy(&self, enable: bool, force: bool, resume: bool) -> CoreResult<()> {
        let _turn = self.sysproxy_turn.lock().await;
        self.running()?;
        if resume && !self.settings.lock().sys_proxy { return Ok(()); }
        self.forget_sysproxy_reading();
        if !enable {
            self.held_sysproxy.store(false, Ordering::Relaxed);
            *self.sysproxy_error.lock() = None;
            let result = self.sys_restore().await;
            // Off either way: what could not be put back stays in the record,
            // and the next restore (at exit, or recover at the next start)
            // finishes it.
            self.sysproxy_on.store(false, Ordering::Relaxed);
            let saved = self.disable_capture(|s| s.sys_proxy = false);
            return match result {
                Ok(report) => {
                    self.log_restore(&report);
                    info!("系统代理已关闭");
                    saved
                }
                Err(e) => {
                    let message = format!("{e:#}");
                    error!("关闭系统代理时出错：{message}");
                    Err(CoreError::Internal(message))
                }
            };
        }
        // With nothing valid to route by, every connection is refused.
        // Pointing the system at the core then cuts the machine off, so the
        // wish is recorded and acted on when a configuration loads.
        if let Some(message) = self.hold_while_blocked(&self.held_sysproxy, "系统代理") {
            if let Err(e) = self.save_settings(|s| s.sys_proxy = true) {
                self.held_sysproxy.store(false, Ordering::Relaxed);
                return Err(e);
            }
            return Err(CoreError::BadRequest(message));
        }
        if let Some(e) = self.listener_error() {
            let message = format!("本地端口没有起来，不能把系统代理指过去：{e}");
            *self.sysproxy_error.lock() = Some(message.clone());
            return Err(CoreError::Internal(message));
        }
        match self.sys_take_over(self.mixed_port(), force).await {
            Ok(report) => self.log_takeover(&report),
            Err(e) => {
                self.sysproxy_on.store(false, Ordering::Relaxed);
                if let Some(held) = e.downcast_ref::<HeldByOther>() {
                    warn!("{held}");
                    *self.sysproxy_error.lock() = Some(held.to_string());
                    return Err(CoreError::Conflict(held.to_string()));
                }
                // Anything else was rolled back as a whole: Ferry holds nothing.
                let message = format!("系统代理没能开启，已经改动的设置都已撤回：{e:#}");
                error!("{message}");
                *self.sysproxy_error.lock() = Some(message.clone());
                return Err(CoreError::Internal(message));
            }
        }
        if !self.settings.lock().sys_proxy {
            if let Err(e) = self.save_settings(|s| s.sys_proxy = true) {
                self.sysproxy_on.store(false, Ordering::Relaxed);
                let message = match self.sys_restore().await {
                    Ok(report) => {
                        self.log_restore(&report);
                        format!("{}。已执行系统代理恢复，请检查恢复结果", e.message())
                    }
                    Err(why) => format!("{}。系统代理恢复也失败，已保留恢复记录：{why:#}", e.message()),
                };
                *self.sysproxy_error.lock() = Some(message.clone());
                return Err(CoreError::Internal(message));
            }
        }
        *self.sysproxy_error.lock() = None;
        self.sysproxy_on.store(true, Ordering::Relaxed);
        info!("系统代理已开启{}", if force { "（强制接管）" } else { "" });
        Ok(())
    }

    /// The periodic check while Ferry holds the system proxy: services that
    /// appeared since are taken over; a takeover that was cleared from
    /// outside is redone (without force) if the settings still want it.
    /// `last_error` keeps one error from being logged every round.
    async fn check_sysproxy(&self, last_error: &mut String) {
        if !self.sysproxy_on.load(Ordering::Relaxed) {
            return;
        }
        let _turn = self.sysproxy_turn.lock().await;
        if !self.sysproxy_on.load(Ordering::Relaxed) {
            return;
        }
        let port = self.mixed_port();
        let report = match self.sys_reconcile(port).await {
            Ok(report) => report,
            Err(e) => {
                let message = format!("{e:#}");
                if message != *last_error {
                    warn!("检查系统代理时出错：{message}");
                    *last_error = message;
                }
                return;
            }
        };
        last_error.clear();
        if !report.applied.is_empty() {
            info!("新出现的网络服务已指向 Ferry：{}", names(&report.applied));
        }
        if !report.skipped.is_empty() {
            // Already reported once per service and reason by reconcile.
            warn!("这些网络服务没有接管：{}", notes(&report.skipped));
        }
        for warning in &report.warnings {
            warn!("{warning}");
        }
        if report.holding {
            return;
        }
        if !self.settings.lock().sys_proxy {
            self.sysproxy_on.store(false, Ordering::Relaxed);
            return;
        }
        warn!("系统代理的接管记录已被外部清除（比如在内核没响应时执行了 ferry sysproxy clear），重新接管");
        self.forget_sysproxy_reading();
        match self.sys_take_over(port, false).await {
            Ok(report) => self.log_takeover(&report),
            Err(e) => {
                self.sysproxy_on.store(false, Ordering::Relaxed);
                warn!("重新接管系统代理没有成功，系统代理现在没有指向 Ferry：{e:#}");
                *self.sysproxy_error.lock() = Some(format!("接管记录被外部清除后，重新接管没有成功：{e:#}"));
            }
        }
    }

    fn reconcile_every(&self) -> Duration {
        #[cfg(test)]
        return testing::reconcile_every(&self.dir);
        #[cfg(not(test))]
        RECONCILE_EVERY
    }

    // ------------------------------------------------------------ TUN

    pub fn tun_status(&self) -> TunStatus {
        let mut status = self.tun_status.lock().clone();
        {
            let settings = self.settings.lock();
            status.strict.enabled = settings.tun_strict;
            let (apps, targets) = settings.effective_scope();
            status.strict.apps = apps.len();
            status.strict.target_count = targets.len();
        }
        status.strict.switched_off = self.strict_error.lock().clone();
        status.strict.cleanup = self.strict_cleanup.lock().clone();
        if !status.running {
            // Whatever the last look said, nothing is steered without a tunnel.
            status.strict.in_effect = false;
        }
        status.strict.checked_ago = self.strict_checked.lock().map(|at| at.elapsed().as_secs());
        status
    }

    /// What each major feature is really doing, from what was observed and
    /// never from the switches alone; see [`crate::features`] for what each
    /// state means per feature. Runs no system command: it reads what the
    /// periodic checks last read back.
    pub fn features(&self) -> crate::features::Features {
        use crate::features as f;
        let settings = self.settings();
        let rt = self.dispatcher.runtime.load();
        let (held_sysproxy, held_tun) = self.held();
        let now = Instant::now();
        let age = |at: Instant| now.saturating_duration_since(at).as_secs();

        let load_error = self.load_error().map(|e| e.message);
        let failing_groups = rt
            .registry
            .group_order
            .iter()
            .filter_map(|name| rt.registry.group_status(name).map(|g| (name, g)))
            .filter(|(_, g)| g.state != "ok")
            .map(|(name, g)| (name.clone(), !g.by_policy))
            .collect();
        let config = f::config(&f::ConfigInputs {
            selected: settings.active_profile.is_some(),
            running: match &rt.state {
                RuntimeState::Profile => f::Running::Profile,
                RuntimeState::NoProfile => f::Running::NoProfile,
                RuntimeState::Blocked(why) => f::Running::Blocked(why),
            },
            load_error: load_error.as_deref(),
            failing_groups,
        });

        let listener_error = self.listener_error();
        let sysproxy_error = self.sysproxy_error.lock().clone();
        let seen = self.sysproxy_seen.lock().clone();
        let sys_proxy = f::sys_proxy(&f::SysProxyInputs {
            wanted: settings.sys_proxy,
            holding: self.sysproxy_on(),
            held_back: held_sysproxy,
            error: sysproxy_error.as_deref(),
            listener_error: listener_error.as_deref(),
            seen: seen.as_ref().map(|(at, status)| f::Seen { age: age(*at), status }),
            port: settings.mixed_port,
        });

        let tun_status = self.tun_status();
        #[cfg(feature = "full")]
        let running = match self.tun.try_lock() {
            Ok(slot) => slot.as_ref().is_some_and(|h| h.is_running()),
            Err(_) => tun_status.running,
        };
        #[cfg(not(feature = "full"))]
        let running = false;
        let check = self.tun_check.lock().clone();
        let strict_start_failed = self.strict_start_failed.load(Ordering::Relaxed);
        let tun = f::tun(&f::TunInputs {
            wanted: settings.tun,
            privileged: self.privileged,
            held_back: held_tun,
            running,
            device: tun_status.device.as_deref(),
            error: tun_status.error.as_deref(),
            retrying: cfg!(feature = "full") && self.privileged && self.blocked().is_none() && !strict_start_failed,
            seen: check.as_ref().map(|(at, result)| f::TunSeen { age: age(*at), check: result.as_ref().map_err(|e| e.as_str()) }),
        });
        let strict = f::strict(&f::StrictInputs {
            wanted: settings.tun_strict,
            tun: &tun,
            view: &tun_status.strict,
            start_failed: strict_start_failed,
        });

        let statuses = self.listeners.statuses();
        let problems: Vec<Option<String>> = statuses
            .iter()
            .map(|status| {
                status.proxy.as_deref().and_then(|proxy| {
                    rt.registry
                        .target_problem(proxy)
                        .or_else(|| rt.registry.group_status(proxy).filter(|g| g.state != "ok").and_then(|g| g.reason))
                })
            })
            .collect();
        let listeners = f::listeners(&f::ListenerInputs {
            mixed_error: listener_error.as_deref(),
            port: settings.mixed_port,
            listeners: statuses
                .iter()
                .zip(problems)
                .map(|(l, proxy_problem)| f::ListenerFact {
                    name: &l.name,
                    enabled: l.enabled,
                    state: l.state,
                    error: l.error.as_deref(),
                    proxy_problem,
                })
                .collect(),
        });

        #[cfg(feature = "full")]
        let dns = {
            let state = self.dns_state.lock();
            let stats = self.dns.stats();
            let unavailable = self.dns.unavailable_sets();
            Some(f::dns(&f::DnsInputs {
                findings: state
                    .findings
                    .iter()
                    .filter(|p| crate::dns::still_true(p, &unavailable))
                    .map(crate::dns::describe)
                    .collect(),
                error: state.error.as_deref(),
                answered: stats.main.insertions + stats.main.hits,
                withheld: stats.withheld,
                on_unavailable: self.dns.on_policy_unavailable().as_str(),
                unavailable,
            }))
        };
        #[cfg(not(feature = "full"))]
        let dns = None;

        // IPv6: the policy from the resolver in use, the refusal from the
        // router, the mode from the tunnel that runs, the routes from the
        // last read-back.
        #[cfg(feature = "full")]
        let ipv6 = {
            let tun_mode = match self.tun.try_lock() {
                Ok(slot) => slot.as_ref().filter(|h| h.is_running()).map(|h| match h.ipv6_mode() {
                    ferry_tun::Ipv6Mode::Untouched => f::TunIpv6::Untouched,
                    ferry_tun::Ipv6Mode::Capture => f::TunIpv6::Capture,
                    ferry_tun::Ipv6Mode::Block => f::TunIpv6::Block,
                }),
                Err(_) => None,
            };
            Some(f::ipv6(&f::Ipv6Inputs {
                policy: match self.dns.ipv6_policy() {
                    ferry_dns::Ipv6Policy::Proxy => f::Ipv6Choice::Proxy,
                    ferry_dns::Ipv6Policy::Direct => f::Ipv6Choice::Direct,
                    ferry_dns::Ipv6Policy::Disabled => f::Ipv6Choice::SuppressAaaa,
                    ferry_dns::Ipv6Policy::Block => f::Ipv6Choice::Block,
                },
                router_blocks: self.dispatcher.ipv6_block(),
                tun_wanted: settings.tun,
                tun_running: running,
                tun_mode,
                device: tun_status.device.as_deref(),
                seen: check.as_ref().map(|(at, result)| f::TunSeen { age: age(*at), check: result.as_ref().map_err(|e| e.as_str()) }),
            }))
        };
        #[cfg(not(feature = "full"))]
        let ipv6 = None;

        let provider_status: Vec<_> = rt.registry.providers.iter().map(|p| p.status.lock().clone()).collect();
        let providers = f::providers(
            &rt.registry
                .providers
                .iter()
                .zip(&provider_status)
                .map(|(p, st)| f::ProviderFact {
                    name: &p.name,
                    kind: &p.kind,
                    usable: p.usable,
                    nodes: p.nodes.len(),
                    will_retry: st.updating || (p.kind == "http" && p.interval > 0),
                    last_error: st.last_error.as_deref(),
                    load_error: p.load_error.as_deref(),
                })
                .collect::<Vec<_>>(),
        );

        f::Features {
            config,
            sys_proxy,
            tun,
            strict,
            listeners,
            dns,
            ipv6,
            providers,
            service: f::service(crate::service::installed(), self.privileged),
        }
    }

    /// Strict mode's programs and targets, as saved.
    pub fn strict_scope(&self) -> (Vec<String>, Vec<TargetSetting>) {
        let settings = self.settings.lock();
        (settings.strict_apps.clone(), settings.strict_targets.clone())
    }

    /// Replaces strict mode's programs and targets. Both are checked first
    /// (a target that names neither a network nor a port is refused) and
    /// saved tidied up; a running tunnel picks them up within a second.
    pub fn set_strict_scope(&self, apps: Vec<String>, targets: Vec<TargetSetting>) -> CoreResult<(Vec<String>, Vec<TargetSetting>)> {
        let apps = crate::strict::check_apps(&apps).map_err(CoreError::BadRequest)?;
        let (targets, _) = crate::strict::check_targets(&targets).map_err(CoreError::BadRequest)?;
        self.save_scope_settings(|s| {
            s.strict_apps = apps.clone();
            s.strict_targets = targets.clone();
        })?;
        self.strict_start_failed.store(false, Ordering::Relaxed);
        self.strict_wake.notify_one();
        info!("严格模式的范围已更新：{} 个程序，{} 个目标", apps.len(), targets.len());
        Ok((apps, targets))
    }

    /// Removes strict mode's firewall rules if any are loaded.
    #[cfg(feature = "full")]
    fn clear_strict_rules(&self) {
        if !self.privileged {
            return; // only the service can have loaded them
        }
        let outcome = ferry_tun::strict_clear(&self.dir);
        match &outcome {
            ferry_tun::Cleanup::Nothing => {}
            ferry_tun::Cleanup::Done { already_gone } if already_gone.is_empty() => info!("严格模式的防火墙规则已移除"),
            ferry_tun::Cleanup::Done { already_gone } => {
                info!("严格模式的防火墙规则已移除（{} 已经不在了）", already_gone.join("、"))
            }
            unfinished => error!("严格模式的防火墙规则没能完全移除，会定时重试：{unfinished}"),
        }
        *self.strict_cleanup.lock() = crate::strict::cleanup_reason(&outcome);
        self.tun_status.lock().strict.leftover = ferry_tun::strict_active(&self.dir);
    }

    /// Tries again to remove strict mode's pf rules when an earlier removal
    /// did not finish (or a start of strict mode failed with rules left
    /// behind), on `retry`'s schedule, and never while a tunnel with strict
    /// mode runs: its rules are its own.
    #[cfg(feature = "full")]
    async fn retry_strict_cleanup(&self, retry: &mut crate::strict::CleanupRetry) {
        let pending = self.strict_cleanup.lock().is_some()
            || (self.strict_start_failed.load(Ordering::Relaxed) && self.tun_status.lock().strict.leftover);
        if !self.privileged || !pending {
            retry.reset();
            return;
        }
        let now = Instant::now();
        if !retry.due(now) {
            return;
        }
        // Holding the slot keeps a tunnel from starting meanwhile.
        let slot = self.tun.lock().await;
        if slot.as_ref().is_some_and(|handle| handle.is_running()) && self.settings.lock().tun_strict {
            return;
        }
        self.clear_strict_rules();
        drop(slot);
        if self.strict_cleanup.lock().is_some() {
            retry.failed(now);
        } else {
            retry.reset();
        }
    }

    /// Turns strict mode on or off. With TUN running the tunnel is restarted
    /// so that the change takes effect at once.
    #[cfg(feature = "full")]
    pub async fn set_tun_strict(self: &Arc<Self>, strict: bool) -> CoreResult<()> {
        let _turn = self.tun_turn.lock().await;
        self.running()?;
        if self.settings.lock().tun_strict == strict {
            return Ok(());
        }
        self.save_settings(|s| s.tun_strict = strict)?;
        self.strict_start_failed.store(false, Ordering::Relaxed);
        if strict {
            *self.strict_error.lock() = None;
        }
        let running = self.tun.lock().await.is_some();
        if running {
            if let Some(handle) = self.tun.lock().await.take() {
                if let Err(e) = handle.shutdown().await {
                    warn!("重启 TUN 时恢复网络设置出错：{e}");
                }
            }
            if !strict {
                // Tries again what the shutdown could not remove, and makes
                // a failure visible: the tunnel that follows has no strict
                // mode to report it.
                self.clear_strict_rules();
            }
            return self.change_tun(true).await;
        }
        if !strict {
            self.clear_strict_rules();
        }
        Ok(())
    }

    #[cfg(not(feature = "full"))]
    pub async fn set_tun_strict(self: &Arc<Self>, strict: bool) -> CoreResult<()> {
        if strict {
            return Err(CoreError::BadRequest("这个构建不包含 TUN 模式".into()));
        }
        Ok(())
    }

    /// Strict mode's scope right now: the saved targets, and the sockets
    /// the selected programs hold (reads the socket tables).
    #[cfg(feature = "full")]
    async fn current_scope(&self) -> Result<crate::strict::Scope, String> {
        let (apps, targets) = self.settings.lock().effective_scope();
        let (_, targets) = crate::strict::check_targets(&targets).map_err(|e| format!("严格模式的目标设置有误：{e}"))?;
        let tunnel = crate::strict::tunnel_network(&self.fake_ip_range);
        tokio::task::spawn_blocking(move || crate::strict::scan(&apps, &targets, tunnel))
            .await
            .map_err(|e| format!("读取连接表被中断：{e}"))
    }

    #[cfg(feature = "full")]
    pub async fn set_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        let _turn = self.tun_turn.lock().await;
        self.change_tun(enable).await
    }

    async fn resume_tun(self: &Arc<Self>) -> CoreResult<()> {
        #[cfg(feature = "full")]
        {
            let _turn = self.tun_turn.lock().await;
            if self.settings.lock().tun && !self.strict_start_failed.load(Ordering::Relaxed) {
                return self.change_tun(true).await;
            }
        }
        Ok(())
    }

    #[cfg(feature = "full")]
    async fn change_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        self.running()?;
        if enable && !self.privileged {
            let message = "TUN 模式需要管理员权限：请先在设置里安装服务".to_string();
            self.tun_status.lock().error = Some(message.clone());
            return Err(CoreError::Forbidden(message));
        }
        // The user's wish is recorded first: if starting fails for a reason
        // that can pass (no network yet at boot), `keep_tun_up` keeps trying.
        let saved = if enable {
            if !self.settings.lock().tun { self.save_settings(|s| s.tun = true)?; }
            Ok(())
        } else {
            self.held_tun.store(false, Ordering::Relaxed);
            self.disable_capture(|s| s.tun = false)
        };
        // With nothing valid to route by, capturing all traffic would cut the
        // machine off. The tunnel is started when a configuration loads.
        if enable && self.tun.lock().await.is_none() {
            if let Some(message) = self.hold_while_blocked(&self.held_tun, "TUN 模式") {
                let mut status = self.tun_status.lock();
                status.enabled = true;
                status.running = false;
                status.error = Some(message.clone());
                return Err(CoreError::BadRequest(message));
            }
        }
        let mut slot = self.tun.lock().await;
        // A stack that stopped by itself has already undone its changes;
        // clear it out so that it can be started again.
        if slot.as_ref().is_some_and(|handle| !handle.is_running()) {
            if let Some(dead) = slot.take() {
                let _ = dead.shutdown().await;
            }
        }
        let was_running = slot.is_some();
        if enable {
            if !was_running {
                let strict = self.settings.lock().tun_strict;
                // Strict mode starts with its scope as it is now, so that a
                // scope pf will not take stops the start instead of being
                // found out a second later.
                let strict_scope = if strict {
                    match self.current_scope().await {
                        Ok(scope) => scope.to_tun(),
                        Err(message) => return Err(self.tun_failed(message, true)),
                    }
                } else {
                    Default::default()
                };
                // The rollback record must be where `recover` looks at startup.
                // IPv6: captured unless the policy is `disabled`. The device
                // takes the DNS layer's IPv6 fake range (`address6: None`),
                // which `dns::plan` sets for the policy `proxy`; under
                // `direct` there is none and the device takes ferry-tun's
                // default network, the same one.
                let options = ferry_tun::TunOptions {
                    address: self.fake_ip_range.clone(),
                    state_dir: self.dir.clone(),
                    strict,
                    strict_scope,
                    ipv6: self.tun_ipv6_mode(),
                    address6: None,
                    ..Default::default()
                };
                match ferry_tun::start(options, self.dispatcher.clone(), self.dns.clone()).await {
                    Ok(handle) => {
                        let device = handle.device_name().to_string();
                        info!("TUN 模式已开启，虚拟网卡 {device}{}", if strict { "，严格模式" } else { "" });
                        self.strict_start_failed.store(false, Ordering::Relaxed);
                        *self.strict_checked.lock() = None;
                        if strict {
                            // Starting removed whatever an earlier run left.
                            *self.strict_cleanup.lock() = None;
                        }
                        *self.tun_status.lock() = TunStatus {
                            enabled: true,
                            running: true,
                            device: Some(device),
                            error: None,
                            strict: StrictView {
                                error: strict.then(|| "正在向系统防火墙确认规则…".to_string()),
                                ..Default::default()
                            },
                        };
                        *slot = Some(handle);
                        *self.tun_check.lock() = None;
                        // The strict mode loop confirms with pf right away.
                        self.strict_wake.notify_one();
                    }
                    Err(e) => {
                        // `start` fails as a whole when strict mode cannot be
                        // set up: no tunnel then, rather than one that lets
                        // what the user asked to steer go round it.
                        let text = e.to_string();
                        let strict_failed = strict && text.starts_with("strict mode could not be applied");
                        let message = if strict_failed {
                            format!("严格模式没能设置，TUN 没有开启：{text}。可以在设置里关闭严格模式后单独开启 TUN")
                        } else {
                            format!("TUN 启动失败：{text}")
                        };
                        return Err(self.tun_failed(message, strict_failed));
                    }
                }
            }
        } else {
            if let Some(handle) = slot.take() {
                if let Err(e) = handle.shutdown().await {
                    warn!("关闭 TUN 时恢复网络设置出错：{e}");
                }
                info!("TUN 模式已关闭");
            }
            // Also when no tunnel was running: rules left by a crashed run
            // must not outlive the user turning TUN off.
            self.clear_strict_rules();
            self.strict_start_failed.store(false, Ordering::Relaxed);
            *self.strict_checked.lock() = None;
            let leftover = self.tun_status.lock().strict.leftover;
            *self.tun_status.lock() = TunStatus { strict: StrictView { leftover, ..Default::default() }, ..Default::default() };
            *self.tun_check.lock() = None;
        }
        drop(slot);
        // Repeated disable still clears leftover rules, but does not disturb live flows.
        if was_running != enable {
            self.stats.close_all();
        }
        if enable && !was_running {
            // Read the routes back at once rather than at the next check.
            let core = self.clone();
            self.worker(async move { core.verify_tun().await });
        }
        saved
    }

    /// Reads back from the system whether the running tunnel's routes and
    /// DNS are in place (see `ferry_tun::TunHandle::verify`), for
    /// `features`. Does nothing without a running tunnel.
    #[cfg(feature = "full")]
    async fn verify_tun(&self) {
        let slot = self.tun.clone().lock_owned().await;
        let result = tokio::task::spawn_blocking(move || slot.as_ref().filter(|h| h.is_running()).map(|h| h.verify()))
            .await
            .ok()
            .flatten();
        let Some(result) = result else { return };
        let facts = result
            .map(|c| crate::features::TunFacts {
                installed: c.installed,
                routes_present: c.routes_present,
                routes_missing: c.routes_missing,
                dns_service: c.dns_service,
                dns_ours: c.dns_ours,
            })
            .map_err(|e| e.to_string());
        if let Ok(facts) = &facts {
            if !facts.routes_missing.is_empty() {
                warn!("TUN 的路由 {} 不在虚拟网卡上了（被别的程序改动？）", facts.routes_missing.join("、"));
            }
        }
        *self.tun_check.lock() = Some((Instant::now(), facts));
    }

    /// Records a TUN start that failed: TUN is not running, and says why.
    /// A failure to set up strict mode is not retried by `keep_tun_up`.
    #[cfg(feature = "full")]
    fn tun_failed(&self, message: String, strict_failed: bool) -> CoreError {
        error!("{message}");
        self.strict_start_failed.store(strict_failed, Ordering::Relaxed);
        *self.tun_status.lock() = TunStatus {
            enabled: true,
            running: false,
            device: None,
            error: Some(message.clone()),
            strict: StrictView {
                error: strict_failed.then(|| message.clone()),
                leftover: ferry_tun::strict_active(&self.dir),
                ..Default::default()
            },
        };
        CoreError::Internal(message)
    }

    #[cfg(not(feature = "full"))]
    pub async fn set_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        if enable {
            return Err(CoreError::BadRequest("这个构建不包含 TUN 模式".into()));
        }
        Ok(())
    }

    /// One round of the strict mode loop: reads the socket tables for the
    /// selected programs, hands the scope to the tunnel, and every few
    /// seconds asks pf whether the rules are really in effect.
    #[cfg(feature = "full")]
    async fn strict_round(&self, cadence: &mut crate::strict::Cadence) {
        use crate::strict::{self, Cadence};
        let (wanted, apps, targets) = {
            let s = self.settings.lock();
            let (apps, targets) = s.effective_scope();
            (s.tun && s.tun_strict, apps, targets)
        };
        if !wanted || !self.tun_status.lock().running {
            cadence.reset();
            self.retry_strict_cleanup(&mut cadence.cleanup).await;
            return;
        }
        let (targets, bad_targets) = match strict::check_targets(&targets) {
            Ok((_, parsed)) => (parsed, None),
            Err(e) => (Vec::new(), Some(format!("目标设置有误，没有使用：{e}"))),
        };
        let tunnel = strict::tunnel_network(&self.fake_ip_range);
        let scope = if Cadence::needs_scan(&apps) {
            let targets = targets.clone();
            match tokio::task::spawn_blocking(move || strict::scan(&apps, &targets, tunnel)).await {
                Ok(scope) => scope,
                Err(_) => return,
            }
        } else {
            strict::build_scope(&[], &targets, &[], tunnel, std::process::id())
        };
        let now = Instant::now();
        let push = cadence.should_push(&scope);
        // Right after a start pf is asked at once, not on the old cadence.
        let ask = cadence.status_due(now) || self.strict_checked.lock().is_none();
        if !push && !ask {
            return;
        }
        // pfctl blocks; the tunnel's lock goes with it to a blocking thread.
        let slot = self.tun.clone().lock_owned().await;
        let to_tun = push.then(|| scope.to_tun());
        let outcome = tokio::task::spawn_blocking(move || {
            let handle = slot.as_ref().filter(|handle| handle.is_running())?;
            let pushed = to_tun.map(|scope| handle.strict_set_scope(scope));
            let status = ask.then(|| handle.strict_status());
            Some((pushed, status))
        })
        .await
        .ok()
        .flatten();
        let Some((pushed, status)) = outcome else {
            return;
        };
        // A failed removal must be retried even when the new scope is
        // empty. A successful read of the old rules cannot confirm it.
        if let Some(Err(e)) = pushed.as_ref() {
            cadence.reset();
            let mut tun = self.tun_status.lock();
            tun.strict.in_effect = false;
            tun.strict.error = Some(format!("严格模式的范围没能生效：{e}"));
            return;
        }
        if push {
            cadence.pushed(scope);
        }
        let mut tun = self.tun_status.lock();
        let view = &mut tun.strict;
        if let Some(Ok(status)) = pushed {
            view.absorb(&status, cadence.last());
        }
        if let Some(status) = status {
            view.absorb(&status, cadence.last());
            cadence.status_taken(now);
            *self.strict_checked.lock() = Some(now);
        }
        if let Some(bad) = bad_targets {
            view.skipped.insert(0, bad);
        }
        // Say it when it changes, not every round.
        let state = match (&view.error, view.in_effect) {
            (None, true) => format!("ok {}", view.rules),
            (error, _) => error.clone().unwrap_or_default(),
        };
        if state != cadence.logged {
            match &view.error {
                None if view.in_effect => info!("严格模式正在生效：{} 条规则，{} 个连接端口", view.rules, view.sockets.len()),
                Some(error) => warn!("严格模式没有生效：{error}"),
                None => {}
            }
            cadence.logged = state;
        }
    }

    // ------------------------------------------------------------ shutdown

    /// Puts the system back the way it was: TUN routes and DNS, strict
    /// mode's rules, the system proxy (exactly, from its record). The TUN
    /// and the system proxy are undone side by side, and the system proxy
    /// gets at most [`SHUTDOWN_SYSPROXY`]: the desktop shell allows 10 s, and
    /// what is not done by then stays in the record for the next start.
    /// The saved settings keep the user's wishes for the next start.
    pub async fn shutdown(&self) {
        let mut done = self.shutdown_done.lock().await;
        if *done { return; }
        self.dispatcher.stop();
        let tasks = {
            // No runtime swap can install new jobs once we have this lock. Never
            // await a worker while holding the lock it needs to publish.
            let _reload = self.reload_lock.lock().await;
            std::mem::take(&mut *self.background.lock())
        };
        for task in &tasks { task.abort(); }
        let workers = std::mem::take(&mut *self.workers.lock());
        let drain = async {
            for task in tasks.into_iter().chain(workers) {
                if let Err(e) = task.await {
                    if e.is_panic() { error!("后台任务异常退出：{e}"); }
                }
            }
        };
        let tun = async {
            #[cfg(feature = "full")]
            {
                let _turn = self.tun_turn.lock().await;
                if let Some(handle) = self.tun.lock().await.take() {
                    if let Err(e) = handle.shutdown().await {
                        warn!("退出时恢复 TUN 网络设置出错：{e}");
                    }
                }
                // A deliberate exit ends strict mode too; only a crash leaves it on.
                self.clear_strict_rules();
            }
        };
        let sysproxy = async {
            let restore = async {
                let _turn = self.sysproxy_turn.lock().await;
                let was_on = self.sysproxy_on.swap(false, Ordering::Relaxed);
                // Also when off: a restore that failed earlier left its record.
                if was_on || self.dir.join(crate::sysproxy::RECORD_FILE).exists() {
                    match self.sys_restore().await {
                        Ok(report) => self.log_restore(&report),
                        Err(e) => warn!("退出时系统代理没能完全恢复，记录已保留，下次启动时接着恢复：{e:#}"),
                    }
                }
            };
            if tokio::time::timeout(SHUTDOWN_SYSPROXY, restore).await.is_err() {
                warn!("退出时恢复系统代理超时，记录已保留，下次启动时接着恢复");
            }
        };
        tokio::join!(tun, sysproxy, drain);
        if let Some(listener) = self.listener.lock().await.take() { listener.stop().await; }
        self.listeners.stop_all().await;
        self.stats.close_all();
        self.save_addresses();
        *done = true;
    }
}

fn explain_profile_error(content: &str, error: &anyhow::Error) -> String {
    let compact: String = content.chars().filter(|c| !c.is_whitespace()).take(400).collect();
    let looks_base64 = compact.len() > 40
        && compact.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'));
    if looks_base64 || content.trim_start().starts_with("ss://") || content.trim_start().starts_with("vmess://") {
        "订阅返回的是通用（base64 链接）格式，不是 Clash 格式。请在机场的订阅页面选择 Clash 订阅地址".to_string()
    } else if content.trim_start().starts_with('<') {
        "订阅地址返回的是一个网页，不是配置文件。请检查地址是否完整、是否已过期".to_string()
    } else {
        format!("{error:#}")
    }
}

/// Reacts when Ferry's own connections show up in its tunnel. The only thing
/// that sends them there is strict mode's firewall rules not recognising
/// Ferry's sockets as its own, and then every outbound connection loops, so
/// nothing on the machine can get out. Strict mode is switched off at once,
/// which leaves ordinary TUN mode running.
#[cfg(feature = "full")]
async fn watch_self_capture(core: Arc<Core>) {
    loop {
        tokio::select! {
            biased;
            _ = core.dispatcher.until_stop() => return,
            _ = core.dispatcher.self_capture.notified() => {},
        }
        if core.settings.lock().tun_strict {
            let message = "严格模式已自动关闭：系统防火墙把 Ferry 自己的连接也导回了虚拟网卡，                           继续开着会让整台电脑断网。TUN 模式仍在运行"
                .to_string();
            error!("{message}");
            if let Err(e) = core.set_tun_strict(false).await {
                error!("关闭严格模式时出错：{}", e.message());
                core.clear_strict_rules();
            }
            *core.strict_error.lock() = Some(message);
        } else {
            warn!("Ferry 自己的连接出现在了虚拟网卡里，已丢弃；如果反复出现，请检查是否有别的软件在改路由或防火墙");
        }
        // One report per episode: connections already on their way in will
        // each signal again.
        if core.wait_or_stop(Duration::from_secs(5)).await { return; }
    }
}

/// Brings TUN back when it should be on but is not: a start that failed
/// (typically because there was no network yet, as at boot or with Wi-Fi off),
/// or a stack that stopped by itself. Without this, traffic would quietly go
/// out uncaptured for the rest of the run while the settings say TUN is on.
#[cfg(feature = "full")]
async fn keep_tun_up(core: Arc<Core>) {
    let mut last_error = String::new();
    loop {
        if core.wait_or_stop(Duration::from_secs(10)).await { return; }
        // What the running tunnel really has in place, for `features`.
        core.verify_tun().await;
        // Not while the core has nothing to route by: see `set_tun`. Not
        // after strict mode could not be set up either: every try would
        // bring the tunnel up and tear it down again; the user decides
        // (turns strict mode off, changes its scope, or starts TUN again).
        if !core.privileged
            || !core.settings.lock().tun
            || core.blocked().is_some()
            || core.strict_start_failed.load(Ordering::Relaxed)
        {
            last_error.clear();
            continue;
        }
        let down = {
            let slot = core.tun.lock().await;
            slot.as_ref().is_none_or(|handle| !handle.is_running())
        };
        if !down {
            last_error.clear();
            continue;
        }
        if core.tun_status.lock().running {
            warn!("TUN 自行停止了，正在重新启动");
            let mut status = core.tun_status.lock();
            status.running = false;
            status.device = None;
        }
        if let Err(e) = core.resume_tun().await {
            // Say it once per distinct reason, not every ten seconds.
            if e.message() != last_error {
                warn!("TUN 还没能启动，会继续重试：{}", e.message());
                last_error = e.message().to_string();
            }
        } else {
            last_error.clear();
        }
    }
}

/// Strict mode's loop: every second while TUN runs with strict mode on (and
/// at once when woken), see [`Core::strict_round`].
#[cfg(feature = "full")]
async fn drive_strict(core: Arc<Core>) {
    let mut cadence = crate::strict::Cadence::default();
    loop {
        tokio::select! {
            biased;
            _ = core.dispatcher.until_stop() => return,
            _ = tokio::time::sleep(crate::strict::SCAN_EVERY) => {}
            _ = core.strict_wake.notified() => {}
        }
        core.strict_round(&mut cadence).await;
    }
}

/// Watches for network changes and tells the DNS layer: every
/// [`crate::dns::NETWORK_CHECK_EVERY`] the interface addresses are read
/// (`getifaddrs`, no subprocess) and compared with the last look; another
/// address set, or a gap between the wall clock and the monotonic clock
/// (the machine slept), counts as a change. Cheap enough to run always,
/// with or without TUN.
#[cfg(feature = "full")]
async fn watch_network(core: Arc<Core>) {
    let mut detector = crate::dns::ChangeDetector::default();
    loop {
        let Ok(seen) = tokio::task::spawn_blocking(crate::dns::fingerprint).await else { return };
        if let Some(why) = detector.observe(seen, Instant::now(), std::time::SystemTime::now()) {
            core.network_changed(why);
        }
        if core.wait_or_stop(crate::dns::NETWORK_CHECK_EVERY).await { return; }
    }
}

/// Checks the system proxy every [`RECONCILE_EVERY`] while Ferry holds it,
/// see [`Core::check_sysproxy`].
async fn keep_sysproxy(core: Arc<Core>) {
    let mut last_error = String::new();
    loop {
        if core.wait_or_stop(core.reconcile_every()).await { return; }
        core.check_sysproxy(&mut last_error).await;
        core.observe_sysproxy().await;
    }
}

/// Asks the allocator to return freed pages to the operating system.
fn release_free_memory() {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: a null zone means "all zones" and a goal of 0 means "as
        // much as possible"; the call only releases unused pages.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

/// After a burst (thousands of connections, a large profile load) the
/// allocator keeps the freed memory for reuse and the process looks far
/// bigger than what it is using. Hand it back when that gap is likely large.
async fn trim_memory(core: Arc<Core>) {
    const WORTH_TRIMMING: u64 = 24 * 1024 * 1024;
    loop {
        if core.wait_or_stop(Duration::from_secs(20)).await { return; }
        core.profiles.prune_staged();
        #[cfg(feature = "full")]
        core.dns.prune_expired();
        if crate::api::memory_in_use() > WORTH_TRIMMING {
            release_free_memory();
        }
    }
}

/// Whether a subscription last downloaded at `updated` is due again.
fn update_due(updated: Option<time::OffsetDateTime>, interval_hours: Option<u64>, now: time::OffsetDateTime) -> bool {
    // The server's own rhythm if it gave one, otherwise daily; never more
    // often than hourly, whatever a server asks for.
    let hours = interval_hours.unwrap_or(24).clamp(1, 24 * 30) as i64;
    match updated {
        Some(t) => (now - t).whole_seconds() >= hours * 3600,
        None => true,
    }
}

/// Re-downloads subscriptions that have a URL when they come due. A failed
/// attempt is retried half an hour later, not on every pass.
async fn auto_update(core: Arc<Core>) {
    let mut last_attempt: HashMap<String, Instant> = HashMap::new();
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
        if core.auto_update() {
            auto_update_pass(&core, &mut last_attempt, time::OffsetDateTime::now_utc()).await;
        }
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
}

/// One pass of the automatic update: every subscription that is due at
/// `now`. Nobody is watching, so an update that brings new risks is held
/// for the user (`Core::update_unconfirmed`) and the next download waits
/// for the subscription's usual rhythm.
pub(crate) async fn auto_update_pass(core: &Arc<Core>, last_attempt: &mut HashMap<String, Instant>, now: time::OffsetDateTime) {
    const RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
    for meta in core.profiles.list() {
        if meta.url.is_none() || !update_due(meta.checked(), meta.update_interval_hours, now) {
            continue;
        }
        if last_attempt.get(&meta.id).is_some_and(|t| t.elapsed() < RETRY_AFTER) {
            continue;
        }
        last_attempt.insert(meta.id.clone(), Instant::now());
        match core.update_unconfirmed(&meta.id, true).await {
            Ok(Updated::Applied(updated, _)) => info!("订阅「{}」已自动更新，{} 个节点", updated.name, updated.node_count),
            Ok(Updated::Held(_, report)) => warn!(
                "订阅「{}」的自动更新带来 {} 处新的风险，没有应用，仍在使用原来的版本；在订阅页确认后才会生效",
                meta.name,
                report.new_risks().count()
            ),
            Ok(Updated::Skipped(..)) => info!("订阅「{}」的内容还是之前放弃的那次更新，没有应用", meta.name),
            Err(e) => warn!("订阅「{}」自动更新失败，半小时后再试：{}", meta.name, e.message()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn subscriptions_come_due_on_their_own_schedule() {
        let now = datetime!(2026-12-19 12:00 UTC);
        assert!(update_due(None, None, now), "never downloaded");
        assert!(!update_due(Some(datetime!(2026-12-19 00:00 UTC)), None, now), "12 h old, daily by default");
        assert!(update_due(Some(datetime!(2026-12-18 11:59 UTC)), None, now));
        assert!(update_due(Some(datetime!(2026-12-19 05:59 UTC)), Some(6), now));
        assert!(!update_due(Some(datetime!(2026-12-19 06:01 UTC)), Some(6), now));
        assert!(!update_due(Some(datetime!(2026-12-19 11:30 UTC)), Some(0), now), "never more often than hourly");
        assert!(!update_due(Some(datetime!(2026-12-19 13:00 UTC)), Some(1), now), "a clock set back is not due");
    }

    #[test]
    fn settings_default_to_auto_update_and_survive_missing_fields() {
        let s: Settings = serde_json::from_str(r#"{"mixedPort":17890}"#).unwrap();
        assert!(s.auto_update && s.mixed_port == 17890 && !s.sys_proxy);
        let s: Settings = serde_json::from_str(r#"{"autoUpdate":false}"#).unwrap();
        assert!(!s.auto_update && s.mixed_port == 7890 && s.on_failure.is_empty());
        let s: Settings = serde_json::from_str(r#"{"onFailure":{"p1":{"PROXY":"direct"}}}"#).unwrap();
        assert_eq!(s.on_failure["p1"]["PROXY"], "direct");
    }
}

/// Keeps automatic groups (url-test, fallback, load-balance) up to date.
///
/// Only groups that traffic can currently reach are tested. A subscription
/// often has a dozen automatic groups over the same hundred nodes; testing
/// all of them on a timer means hundreds of handshakes every few minutes for
/// groups nothing is routed through. A group is picked up within seconds of
/// becoming reachable (the user selects it, or the mode changes).
async fn health_checks(core: Arc<Core>, runtime: Arc<Runtime>) {
    let groups: Vec<Arc<Group>> = runtime
        .registry
        .group_order
        .iter()
        .filter_map(|name| runtime.registry.group(name).cloned())
        .filter(|g| g.kind.is_automatic())
        .collect();
    if groups.is_empty() {
        return;
    }
    let mut rule_targets: Vec<&str> = runtime.rules.targets();
    rule_targets.sort_unstable();
    rule_targets.dedup();

    // A group whose members all failed their test refuses connections (or
    // goes direct, if its policy says so). The failure may have been the
    // network and not the nodes, so such a group is tested again soon,
    // whatever its interval, until something answers: after 15 s, then
    // ever less often (30, 60, 120 s, then every 4 minutes), so that a
    // machine without a network is not testing hundreds of nodes every 15 s
    // for hours. A network change starts the series over.
    const RETEST_DEAD_AFTER: Duration = Duration::from_secs(15);
    const RETEST_DEAD_DOUBLINGS: u32 = 4;
    let mut dead_rounds: Vec<u32> = vec![0; groups.len()];
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut due: Vec<Option<Instant>> = vec![Some(Instant::now()); groups.len()];
    let mut retest: Vec<Option<Instant>> = vec![None; groups.len()];
    // After a network change the groups in use are tested again a few
    // seconds later (once the new network is up), whatever their interval:
    // the choice of server addresses was dropped and needs new figures.
    const AFTER_NETWORK_CHANGE: Duration = Duration::from_secs(3);
    let mut generation = core.dialer.network_generation();
    loop {
        let now_generation = core.dialer.network_generation();
        if now_generation != generation {
            generation = now_generation;
            let soon = Instant::now() + AFTER_NETWORK_CHANGE;
            for d in &mut due {
                *d = Some(d.map_or(soon, |t| t.min(soon)));
            }
            dead_rounds.iter_mut().for_each(|r| *r = 0);
        }
        let roots = match core.dispatcher.mode() {
            Mode::Rule => rule_targets.clone(),
            Mode::Global => vec![crate::proxies::GLOBAL],
            Mode::Direct => Vec::new(),
        };
        let in_use = runtime.registry.groups_in_use(roots);
        let mut tested = false;
        for (i, group) in groups.iter().enumerate() {
            if !in_use.contains(&group.name) {
                retest[i] = None;
                continue;
            }
            let scheduled = due[i].is_some_and(|t| Instant::now() >= t);
            if scheduled || retest[i].is_some_and(|t| Instant::now() >= t) {
                runtime.registry.test_group(group, &group.url, Duration::from_secs(5)).await;
                tested = true;
                if scheduled {
                    // interval 0 means "test once".
                    due[i] = (group.interval > 0).then(|| Instant::now() + Duration::from_secs(group.interval.max(30)));
                }
                retest[i] = None;
            }
            // Also notices a group that a test asked for by hand left dead.
            if runtime.registry.all_dead(group) {
                if retest[i].is_none() {
                    retest[i] = Some(Instant::now() + RETEST_DEAD_AFTER * (1 << dead_rounds[i].min(RETEST_DEAD_DOUBLINGS)));
                    dead_rounds[i] = dead_rounds[i].saturating_add(1);
                }
            } else {
                retest[i] = None;
                dead_rounds[i] = 0;
            }
        }
        if tested {
            core.save_addresses();
        }
        // With nothing scheduled any more there is only the dead-group watch
        // left to do, which can be slower.
        let idle = due.iter().all(Option::is_none) && retest.iter().all(Option::is_none);
        tokio::time::sleep(Duration::from_secs(if idle { 30 } else { 5 })).await;
    }
}

/// Downloads rule sets that are missing or stale and, if needed, the GeoIP
/// database. Rule sets are swapped in place; a new database needs a reload.
async fn fetch_assets(core: Arc<Core>, original: Arc<Runtime>, pending: Vec<PendingSet>, wants_geoip: bool, geox_url: Option<String>) {
    // Let the listener come up so downloads can fall back to the proxy.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let via = core.listener_error().is_none().then(|| core.mixed_port());

    futures_util::stream::iter(pending)
        .for_each_concurrent(4, |p| {
            let core = core.clone();
            async move {
                match download_any(&p.url, via, Duration::from_secs(30)).await {
                    Ok(bytes) => {
                        // Text, YAML or MRS.
                        match loader::fill_from_bytes(&p.set, &bytes, p.format.as_deref(), core.geoip().as_ref()) {
                            Ok(()) => {
                                if let Err(e) = fsutil::write(&p.cache, &bytes) {
                                    warn!("规则集 {} 的缓存没能写入：{e}", p.set.name);
                                }
                                info!("规则集 {} 已更新，共 {} 条", p.set.name, p.set.entries());
                            }
                            Err(e) => warn!("规则集 {} 下载到的内容无法解析：{e:#}", p.set.name),
                        }
                    }
                    Err(e) if p.set.ready() => warn!("规则集 {} 下载失败，继续使用缓存的内容：{e:#}", p.set.name),
                    Err(e) => warn!("规则集 {} 下载失败，在它载入之前按“未就绪”处理：{e:#}", p.set.name),
                }
            }
        })
        .await;

    if !wants_geoip {
        return;
    }
    let path = core.dir.join("Country.mmdb");
    for url in geox_url.iter().map(String::as_str).chain(GEOIP_URLS.iter().copied()) {
        let bytes = match download_any(url, via, Duration::from_secs(60)).await {
            Ok(b) => b,
            Err(e) => {
                warn!("GeoIP 数据库下载失败：{e:#}");
                continue;
            }
        };
        if let Err(e) = fsutil::write(&path, &bytes) {
            warn!("GeoIP 数据库没能保存：{e}");
            return;
        }
        if GeoIp::open(&path).is_err() {
            warn!("下载到的 GeoIP 数据库无法读取");
            let _ = std::fs::remove_file(&path);
            continue;
        }
        info!("GeoIP 数据库已下载，重新载入规则");
        if let Err(e) = crate::providers::reload(core, original, Default::default()).await {
            warn!("重新载入失败：{e}");
        }
        return;
    }
    warn!("GeoIP 数据库下载不到，GEOIP 规则暂时不会匹配");
}

/// Helpers for tests that run a whole core in a temporary directory.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;
    use std::sync::LazyLock;

    use ferry_common::{InboundHandler, InboundKind, Network, Session, Target};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A data directory under the system's temporary directory, removed on drop.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> TempDir {
            let name = format!("ferry-{tag}-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            SCRIPTS.lock().remove(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(super) fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// What the system proxy seam answers in a test, per data directory. A
    /// queue that is empty gives the answer of a machine with one service
    /// ("Wi-Fi") that nobody else holds.
    #[derive(Default)]
    pub struct SysScript {
        pub mixed_bind: VecDeque<std::io::ErrorKind>,
        pub recover: VecDeque<anyhow::Result<Option<RestoreReport>>>,
        pub take_over: VecDeque<anyhow::Result<TakeoverReport>>,
        pub restore: VecDeque<anyhow::Result<RestoreReport>>,
        pub reconcile: VecDeque<anyhow::Result<TakeoverReport>>,
        pub status: Option<SysProxyStatus>,
        /// How often the periodic check runs; an hour (never, in a test)
        /// unless set.
        pub reconcile_every: Option<Duration>,
    }

    static SCRIPTS: LazyLock<Mutex<HashMap<PathBuf, SysScript>>> = LazyLock::new(Default::default);

    /// Changes what the seam answers for the core in `dir`. Call before
    /// `start` for answers given during startup.
    pub fn script_sysproxy(dir: &TempDir, change: impl FnOnce(&mut SysScript)) {
        change(SCRIPTS.lock().entry(dir.0.clone()).or_default());
    }

    pub(super) fn bind_fault(dir: &std::path::Path) -> Option<std::io::ErrorKind> {
        SCRIPTS.lock().get_mut(dir)?.mixed_bind.pop_front()
    }

    pub(super) fn reconcile_every(dir: &std::path::Path) -> Duration {
        SCRIPTS.lock().get(dir).and_then(|s| s.reconcile_every).unwrap_or(Duration::from_secs(3600))
    }

    pub(super) fn sysproxy_answer(dir: &std::path::Path, call: &SysCall) -> SysAnswer {
        let mut scripts = SCRIPTS.lock();
        let script = scripts.entry(dir.to_path_buf()).or_default();
        let held = || TakeoverReport { holding: true, applied: vec!["Wi-Fi".into()], ..Default::default() };
        match call {
            SysCall::Recover => SysAnswer::Recovered(script.recover.pop_front().unwrap_or(Ok(None))),
            SysCall::TakeOver { .. } => SysAnswer::Held(script.take_over.pop_front().unwrap_or_else(|| Ok(held()))),
            SysCall::Restore => SysAnswer::Restored(script.restore.pop_front().unwrap_or_else(|| {
                Ok(RestoreReport { had_record: true, restored: vec!["Wi-Fi".into()], ..Default::default() })
            })),
            SysCall::Reconcile { .. } => SysAnswer::Held(
                script.reconcile.pop_front().unwrap_or_else(|| Ok(TakeoverReport { holding: true, ..Default::default() })),
            ),
            SysCall::Status { .. } => SysAnswer::Status(script.status.clone().unwrap_or_default()),
        }
    }

    /// A refusal because another program holds the proxy.
    pub fn held_by_other() -> anyhow::Error {
        anyhow::Error::new(crate::sysproxy::HeldByOther {
            holders: vec![crate::sysproxy::Holder { service: "Wi-Fi".into(), what: "HTTP 代理指向 10.0.0.2:3128".into() }],
        })
    }

    /// Starts a core in `dir` with `settings` (plus a private mixed port).
    pub async fn start(dir: &TempDir, mut settings: serde_json::Value) -> Arc<Core> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        settings["mixedPort"] = serde_json::json!(free_port());
        settings["autoUpdate"] = serde_json::json!(false);
        std::fs::write(dir.0.join("settings.json"), serde_json::to_vec(&settings).unwrap()).unwrap();
        Core::start(dir.0.clone(), LogBus::new(), None).await.unwrap()
    }

    /// Puts `content` in the profile store as it is, unchecked, the way a
    /// file left by an earlier run would be found. Returns the profile's id.
    pub fn seed(dir: &TempDir, content: &str) -> String {
        let store = ProfileStore::open(&dir.0.join("profiles")).unwrap();
        store.add_checked(Some("seeded".into()), None, content, &SubscriptionInfo::default(), 0).unwrap().id
    }

    /// A loopback server standing for a destination on the internet. It
    /// counts the connections that reach it and greets each one. A hit here
    /// is a connection that left the core through a direct outbound.
    pub struct Probe {
        pub port: u16,
        pub hits: Arc<AtomicUsize>,
    }

    impl Probe {
        pub async fn new() -> Probe {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = hits.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let _ = stream.write_all(b"HIT").await;
                    });
                }
            });
            Probe { port, hits }
        }

        pub fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    /// Opens a connection to the loopback port through the core, the way a
    /// program using the mixed port would. True when it got through.
    pub async fn reach(core: &Arc<Core>, port: u16) -> bool {
        let (mut app, core_side) = tokio::io::duplex(4096);
        let session = Session::new(
            Network::Tcp,
            InboundKind::Http,
            "127.0.0.1:40000".parse().unwrap(),
            Target::from_host_port("127.0.0.1", port),
        );
        let dispatcher = core.dispatcher.clone();
        let task = tokio::spawn(async move { dispatcher.handle_tcp(Box::new(core_side), session).await });
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut out)).await;
        drop(app);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        out == b"HIT"
    }

    /// A subscription server on loopback whose answer the test sets.
    pub struct Subscription {
        pub url: String,
        answer: Arc<Mutex<(u16, String)>>,
    }

    impl Subscription {
        pub async fn new(body: &str) -> Subscription {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://127.0.0.1:{}/sub", listener.local_addr().unwrap().port());
            let answer = Arc::new(Mutex::new((200u16, body.to_string())));
            let shared = answer.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let (status, body) = shared.lock().clone();
                    tokio::spawn(async move {
                        let mut head = Vec::new();
                        let mut buf = [0u8; 1024];
                        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut buf).await {
                                Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                                _ => return,
                            }
                        }
                        let reply = format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                    });
                }
            });
            Subscription { url, answer }
        }

        pub fn serve(&self, status: u16, body: &str) {
            *self.answer.lock() = (status, body.to_string());
        }
    }
}

/// Fail closed: with made-up profiles and loopback destinations, nothing
/// leaves through a direct outbound that the user did not ask for.
#[cfg(test)]
mod fail_closed_tests {
    use super::testing::*;
    use super::*;
    use serde_json::json;

    const GOOD: &str = "rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,REJECT\n";

    /// Profiles that cannot be run at all.
    const BROKEN: &[(&str, &str)] = &[
        (
            "all nodes unsupported and nothing else to go by",
            "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
             proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd]}\n\
             rules:\n  - DST-PORT,{A},PROXY\n  - MATCH,PROXY\n",
        ),
        ("garbage", "this is {{{ not a profile"),
        ("a web page", "<html><body>Subscription expired</body></html>"),
        ("a base64 link list", "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemMzZHZjbVJBWlhoaGJYQnNaUzVqYjIwNk9ETTRPQT09I2hr"),
        ("YAML with nothing to route with", "mixed-port: 7890\nallow-lan: false\n"),
        (
            "nodes only from proxy providers, which cannot be read yet",
            "proxy-providers:\n  p1: {type: http, url: 'http://127.0.0.1:1/p.yaml'}\n\
             proxy-groups:\n  - {name: PROXY, type: select, use: [p1]}\n\
             rules:\n  - DST-PORT,{A},PROXY\n  - MATCH,PROXY\n",
        ),
    ];

    struct Degraded {
        name: &'static str,
        yaml: &'static str,
        /// The profile itself says port A goes direct (a rule, or DIRECT
        /// listed first in the group the rule names).
        a_direct: bool,
        /// The profile itself makes global mode direct (its first group
        /// starts on DIRECT).
        global_direct: bool,
    }

    /// Profiles that load, with something in them that cannot be used.
    const DEGRADED: &[Degraded] = &[
        Degraded {
            name: "all nodes unsupported, one rule for DIRECT",
            yaml: "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                   proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd]}\n\
                   rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,PROXY\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "empty groups of every kind",
            yaml: "proxy-groups:\n  - {name: PROXY, type: select, proxies: []}\n  - {name: AUTO, type: url-test, proxies: [ghost]}\n\
                   \x20 - {name: FB, type: fallback, proxies: []}\n  - {name: LB, type: load-balance, proxies: [LB]}\n\
                   rules:\n  - DST-PORT,{A},AUTO\n  - DST-PORT,{B},FB\n  - NETWORK,udp,LB\n  - MATCH,PROXY\n",
            a_direct: false,
            global_direct: false,
        },
        Degraded {
            name: "a rule to a policy that does not exist, before the user's MATCH,DIRECT",
            yaml: "rules:\n  - DST-PORT,{B},NOWHERE\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "a rule naming an unsupported node, before the user's MATCH,DIRECT",
            yaml: "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                   rules:\n  - DST-PORT,{B},odd\n  - MATCH,DIRECT\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "no MATCH rule",
            yaml: "rules:\n  - DST-PORT,{A},DIRECT\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "rules that cannot be read, and no catch-all",
            yaml: "rules:\n  - MADE-UP,x,DIRECT\n  - AND,((DST-PORT,{B}),(MADE-UP,x)),DIRECT\n  - DST-PORT,{B}\n  - DST-PORT,{A},DIRECT\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "a group of an unsupported kind",
            yaml: "proxy-groups:\n  - {name: CHAIN, type: relay, proxies: [DIRECT]}\n\
                   rules:\n  - DST-PORT,{A},CHAIN\n  - MATCH,CHAIN\n",
            a_direct: false,
            global_direct: false,
        },
        Degraded {
            name: "a selector whose proxy is unusable, with DIRECT listed after it",
            yaml: "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                   proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd, DIRECT]}\n\
                   rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,PROXY\n",
            a_direct: true,
            global_direct: false,
        },
        Degraded {
            name: "DIRECT written first in the group: the profile's own choice",
            yaml: "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                   proxy-groups:\n  - {name: PROXY, type: select, proxies: [DIRECT, odd]}\n\
                   rules:\n  - DST-PORT,{A},PROXY\n",
            a_direct: true,
            global_direct: true,
        },
    ];

    fn fill(yaml: &str, a: &Probe, b: &Probe) -> String {
        yaml.replace("{A}", &a.port.to_string()).replace("{B}", &b.port.to_string())
    }

    async fn reach_in(core: &Arc<Core>, mode: Mode, port: u16) -> bool {
        core.dispatcher.set_mode(mode);
        let got = reach(core, port).await;
        core.dispatcher.set_mode(Mode::Rule);
        got
    }

    #[tokio::test]
    async fn broken_profiles_never_open_a_direct_path_the_user_did_not_write() {
        // Two destinations. No profile below ever says B may go direct.
        let (a, b) = (Probe::new().await, Probe::new().await);

        // ---- profiles that load with something unusable in them
        for row in DEGRADED {
            let dir = TempDir::new("degraded");
            let core = start(&dir, json!({})).await;
            core.import_profile(Some(row.name.into()), None, Some(fill(row.yaml, &a, &b)))
                .await
                .unwrap_or_else(|e| panic!("{}: {}", row.name, e.message()));
            assert_eq!(core.blocked(), None, "{}", row.name);
            assert!(core.active_profile().is_some(), "{}", row.name);

            let before = (a.hits(), b.hits());
            assert_eq!(reach_in(&core, Mode::Rule, a.port).await, row.a_direct, "{}: A by rule", row.name);
            assert!(!reach_in(&core, Mode::Rule, b.port).await, "{}: B by rule", row.name);
            assert_eq!(a.hits() - before.0, usize::from(row.a_direct), "{}", row.name);
            assert_eq!(b.hits(), before.1, "{}: B was reached", row.name);

            let before = (a.hits(), b.hits());
            assert_eq!(reach_in(&core, Mode::Global, a.port).await, row.global_direct, "{}: A in global mode", row.name);
            assert_eq!(reach_in(&core, Mode::Global, b.port).await, row.global_direct, "{}: B in global mode", row.name);
            let expected = usize::from(row.global_direct);
            assert_eq!((a.hits() - before.0, b.hits() - before.1), (expected, expected), "{}", row.name);
            core.shutdown().await;
        }

        // ---- profiles that cannot be run, arriving while a good one runs
        for (name, yaml) in BROKEN {
            let dir = TempDir::new("after-good");
            let core = start(&dir, json!({})).await;
            let good = core.import_profile(Some("good".into()), None, Some(fill(GOOD, &a, &b))).await.unwrap();
            let running = core.dispatcher.runtime.load_full();
            let stored = std::fs::read_to_string(core.profiles.path(&good.id)).unwrap();

            // Imported: refused, and nothing is stored.
            let refused = core.import_profile(Some("bad".into()), None, Some(fill(yaml, &a, &b))).await;
            assert!(refused.is_err(), "{name}: import");
            assert_eq!(core.profiles.list().len(), 1, "{name}: nothing stored");
            // Found on disk (left by an earlier version, say) and activated: refused.
            let id = seed(&dir, &fill(yaml, &a, &b));
            // (The running core's index does not list a file that appeared
            // behind its back, so it is loaded by id.)
            let err = core.apply_profile(Some(id.clone()), true).await.err();
            let err = err.unwrap_or_else(|| panic!("{name}: activation must fail"));
            assert!(!err.message().is_empty());

            // The previous configuration is still the running one, untouched.
            assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{name}: runtime replaced");
            assert_eq!(core.active_profile().as_deref(), Some(good.id.as_str()), "{name}");
            assert_eq!(std::fs::read_to_string(core.profiles.path(&good.id)).unwrap(), stored, "{name}");
            let failure = core.load_error().unwrap_or_else(|| panic!("{name}: the failure is reported"));
            assert_eq!(failure.profile.as_deref(), Some(id.as_str()));
            let before = b.hits();
            assert!(reach(&core, a.port).await, "{name}: the good profile's DIRECT rule still works");
            assert!(!reach(&core, b.port).await, "{name}");
            assert_eq!(b.hits(), before, "{name}");
            core.shutdown().await;
        }

        // ---- the same profiles as the very first thing the core loads
        for (name, yaml) in BROKEN.iter().copied().chain([("a profile whose file is gone", "")]) {
            let dir = TempDir::new("first-load");
            let id = seed(&dir, &fill(yaml, &a, &b));
            if yaml.is_empty() {
                std::fs::remove_file(dir.0.join("profiles").join(format!("{id}.yaml"))).unwrap();
            }
            let core = start(&dir, json!({ "activeProfile": id, "sysProxy": true })).await;
            let why = core.blocked().unwrap_or_else(|| panic!("{name}: must be blocked"));
            assert!(why.contains("启动时订阅没能载入"), "{name}: {why}");
            let before = (a.hits(), b.hits());
            for mode in [Mode::Rule, Mode::Global, Mode::Direct] {
                assert!(!reach_in(&core, mode, a.port).await, "{name}: A in {mode:?}");
                assert!(!reach_in(&core, mode, b.port).await, "{name}: B in {mode:?}");
            }
            assert_eq!((a.hits(), b.hits()), before, "{name}");
            // The system's network was not taken over, though the settings ask for it.
            assert_eq!(*core.system_proxy_calls.lock(), [SysCall::Recover], "{name}: system proxy touched");
            assert!(!core.sysproxy_on() && core.settings().sys_proxy && core.held().0, "{name}");
            assert_eq!(core.active_profile().as_deref(), Some(id.as_str()), "{name}: the choice stays saved");
            core.shutdown().await;
            assert_eq!(*core.system_proxy_calls.lock(), [SysCall::Recover], "{name}: nothing to turn off either");
        }
        assert_eq!(b.hits(), DEGRADED.iter().filter(|r| r.global_direct).count(), "B only ever by the profile's own DIRECT-first group");
    }

    #[tokio::test]
    async fn with_no_profile_selected_the_core_stays_a_pass_through() {
        let a = Probe::new().await;
        let dir = TempDir::new("no-profile");
        let core = start(&dir, json!({ "sysProxy": true })).await;
        assert_eq!(core.blocked(), None);
        assert!(reach(&core, a.port).await, "no subscription yet: everything passes through");
        // Not blocked, so the saved wish is acted on at startup as before.
        let port = core.mixed_port();
        assert_eq!(*core.system_proxy_calls.lock(), [SysCall::Recover, SysCall::TakeOver { port, force: false }]);
        assert!(core.sysproxy_on());
        // Deleting the active profile comes back to this state.
        let meta = core.import_profile(None, None, Some("rules:\n  - MATCH,REJECT\n".into())).await.unwrap();
        assert!(!reach(&core, a.port).await);
        core.delete_profile(&meta.id).await.unwrap();
        assert!(reach(&core, a.port).await);
        core.shutdown().await;
        assert_eq!(
            *core.system_proxy_calls.lock(),
            [SysCall::Recover, SysCall::TakeOver { port, force: false }, SysCall::Restore]
        );
    }

    #[tokio::test]
    async fn a_failed_first_load_holds_back_the_takeover_until_a_configuration_loads() {
        let (a, b) = (Probe::new().await, Probe::new().await);
        let dir = TempDir::new("held");
        let id = seed(&dir, "not a profile {{{");
        let core = start(&dir, json!({ "activeProfile": id, "sysProxy": true, "mode": "direct" })).await;
        assert!(core.blocked().is_some());
        assert_eq!(*core.system_proxy_calls.lock(), [SysCall::Recover], "recovered, never taken over");
        core.system_proxy_calls.lock().clear();
        assert_eq!(core.held(), (true, false));
        // Even direct mode carries nothing: there is no configuration.
        assert_eq!(core.dispatcher.mode(), Mode::Direct);
        assert!(!reach(&core, a.port).await);
        core.set_mode(Mode::Rule);

        // Asking again by hand does not get around it, and says why.
        let err = core.set_sysproxy(true, false).await.err().unwrap();
        assert!(err.message().contains("没有可用的配置") && err.message().contains("自动开启"), "{}", err.message());
        assert!(core.system_proxy_calls.lock().is_empty());
        // The same hold applies to TUN.
        let message = core.hold_while_blocked(&core.held_tun, "TUN 模式").unwrap();
        assert!(message.contains("TUN 模式"));
        assert_eq!(core.held(), (true, true));
        // Turning the wish off needs no configuration.
        core.set_sysproxy(false, false).await.unwrap();
        assert_eq!(*core.system_proxy_calls.lock(), [SysCall::Restore]);
        assert!(!core.held().0 && !core.settings().sys_proxy);
        core.system_proxy_calls.lock().clear();
        assert!(core.set_sysproxy(true, false).await.is_err());
        assert!(core.held().0 && core.settings().sys_proxy, "the wish is saved again");

        // The user's rules can be edited meanwhile; they wait.
        let rule = format!("DST-PORT,{},DIRECT", a.port);
        let err = core.set_custom_rules(vec![rule.clone()]).await.err().unwrap();
        assert!(err.message().contains("规则已保存"), "{}", err.message());
        assert_eq!(core.settings().custom_rules, [rule]);
        assert!(!reach(&core, a.port).await, "still blocked");

        // A profile that loads ends it: imported while blocked, it is used.
        let good = core.import_profile(None, None, Some("rules:\n  - MATCH,REJECT\n".into())).await.unwrap();
        assert_eq!(core.blocked(), None);
        assert_eq!(core.active_profile().as_deref(), Some(good.id.as_str()));
        assert!(core.load_error().is_none());
        assert!(reach(&core, a.port).await, "the user's saved rule for A is in force");
        assert!(!reach(&core, b.port).await);
        assert_eq!(b.hits(), 0);
        // ... and the held wish is acted on.
        let port = core.mixed_port();
        for _ in 0..100 {
            if core.sysproxy_on() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(*core.system_proxy_calls.lock(), [SysCall::TakeOver { port, force: false }]);
        assert_eq!(core.held(), (false, false));
        core.shutdown().await;
    }

    #[tokio::test]
    async fn an_update_is_checked_first_and_swapped_in_whole_or_not_at_all() {
        let (a, b) = (Probe::new().await, Probe::new().await);
        let v1 = fill(GOOD, &a, &b);
        let v2 = fill("rules:\n  - DST-PORT,{B},DIRECT\n  - MATCH,REJECT\n", &a, &b);
        let server = Subscription::new(&v1).await;
        let dir = TempDir::new("update");
        let core = start(&dir, json!({})).await;

        // A download that fails or is not a profile is not imported.
        server.serve(500, "oops");
        assert!(core.import_profile(None, Some(server.url.clone()), None).await.is_err());
        server.serve(200, "<html>login</html>");
        assert!(core.import_profile(None, Some(server.url.clone()), None).await.is_err());
        assert!(core.profiles.list().is_empty() && core.active_profile().is_none());

        server.serve(200, &v1);
        let meta = core.import_profile(None, Some(server.url.clone()), None).await.unwrap();
        let path = core.profiles.path(&meta.id);
        let running = core.dispatcher.runtime.load_full();
        assert!(reach(&core, a.port).await && !reach(&core, b.port).await);

        let unchanged = |what: &str| {
            assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{what}: runtime replaced");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), v1, "{what}: stored file changed");
            assert_eq!(core.profiles.get(&meta.id).unwrap().updated_at, meta.updated_at, "{what}: metadata changed");
            assert_eq!(core.active_profile().as_deref(), Some(meta.id.as_str()));
        };
        let blocking = fill(BROKEN[0].1, &a, &b);
        for (what, status, body) in [
            ("server error", 500, "oops"),
            ("garbage", 200, "this is {{{ not a profile"),
            ("a web page", 200, "<html>expired</html>"),
            ("nothing to route with", 200, "mixed-port: 1\n"),
            ("a profile that can carry nothing", 200, blocking.as_str()),
        ] {
            server.serve(status, body);
            let err = core.update_profile(&meta.id).await.err().unwrap_or_else(|| panic!("{what}: must fail"));
            assert!(!err.message().is_empty());
            unchanged(what);
            if status == 200 {
                let failure = core.load_error().unwrap_or_else(|| panic!("{what}: reported"));
                assert_eq!(failure.profile.as_deref(), Some(meta.id.as_str()), "{what}");
            }
        }
        // Activating something that is not there changes nothing either.
        assert!(core.activate_profile("no-such-id").await.is_err());
        unchanged("unknown id");
        let before = b.hits();
        assert!(reach(&core, a.port).await && !reach(&core, b.port).await);
        assert_eq!(b.hits(), before);

        // This update opens a different direct port. The atomic swap
        // must wait for consent, for both active and inactive profiles.
        server.serve(200, &v2);
        assert!(matches!(core.update_profile(&meta.id).await, Err(CoreError::Conflict(_))));
        unchanged("held direct change");
        let (_, checked) = core.held_report(&meta.id).await.unwrap();
        core.apply_held(&meta.id, &checked.stage.unwrap()).await.unwrap();
        assert!(!Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), v2);
        assert!(core.load_error().is_none(), "a success clears the reported failure");
        assert!(!reach(&core, a.port).await && reach(&core, b.port).await, "the new rules are the ones in force");

        // A profile that is not the active one: stored when good, never
        // touched when bad, and the running configuration is left alone.
        let running = core.dispatcher.runtime.load_full();
        server.serve(200, &v1);
        let other = core.import_profile(Some("other".into()), Some(server.url.clone()), None).await.unwrap();
        let other_path = core.profiles.path(&other.id);
        server.serve(200, "garbage {{{");
        assert!(core.update_profile(&other.id).await.is_err());
        assert_eq!(std::fs::read_to_string(&other_path).unwrap(), v1);
        server.serve(200, &v2);
        assert!(matches!(core.update_profile(&other.id).await, Err(CoreError::Conflict(_))));
        assert_eq!(std::fs::read_to_string(&other_path).unwrap(), v1);
        let (_, checked) = core.held_report(&other.id).await.unwrap();
        core.apply_held(&other.id, &checked.stage.unwrap()).await.unwrap();
        assert_eq!(std::fs::read_to_string(&other_path).unwrap(), v2);
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()));
        assert_eq!(core.active_profile().as_deref(), Some(meta.id.as_str()));

        // The user's own rules: built into a new runtime, then saved and swapped.
        let rule = format!("DST-PORT,{},DIRECT", a.port);
        let problems = core.set_custom_rules(vec![rule.clone(), "DOMAIN,x.test,NOWHERE".into()]).await.unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("会被拒绝"));
        assert_eq!(core.settings().custom_rules.len(), 2);
        assert!(reach(&core, a.port).await);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn the_failure_policy_is_set_per_group_and_remembered_per_profile() {
        let (a, b) = (Probe::new().await, Probe::new().await);
        let dir = TempDir::new("policy");
        let core = start(&dir, json!({})).await;
        let yaml = fill(
            "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
             proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd]}\n  - {name: OTHER, type: fallback, proxies: [odd]}\n\
             rules:\n  - DST-PORT,{A},PROXY\n  - DST-PORT,{B},OTHER\n  - MATCH,DIRECT\n",
            &a,
            &b,
        );
        let meta = core.import_profile(None, None, Some(yaml)).await.unwrap();
        assert!(!reach(&core, a.port).await && !reach(&core, b.port).await, "reject is the default");

        core.set_group_failure("PROXY", OnFailure::Direct).await.unwrap();
        assert!(reach(&core, a.port).await, "the user allowed PROXY to fall back");
        assert!(!reach(&core, b.port).await, "which says nothing about OTHER");
        assert_eq!(core.settings().on_failure[&meta.id]["PROXY"], "direct");
        // It survives a reload and a restart of the runtime.
        core.apply_profile(Some(meta.id.clone()), false).await.unwrap();
        let rt = core.dispatcher.runtime.load_full();
        let group = rt.registry.group("PROXY").unwrap();
        assert_eq!((group.on_failure(), group.policy_source()), (OnFailure::Direct, PolicySource::User));
        assert!(reach(&core, a.port).await);

        core.set_group_failure("PROXY", OnFailure::Reject).await.unwrap();
        assert!(!reach(&core, a.port).await);
        assert_eq!(core.settings().on_failure[&meta.id]["PROXY"], "reject");
        assert!(matches!(core.set_group_failure("NOPE", OnFailure::Direct).await, Err(CoreError::NotFound(_))));
        assert_eq!(b.hits(), 0);

        // Deleting the profile forgets its policies.
        core.delete_profile(&meta.id).await.unwrap();
        assert!(core.settings().on_failure.is_empty());
        core.shutdown().await;
    }
}

/// The system proxy as the core drives it, through the seam: every call is
/// recorded and answered from a script, nothing on this machine is read or
/// changed.
#[cfg(test)]
mod sysproxy_wiring_tests {
    use super::testing::*;
    use super::*;
    use crate::sysproxy::ServiceNote;
    use serde_json::json;

    fn calls(core: &Core) -> Vec<SysCall> {
        core.system_proxy_calls.lock().clone()
    }

    fn take(core: &Core) -> Vec<SysCall> {
        std::mem::take(&mut *core.system_proxy_calls.lock())
    }

    async fn until(what: impl Fn() -> bool) {
        for _ in 0..200 {
            if what() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out");
    }

    #[tokio::test]
    async fn p55_stop_during_start_recovers_without_new_takeover() {
        let dir = TempDir::new("stop-on-start");
        std::fs::write(dir.0.join("settings.json"), r#"{"sysProxy":true,"autoUpdate":false}"#).unwrap();
        let core = Core::start_observing(dir.0.clone(), LogBus::new(), None,
            &AtomicBool::new(true)).await.unwrap();
        assert!(!core.sysproxy_on());
        core.shutdown().await;
        assert_eq!(calls(&core), [SysCall::Recover]);
    }

    #[tokio::test]
    async fn startup_recovers_a_left_over_record_first_even_when_the_profile_fails() {
        let dir = TempDir::new("sys-recover");
        script_sysproxy(&dir, |s| {
            s.recover.push_back(Ok(Some(RestoreReport {
                had_record: true,
                restored: vec!["Wi-Fi".into()],
                left_alone: vec![ServiceNote { service: "Ethernet".into(), reason: "绕过列表已被改过".into() }],
                pending: vec!["iPhone USB".into()],
                ..Default::default()
            })))
        });
        let id = seed(&dir, "not a profile {{{");
        let core = start(&dir, json!({ "activeProfile": id, "sysProxy": true })).await;
        assert!(core.blocked().is_some());
        assert_eq!(calls(&core), [SysCall::Recover], "recovered, and not taken over while blocked");
        core.shutdown().await;
        assert_eq!(calls(&core), [SysCall::Recover], "nothing held, no record: nothing to restore");

        // A recover that fails does not stop the start; the wish is acted on.
        let dir = TempDir::new("sys-recover-err");
        script_sysproxy(&dir, |s| s.recover.push_back(Err(anyhow::anyhow!("系统代理没有完全恢复：「Wi-Fi」写入失败"))));
        let core = start(&dir, json!({ "sysProxy": true })).await;
        let port = core.mixed_port();
        assert_eq!(calls(&core), [SysCall::Recover, SysCall::TakeOver { port, force: false }]);
        assert!(core.sysproxy_on());
        core.shutdown().await;
    }

    #[tokio::test]
    async fn another_programs_proxy_is_refused_until_forced() {
        let dir = TempDir::new("sys-force");
        let core = start(&dir, json!({})).await;
        let port = core.mixed_port();
        take(&core);
        script_sysproxy(&dir, |s| s.take_over.push_back(Err(held_by_other())));
        let err = core.set_sysproxy(true, false).await.err().unwrap();
        assert!(matches!(err, CoreError::Conflict(_)), "{err:?}");
        assert!(err.message().contains("系统代理已被其他程序占用") && err.message().contains("10.0.0.2:3128"), "{}", err.message());
        assert!(err.message().contains("强制接管"));
        assert!(!core.sysproxy_on() && !core.settings().sys_proxy, "refused: nothing on, nothing saved");

        core.set_sysproxy(true, true).await.unwrap();
        assert!(core.sysproxy_on() && core.settings().sys_proxy);
        assert_eq!(take(&core), [SysCall::TakeOver { port, force: false }, SysCall::TakeOver { port, force: true }]);

        // Any other failure was rolled back by the module as a whole.
        core.set_sysproxy(false, false).await.unwrap();
        script_sysproxy(&dir, |s| s.take_over.push_back(Err(anyhow::anyhow!("-setwebproxy 失败：写入后复查不一致"))));
        let err = core.set_sysproxy(true, false).await.err().unwrap();
        assert!(matches!(err, CoreError::Internal(_)) && err.message().contains("已撤回"), "{err:?}");
        assert!(!core.sysproxy_on());
        assert_eq!(take(&core), [SysCall::Restore, SysCall::TakeOver { port, force: false }]);
        core.shutdown().await;
        assert!(calls(&core).is_empty(), "nothing held at exit");
    }

    #[tokio::test]
    async fn turning_off_restores_from_the_record_and_a_failure_is_reported() {
        let dir = TempDir::new("sys-off");
        let core = start(&dir, json!({ "sysProxy": true })).await;
        take(&core);
        core.set_sysproxy(false, false).await.unwrap();
        assert_eq!(take(&core), [SysCall::Restore]);
        assert!(!core.sysproxy_on() && !core.settings().sys_proxy);

        core.set_sysproxy(true, false).await.unwrap();
        script_sysproxy(&dir, |s| {
            s.restore.push_back(Err(anyhow::anyhow!("系统代理没有完全恢复：「Wi-Fi」写入失败。接管记录已保留，下次会再试")))
        });
        let err = core.set_sysproxy(false, false).await.err().unwrap();
        assert!(err.message().contains("接管记录已保留"), "{}", err.message());
        assert!(!core.sysproxy_on() && !core.settings().sys_proxy, "off as asked; the record finishes it later");
        take(&core);

        // At exit a record that is still there is restored again, though the
        // proxy is off. (In a test build only this file is ever written.)
        std::fs::write(dir.0.join(crate::sysproxy::RECORD_FILE), b"{}").unwrap();
        let started = Instant::now();
        core.shutdown().await;
        assert_eq!(take(&core), [SysCall::Restore]);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_port_change_moves_the_takeover_and_a_failure_leaves_it_off() {
        let dir = TempDir::new("sys-port");
        let core = start(&dir, json!({ "sysProxy": true })).await;
        take(&core);
        let new_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        core.set_inbound(Some(new_port), None).await.unwrap();
        assert_eq!(take(&core), [SysCall::TakeOver { port: new_port, force: false }]);
        assert!(core.sysproxy_on());

        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        script_sysproxy(&dir, |s| {
            s.take_over.push_back(Err(anyhow::anyhow!("-setsocksfirewallproxy 失败")));
            s.take_over.push_back(Err(anyhow::anyhow!("恢复也失败")));
        });
        let err = core.set_inbound(Some(other), None).await.err().unwrap();
        assert!(err.message().contains("没有指向 Ferry"), "{}", err.message());
        assert_eq!(take(&core), [SysCall::TakeOver { port: other, force: false }, SysCall::TakeOver { port: new_port, force: false }]);
        assert_eq!(core.mixed_port(), new_port);
        assert!(!core.sysproxy_on());

        // Without the system proxy a port change touches nothing.
        core.set_inbound(Some(other), None).await.unwrap();
        assert!(calls(&core).is_empty());
        core.shutdown().await;
    }

    #[tokio::test]
    async fn the_periodic_check_takes_in_new_services_and_takes_over_again_when_cleared() {
        let dir = TempDir::new("sys-check");
        let core = start(&dir, json!({ "sysProxy": true })).await;
        let port = core.mixed_port();
        take(&core);
        let mut last = String::new();
        script_sysproxy(&dir, |s| {
            s.reconcile.push_back(Ok(TakeoverReport { holding: true, applied: vec!["USB LAN".into()], ..Default::default() }));
            s.reconcile.push_back(Ok(TakeoverReport { holding: false, ..Default::default() }));
            s.reconcile.push_back(Err(anyhow::anyhow!("-listallnetworkservices 失败")));
            s.reconcile.push_back(Err(anyhow::anyhow!("-listallnetworkservices 失败")));
            s.reconcile.push_back(Ok(TakeoverReport { holding: false, ..Default::default() }));
            s.take_over.push_back(Ok(TakeoverReport { holding: true, ..Default::default() }));
            s.take_over.push_back(Err(held_by_other()));
        });
        core.check_sysproxy(&mut last).await;
        assert_eq!(take(&core), [SysCall::Reconcile { port }]);
        // Cleared from outside while still wanted: taken over again, without force.
        core.check_sysproxy(&mut last).await;
        assert_eq!(take(&core), [SysCall::Reconcile { port }, SysCall::TakeOver { port, force: false }]);
        assert!(core.sysproxy_on());
        // An error is remembered (logged once) and changes nothing.
        core.check_sysproxy(&mut last).await;
        assert!(last.contains("失败"));
        core.check_sysproxy(&mut last).await;
        assert!(core.sysproxy_on());
        take(&core);
        // Taking over again is refused: Ferry no longer holds it.
        core.check_sysproxy(&mut last).await;
        assert!(last.is_empty());
        assert_eq!(take(&core), [SysCall::Reconcile { port }, SysCall::TakeOver { port, force: false }]);
        assert!(!core.sysproxy_on());
        // Off: no checks at all.
        core.check_sysproxy(&mut last).await;
        assert!(calls(&core).is_empty());
        core.shutdown().await;

        // The loop runs on its own cadence while the proxy is on, and not
        // while it is off.
        let dir = TempDir::new("sys-cadence");
        script_sysproxy(&dir, |s| s.reconcile_every = Some(Duration::from_millis(40)));
        let core = start(&dir, json!({ "sysProxy": true })).await;
        let count = |core: &Core| calls(core).iter().filter(|c| matches!(c, SysCall::Reconcile { .. })).count();
        until(|| count(&core) >= 3).await;
        core.set_sysproxy(false, false).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let after = count(&core);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(count(&core), after, "no checks while off");
        core.shutdown().await;
    }

    #[tokio::test]
    async fn the_real_state_is_read_on_demand_only() {
        let dir = TempDir::new("sys-status");
        let core = start(&dir, json!({})).await;
        take(&core);
        let _ = core.tun_status();
        assert!(calls(&core).is_empty());
        script_sysproxy(&dir, |s| {
            s.status = Some(SysProxyStatus { record: true, holding: true, effective: true, ..Default::default() })
        });
        let status = core.sysproxy_status().await;
        assert!(status.effective);
        assert_eq!(take(&core), [SysCall::Status { port: core.mixed_port() }]);
        core.shutdown().await;
    }

    fn all_ours(effective: bool) -> SysProxyStatus {
        use crate::sysproxy::{ServiceState, ServiceStatus};
        let service = |name: &str, state| ServiceStatus { service: name.into(), state, detail: String::new(), recorded: true };
        SysProxyStatus {
            record: true,
            holding: true,
            effective,
            services: vec![service("Wi-Fi", ServiceState::Ours), service("USB LAN", ServiceState::Ours)],
            ..Default::default()
        }
    }

    /// 14.4/14.5: the system proxy's reported state follows what was read
    /// back from the system, and the switch alone never makes it effective.
    #[tokio::test]
    async fn the_feature_state_of_the_system_proxy_is_what_was_read_back() {
        use crate::features::Phase;
        let dir = TempDir::new("sys-features");
        let core = start(&dir, json!({})).await;
        take(&core);
        let state = |core: &Core| core.features().sys_proxy;
        assert_eq!((state(&core).configured, state(&core).state), (false, Phase::Off));
        assert!(calls(&core).is_empty(), "the status report runs no system command");

        // Taken over, nothing read back since: running, not effective.
        core.set_sysproxy(true, false).await.unwrap();
        take(&core);
        let running = state(&core);
        assert_eq!((running.configured, running.state, running.checked_ago), (true, Phase::Running, None));
        assert!(calls(&core).is_empty());

        // The read-back shows every service on Ferry: effective.
        script_sysproxy(&dir, |s| s.status = Some(all_ours(true)));
        core.sysproxy_status().await;
        let effective = state(&core);
        assert_eq!((effective.state, effective.checked_ago), (Phase::Effective, Some(0)));
        // One service changed by another program: partly failing.
        let mut changed = all_ours(true);
        changed.services[1].state = crate::sysproxy::ServiceState::Other;
        script_sysproxy(&dir, |s| s.status = Some(changed));
        core.sysproxy_status().await;
        assert_eq!(state(&core).state, Phase::Degraded);
        assert!(state(&core).reason.unwrap().contains("「USB LAN」被其他程序占用"));

        // Turning it off forgets the reading; a refused takeover is a failure
        // the user asked for, with the reason, until turned off.
        core.set_sysproxy(false, false).await.unwrap();
        assert_eq!(state(&core).state, Phase::Off);
        script_sysproxy(&dir, |s| s.take_over.push_back(Err(held_by_other())));
        assert!(matches!(core.set_sysproxy(true, false).await, Err(CoreError::Conflict(_))));
        let refused = state(&core);
        assert_eq!((refused.configured, refused.state), (true, Phase::Failed));
        assert!(refused.reason.unwrap().contains("10.0.0.2:3128"));
        // A read-back while not holding is not kept as evidence.
        core.sysproxy_status().await;
        assert_eq!(state(&core).state, Phase::Failed);
        core.set_sysproxy(false, false).await.unwrap();
        assert_eq!((state(&core).configured, state(&core).state), (false, Phase::Off));
        core.shutdown().await;
    }

    /// While Ferry holds the system proxy, the periodic check reads it back
    /// as well, so the state becomes effective without the GUI asking.
    #[tokio::test]
    async fn the_periodic_check_reads_the_system_proxy_back() {
        use crate::features::Phase;
        let dir = TempDir::new("sys-observe");
        script_sysproxy(&dir, |s| {
            s.reconcile_every = Some(Duration::from_millis(40));
            s.status = Some(all_ours(true));
        });
        let core = start(&dir, json!({ "sysProxy": true })).await;
        until(|| calls(&core).iter().any(|c| matches!(c, SysCall::Status { .. }))).await;
        until(|| core.features().sys_proxy.state == Phase::Effective).await;
        // The system's own proxy is somebody else's now: no longer effective.
        script_sysproxy(&dir, |s| s.status = Some(all_ours(false)));
        until(|| core.features().sys_proxy.state == Phase::Degraded).await;
        core.shutdown().await;
    }

    /// The other features, as far as they can be brought about here: TUN and
    /// strict mode cannot start without root, which must show as such.
    #[tokio::test]
    async fn the_other_features_report_what_they_observe() {
        use crate::features::Phase;
        let dir = TempDir::new("features");
        let core = start(&dir, json!({ "tun": true, "tunStrict": true })).await;
        let f = core.features();
        // No profile: pass-through, which is not "a configuration in effect".
        assert_eq!((f.config.configured, f.config.state), (false, Phase::Off));
        assert_eq!(f.listeners.state, Phase::Effective, "{:?}", f.listeners);
        assert_eq!(f.providers.state, Phase::Off);
        assert_eq!(f.service.state, if core.privileged { Phase::Effective } else { Phase::Off });
        if !core.privileged {
            // Asked for, refused for lack of rights: failed, never "on".
            assert_eq!((f.tun.configured, f.tun.state), (true, Phase::Failed));
            assert!(f.tun.reason.as_deref().unwrap().contains("管理员权限"));
            assert_eq!((f.strict.configured, f.strict.state), (true, Phase::Failed));
        }

        // A profile with a group that cannot carry anything: partly failing.
        let yaml = "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                    proxy-groups:\n  - {name: DEAD, type: select, proxies: [odd]}\n\
                    rules:\n  - MATCH,DIRECT\n";
        core.import_profile(None, None, Some(yaml.into())).await.unwrap();
        let config = core.features().config;
        assert_eq!((config.configured, config.state), (true, Phase::Degraded));
        assert!(config.reason.unwrap().contains("「DEAD」"));
        let plain = core.import_profile(None, None, Some("rules:\n  - MATCH,DIRECT\n".into())).await.unwrap();
        core.activate_profile(&plain.id).await.unwrap();
        let config = core.features().config;
        assert_eq!(config.state, Phase::Effective, "{config:?}");
        core.shutdown().await;
    }
}

/// The DNS layer wired into the core: policies, proxy-server resolvers,
/// respect-rules, fallback filter, IPv6, the API.
#[cfg(all(test, feature = "full"))]
#[path = "dns_tests.rs"]
mod dns_tests;

/// Section 十五 of the task list: scenarios over whole cores (all nodes
/// dead, refused updates, DNS failure, broken profiles, network change).
#[cfg(all(test, feature = "full"))]
#[path = "scenario_tests.rs"]
mod scenario_tests;

/// P5 item 02: updates nobody confirmed (the automatic update) and the
/// compatibility check.
#[cfg(all(test, feature = "full"))]
#[path = "update_tests.rs"]
mod update_tests;

/// P5 item 06: what each IPv6 policy does, `block` in particular.
#[cfg(all(test, feature = "full"))]
#[path = "p5_ipv6_tests.rs"]
mod p5_ipv6_tests;

/// P5 items 01 and 03: the actual exit behind an unusable rule set, a
/// saved selection that is gone, a filter that cannot be read.
#[cfg(all(test, feature = "full"))]
#[path = "p5_routing_tests.rs"]
mod p5_routing_tests;


#[cfg(all(test, feature = "full"))]
#[path = "p5_inbound_tests.rs"]
mod p5_inbound_tests;

#[cfg(all(test, feature = "full"))]
#[path = "p5_store_tests.rs"]
mod p5_store_tests;

#[cfg(all(test, feature = "full"))]
#[tokio::test]
async fn interrupted_active_removal_keeps_the_selection_until_the_index_commits() {
    use testing::*;
    for removed in [false, true] {
        let dir = TempDir::new("interrupted-removal");
        let core = start(&dir, serde_json::json!({})).await;
        let a = core.import_profile(None, None, Some("rules:\n  - MATCH,REJECT\n".into())).await.unwrap();
        core.shutdown().await;
        let file = dir.0.join("settings.json");
        let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        doc["removingProfile"] = serde_json::json!(a.id);
        std::fs::write(&file, doc.to_string()).unwrap();
        if removed { core.profiles.remove(&a.id).unwrap(); }
        let reopened = Core::start(dir.0.clone(), LogBus::new(), None).await.unwrap();
        assert_eq!(reopened.active_profile(), (!removed).then_some(a.id));
        assert!(reopened.blocked().is_none());
        assert!(serde_json::from_slice::<serde_json::Value>(&std::fs::read(file).unwrap()).unwrap().get("removingProfile").is_none());
        reopened.shutdown().await;
    }
}

#[cfg(test)]
mod audit_regressions {
    use super::*;
    use super::testing::{start, seed, TempDir, free_port};
    use serde_json::json;

    const PROFILE: &str = "proxy-groups:\n  - {name: Choice, type: select, proxies: [REJECT, DIRECT]}\nrules: ['MATCH,REJECT']\n";

    #[tokio::test]
    async fn audit_shutdown_releases_core_and_port_after_reload() {
        let dir = TempDir::new("audit-drain");
        let id = seed(&dir, PROFILE);
        let core = start(&dir, json!({"activeProfile": id})).await;
        let port = core.mixed_port();
        let weak = Arc::downgrade(&core);
        for _ in 0..12 {
            core.set_custom_rules(vec!["DOMAIN,example.invalid,REJECT".into()]).await.unwrap();
        }
        tokio::join!(core.shutdown(), core.shutdown());
        drop(core);
        tokio::time::timeout(Duration::from_secs(1), async {
            while weak.strong_count() != 0 { tokio::task::yield_now().await; }
        }).await.expect("a stopped core must have no owners");
        let _listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST,port)).await.unwrap();
    }

    #[tokio::test]
    async fn audit_shutdown_rejects_new_listener() {
        let dir = TempDir::new("audit-no-restart");
        let core = start(&dir, json!({})).await;
        core.shutdown().await;
        assert!(core.set_inbound(Some(free_port()), None).await.is_err());
    }

    #[tokio::test]
    async fn audit_failed_group_save_preserves_live_state() {
        let dir = TempDir::new("audit-save");
        let id = seed(&dir, PROFILE);
        let core = start(&dir, json!({"activeProfile": id})).await;
        let rt = core.dispatcher.runtime.load_full();
        let g = rt.registry.group("Choice").unwrap();
        assert_eq!(g.now(), "REJECT");
        let path = dir.0.join("settings.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(path).unwrap();
        assert!(core.select("Choice","DIRECT").is_err());
        assert_eq!(g.now(), "REJECT");
        assert!(core.set_group_failure("Choice", OnFailure::Direct).await.is_err());
        core.shutdown().await;
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn p55_repeated_tun_off_preserves_connections() {
        use ferry_common::{InboundKind, Network, Session, Target};
        let dir = TempDir::new("tun-no-change");
        let core = start(&dir, json!({})).await;
        let flow = Session::new(Network::Udp, InboundKind::Tun,
            "192.0.2.1:41004".parse().unwrap(), Target::from_host_port("192.0.2.9", 3478));
        let conn = core.stats.track(flow, vec!["test".into()], "MATCH".into(), "test".into());
        for _ in 0..2 {
            core.set_tun(false).await.unwrap();
            assert!(!conn.is_closed());
        }
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_selection_during_reload_cannot_cross_profiles() {
        let dir = TempDir::new("audit-select");
        let id = seed(&dir, PROFILE);
        let core = start(&dir, json!({"activeProfile": id})).await;
        let turn = core.reload_lock.lock().await;
        assert!(core.reloading());
        assert!(matches!(core.set_group_failure("Choice", OnFailure::Reject).await, Err(CoreError::Conflict(_))));
        assert!(matches!(core.select("Choice","DIRECT"), Err(CoreError::Conflict(_))));
        drop(turn);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_proxy_off_survives_disk_failure_and_warns() {
        let dir = TempDir::new("audit-disable");
        let core = start(&dir, json!({})).await;
        core.set_sysproxy(true, false).await.unwrap();
        let path = dir.0.join("settings.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(path).unwrap();
        assert!(core.set_sysproxy(false, false).await.is_err());
        assert!(!core.sysproxy_on() && !core.settings().sys_proxy);
        core.change_sysproxy(true, false, true).await.unwrap();
        assert!(!core.sysproxy_on());
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_failed_proxy_save_undoes_new_takeover() {
        let dir = TempDir::new("audit-rollback");
        let core = start(&dir, json!({})).await;
        let path = dir.0.join("settings.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(path).unwrap();
        core.system_proxy_calls.lock().clear();
        assert!(core.set_sysproxy(true, false).await.is_err());
        assert!(!core.sysproxy_on() && !core.settings().sys_proxy);
        assert!(matches!(&core.system_proxy_calls.lock()[..], [SysCall::TakeOver { .. }, SysCall::Restore]));
        assert!(core.set_auto_update(true).is_err());
        assert!(!core.auto_update());
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_stale_download_cannot_replace_new_runtime() {
        let dir = TempDir::new("audit-stale");
        let id = seed(&dir, PROFILE);
        let core = start(&dir, json!({"activeProfile": id})).await;
        let old = core.dispatcher.runtime.load_full();
        core.set_custom_rules(vec!["DOMAIN,example.invalid,REJECT".into()]).await.unwrap();
        let current = core.dispatcher.runtime.load_full();
        assert!(matches!(core.reload_staged(&old, Default::default()).await, Err(CoreError::Conflict(_))));
        assert!(Arc::ptr_eq(&current, &core.dispatcher.runtime.load_full()));
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_shutdown_closes_unfinished_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = TempDir::new("audit-handshake");
        let core = start(&dir, json!({})).await;
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, core.mixed_port())).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        core.shutdown().await;
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut reply)).await.unwrap().unwrap();
        assert_eq!(n, 0);
    }
}

#[test]
fn audit_reissue_control_secret_after_unsafe_file_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = testing::TempDir::new("audit-key");
    let path = dir.0.join("secret");
    let previous = load_or_create_secret(&dir.0, None).unwrap();
    assert!(load_or_create_secret(&dir.0, None).unwrap() == previous);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_or_create_secret(&dir.0, None).unwrap() != previous);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}
