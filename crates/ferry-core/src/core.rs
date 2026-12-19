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

use crate::config::Profile;
use crate::dispatcher::{Dispatcher, Mode, Names, Runtime};
use crate::geoip::GeoIp;
use crate::inbound::{self, MixedListener};
use crate::loader::{self, LoadContext, PendingSet};
use crate::logbus::LogBus;
use crate::profiles::{download_any, download_any_with_info, ProfileMeta, ProfileStore, SubscriptionInfo};
use crate::proxies::{Group, GroupKind};
use crate::stats::Stats;
use crate::{fsutil, sysproxy};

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
    /// With TUN on, also steer into the tunnel what would leave around it
    /// (sockets bound to a physical interface's address).
    pub tun_strict: bool,
    /// The user's own rules, placed before the active profile's.
    pub custom_rules: Vec<String>,
    pub active_profile: Option<String>,
    /// Re-download subscriptions on their own schedule.
    pub auto_update: bool,
    /// Profile id -> group name -> chosen member.
    pub selected: HashMap<String, HashMap<String, String>>,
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
            custom_rules: Vec::new(),
            active_profile: None,
            auto_update: true,
            selected: HashMap::new(),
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
    /// Whether strict mode is asked for.
    pub strict: bool,
    /// Whether the firewall rules of strict mode are loaded right now. They
    /// outlive a crash on purpose, so this can be true while `running` is not.
    #[serde(rename = "rulesLoaded")]
    pub rules_loaded: bool,
    /// Why strict mode switched itself off, if it did.
    #[serde(rename = "strictError", skip_serializing_if = "Option::is_none")]
    pub strict_error: Option<String>,
}

#[derive(Debug)]
pub enum CoreError {
    BadRequest(String),
    NotFound(String),
    Forbidden(String),
    Internal(String),
}

impl CoreError {
    pub fn message(&self) -> &str {
        match self {
            CoreError::BadRequest(m) | CoreError::NotFound(m) | CoreError::Forbidden(m) | CoreError::Internal(m) => m,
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
    settings: Mutex<Settings>,
    /// One dialer for the whole run: it remembers which address of each
    /// proxy server works best, and that must survive profile reloads.
    dialer: Dialer,
    geoip: Mutex<Option<Arc<GeoIp>>>,
    listener: tokio::sync::Mutex<Option<MixedListener>>,
    listener_error: Mutex<Option<String>>,
    /// Health checks and downloads belonging to the current runtime.
    background: Mutex<Vec<JoinHandle<()>>>,
    reload_lock: tokio::sync::Mutex<()>,
    sysproxy_on: AtomicBool,
    tun_status: Mutex<TunStatus>,
    /// The user's own rules that the last load could not use, with reasons.
    custom_skipped: Mutex<Vec<String>>,
    /// Why strict mode switched itself off; cleared when it is turned on again.
    strict_error: Mutex<Option<String>>,
    #[cfg(feature = "full")]
    dns: Arc<ferry_dns::Dns>,
    /// The TUN device lives in the same network as the fake-IP pool.
    #[cfg(feature = "full")]
    fake_ip_range: String,
    #[cfg(feature = "full")]
    tun: tokio::sync::Mutex<Option<ferry_tun::TunHandle>>,
}

#[cfg(feature = "full")]
impl crate::dispatcher::FakeIp for ferry_dns::Dns {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        ferry_dns::Dns::is_fake_ip(self, ip)
    }
    fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
        ferry_dns::Dns::fake_to_domain(self, ip)
    }
}

/// Builds the DNS layer from the profile's `dns:` section. It is created once
/// per process: the fake-IP pool has to outlive profile reloads, because
/// applications keep using the fake addresses they were already given.
#[cfg(feature = "full")]
fn make_dns(profile: &Profile) -> (Arc<ferry_dns::Dns>, String) {
    let mut cfg = ferry_dns::DnsConfig::default();
    if !profile.dns.nameserver.is_empty() {
        cfg.nameservers = profile.dns.nameserver.clone();
    }
    if !profile.dns.default_nameserver.is_empty() {
        cfg.default_nameservers = profile.dns.default_nameserver.clone();
    }
    if let Some(range) = profile.dns.fake_ip_range.as_ref().filter(|r| !r.is_empty()) {
        cfg.fake_ip_range = range.clone();
    }
    cfg.fake_ip_filter.extend(profile.dns.fake_ip_filter.iter().cloned());
    cfg.ipv6 = profile.dns.ipv6.unwrap_or(false);
    let range = cfg.fake_ip_range.clone();
    match ferry_dns::Dns::new(cfg) {
        Ok(dns) => (dns, range),
        Err(e) => {
            warn!("订阅里的 DNS 设置无法使用（{e}），改用默认 DNS");
            let fallback = ferry_dns::DnsConfig::default();
            let range = fallback.fake_ip_range.clone();
            (ferry_dns::Dns::new(fallback).expect("the default DNS configuration is valid"), range)
        }
    }
}

fn load_settings(dir: &std::path::Path) -> Settings {
    match std::fs::read(dir.join("settings.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            eprintln!("settings.json 无法解析，使用默认设置：{e}");
            Settings::default()
        }),
        Err(_) => Settings::default(),
    }
}

/// The API secret. It is rewritten on every start so that its owner and mode
/// are right even if they were changed, or the service was reinstalled for
/// another user.
fn load_or_create_secret(dir: &std::path::Path, owner: Option<u32>) -> anyhow::Result<String> {
    let path = dir.join("secret");
    let secret = std::fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 16)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    fsutil::write_private_for(&path, secret.as_bytes(), owner)?;
    Ok(secret)
}

impl Core {
    /// `owner_uid` matters only when running as root: the user the API secret
    /// is handed to.
    pub async fn start(dir: PathBuf, logs: Arc<LogBus>, owner_uid: Option<u32>) -> anyhow::Result<Arc<Core>> {
        fsutil::create_dir_all(&dir)?;
        // SAFETY: geteuid has no preconditions.
        let privileged = unsafe { libc::geteuid() } == 0;
        if privileged && !fsutil::root_only_dir(&dir)? {
            anyhow::bail!(
                "以管理员权限运行时，数据目录 {} 必须归 root 所有且别人不可写；否则其他程序可以借它让内核改写系统文件。请用「安装服务」来启用管理员模式",
                dir.display()
            );
        }
        let settings = load_settings(&dir);
        let secret = load_or_create_secret(&dir, owner_uid.filter(|_| privileged))?;
        logs.set_level(&settings.log_level);
        let profiles = ProfileStore::open(&dir.join("profiles"))?;
        let stats = Arc::new(Stats::default());

        #[cfg(feature = "full")]
        let (dns, fake_ip_range) = {
            let first = settings
                .active_profile
                .as_ref()
                .and_then(|id| profiles.read(id).ok())
                .and_then(|text| Profile::parse(&text).ok())
                .unwrap_or_default();
            make_dns(&first)
        };
        #[cfg(feature = "full")]
        let names = Names { resolver: dns.clone(), fake: Some(dns.clone()) };
        #[cfg(not(feature = "full"))]
        let names = Names { resolver: Arc::new(ferry_common::SystemResolver), fake: None };

        let dialer = Dialer::new(names.resolver.clone());
        // Restored entries are trusted like fresh ones: for half an hour, or
        // until a connection to the preferred address fails.
        if let Ok(bytes) = std::fs::read(dir.join("addresses.json")) {
            let saved: HashMap<String, Vec<String>> = serde_json::from_slice(&bytes).unwrap_or_default();
            for (host, ips) in saved {
                let order: Vec<IpAddr> = ips.iter().filter_map(|ip| ip.parse().ok()).collect();
                dialer.prefer(&host, order);
            }
        }
        let dispatcher = Arc::new(Dispatcher::new(names, stats.clone()));
        dispatcher.set_mode(Mode::parse(&settings.mode).unwrap_or(Mode::Rule));

        let want_sysproxy = settings.sys_proxy;
        let want_tun = settings.tun;
        let active = settings.active_profile.clone();
        let core = Arc::new(Core {
            dir,
            secret,
            started: Instant::now(),
            privileged,
            dispatcher,
            stats,
            logs,
            profiles,
            custom_skipped: Mutex::new(Vec::new()),
            strict_error: Mutex::new(None),
            tun_status: Mutex::new(TunStatus {
                enabled: want_tun,
                strict: settings.tun_strict,
                ..Default::default()
            }),
            settings: Mutex::new(settings),
            dialer,
            geoip: Mutex::new(None),
            listener: tokio::sync::Mutex::new(None),
            listener_error: Mutex::new(None),
            background: Mutex::new(Vec::new()),
            reload_lock: tokio::sync::Mutex::new(()),
            sysproxy_on: AtomicBool::new(false),
            #[cfg(feature = "full")]
            dns,
            #[cfg(feature = "full")]
            fake_ip_range,
            #[cfg(feature = "full")]
            tun: tokio::sync::Mutex::new(None),
        });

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
                core.tun_status.lock().rules_loaded = ferry_tun::strict_active(&core.dir);
            } else {
                core.clear_strict_rules();
            }
        }

        if let Err(e) = core.apply_profile(active, false).await {
            error!("载入订阅失败，先以全部直连运行：{}", e.message());
            let _ = core.apply_profile(None, false).await;
        }
        core.restart_listener().await;
        tokio::spawn(auto_update(core.clone()));
        tokio::spawn(trim_memory());
        #[cfg(feature = "full")]
        tokio::spawn(keep_tun_up(core.clone()));
        #[cfg(feature = "full")]
        tokio::spawn(watch_self_capture(core.clone()));
        if want_sysproxy {
            if let Err(e) = core.set_sysproxy(true).await {
                warn!("恢复系统代理失败：{}", e.message());
            }
        }
        if want_tun {
            if let Err(e) = core.set_tun(true).await {
                warn!("恢复 TUN 模式失败：{}", e.message());
            }
        }
        Ok(core)
    }

    // ------------------------------------------------------------ settings

    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    fn update_settings(&self, change: impl FnOnce(&mut Settings)) {
        let snapshot = {
            let mut s = self.settings.lock();
            change(&mut s);
            s.clone()
        };
        match serde_json::to_vec_pretty(&snapshot) {
            Ok(bytes) => {
                if let Err(e) = fsutil::write(&self.dir.join("settings.json"), &bytes) {
                    warn!("设置没能保存：{e}");
                }
            }
            Err(e) => warn!("设置没能保存：{e}"),
        }
    }

    pub fn mixed_port(&self) -> u16 {
        self.settings.lock().mixed_port
    }

    pub fn set_mode(&self, mode: Mode) {
        self.dispatcher.set_mode(mode);
        self.update_settings(|s| s.mode = mode.as_str().to_string());
        self.stats.close_all();
        info!("模式切换为 {}", mode.as_str());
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
        self.update_settings(|s| s.custom_rules = lines);
        let active = self.active_profile();
        self.apply_profile(active, false).await?;
        Ok(self.custom_skipped.lock().clone())
    }

    pub fn set_auto_update(&self, enable: bool) {
        self.update_settings(|s| s.auto_update = enable);
    }

    pub fn set_log_level(&self, level: &str) -> CoreResult<()> {
        if !self.logs.set_level(level) {
            return Err(CoreError::BadRequest(format!("不认识的日志级别：{level}")));
        }
        self.update_settings(|s| s.log_level = level.to_ascii_lowercase());
        Ok(())
    }

    pub async fn set_inbound(self: &Arc<Self>, port: Option<u16>, allow_lan: Option<bool>) -> CoreResult<()> {
        if port == Some(0) {
            return Err(CoreError::BadRequest("端口不能是 0".into()));
        }
        self.update_settings(|s| {
            if let Some(p) = port {
                s.mixed_port = p;
            }
            if let Some(lan) = allow_lan {
                s.allow_lan = lan;
            }
        });
        self.restart_listener().await;
        if let Some(e) = self.listener_error() {
            return Err(CoreError::Internal(e));
        }
        if self.sysproxy_on.load(Ordering::Relaxed) {
            sysproxy::enable(self.mixed_port()).await?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ listener

    pub fn listener_error(&self) -> Option<String> {
        self.listener_error.lock().clone()
    }

    pub async fn restart_listener(self: &Arc<Self>) {
        let (port, allow_lan) = {
            let s = self.settings.lock();
            (s.mixed_port, s.allow_lan)
        };
        let ip = if allow_lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        let mut slot = self.listener.lock().await;
        *slot = None;
        // The old accept loop releases the port a moment after it is aborted.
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

    /// Saves which address of each proxy server tested best, so a restart
    /// does not begin from the first address DNS happens to return.
    pub fn save_addresses(&self) {
        let map: std::collections::BTreeMap<String, Vec<String>> = self
            .dialer
            .preferences()
            .into_iter()
            .map(|(host, ips)| (host, ips.iter().map(|ip| ip.to_string()).collect()))
            .collect();
        if let Ok(bytes) = serde_json::to_vec_pretty(&map) {
            if let Err(e) = fsutil::write(&self.dir.join("addresses.json"), &bytes) {
                warn!("服务器地址优选结果没能保存：{e}");
            }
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

    /// Loads profile `id` (or an empty all-direct configuration for `None`)
    /// and makes it the running one.
    pub async fn apply_profile(self: &Arc<Self>, id: Option<String>, close_connections: bool) -> CoreResult<()> {
        let _guard = self.reload_lock.lock().await;
        let profile = match &id {
            Some(id) => {
                let text = self.profiles.read(id).map_err(|e| CoreError::NotFound(format!("{e:#}")))?;
                Profile::parse(&text).map_err(|e| CoreError::BadRequest(format!("{e:#}")))?
            }
            None => Profile::default(),
        };
        let selected = id
            .as_ref()
            .and_then(|id| self.settings.lock().selected.get(id).cloned())
            .unwrap_or_default();
        let extra_rules = self.settings.lock().custom_rules.clone();
        let loaded = loader::load(
            &profile,
            &LoadContext {
                dir: &self.dir,
                dialer: self.dialer(),
                geoip: self.geoip(),
                selected: &selected,
                extra_rules: &extra_rules,
            },
        );
        *self.custom_skipped.lock() = loaded.custom_skipped.clone();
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
        }
        self.update_settings(|s| s.active_profile = id.clone());
        match id.as_ref().and_then(|id| self.profiles.get(id)) {
            Some(meta) => info!(
                "已载入订阅「{}」：{} 个节点，{} 个代理组，{} 条规则",
                meta.name,
                runtime.registry.node_order.len().saturating_sub(3),
                runtime.registry.group_order.len(),
                runtime.rules.rules().len()
            ),
            None => info!("当前没有订阅，所有连接直连"),
        }

        // Parsing a large profile allocates several times what the result
        // keeps; hand the difference back to the system instead of holding it.
        let geox = profile.geox_url.mmdb.clone();
        drop(profile);
        release_free_memory();
        // The caller (an import or update request) still holds the profile
        // text at this point; ask again once it has let go.
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            release_free_memory();
        });

        let mut tasks = vec![tokio::spawn(health_checks(self.clone(), runtime))];
        if !loaded.pending_sets.is_empty() || loaded.wants_geoip {
            tasks.push(tokio::spawn(fetch_assets(self.clone(), loaded.pending_sets, loaded.wants_geoip, geox)));
        }
        *self.background.lock() = tasks;
        Ok(())
    }

    /// `apply_profile` behind a boxed future, for callers that are themselves
    /// spawned by `apply_profile` (the compiler cannot name a future type that
    /// contains itself).
    fn apply_profile_boxed(
        self: Arc<Self>,
        id: Option<String>,
        close_connections: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = CoreResult<()>> + Send>> {
        Box::pin(async move { self.apply_profile(id, close_connections).await })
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
        let url = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        let (content, info) = match (content, &url) {
            (Some(text), _) => (text, SubscriptionInfo::default()),
            (None, Some(url)) => self.download_profile(url).await?,
            (None, None) => return Err(CoreError::BadRequest("需要订阅地址或配置内容".into())),
        };
        let meta = self
            .profiles
            .add(name, url, &content, &info)
            .map_err(|e| CoreError::BadRequest(explain_profile_error(&content, &e)))?;
        if self.active_profile().is_none() {
            self.apply_profile(Some(meta.id.clone()), true).await?;
        }
        Ok(meta)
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

    pub async fn update_profile(self: &Arc<Self>, id: &str) -> CoreResult<ProfileMeta> {
        let meta = self.profiles.get(id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
        let url = meta.url.ok_or_else(|| CoreError::BadRequest("这个订阅是从本地文件导入的，没有地址可更新".into()))?;
        let (content, info) = self.download_profile(&url).await?;
        let meta = self
            .profiles
            .replace(id, &content, &info)
            .map_err(|e| CoreError::BadRequest(explain_profile_error(&content, &e)))?;
        if self.active_profile().as_deref() == Some(id) {
            self.apply_profile(Some(id.to_string()), false).await?;
        }
        Ok(meta)
    }

    pub async fn activate_profile(self: &Arc<Self>, id: &str) -> CoreResult<()> {
        if self.profiles.get(id).is_none() {
            return Err(CoreError::NotFound("没有这个订阅".into()));
        }
        self.apply_profile(Some(id.to_string()), true).await
    }

    pub async fn delete_profile(self: &Arc<Self>, id: &str) -> CoreResult<()> {
        self.profiles.remove(id).map_err(|e| CoreError::NotFound(format!("{e:#}")))?;
        self.update_settings(|s| {
            s.selected.remove(id);
        });
        if self.active_profile().as_deref() == Some(id) {
            self.apply_profile(None, true).await?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ proxies

    /// Chooses a member of a selector group and remembers the choice.
    pub fn select(&self, group: &str, member: &str) -> CoreResult<()> {
        let rt = self.dispatcher.runtime.load();
        let g = rt.registry.group(group).ok_or_else(|| CoreError::NotFound(format!("没有名为 {group} 的代理组")))?;
        if g.kind != GroupKind::Selector {
            return Err(CoreError::BadRequest(format!("{group} 是自动选择的代理组，不能手动切换")));
        }
        if !g.select(member) {
            return Err(CoreError::BadRequest(format!("{group} 里没有 {member}")));
        }
        if let Some(profile) = self.active_profile() {
            self.update_settings(|s| {
                s.selected.entry(profile).or_default().insert(group.to_string(), member.to_string());
            });
        }
        // Connections already going through the group keep their old node
        // otherwise, which makes a switch look like it did nothing.
        self.stats.close_where(|c| c.chains.iter().any(|name| name == group));
        Ok(())
    }

    // ------------------------------------------------------------ system proxy

    pub fn sysproxy_on(&self) -> bool {
        self.sysproxy_on.load(Ordering::Relaxed)
    }

    pub async fn set_sysproxy(&self, enable: bool) -> CoreResult<()> {
        if enable {
            if let Some(e) = self.listener_error() {
                return Err(CoreError::Internal(format!("本地端口没有起来，不能把系统代理指过去：{e}")));
            }
            sysproxy::enable(self.mixed_port()).await?;
        } else {
            sysproxy::disable().await?;
        }
        self.sysproxy_on.store(enable, Ordering::Relaxed);
        self.update_settings(|s| s.sys_proxy = enable);
        info!("系统代理已{}", if enable { "开启" } else { "关闭" });
        Ok(())
    }

    // ------------------------------------------------------------ TUN

    pub fn tun_status(&self) -> TunStatus {
        let mut status = self.tun_status.lock().clone();
        status.strict_error = self.strict_error.lock().clone();
        status
    }

    /// Removes strict mode's firewall rules if any are loaded.
    #[cfg(feature = "full")]
    fn clear_strict_rules(&self) {
        if !self.privileged {
            return; // only the service can have loaded them
        }
        match ferry_tun::strict_clear(&self.dir) {
            Ok(true) => info!("严格模式的防火墙规则已移除"),
            Ok(false) => {}
            Err(e) => error!("严格模式的防火墙规则没能移除（重启电脑可以清除）：{e}"),
        }
        self.tun_status.lock().rules_loaded = ferry_tun::strict_active(&self.dir);
    }

    /// Turns strict mode on or off. With TUN running the tunnel is restarted
    /// so that the change takes effect at once.
    #[cfg(feature = "full")]
    pub async fn set_tun_strict(self: &Arc<Self>, strict: bool) -> CoreResult<()> {
        if self.settings.lock().tun_strict == strict {
            return Ok(());
        }
        self.update_settings(|s| s.tun_strict = strict);
        self.tun_status.lock().strict = strict;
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
            return self.set_tun(true).await;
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

    #[cfg(feature = "full")]
    pub async fn set_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        if enable && !self.privileged {
            let message = "TUN 模式需要管理员权限：请先在设置里安装服务".to_string();
            self.tun_status.lock().error = Some(message.clone());
            return Err(CoreError::Forbidden(message));
        }
        // The user's wish is recorded first: if starting fails for a reason
        // that can pass (no network yet at boot), `keep_tun_up` keeps trying.
        self.update_settings(|s| s.tun = enable);
        let mut slot = self.tun.lock().await;
        // A stack that stopped by itself has already undone its changes;
        // clear it out so that it can be started again.
        if slot.as_ref().is_some_and(|handle| !handle.is_running()) {
            if let Some(dead) = slot.take() {
                let _ = dead.shutdown().await;
            }
        }
        if enable {
            if slot.is_none() {
                // The rollback record must be where `recover` looks at startup.
                let strict = self.settings.lock().tun_strict;
                let options = ferry_tun::TunOptions {
                    address: self.fake_ip_range.clone(),
                    state_dir: self.dir.clone(),
                    strict,
                    ..Default::default()
                };
                match ferry_tun::start(options, self.dispatcher.clone(), self.dns.clone()).await {
                    Ok(handle) => {
                        let device = handle.device_name().to_string();
                        info!("TUN 模式已开启，虚拟网卡 {device}{}", if strict { "，严格模式" } else { "" });
                        *self.tun_status.lock() = TunStatus {
                            enabled: true,
                            running: true,
                            device: Some(device),
                            error: None,
                            strict,
                            rules_loaded: ferry_tun::strict_active(&self.dir),
                            strict_error: None,
                        };
                        *slot = Some(handle);
                    }
                    Err(e) => {
                        let message = format!("TUN 启动失败：{e}");
                        error!("{message}");
                        *self.tun_status.lock() = TunStatus {
                            enabled: true,
                            running: false,
                            device: None,
                            error: Some(message.clone()),
                            strict,
                            rules_loaded: ferry_tun::strict_active(&self.dir),
                            strict_error: None,
                        };
                        return Err(CoreError::Internal(message));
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
            let strict = self.settings.lock().tun_strict;
            let rules_loaded = self.tun_status.lock().rules_loaded;
            *self.tun_status.lock() = TunStatus { strict, rules_loaded, ..Default::default() };
        }
        drop(slot);
        // Connections opened under the other capture mode would hang.
        self.stats.close_all();
        Ok(())
    }

    #[cfg(not(feature = "full"))]
    pub async fn set_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        if enable {
            return Err(CoreError::BadRequest("这个构建不包含 TUN 模式".into()));
        }
        Ok(())
    }

    // ------------------------------------------------------------ shutdown

    /// Puts the system back the way it was: TUN routes and DNS, system proxy.
    /// The saved settings keep the user's wishes for the next start.
    pub async fn shutdown(&self) {
        #[cfg(feature = "full")]
        if let Some(handle) = self.tun.lock().await.take() {
            if let Err(e) = handle.shutdown().await {
                warn!("退出时恢复 TUN 网络设置出错：{e}");
            }
        }
        // A deliberate exit ends strict mode too; only a crash leaves it on.
        #[cfg(feature = "full")]
        self.clear_strict_rules();
        if self.sysproxy_on.swap(false, Ordering::Relaxed) {
            if let Err(e) = sysproxy::disable().await {
                warn!("退出时关闭系统代理出错：{e:#}");
            }
        }
        *self.listener.lock().await = None;
        self.stats.close_all();
        self.save_addresses();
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
        core.dispatcher.self_capture.notified().await;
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
        tokio::time::sleep(Duration::from_secs(5)).await;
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
        tokio::time::sleep(Duration::from_secs(10)).await;
        if !core.privileged || !core.settings.lock().tun {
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
        if let Err(e) = core.set_tun(true).await {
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
async fn trim_memory() {
    const WORTH_TRIMMING: u64 = 24 * 1024 * 1024;
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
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
    const RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
    let mut last_attempt: HashMap<String, Instant> = HashMap::new();
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
        if core.auto_update() {
            for meta in core.profiles.list() {
                if meta.url.is_none() || !update_due(meta.updated(), meta.update_interval_hours, time::OffsetDateTime::now_utc()) {
                    continue;
                }
                if last_attempt.get(&meta.id).is_some_and(|t| t.elapsed() < RETRY_AFTER) {
                    continue;
                }
                last_attempt.insert(meta.id.clone(), Instant::now());
                match core.update_profile(&meta.id).await {
                    Ok(updated) => info!("订阅「{}」已自动更新，{} 个节点", updated.name, updated.node_count),
                    Err(e) => warn!("订阅「{}」自动更新失败，半小时后再试：{}", meta.name, e.message()),
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(300)).await;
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
        assert!(!s.auto_update && s.mixed_port == 7890);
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
    let mut rule_targets: Vec<&str> = runtime.rules.rules().iter().map(|r| &*r.target).collect();
    rule_targets.sort_unstable();
    rule_targets.dedup();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut due: Vec<Option<Instant>> = vec![Some(Instant::now()); groups.len()];
    loop {
        let roots = match core.dispatcher.mode() {
            Mode::Rule => rule_targets.clone(),
            Mode::Global => vec![crate::proxies::GLOBAL],
            Mode::Direct => Vec::new(),
        };
        let in_use = runtime.registry.groups_in_use(roots);
        let mut tested = false;
        for (i, group) in groups.iter().enumerate() {
            if in_use.contains(&group.name) && due[i].is_some_and(|t| Instant::now() >= t) {
                runtime.registry.test_group(group, &group.url, Duration::from_secs(5)).await;
                tested = true;
                // interval 0 means "test once".
                due[i] = (group.interval > 0).then(|| Instant::now() + Duration::from_secs(group.interval.max(30)));
            }
        }
        if tested {
            core.save_addresses();
        }
        if due.iter().all(Option::is_none) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Downloads rule sets that are missing or stale and, if needed, the GeoIP
/// database. Rule sets are swapped in place; a new database needs a reload.
async fn fetch_assets(core: Arc<Core>, pending: Vec<PendingSet>, wants_geoip: bool, geox_url: Option<String>) {
    // Let the listener come up so downloads can fall back to the proxy.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let via = core.listener_error().is_none().then(|| core.mixed_port());

    futures_util::stream::iter(pending)
        .for_each_concurrent(4, |p| {
            let core = core.clone();
            async move {
                match download_any(&p.url, via, Duration::from_secs(30)).await {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        match loader::provider_lines(&text, p.format.as_deref()) {
                            Ok(lines) => {
                                p.set.load_lines(lines.iter().map(String::as_str), core.geoip().as_ref());
                                if let Err(e) = fsutil::write(&p.cache, &bytes) {
                                    warn!("规则集 {} 的缓存没能写入：{e}", p.set.name);
                                }
                                info!("规则集 {} 已更新，共 {} 条", p.set.name, p.set.entries());
                            }
                            Err(e) => warn!("规则集 {} 下载到的内容无法解析：{e:#}", p.set.name),
                        }
                    }
                    Err(e) => warn!("规则集 {} 下载失败，暂时不会匹配任何连接：{e:#}", p.set.name),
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
                warn!("GeoIP 数据库从 {url} 下载失败：{e:#}");
                continue;
            }
        };
        if let Err(e) = fsutil::write(&path, &bytes) {
            warn!("GeoIP 数据库没能保存：{e}");
            return;
        }
        if GeoIp::open(&path).is_err() {
            warn!("从 {url} 下载到的 GeoIP 数据库无法读取");
            let _ = std::fs::remove_file(&path);
            continue;
        }
        info!("GeoIP 数据库已下载，重新载入规则");
        // Reloading aborts this task, so hand it to a task of its own.
        tokio::spawn(async move {
            let active = core.active_profile();
            if let Err(e) = core.apply_profile_boxed(active, false).await {
                warn!("重新载入失败：{}", e.message());
            }
        });
        return;
    }
    warn!("GeoIP 数据库下载不到，GEOIP 规则暂时不会匹配");
}
