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
use crate::profiles::{download_any, ProfileMeta, ProfileStore};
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
    pub active_profile: Option<String>,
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
            active_profile: None,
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

fn load_or_create_secret(dir: &std::path::Path) -> anyhow::Result<String> {
    let path = dir.join("secret");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let existing = existing.trim().to_string();
        if existing.len() >= 16 {
            return Ok(existing);
        }
    }
    let secret = uuid::Uuid::new_v4().simple().to_string();
    fsutil::write_private(&path, secret.as_bytes())?;
    Ok(secret)
}

impl Core {
    pub async fn start(dir: PathBuf, logs: Arc<LogBus>) -> anyhow::Result<Arc<Core>> {
        fsutil::create_dir_all(&dir)?;
        let settings = load_settings(&dir);
        let secret = load_or_create_secret(&dir)?;
        logs.set_level(&settings.log_level);
        let profiles = ProfileStore::open(&dir.join("profiles"))?;
        let stats = Arc::new(Stats::default());
        // SAFETY: geteuid has no preconditions.
        let privileged = unsafe { libc::geteuid() } == 0;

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
            tun_status: Mutex::new(TunStatus { enabled: want_tun, ..Default::default() }),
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

        if let Err(e) = core.apply_profile(active, false).await {
            error!("载入订阅失败，先以全部直连运行：{}", e.message());
            let _ = core.apply_profile(None, false).await;
        }
        core.restart_listener().await;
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
        let loaded = loader::load(
            &profile,
            &LoadContext { dir: &self.dir, dialer: self.dialer(), geoip: self.geoip(), selected: &selected },
        );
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

        let mut tasks = vec![tokio::spawn(health_checks(runtime))];
        if !loaded.pending_sets.is_empty() || loaded.wants_geoip {
            let geox = profile.geox_url.mmdb.clone();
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
        let content = match (content, &url) {
            (Some(text), _) => text,
            (None, Some(url)) => self.download_profile(url).await?,
            (None, None) => return Err(CoreError::BadRequest("需要订阅地址或配置内容".into())),
        };
        let meta = self
            .profiles
            .add(name, url, &content)
            .map_err(|e| CoreError::BadRequest(explain_profile_error(&content, &e)))?;
        if self.active_profile().is_none() {
            self.apply_profile(Some(meta.id.clone()), true).await?;
        }
        Ok(meta)
    }

    async fn download_profile(&self, url: &str) -> CoreResult<String> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(CoreError::BadRequest("订阅地址要以 http:// 或 https:// 开头".into()));
        }
        let via = self.listener_error().is_none().then(|| self.mixed_port());
        let bytes = download_any(url, via, Duration::from_secs(20))
            .await
            .map_err(|e| CoreError::Internal(format!("订阅下载失败：{e:#}")))?;
        Ok(String::from_utf8_lossy(&bytes).trim_start_matches('\u{feff}').to_string())
    }

    pub async fn update_profile(self: &Arc<Self>, id: &str) -> CoreResult<ProfileMeta> {
        let meta = self.profiles.get(id).ok_or_else(|| CoreError::NotFound("没有这个订阅".into()))?;
        let url = meta.url.ok_or_else(|| CoreError::BadRequest("这个订阅是从本地文件导入的，没有地址可更新".into()))?;
        let content = self.download_profile(&url).await?;
        let meta = self
            .profiles
            .replace(id, &content)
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
        self.tun_status.lock().clone()
    }

    #[cfg(feature = "full")]
    pub async fn set_tun(self: &Arc<Self>, enable: bool) -> CoreResult<()> {
        if enable && !self.privileged {
            let message = "TUN 模式需要管理员权限：请先在设置里安装服务".to_string();
            self.tun_status.lock().error = Some(message.clone());
            return Err(CoreError::Forbidden(message));
        }
        let mut slot = self.tun.lock().await;
        if enable {
            if slot.is_none() {
                // The rollback record must be where `recover` looks at startup.
                let options = ferry_tun::TunOptions {
                    address: self.fake_ip_range.clone(),
                    state_dir: self.dir.clone(),
                    ..Default::default()
                };
                match ferry_tun::start(options, self.dispatcher.clone(), self.dns.clone()).await {
                    Ok(handle) => {
                        let device = handle.device_name().to_string();
                        info!("TUN 模式已开启，虚拟网卡 {device}");
                        *self.tun_status.lock() =
                            TunStatus { enabled: true, running: true, device: Some(device), error: None };
                        *slot = Some(handle);
                    }
                    Err(e) => {
                        let message = format!("TUN 启动失败：{e}");
                        error!("{message}");
                        *self.tun_status.lock() =
                            TunStatus { enabled: true, running: false, device: None, error: Some(message.clone()) };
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
            *self.tun_status.lock() = TunStatus::default();
        }
        drop(slot);
        self.update_settings(|s| s.tun = enable);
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
        if self.sysproxy_on.swap(false, Ordering::Relaxed) {
            if let Err(e) = sysproxy::disable().await {
                warn!("退出时关闭系统代理出错：{e:#}");
            }
        }
        *self.listener.lock().await = None;
        self.stats.close_all();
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

/// Keeps automatic groups (url-test, fallback, load-balance) up to date.
async fn health_checks(runtime: Arc<Runtime>) {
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
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut due: Vec<Option<Instant>> = vec![Some(Instant::now()); groups.len()];
    loop {
        for (i, group) in groups.iter().enumerate() {
            if due[i].is_some_and(|t| Instant::now() >= t) {
                runtime.registry.test_group(group, &group.url, Duration::from_secs(5)).await;
                // interval 0 means "test once".
                due[i] = (group.interval > 0).then(|| Instant::now() + Duration::from_secs(group.interval.max(30)));
            }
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
