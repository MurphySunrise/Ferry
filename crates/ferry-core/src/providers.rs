//! Proxy providers (`proxy-providers:`): node lists that live outside the
//! profile, from a URL (`http`), a file in the data directory (`file`) or
//! the profile itself (`inline`), and the background work around them:
//! first downloads, timed updates, health checks, and the GEOSITE database.
//!
//! ## How a provider's nodes get into the running configuration
//!
//! The router reads one immutable snapshot of the configuration (nodes,
//! groups, rules) that is replaced by a single pointer swap. A provider
//! update therefore does not edit groups in place: the new content is
//! downloaded and checked, then the whole configuration is built again
//! from the stored profile with the new content, checked like any other
//! load, and swapped in (`Core::reload_staged`). Nothing else changes:
//! connections stay open, the user's selections are reapplied, and test
//! results, automatic groups' choices and unsaved selections carry over
//! from the configuration being replaced (`loader`). The cache file is
//! written only once the new configuration is running, so a restart
//! finds what was in use.
//!
//! A download that fails, cannot be parsed, or brings no node Ferry can use
//! is a failed update: the provider keeps the nodes it had (in memory and
//! in the cache), and the reason is shown with it.
//!
//! ## Names
//!
//! Every node needs a name of its own. Names from `proxies:`, group names,
//! DIRECT, REJECT, REJECT-DROP and GLOBAL keep theirs. A provider node
//! whose name is taken (by one of those, by an earlier provider, or twice
//! in the same provider) is renamed `name (provider)`, then
//! `name (provider) 2`, `3`... Providers are loaded in name order, and nodes
//! in file order, so the same content always gives the same names and a
//! selection saved by name survives an update.
//!
//! ## Cache
//!
//! An `http` provider's content is cached as
//! `providers/<name>-<hash of url>.yaml` in the data directory. A `path:`
//! in the profile is not used for the cache: a subscription must not be
//! able to make the core write a file anywhere it names. The URL is part of
//! the name so that two profiles with a provider of the same name do not
//! share nodes.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ferry_common::ProxyConfig;
use futures_util::StreamExt;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::{yaml_to_json, Profile, ProxyProviderConfig};
use crate::core::{Core, CoreError};
use crate::dispatcher::{Mode, Runtime};
use crate::profiles::download_any;
use crate::proxies::{GroupKind, Registry};
use crate::rules::PortSet;

/// How long a first download may take before a configuration is built
/// without it.
const PREFETCH_BUDGET: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Updates never come more often than this (seconds); tests use one second.
const MIN_INTERVAL: u64 = if cfg!(test) { 1 } else { 60 };

// ---------------------------------------------------------------- state

/// A provider's health check, from `health-check:`.
#[derive(Clone, Debug)]
pub struct HealthCheck {
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub lazy: bool,
    pub expected: Option<PortSet>,
    pub expected_text: Option<String>,
}

/// What happened to a provider since the profile was loaded. Shared by the
/// configurations that replace each other, so it survives reloads.
#[derive(Clone, Debug, Default)]
pub struct ProviderStatus {
    pub last_attempt: Option<SystemTime>,
    /// When a download last brought content that was checked and kept.
    pub last_success: Option<SystemTime>,
    pub last_error: Option<String>,
    /// Failed attempts in a row.
    pub failures: u32,
    pub updating: bool,
    pub last_health: Option<SystemTime>,
}

/// One provider of the running configuration.
pub struct ProviderEntry {
    pub name: String,
    /// `http`, `file` or `inline`.
    pub kind: String,
    pub url: Option<String>,
    /// The cache file (`http`) or the provider's file (`file`).
    pub path: Option<PathBuf>,
    /// Seconds between updates; 0: none.
    pub interval: u64,
    pub health: Option<HealthCheck>,
    /// The names its nodes have in the configuration, in file order;
    /// usable and unavailable alike.
    pub nodes: Vec<String>,
    pub usable: usize,
    /// Where the nodes came from at load: `download`, `cache`, `inline`,
    /// `file`, or `none` (no content yet).
    pub source: &'static str,
    /// When the content was obtained (the cache file's time for `cache`).
    pub loaded_at: Option<SystemTime>,
    pub content_hash: Option<u64>,
    /// Why the provider has no content, or less than it should, at load.
    pub load_error: Option<String>,
    pub config: ProxyProviderConfig,
    pub status: Arc<Mutex<ProviderStatus>>,
}

impl ProviderEntry {
    /// When the content in use was last known current.
    pub fn fresh_at(&self) -> Option<SystemTime> {
        let success = self.status.lock().last_success;
        match (self.loaded_at, success) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Content downloaded for a load but not stored yet: cache path -> body,
/// and the paths whose download failed, with the reason.
#[derive(Default, Debug)]
pub struct Fetched {
    pub bodies: HashMap<PathBuf, Vec<u8>>,
    pub errors: HashMap<PathBuf, String>,
}

/// What the loader asks the background tasks to do.
#[derive(Default, Debug)]
pub struct Plan {
    pub wants_geosite: bool,
    pub geosite_url: Option<String>,
    /// Remote rule sets with no content at all: (set, url, cache, format).
    /// Retried until they load, so that they do not stay pending (and hold
    /// back DIRECT-bound connections, see `rules`) until the next reload.
    pub retry_sets: Vec<(Arc<crate::rules::RuleSet>, String, PathBuf, Option<String>)>,
}

/// A stable 64-bit FNV-1a hash (file names must not change between builds).
pub fn stable_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

/// A name made safe for a file name; changed names get a hash so that two
/// names do not end up the same.
fn safe_name(name: &str) -> String {
    let safe: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(48).collect();
    if safe == name {
        safe
    } else {
        format!("{safe}-{:08x}", stable_hash(name.as_bytes()) as u32)
    }
}

/// Where an `http` provider's content is cached.
pub fn cache_path(dir: &Path, name: &str, url: &str) -> PathBuf {
    dir.join("providers").join(format!("{}-{:016x}.yaml", safe_name(name), stable_hash(url.as_bytes())))
}

// ---------------------------------------------------------------- content

/// The node entries of a provider's content: a Clash YAML document with a
/// `proxies:` list. Share-link lists are recognised and refused with a
/// clear reason.
pub fn parse_content(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.starts_with('<') {
        return Err("下载到的是网页而不是节点列表".into());
    }
    let links = || {
        let link_like = text.lines().filter(|l| l.contains("://")).count();
        let one_token = !text.is_empty()
            && !text.contains(char::is_whitespace)
            && text.chars().all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c));
        link_like > 0 || (one_token && text.len() > 16)
    };
    match yaml_to_json(text) {
        Ok(Value::Object(map)) => match map.get("proxies") {
            Some(Value::Array(items)) => Ok(items.clone()),
            None | Some(Value::Null) => Err("YAML 里没有 proxies 列表".into()),
            Some(_) => Err("proxies 不是列表".into()),
        },
        _ if links() => Err("内容是分享链接列表（ss://、vmess:// 等，或它们的 base64），当前版本只支持 Clash YAML 格式（含 proxies: 列表）的节点集".into()),
        Ok(Value::Null) => Ok(Vec::new()),
        Ok(_) => Err("内容不是 Clash YAML 格式的节点列表".into()),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// Regexes separated by backquotes, as mihomo writes several filters, and
/// whether one of them could not be compiled.
fn regexes(pattern: &Option<String>, what: &str, effect: &str, warnings: &mut Vec<String>) -> (Vec<Regex>, bool) {
    let Some(pattern) = pattern.as_ref().filter(|p| !p.is_empty()) else { return (Vec::new(), false) };
    let mut broken = false;
    let compiled = pattern
        .split('`')
        .filter(|p| !p.is_empty())
        .filter_map(|p| match Regex::new(p) {
            Ok(re) => Some(re),
            Err(_) => {
                broken = true;
                warnings.push(format!("{what}的正则无法编译：{p}（{effect}）"));
                None
            }
        })
        .collect();
    (compiled, broken)
}

/// Names and types kept by `filter`, `exclude-filter` and `exclude-type`.
///
/// A pattern that is not a regular expression never lets in more nodes
/// than the user wrote: in `filter` it matches nothing (so a filter made
/// only of such patterns keeps nothing, instead of counting as "no
/// filter"); in `exclude-filter` nobody can tell which nodes it was meant
/// to keep out, so nothing is kept at all. mihomo refuses such a profile.
pub struct NodeFilter {
    /// A `filter` was written, whatever became of its patterns.
    filtered: bool,
    include: Vec<Regex>,
    exclude: Vec<Regex>,
    /// An `exclude-filter` pattern could not be read.
    exclude_unreadable: bool,
    types: Vec<String>,
}

impl NodeFilter {
    pub fn new(filter: &Option<String>, exclude: &Option<String>, types: &Option<String>, what: &str, warnings: &mut Vec<String>) -> Self {
        let (include, include_unreadable) = regexes(filter, &format!("{what}的筛选"), "这一条不匹配任何节点，不会因此把所有节点都收进来", warnings);
        let (exclude, exclude_unreadable) =
            regexes(exclude, &format!("{what}的排除"), "不知道它要排除哪些节点，所以一个节点都不收，改好后恢复", warnings);
        NodeFilter {
            filtered: !include.is_empty() || include_unreadable,
            include,
            exclude,
            exclude_unreadable,
            types: types
                .iter()
                .flat_map(|t| t.split('|'))
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect(),
        }
    }

    pub fn keeps(&self, name: &str, kind: &str) -> bool {
        (!self.filtered || self.include.iter().any(|re| re.is_match(name)))
            && !self.exclude_unreadable
            && !self.exclude.iter().any(|re| re.is_match(name))
            && !self.types.iter().any(|t| t.eq_ignore_ascii_case(kind))
    }
}

/// Turns a provider's entries into node configurations: `override` applied,
/// the provider's filters applied. Entries that cannot be read are reported
/// by name (when they have one) or counted.
pub fn node_configs(
    items: &[Value],
    cfg: &ProxyProviderConfig,
    provider: &str,
    warnings: &mut Vec<String>,
) -> (Vec<ProxyConfig>, Vec<(String, String)>) {
    let filter = NodeFilter::new(&cfg.filter, &cfg.exclude_filter, &cfg.exclude_type, &format!("节点集 {provider} "), warnings);
    let over = cfg.override_.clone().unwrap_or_default();
    let text = |k: &str| over.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let (prefix, suffix) = (text("additional-prefix"), text("additional-suffix"));
    let mut configs = Vec::new();
    let mut broken = Vec::new();
    let mut nameless = 0;
    for item in items {
        let Value::Object(map) = item else {
            nameless += 1;
            continue;
        };
        let mut map = map.clone();
        for (k, v) in &over {
            if !matches!(k.as_str(), "additional-prefix" | "additional-suffix" | "name" | "type" | "proxy-name") {
                map.insert(k.clone(), v.clone());
            }
        }
        let name = map.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() {
            nameless += 1;
            continue;
        }
        let name = format!("{prefix}{name}{suffix}");
        map.insert("name".into(), Value::String(name.clone()));
        let kind = map.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        if !filter.keeps(&name, &kind) {
            continue;
        }
        match serde_json::from_value::<ProxyConfig>(Value::Object(map)) {
            Ok(c) => configs.push(c),
            Err(e) => broken.push((name, format!("节点配置无法解析（{e}）"))),
        }
    }
    if nameless > 0 {
        warnings.push(format!("节点集 {provider} 里有 {nameless} 个条目没有名字或格式不对，已跳过"));
    }
    (configs, broken)
}

/// Picks a name for a provider's node that nothing else has.
pub fn unique_name(base: &str, provider: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(base) {
        return base.to_string();
    }
    let first = format!("{base} ({provider})");
    if !taken(&first) {
        return first;
    }
    (2..).map(|n| format!("{base} ({provider}) {n}")).find(|n| !taken(n)).expect("some number is free")
}

// ---------------------------------------------------------------- downloads

async fn download(url: &str, via: Option<u16>) -> Result<Vec<u8>, String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("地址要以 http:// 或 https:// 开头".into());
    }
    download_any(url, via, DOWNLOAD_TIMEOUT).await.map_err(|e| format!("{e:#}"))
}

/// Downloads what a profile needs and has never had: the content of `http`
/// proxy providers and rule sets without a cache. Done before the
/// configuration is built, so that it is complete when it is swapped in.
/// Bounded in time; what does not arrive is built without (and retried by
/// the background tasks).
pub async fn prefetch(dir: &Path, text: &str, via: Option<u16>) -> Fetched {
    let Ok(profile) = Profile::parse(text) else { return Fetched::default() };
    let mut jobs: Vec<(PathBuf, String)> = Vec::new();
    for (name, cfg) in &profile.proxy_providers {
        if let (true, Some(url)) = (cfg.kind.eq_ignore_ascii_case("http"), cfg.url.as_ref().filter(|u| !u.is_empty())) {
            let path = cache_path(dir, name, url);
            if !path.exists() {
                jobs.push((path, url.clone()));
            }
        }
    }
    for (name, cfg) in &profile.rule_providers {
        if let (true, Some(url)) = (cfg.kind.eq_ignore_ascii_case("http"), cfg.url.as_ref().filter(|u| !u.is_empty())) {
            let path = crate::loader::set_cache_path(dir, name, url, cfg.format.as_deref());
            if !path.exists() {
                jobs.push((path, url.clone()));
            }
        }
    }
    if jobs.is_empty() {
        return Fetched::default();
    }
    let fetched = Arc::new(Mutex::new(Fetched::default()));
    let work = futures_util::stream::iter(jobs.clone()).for_each_concurrent(6, |(path, url)| {
        let fetched = fetched.clone();
        async move {
            match download(&url, via).await {
                Ok(body) => {
                    fetched.lock().bodies.insert(path, body);
                }
                Err(e) => {
                    fetched.lock().errors.insert(path, e);
                }
            }
        }
    });
    if tokio::time::timeout(PREFETCH_BUDGET, work).await.is_err() {
        let mut f = fetched.lock();
        for (path, _) in jobs {
            if !f.bodies.contains_key(&path) {
                f.errors.entry(path).or_insert_with(|| format!("{} 秒内没有下载完", PREFETCH_BUDGET.as_secs()));
            }
        }
    }
    let mut f = fetched.lock();
    std::mem::take(&mut *f)
}

/// Writes what a configuration that is now running was built from.
pub fn persist(writes: &[(PathBuf, Vec<u8>)]) {
    for (path, bytes) in writes {
        if let Err(e) = crate::fsutil::write_private(path, bytes) {
            warn!("缓存 {} 没能写入：{e}", path.display());
        }
    }
}

/// Downloads a provider's content and checks it. `Ok(None)`: the same as
/// what is in use.
async fn fetch_checked(core: &Core, entry: &ProviderEntry) -> Result<Option<Vec<u8>>, String> {
    let url = entry.url.as_deref().ok_or("这个节点集没有下载地址")?;
    let via = core.listener_error().is_none().then(|| core.mixed_port());
    let body = download(url, via).await?;
    if entry.content_hash == Some(stable_hash(&body)) {
        // A concurrent activation may already have published newer bytes.
        // An unchanged response updates freshness, never the cache file.
        return Ok(None);
    }
    let items = parse_content(&body)?;
    let mut warnings = Vec::new();
    let (configs, broken) = node_configs(&items, &entry.config, &entry.name, &mut warnings);
    // A provider refresh has no confirmation step. Never let a proxy
    // destination silently become direct. An explicitly direct-only
    // provider may stay direct-only, including when its names change.
    if configs.iter().any(|c| c.kind.eq_ignore_ascii_case("direct")) {
        let rt = core.dispatcher.runtime.load();
        let was_direct_only = !entry.nodes.is_empty()
            && entry.nodes.iter().all(|name| {
                rt.registry.node(name).is_some_and(|node| node.outbound.kind() == "Direct")
            });
        if !was_direct_only || !configs.iter().all(|c| c.kind.eq_ignore_ascii_case("direct")) {
            return Err("更新包含直连节点，请核对节点集后重新导入".to_string());
        }
    }
    let mut reasons = Vec::new();
    let usable = configs
        .iter()
        .filter(|c| match crate::loader::buildable(c) {
            Ok(()) => true,
            Err(why) => {
                reasons.push(why);
                false
            }
        })
        .count();
    if usable == 0 {
        let total = configs.len() + broken.len();
        let why = reasons.first().or(broken.first().map(|(_, r)| r)).map(|r| format!("，例如：{r}")).unwrap_or_default();
        return Err(if total == 0 {
            "新内容里没有节点".to_string()
        } else {
            format!("新内容里的 {total} 个节点一个都用不了{why}")
        });
    }
    Ok(Some(body))
}

/// Manual and scheduled updates share the same status across reloads.
/// Cancellation must release ownership even when no result is published.
struct Refresh(Arc<Mutex<ProviderStatus>>);

impl Refresh {
    fn begin(entry: &ProviderEntry) -> Option<Self> {
        let mut state = entry.status.lock();
        if state.updating { return None; }
        state.updating = true;
        Some(Self(entry.status.clone()))
    }
}

impl Drop for Refresh {
    fn drop(&mut self) {
        self.0.lock().updating = false;
    }
}

fn note(entry: &ProviderEntry, result: &Result<(), String>) {
    let mut st = entry.status.lock();
    st.last_attempt = Some(SystemTime::now());
    match result {
        Ok(()) => {
            st.last_success = Some(SystemTime::now());
            st.last_error = None;
            st.failures = 0;
        }
        Err(e) => {
            st.last_error = Some(e.clone());
            st.failures = st.failures.saturating_add(1);
        }
    }
}

/// Builds the configuration again with new provider content and swaps it
/// in. Boxed, because it runs from tasks that the swap itself starts.
pub(crate) fn reload(core: Arc<Core>, original: Arc<Runtime>, fetched: Fetched) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>> {
    Box::pin(async move { core.reload_staged(&original, fetched).await.map_err(|e| e.message().to_string()) })
}

/// Updates the provider `name` now. Returns what happened, for the user.
pub async fn update_now(core: &Arc<Core>, name: &str) -> Result<String, CoreError> {
    let rt = core.dispatcher.runtime.load_full();
    let entry =
        rt.registry.provider(name).cloned().ok_or_else(|| CoreError::NotFound(format!("没有名为 {name} 的节点集")))?;
    if entry.kind != "http" {
        return Err(CoreError::BadRequest(format!("节点集 {name} 不是从网上下载的（{}），不需要更新", entry.kind)));
    }
    let _refresh = Refresh::begin(&entry).ok_or_else(|| CoreError::Conflict("节点集正在更新".into()))?;
    let result = fetch_checked(core, &entry).await;
    match result {
        Ok(None) => {
            note(&entry, &Ok(()));
            Ok("内容没有变化".into())
        }
        Ok(Some(body)) => {
            let path = entry.path.clone().expect("http providers have a cache path");
            let fetched = Fetched { bodies: [(path, body)].into_iter().collect(), errors: HashMap::new() };
            let outcome = reload(core.clone(), rt.clone(), fetched).await.map_err(|e| format!("新节点组成的配置没能通过检查：{e}"));
            note(&entry, &outcome);
            match outcome {
                Ok(()) => {
                    let now = core.dispatcher.runtime.load_full();
                    let usable = now.registry.provider(name).map(|p| p.usable).unwrap_or(0);
                    info!("节点集 {name} 已更新，{usable} 个节点可用");
                    Ok(format!("已更新，{usable} 个节点可用"))
                }
                Err(e) => {
                    warn!("节点集 {name} 更新失败，继续使用原来的节点：{e}");
                    Err(CoreError::BadRequest(e))
                }
            }
        }
        Err(e) => {
            let e = format!("更新失败，继续使用原来的节点：{e}");
            note(&entry, &Err(e.clone()));
            warn!("节点集 {name} {e}");
            Err(CoreError::BadRequest(e))
        }
    }
}

/// When the provider is next due for an update, if ever.
fn next_update(entry: &ProviderEntry, now: SystemTime) -> Option<SystemTime> {
    if entry.kind != "http" || entry.url.is_none() {
        return None;
    }
    let st = entry.status.lock().clone();
    if st.updating { return now.checked_add(Duration::from_secs(5)); }
    // Without content, retry with a growing pause: 1, 2, 4 ... 30 minutes.
    let retry = Duration::from_secs((MIN_INTERVAL << st.failures.min(5)).min(30 * MIN_INTERVAL));
    let after_failure = st.last_attempt.filter(|_| st.last_error.is_some()).map(|t| t + retry);
    let Some(fresh) = entry.fresh_at() else {
        return Some(after_failure.unwrap_or(now));
    };
    if entry.interval == 0 {
        return None;
    }
    let due = fresh.checked_add(Duration::from_secs(entry.interval.max(MIN_INTERVAL)))?;
    // After a failed attempt, not before the retry pause is over.
    Some(after_failure.map_or(due, |t| due.max(t)))
}

async fn update_loop(core: Arc<Core>, runtime: Arc<Runtime>) {
    loop {
        let now = SystemTime::now();
        let plan: Vec<(Arc<ProviderEntry>, SystemTime)> =
            runtime.registry.providers.iter().filter_map(|p| next_update(p, now).map(|t| (p.clone(), t))).collect();
        let Some(earliest) = plan.iter().map(|(_, t)| *t).min() else { return };
        let wait = earliest.duration_since(now).unwrap_or_default();
        if wait > Duration::ZERO {
            // Woken at least hourly: a clock change is noticed.
            tokio::time::sleep(wait.min(Duration::from_secs(3600))).await;
            continue;
        }
        let mut fetched = Fetched::default();
        let mut changed = Vec::new();
        for (entry, due) in plan {
            if due > SystemTime::now() {
                continue;
            }
            let Some(refresh) = Refresh::begin(&entry) else { continue };
            match fetch_checked(&core, &entry).await {
                Ok(None) => note(&entry, &Ok(())),
                Ok(Some(body)) => {
                    fetched.bodies.insert(entry.path.clone().expect("http providers have a cache path"), body);
                    changed.push((entry, refresh));
                }
                Err(e) => {
                    let e = format!("更新失败，继续使用原来的节点：{e}");
                    warn!("节点集 {} {e}", entry.name);
                    note(&entry, &Err(e));
                }
            }
        }
        if changed.is_empty() {
            continue;
        }
        // A successful swap starts a successor. A rejected swap must not
        // silently terminate the only scheduling loop for this runtime.
        let outcome = reload(core.clone(), runtime.clone(), fetched).await
            .map_err(|e| format!("新节点组成的配置没能通过检查，继续使用原来的节点：{e}"));
        for (entry, _) in &changed {
            note(entry, &outcome);
        }
        match outcome {
            Ok(()) => {
                info!("节点集 {} 已按计划更新", changed.iter().map(|(e, _)| e.name.as_str()).collect::<Vec<_>>().join("、"));
                return;
            }
            Err(e) => warn!("{e}"),
        }
    }
}

// ---------------------------------------------------------------- health

/// Whether traffic can currently reach a group holding one of `nodes`.
fn in_use(registry: &Registry, runtime: &Runtime, mode: Mode, nodes: &HashSet<&str>) -> bool {
    let roots = match mode {
        Mode::Rule => runtime.rules.targets(),
        Mode::Global => vec![crate::proxies::GLOBAL],
        Mode::Direct => Vec::new(),
    };
    let reached = registry.groups_in_use(roots.iter().copied());
    reached.iter().filter_map(|g| registry.group(g)).any(|g| g.members.iter().any(|m| nodes.contains(m.as_str())))
}

/// Tests every usable node of the provider and lets automatic groups
/// holding them choose again.
pub async fn health_check(runtime: &Runtime, entry: &ProviderEntry, hc: &HealthCheck) -> HashMap<String, u16> {
    let registry = &runtime.registry;
    let nodes: Vec<Arc<crate::proxies::Node>> = entry.nodes.iter().filter_map(|n| registry.node(n).cloned()).collect();
    let results: Vec<(String, Option<u16>)> = futures_util::stream::iter(nodes)
        .map(|node| async move {
            let delay = node.test_expecting(&hc.url, hc.timeout, hc.expected.as_ref()).await.ok();
            (node.name.clone(), delay)
        })
        .buffer_unordered(12)
        .collect()
        .await;
    let names: HashSet<&str> = entry.nodes.iter().map(String::as_str).collect();
    for group in registry.groups() {
        if group.kind != GroupKind::Selector && group.members.iter().any(|m| names.contains(m.as_str())) {
            registry.refresh_selection(group);
        }
    }
    entry.status.lock().last_health = Some(SystemTime::now());
    results.into_iter().filter_map(|(n, d)| d.map(|d| (n, d))).collect()
}

async fn health_loop(core: Arc<Core>, runtime: Arc<Runtime>, entry: Arc<ProviderEntry>, hc: HealthCheck) {
    let names: HashSet<String> = entry.nodes.iter().cloned().collect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    loop {
        let refs: HashSet<&str> = names.iter().map(String::as_str).collect();
        if hc.lazy && !in_use(&runtime.registry, &runtime, core.dispatcher.mode(), &refs) {
            tokio::time::sleep(hc.interval.min(Duration::from_secs(30))).await;
            continue;
        }
        health_check(&runtime, &entry, &hc).await;
        core.save_addresses();
        tokio::time::sleep(hc.interval).await;
    }
}

// ---------------------------------------------------------------- geosite

async fn fetch_geosite(core: Arc<Core>, original: Arc<Runtime>, url: Option<String>) {
    tokio::time::sleep(Duration::from_millis(500)).await;
    let path = core.dir.join(crate::geosite::FILE);
    loop {
        let via = core.listener_error().is_none().then(|| core.mixed_port());
        for url in url.iter().map(String::as_str).chain(crate::geosite::URLS.iter().copied()) {
            let bytes = match download_any(url, via, Duration::from_secs(120)).await {
                Ok(b) => b,
                Err(e) => {
                    warn!("GEOSITE 数据下载失败：{e:#}");
                    continue;
                }
            };
            if let Err(e) = crate::geosite::check(&bytes) {
                warn!("下载到的 GEOSITE 数据无法使用：{e}");
                continue;
            }
            if let Err(e) = crate::fsutil::write(&path, &bytes) {
                warn!("GEOSITE 数据没能保存：{e}");
                return;
            }
            info!("GEOSITE 数据已下载，重新载入规则");
            if let Err(e) = reload(core, original, Fetched::default()).await { warn!("重新载入失败：{e}"); }
            return;
        }
        warn!("GEOSITE 数据下载不到，GEOSITE 规则暂时按“未就绪”处理，十分钟后再试");
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

/// Downloads rule sets that never loaded again, with a growing pause, until
/// they do. A set is filled in place; no reload is needed.
async fn retry_sets(core: Arc<Core>, mut sets: Vec<(Arc<crate::rules::RuleSet>, String, PathBuf, Option<String>)>) {
    let mut pause = Duration::from_secs(MIN_INTERVAL);
    loop {
        tokio::time::sleep(pause).await;
        sets.retain(|(set, ..)| !set.ready());
        if sets.is_empty() {
            return;
        }
        let via = core.listener_error().is_none().then(|| core.mixed_port());
        for (set, url, cache, format) in &sets {
            match download(url, via).await {
                Ok(body) => match crate::loader::fill_from_bytes(set, &body, format.as_deref(), None) {
                    Ok(()) => {
                        if let Err(e) = crate::fsutil::write(cache, &body) {
                            warn!("规则集 {} 的缓存没能写入：{e}", set.name);
                        }
                        info!("规则集 {} 重试下载成功，共 {} 条", set.name, set.entries());
                    }
                    Err(e) => warn!("规则集 {} 下载到的内容无法解析：{e:#}", set.name),
                },
                Err(e) => warn!("规则集 {} 仍然下载不到（{e}），{} 秒后再试", set.name, (pause * 2).as_secs().min(30 * MIN_INTERVAL)),
            }
        }
        pause = (pause * 2).min(Duration::from_secs(30 * MIN_INTERVAL));
    }
}

/// Starts the background work of a configuration that was just swapped in.
/// The tasks end when the configuration is replaced (the caller aborts them).
pub fn spawn(core: &Arc<Core>, runtime: &Arc<Runtime>, plan: Plan) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    let providers = &runtime.registry.providers;
    if providers.iter().any(|p| p.kind == "http") {
        tasks.push(tokio::spawn(update_loop(core.clone(), runtime.clone())));
    }
    for entry in providers {
        if let Some(hc) = entry.health.clone().filter(|_| entry.usable > 0) {
            tasks.push(tokio::spawn(health_loop(core.clone(), runtime.clone(), entry.clone(), hc)));
        }
    }
    if plan.wants_geosite {
        tasks.push(tokio::spawn(fetch_geosite(core.clone(), runtime.clone(), plan.geosite_url)));
    }
    if !plan.retry_sets.is_empty() {
        tasks.push(tokio::spawn(retry_sets(core.clone(), plan.retry_sets)));
    }
    tasks
}

// ---------------------------------------------------------------- API

type App = Arc<Core>;

fn time(t: Option<SystemTime>) -> Value {
    t.map(|t| json!(crate::profiles::rfc3339(time::OffsetDateTime::from(t)))).unwrap_or(Value::Null)
}

/// Ferry's view of one provider.
pub fn provider_json(registry: &Registry, entry: &ProviderEntry) -> Value {
    let st = entry.status.lock().clone();
    let unavailable: Vec<Value> = entry
        .nodes
        .iter()
        .filter_map(|n| registry.unavailable(n).map(|r| json!({ "name": n, "reason": r })))
        .collect();
    let next = next_update(entry, SystemTime::now());
    json!({
        "name": entry.name,
        "type": entry.kind,
        "url": entry.url,
        "interval": entry.interval,
        "source": entry.source,
        "updatedAt": time(entry.fresh_at()),
        "nodes": entry.nodes,
        "usable": entry.usable,
        "unavailable": unavailable,
        "loadError": entry.load_error,
        "lastAttempt": time(st.last_attempt),
        "lastError": st.last_error,
        "updating": st.updating,
        "nextUpdate": time(next),
        "healthCheck": entry.health.as_ref().map(|h| json!({
            "url": h.url,
            "interval": h.interval.as_secs(),
            "lazy": h.lazy,
            "expectedStatus": h.expected_text,
            "lastRun": time(st.last_health),
        })),
    })
}

async fn ferry_list(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let list: Vec<Value> = rt.registry.providers.iter().map(|p| provider_json(&rt.registry, p)).collect();
    Json(json!({ "providers": list }))
}

fn error(e: CoreError) -> Response {
    let status = match &e {
        CoreError::NotFound(_) => StatusCode::NOT_FOUND,
        CoreError::BadRequest(_) => StatusCode::BAD_REQUEST,
        CoreError::Forbidden(_) => StatusCode::FORBIDDEN,
        CoreError::Conflict(_) => StatusCode::CONFLICT,
        CoreError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "message": e.message() }))).into_response()
}

async fn ferry_update(State(core): State<App>, UrlPath(name): UrlPath<String>) -> Response {
    match update_now(&core, &name).await {
        Ok(message) => {
            let rt = core.dispatcher.runtime.load();
            let view = rt.registry.provider(&name).map(|p| provider_json(&rt.registry, p));
            Json(json!({ "message": message, "provider": view })).into_response()
        }
        Err(e) => error(e),
    }
}

async fn ferry_health(State(core): State<App>, UrlPath(name): UrlPath<String>) -> Response {
    let rt = core.dispatcher.runtime.load_full();
    let Some(entry) = rt.registry.provider(&name).cloned() else {
        return error(CoreError::NotFound(format!("没有名为 {name} 的节点集")));
    };
    let hc = entry.health.clone().unwrap_or(HealthCheck {
        url: crate::proxies::DEFAULT_TEST_URL.to_string(),
        interval: Duration::from_secs(300),
        timeout: Duration::from_secs(5),
        lazy: true,
        expected: None,
        expected_text: None,
    });
    let delays = health_check(&rt, &entry, &hc).await;
    core.save_addresses();
    Json(json!({ "delays": delays })).into_response()
}

/// Clash's view: `GET /providers/proxies`.
fn clash_json(registry: &Registry, entry: &ProviderEntry) -> Value {
    let proxies: Vec<Value> = entry
        .nodes
        .iter()
        .filter_map(|n| registry.node(n))
        .map(|node| {
            let history: Vec<Value> = node
                .history()
                .iter()
                .map(|r| json!({ "time": crate::profiles::rfc3339(r.time), "delay": r.delay }))
                .collect();
            json!({ "name": node.name, "type": node.outbound.kind(), "udp": node.outbound.supports_udp(), "history": history })
        })
        .collect();
    let vehicle = match entry.kind.as_str() {
        "http" => "HTTP",
        "file" => "File",
        _ => "Inline",
    };
    json!({ "name": entry.name, "type": "Proxy", "vehicleType": vehicle, "proxies": proxies, "updatedAt": time(entry.fresh_at()) })
}

async fn clash_list(State(core): State<App>) -> Json<Value> {
    let rt = core.dispatcher.runtime.load();
    let map: serde_json::Map<String, Value> =
        rt.registry.providers.iter().map(|p| (p.name.clone(), clash_json(&rt.registry, p))).collect();
    Json(json!({ "providers": map }))
}

async fn clash_get(State(core): State<App>, UrlPath(name): UrlPath<String>) -> Response {
    let rt = core.dispatcher.runtime.load();
    match rt.registry.provider(&name) {
        Some(p) => Json(clash_json(&rt.registry, p)).into_response(),
        None => error(CoreError::NotFound(format!("没有名为 {name} 的节点集"))),
    }
}

async fn clash_update(State(core): State<App>, UrlPath(name): UrlPath<String>) -> Response {
    match update_now(&core, &name).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => error(e),
    }
}

/// The provider routes, merged into the API router (behind its secret check).
pub fn routes() -> Router<App> {
    Router::new()
        .route("/providers/proxies", get(clash_list))
        .route("/providers/proxies/{name}", get(clash_get).put(clash_update))
        .route("/providers/proxies/{name}/healthcheck", get(ferry_health))
        .route("/ferry/providers", get(ferry_list))
        .route("/ferry/providers/{name}/update", post(ferry_update))
        .route("/ferry/providers/{name}/healthcheck", post(ferry_health))
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
