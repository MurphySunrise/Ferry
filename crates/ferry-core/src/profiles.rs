//! Stored profiles (subscriptions) and the HTTP client that downloads them.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::Profile;
use crate::fsutil;

/// Subscription servers decide the output format from the User-Agent; they
/// answer with Clash YAML when it mentions clash.
const USER_AGENT: &str = concat!("ferry/", env!("CARGO_PKG_VERSION"), " clash.meta");

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// Traffic quota as reported by the subscription server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// Unix time the plan runs out; absent when the server does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire: Option<i64>,
}

/// What a subscription server says about itself in response headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub usage: Option<Usage>,
    /// How often the server asks to be polled, in hours.
    pub update_interval_hours: Option<u64>,
    /// File name offered by the server, usually the plan's name.
    pub filename: Option<String>,
}

pub struct Downloaded {
    pub body: Vec<u8>,
    pub info: SubscriptionInfo,
}

/// `upload=1; download=2; total=3; expire=1700000000`
pub fn parse_userinfo(header: &str) -> Option<Usage> {
    let mut usage = Usage::default();
    let mut seen = false;
    for part in header.split(';') {
        let Some((key, value)) = part.split_once('=') else { continue };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = value.parse().ok()?,
            "download" => usage.download = value.parse().ok()?,
            "total" => usage.total = value.parse().ok()?,
            // Servers send `expire=` or `expire=0` for plans without an end date.
            "expire" => usage.expire = value.parse::<i64>().ok().filter(|t| *t > 0),
            _ => continue,
        }
        seen = true;
    }
    seen.then_some(usage)
}

/// The file name from a Content-Disposition header: `filename*=UTF-8''...`
/// (percent-encoded) wins over plain `filename="..."`.
pub fn parse_filename(header: &str) -> Option<String> {
    let mut plain = None;
    for part in header.split(';').map(str::trim) {
        if let Some(encoded) = part.strip_prefix("filename*=") {
            let value = encoded.rsplit("''").next().unwrap_or(encoded);
            let decoded = percent_decode(value.trim_matches('"'));
            if !decoded.is_empty() {
                return Some(strip_extension(&decoded));
            }
        } else if let Some(value) = part.strip_prefix("filename=") {
            plain = Some(strip_extension(value.trim_matches('"')));
        }
    }
    plain.filter(|n| !n.is_empty())
}

fn strip_extension(name: &str) -> String {
    let name = name.trim();
    for ext in [".yaml", ".yml", ".txt"] {
        if name.len() > ext.len() && name.to_ascii_lowercase().ends_with(ext) {
            return name[..name.len() - ext.len()].to_string();
        }
    }
    name.to_string()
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

/// Largest download accepted. Profiles, rule sets and the GeoIP database are
/// all far below this; a server that sends more is broken or hostile, and the
/// body would otherwise be held in memory in full.
pub const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;

/// Downloads `url`, directly or through the local mixed port.
pub async fn download(url: &str, via_port: Option<u16>, timeout: Duration) -> Result<Downloaded> {
    let mut builder = reqwest::Client::builder().user_agent(USER_AGENT).timeout(timeout).no_proxy();
    if let Some(port) = via_port {
        builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
    }
    let mut response = builder.build()?.get(url).send().await?;
    if !response.status().is_success() {
        bail!("服务器返回 {}", response.status());
    }
    if response.content_length().is_some_and(|n| n > MAX_DOWNLOAD as u64) {
        bail!("文件超过 {} MB 的上限", MAX_DOWNLOAD / 1024 / 1024);
    }
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let info = SubscriptionInfo {
        usage: header("subscription-userinfo").as_deref().and_then(parse_userinfo),
        update_interval_hours: header("profile-update-interval").and_then(|v| v.trim().parse().ok()).filter(|h| *h > 0),
        filename: header("content-disposition").as_deref().and_then(parse_filename),
    };
    // The declared length can be absent or wrong, so count what arrives.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_DOWNLOAD {
            bail!("文件超过 {} MB 的上限", MAX_DOWNLOAD / 1024 / 1024);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Downloaded { body, info })
}

/// Tries a direct download first and falls back to going through the proxy,
/// which helps when the server is only reachable that way.
pub async fn download_any_with_info(url: &str, proxy_port: Option<u16>, timeout: Duration) -> Result<Downloaded> {
    match download(url, None, timeout).await {
        Ok(d) => Ok(d),
        Err(direct) => match proxy_port {
            Some(port) => download(url, Some(port), timeout)
                .await
                .map_err(|proxied| anyhow!("直连下载失败（{direct:#}），经代理下载也失败（{proxied:#}）")),
            None => Err(direct),
        },
    }
}

pub async fn download_any(url: &str, proxy_port: Option<u16>, timeout: Duration) -> Result<Vec<u8>> {
    download_any_with_info(url, proxy_port, timeout).await.map(|d| d.body)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub url: Option<String>,
    pub updated_at: String,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Hours between automatic updates, when the server asked for a rhythm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
}

impl ProfileMeta {
    /// When this profile was last downloaded or imported.
    pub fn updated(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::parse(&self.updated_at, &Rfc3339).ok()
    }
}

pub struct ProfileStore {
    dir: PathBuf,
    index: Mutex<Vec<ProfileMeta>>,
    /// Profiles checked and not stored yet, by token (see [`Staged`]).
    staged: Mutex<Vec<(String, Staged)>>,
}

/// Profile text that was checked (`POST /ferry/profiles/check`) and is kept
/// for a while, so that importing it once the user has seen the report
/// stores exactly what was checked, without downloading it again.
pub struct Staged {
    pub content: String,
    pub info: SubscriptionInfo,
    pub url: Option<String>,
    pub name: Option<String>,
    /// The profile this is new content for (an update); `None`: an import.
    pub target: Option<String>,
    /// What the check downloaded for its providers and rule sets.
    pub fetched: crate::providers::Fetched,
    at: Instant,
}

impl Staged {
    pub fn new(
        content: String,
        info: SubscriptionInfo,
        url: Option<String>,
        name: Option<String>,
        target: Option<String>,
        fetched: crate::providers::Fetched,
    ) -> Staged {
        Staged { content, info, url, name, target, fetched, at: Instant::now() }
    }
}

/// How long a checked profile waits for the user.
const STAGE_TTL: Duration = Duration::from_secs(15 * 60);
/// At most this many are kept; the oldest goes first.
const MAX_STAGED: usize = 4;

impl ProfileStore {
    pub fn open(dir: &Path) -> Result<ProfileStore> {
        fsutil::create_dir_all(dir)?;
        let index = match std::fs::read(dir.join("index.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        Ok(ProfileStore { dir: dir.to_path_buf(), index: Mutex::new(index), staged: Mutex::new(Vec::new()) })
    }

    /// Keeps a checked profile and returns the token to import it with.
    pub fn stage(&self, staged: Staged) -> String {
        let token = uuid::Uuid::new_v4().simple().to_string();
        self.restage(&token, staged);
        token
    }

    /// Puts a staged profile back under its token (an import that the user
    /// still has to confirm).
    pub fn restage(&self, token: &str, staged: Staged) {
        let mut list = self.staged.lock();
        list.retain(|(_, s)| s.at.elapsed() < STAGE_TTL);
        while list.len() >= MAX_STAGED {
            list.remove(0);
        }
        list.push((token.to_string(), staged));
    }

    /// Takes the staged profile with this token, if it is still there.
    pub fn take_staged(&self, token: &str) -> Option<Staged> {
        let mut list = self.staged.lock();
        list.retain(|(_, s)| s.at.elapsed() < STAGE_TTL);
        let at = list.iter().position(|(t, _)| t == token)?;
        Some(list.remove(at).1)
    }

    fn save_index(&self, index: &[ProfileMeta]) -> Result<()> {
        fsutil::write(&self.dir.join("index.json"), &serde_json::to_vec_pretty(index)?)?;
        Ok(())
    }

    pub fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.yaml"))
    }

    pub fn list(&self) -> Vec<ProfileMeta> {
        self.index.lock().clone()
    }

    pub fn get(&self, id: &str) -> Option<ProfileMeta> {
        self.index.lock().iter().find(|p| p.id == id).cloned()
    }

    pub fn read(&self, id: &str) -> Result<String> {
        std::fs::read_to_string(self.path(id)).with_context(|| format!("读不到订阅 {id} 的文件"))
    }

    /// Validates `content` as a Clash profile and stores it as a new profile.
    pub fn add(
        &self,
        name: Option<String>,
        url: Option<String>,
        content: &str,
        info: &SubscriptionInfo,
    ) -> Result<ProfileMeta> {
        let parsed = validate(content)?;
        self.add_checked(name, url, content, info, parsed.proxies.len())
    }

    /// Stores `content` as a new profile without looking inside it. For a
    /// caller that has already parsed and checked it, which is the only way
    /// to be sure the file is written exactly when it is good.
    pub fn add_checked(
        &self,
        name: Option<String>,
        url: Option<String>,
        content: &str,
        info: &SubscriptionInfo,
        node_count: usize,
    ) -> Result<ProfileMeta> {
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        let name = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .or_else(|| info.filename.clone())
            .or_else(|| url.as_deref().and_then(host_of))
            .unwrap_or_else(|| "未命名订阅".to_string());
        let meta = ProfileMeta {
            id,
            name,
            url,
            updated_at: now_rfc3339(),
            node_count,
            usage: info.usage.clone(),
            update_interval_hours: info.update_interval_hours,
        };
        fsutil::write_private(&self.path(&meta.id), content.as_bytes())?;
        let mut index = self.index.lock();
        index.push(meta.clone());
        self.save_index(&index)?;
        Ok(meta)
    }

    /// Replaces the content of an existing profile.
    pub fn replace(&self, id: &str, content: &str, info: &SubscriptionInfo) -> Result<ProfileMeta> {
        let parsed = validate(content)?;
        self.replace_checked(id, content, info, parsed.proxies.len())
    }

    /// Replaces the content of an existing profile without looking inside
    /// it; see [`add_checked`]. The file is replaced in one step: a reader
    /// sees the old content or the new, never a mixture.
    ///
    /// [`add_checked`]: ProfileStore::add_checked
    pub fn replace_checked(
        &self,
        id: &str,
        content: &str,
        info: &SubscriptionInfo,
        node_count: usize,
    ) -> Result<ProfileMeta> {
        let mut index = self.index.lock();
        let meta = index.iter_mut().find(|p| p.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?;
        fsutil::write_private(&self.path(id), content.as_bytes())?;
        meta.updated_at = now_rfc3339();
        meta.node_count = node_count;
        // A server that stops sending the headers keeps the last known values.
        if info.usage.is_some() {
            meta.usage = info.usage.clone();
        }
        if info.update_interval_hours.is_some() {
            meta.update_interval_hours = info.update_interval_hours;
        }
        let meta = meta.clone();
        self.save_index(&index)?;
        Ok(meta)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut index = self.index.lock();
        let before = index.len();
        index.retain(|p| p.id != id);
        if index.len() == before {
            bail!("没有这个订阅");
        }
        self.save_index(&index)?;
        let _ = std::fs::remove_file(self.path(id));
        Ok(())
    }
}

/// A profile must parse and must contain something to route with.
pub fn validate(content: &str) -> Result<Profile> {
    let parsed = Profile::parse(content)?;
    if parsed.proxies.is_empty() && parsed.groups.is_empty() && parsed.rules.is_empty() {
        bail!("内容里没有节点、代理组或规则，不像是 Clash 格式的订阅");
    }
    Ok(parsed)
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_subscription_headers() {
        let u = parse_userinfo("upload=1234; download=2234; total=1024000; expire=2218532293").unwrap();
        assert_eq!((u.upload, u.download, u.total, u.expire), (1234, 2234, 1024000, Some(2218532293)));
        assert_eq!(parse_userinfo("upload=0;download=5;total=10;expire=").unwrap().expire, None);
        assert_eq!(parse_userinfo("upload=0; download=5; total=10; expire=0").unwrap().expire, None);
        assert_eq!(parse_userinfo("nothing useful"), None);
        assert_eq!(parse_userinfo("upload=abc; total=1"), None);

        assert_eq!(parse_filename("attachment; filename=\"My Plan.yaml\"").as_deref(), Some("My Plan"));
        assert_eq!(
            parse_filename("attachment; filename=x.yaml; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%20Pro.yaml").as_deref(),
            Some("机场 Pro")
        );
        assert_eq!(parse_filename("inline"), None);
    }

    #[test]
    fn stores_updates_and_removes_profiles() {
        let dir = std::env::temp_dir().join(format!("ferry-profiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ProfileStore::open(&dir).unwrap();
        let none = SubscriptionInfo::default();
        assert!(store.add(None, None, "hello", &none).is_err());
        assert!(store.add(None, None, "mixed-port: 7890\n", &none).is_err());

        let yaml = "proxies:\n  - {name: a, type: ss, server: s, port: 1, cipher: aes-128-gcm, password: p}\nrules:\n  - MATCH,DIRECT\n";
        let meta = store.add(None, Some("https://user:pw@sub.example.com:8443/api?token=x".into()), yaml, &none).unwrap();
        assert_eq!(meta.name, "sub.example.com");
        assert!(meta.usage.is_none() && meta.updated().is_some());
        assert_eq!(meta.node_count, 1);
        assert_eq!(store.read(&meta.id).unwrap(), yaml);

        let two = yaml.replace("rules:", "  - {name: b, type: trojan, server: s, port: 2, password: p}\nrules:");
        let info = SubscriptionInfo {
            usage: parse_userinfo("upload=10; download=20; total=100; expire=1900000000"),
            update_interval_hours: Some(12),
            filename: Some("ignored on update".into()),
        };
        let updated = store.replace(&meta.id, &two, &info).unwrap();
        assert_eq!((updated.node_count, updated.update_interval_hours), (2, Some(12)));
        assert_eq!(updated.usage.as_ref().unwrap().total, 100);
        assert_eq!(updated.name, "sub.example.com", "an update keeps the name the user sees");
        // Headers missing next time: the known quota is kept.
        assert_eq!(store.replace(&meta.id, &two, &none).unwrap().usage.unwrap().expire, Some(1_900_000_000));
        assert!(store.replace("missing", &two, &none).is_err());

        let named = store.add(None, Some("https://x.test/s".into()), yaml, &info).unwrap();
        assert_eq!(named.name, "ignored on update", "a new profile takes the server's file name");
        store.remove(&named.id).unwrap();

        // Survives a restart.
        let reopened = ProfileStore::open(&dir).unwrap();
        assert_eq!(reopened.list().len(), 1);
        assert_eq!(reopened.get(&meta.id).unwrap().node_count, 2);
        reopened.remove(&meta.id).unwrap();
        assert!(reopened.list().is_empty() && !reopened.path(&meta.id).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
