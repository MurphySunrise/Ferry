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
    let mut response = builder.build()?.get(url).send().await.map_err(reqwest::Error::without_url)?;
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
    while let Some(chunk) = response.chunk().await.map_err(reqwest::Error::without_url)? {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fingerprint: Option<String>,
    /// Opaque import identifier, never a subscription URL or a credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) transfer: Option<Transfer>,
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
    /// An update that was downloaded and is not applied: it brings problems
    /// the stored version does not have, and nobody has confirmed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<HeldUpdate>,
    /// When the subscription was last downloaded without the result being
    /// applied (held, or the same content the user discarded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// The fingerprint of the held update the user discarded: the automatic
    /// update does not hold the same content again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed: Option<String>,
    /// The findings the user accepted when confirming an update of this
    /// profile (`compat::Finding::identity`): an update that brings only
    /// these again does not ask again. Newest last, at most [`MAX_ACCEPTED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted: Vec<String>,
}

/// At most this many accepted findings are remembered per profile; the
/// oldest go first.
pub const MAX_ACCEPTED: usize = 100;

/// An update waiting for the user. Its content is in `<id>.held.yaml`, next
/// to the profile's file, which it does not replace until it is accepted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldUpdate {
    /// When it was downloaded.
    pub at: String,
    pub node_count: usize,
    /// [`fingerprint`] of the content, which the file must still have.
    pub fingerprint: String,
    /// Why it is held: the new findings, as the compatibility report gives
    /// them (`compat::Report::new_risks_json`).
    pub reasons: Vec<serde_json::Value>,
}

impl ProfileMeta {
    /// When this profile was last downloaded or imported.
    pub fn updated(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::parse(&self.updated_at, &Rfc3339).ok()
    }

    /// When the subscription was last downloaded, applied or not: what the
    /// automatic update counts from.
    pub fn checked(&self) -> Option<OffsetDateTime> {
        let checked = self.checked_at.as_deref().and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
        self.updated().max(checked)
    }
}

/// Tells one version of a profile's text from another (FNV-1a and the
/// length). Not a secure hash: it only decides whether a download is the
/// content that is held or was discarded, and taking two for the same
/// leaves an update unapplied, never the other way round.
pub fn fingerprint(content: &str) -> String {
    let hash = content.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3));
    format!("{hash:016x}-{}", content.len())
}

#[path = "profile_disk.rs"]
mod disk;
use std::io;
use std::os::unix::fs::PermissionsExt;

const INDEX: &str = "index.json";
const INDEX_BACKUP: &str = "index.json.bak";

#[cfg(test)]
#[derive(Default)]
struct Faults {
    at: Option<usize>,
    kind: Option<io::ErrorKind>,
    fired: bool,
    step: usize,
}

pub struct ProfileStore {
    recovery: Vec<String>,
    #[cfg(test)]
    faults: Mutex<Faults>,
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
    /// This approval is valid only while the same update is still held.
    pub from_held: bool,
    at: Instant,
}

impl Staged {
    fn retained_bytes(&self) -> usize {
        self.content.capacity() + self.fetched.bodies.values().map(Vec::capacity).sum::<usize>()
    }

    pub fn new(
        content: String,
        info: SubscriptionInfo,
        url: Option<String>,
        name: Option<String>,
        target: Option<String>,
        fetched: crate::providers::Fetched,
    ) -> Staged {
        Staged { content, info, url, name, target, fetched, from_held: false, at: Instant::now() }
    }
}

/// How long a checked profile waits for the user.
const STAGE_TTL: Duration = Duration::from_secs(15 * 60);
/// At most this many are kept; the oldest goes first.
const MAX_STAGED: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Transfer {
    pub id: String,
    pub position: usize,
}

impl ProfileStore {
    pub fn recovered(&self) -> &[String] {
        &self.recovery
    }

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
        // Retain the newest approval even when it alone exceeds the shared
        // retention budget. Individual downloads are bounded independently.
        while list.len() > 1 && list.iter().map(|(_, item)| item.retained_bytes()).sum::<usize>() > 2 * MAX_DOWNLOAD {
            list.remove(0);
        }
    }

    /// Expiration must work even when the user never imports again.
    pub(crate) fn prune_staged(&self) {
        self.staged.lock().retain(|(_, s)| s.at.elapsed() < STAGE_TTL);
    }

    /// Takes the staged profile with this token, if it is still there.
    pub fn take_staged(&self, token: &str, target: Option<&str>, held: bool) -> Option<Staged> {
        let mut list = self.staged.lock();
        list.retain(|(_, s)| s.at.elapsed() < STAGE_TTL);
        let at = list.iter().position(|(t, s)| {
            t == token && s.target.as_deref() == target && s.from_held == held
        })?;
        Some(list.remove(at).1)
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
        let index = self.index.lock();
        let m = index.iter().find(|m| m.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?;
        self.content(&self.path(id), m.fingerprint.as_deref()).with_context(|| format!("读不到订阅 {id} 的文件"))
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
        self.add_transfer(name, url, content, info, node_count, None)
    }

    pub(crate) fn add_transfer(
        &self,
        name: Option<String>,
        url: Option<String>,
        content: &str,
        info: &SubscriptionInfo,
        node_count: usize,
        transfer: Option<Transfer>,
    ) -> Result<ProfileMeta> {
        let mut index = self.index.lock();
        // Check and publish under the same lock. A late POST that finished
        // prefetching after a retry cannot append a duplicate or mix batches.
        if let Some(t) = &transfer {
            if t.id.len() != 32 || !t.id.bytes().all(|b| b.is_ascii_hexdigit())
                || t.position != index.len()
                || index.iter().enumerate().any(|(i, m)| {
                    m.transfer.as_ref().is_none_or(|old| old.id != t.id || old.position != i)
                })
            {
                anyhow::bail!("订阅迁移进度已经变化，请重新核对");
            }
        }
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        let name = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .or_else(|| info.filename.clone())
            .or_else(|| url.as_deref().and_then(host_of))
            .unwrap_or_else(|| "未命名订阅".to_string());
        let meta = ProfileMeta {
            fingerprint: Some(fingerprint(content)),
            transfer,
            id,
            name,
            url,
            updated_at: now_rfc3339(),
            node_count,
            usage: info.usage.clone(),
            update_interval_hours: info.update_interval_hours,
            held: None,
            checked_at: None,
            dismissed: None,
            accepted: Vec::new(),
        };
        let mut next = index.clone();
        next.push(meta.clone());
        self.publish(&next, Some((&self.path(&meta.id), content, None)))?;
        *index = next;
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
        self.replace_accepting(id, content, info, node_count, &[])
    }

    /// [`replace_checked`], remembering `accepted` (finding identities) as
    /// what the user confirmed with this update. An update that was held
    /// for this profile is over with it.
    ///
    /// [`replace_checked`]: ProfileStore::replace_checked
    pub fn replace_accepting(
        &self,
        id: &str,
        content: &str,
        info: &SubscriptionInfo,
        node_count: usize,
        accepted: &[String],
    ) -> Result<ProfileMeta> {
        let mut index = self.index.lock();
        let mut next = index.clone();
        let meta = next.iter_mut().find(|p| p.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?;
        let old = meta.fingerprint.replace(fingerprint(content));
        if old != meta.fingerprint {
            meta.transfer = None;
        }
        meta.updated_at = now_rfc3339();
        meta.node_count = node_count;
        // A server that stops sending the headers keeps the last known values.
        if info.usage.is_some() {
            meta.usage = info.usage.clone();
        }
        if info.update_interval_hours.is_some() {
            meta.update_interval_hours = info.update_interval_hours;
        }
        let had_held = meta.held.take().is_some();
        meta.checked_at = None;
        meta.dismissed = None;
        for identity in accepted {
            meta.accepted.retain(|a| a != identity);
            meta.accepted.push(identity.clone());
        }
        let extra = meta.accepted.len().saturating_sub(MAX_ACCEPTED);
        meta.accepted.drain(..extra);
        let meta = meta.clone();
        self.publish(&next, Some((&self.path(id), content, old.as_deref())))?;
        *index = next;
        if had_held {
            let _ = std::fs::remove_file(self.held_path(id));
        }
        Ok(meta)
    }

    fn held_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.held.yaml"))
    }

    /// Changes the entry of profile `id` and saves the index; the entry in
    /// memory changes only when the index was saved.
    fn amend(&self, id: &str, body: Option<&str>, change: impl FnOnce(&mut ProfileMeta)) -> Result<ProfileMeta> {
        let mut index = self.index.lock();
        let at = index.iter().position(|p| p.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?;
        let mut next = index.clone();
        change(&mut next[at]);
        let path = self.held_path(id);
        let old = index[at].held.as_ref().map(|h| h.fingerprint.as_str());
        self.publish(&next, body.map(|text| (path.as_path(), text, old)))?;
        if old.is_some() && next[at].held.is_none() {
            let _ = std::fs::remove_file(path);
        }
        *index = next;
        Ok(index[at].clone())
    }

    /// Keeps `content` as an update of profile `id` that waits for the
    /// user, with the reasons. The profile's own file is not touched. The
    /// staged file is published together with the updated index.
    pub fn hold(
        &self,
        id: &str,
        content: &str,
        info: &SubscriptionInfo,
        node_count: usize,
        reasons: Vec<serde_json::Value>,
    ) -> Result<ProfileMeta> {
        let now = now_rfc3339();
        let held = HeldUpdate { at: now.clone(), node_count, fingerprint: fingerprint(content), reasons };
        self.amend(id, Some(content), |meta| {
            meta.held = Some(held);
            meta.checked_at = Some(now);
            meta.dismissed = None;
            Self::note_info(meta, info);
        })
    }

    fn note_info(meta: &mut ProfileMeta, info: &SubscriptionInfo) {
        if info.usage.is_some() {
            meta.usage = info.usage.clone();
        }
        if info.update_interval_hours.is_some() {
            meta.update_interval_hours = info.update_interval_hours;
        }
    }

    /// The content of the update held for profile `id`.
    pub fn held_content(&self, id: &str) -> Result<String> {
        let index = self.index.lock();
        let held = index.iter().find(|m| m.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?
            .held.as_ref().ok_or_else(|| anyhow!("这个订阅没有等待确认的更新"))?;
        let content = self.content(&self.held_path(id), Some(&held.fingerprint)).context("暂存的更新读不到了，请重新更新")?;
        if fingerprint(&content) != held.fingerprint {
            bail!("暂存的更新和记录对不上，请重新更新");
        }
        Ok(content)
    }

    /// Drops the update held for profile `id`. `remember`: the user said
    /// no to it, so the automatic update does not hold the same content
    /// again.
    pub fn discard_held(&self, id: &str, remember: bool) -> Result<ProfileMeta> {
        self.amend(id, None, |meta| {
            if let Some(held) = meta.held.take() {
                if remember {
                    meta.dismissed = Some(held.fingerprint);
                }
            }
        })
    }

    /// Notes that the subscription was downloaded now and nothing was
    /// applied (the content is what the user discarded).
    pub fn note_checked(&self, id: &str, info: &SubscriptionInfo) -> Result<ProfileMeta> {
        self.amend(id, None, |meta| {
            meta.checked_at = Some(now_rfc3339());
            Self::note_info(meta, info);
        })
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut index = self.index.lock();
        let mut next = index.clone();
        next.retain(|p| p.id != id);
        if index.len() == next.len() {
            bail!("没有这个订阅");
        }
        self.publish(&next, None)?;
        *index = next;
        let _ = std::fs::remove_file(self.path(id));
        let _ = std::fs::remove_file(self.held_path(id));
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
    fn p55_late_transfer_cannot_duplicate_an_import_or_mix_batches() {
        let dir = crate::core::testing::TempDir::new("late-transfer");
        let store = ProfileStore::open(&dir.0).unwrap();
        let post = |id: &str, position| store.add_transfer(None, None, "demo", &Default::default(), 0,
            Some(Transfer { id: id.repeat(32), position }));
        post("a", 0).unwrap();
        assert!(post("a", 0).is_err());
        assert!(post("b", 1).is_err());
        post("a", 1).unwrap();
        assert_eq!(ProfileStore::open(&dir.0).unwrap().list().len(), 2);
        let first = store.list()[0].id.clone();
        store.remove(&first).unwrap();
        assert!(post("a", 1).is_err(), "gap in the batch must not be filled by a duplicate");
    }

    #[test]
    fn p55_mismatched_stage_is_not_consumed() {
        let dir = crate::core::testing::TempDir::new("stage-target");
        let store = ProfileStore::open(&dir.0).unwrap();
        for (target, held) in [(None, false), (Some("live"), false), (Some("live"), true)] {
            let mut stage = Staged::new("test".into(), Default::default(), None, None,
                target.map(String::from), Default::default());
            stage.from_held = held;
            let token = store.stage(stage);
            assert!(store.take_staged(&token, Some("other"), held).is_none());
            assert!(store.take_staged(&token, target, !held).is_none());
            assert!(store.take_staged(&token, target, held).is_some());
            assert!(store.take_staged(&token, target, held).is_none());
        }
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

    /// P5 item 02: an update that waits for the user is kept next to the
    /// profile without touching it, and what the user accepted is kept
    /// with the profile; both survive a restart.
    #[test]
    fn holds_an_update_beside_the_profile_and_remembers_what_was_accepted() {
        let dir = std::env::temp_dir().join(format!("ferry-held-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
        let store = ProfileStore::open(&dir).unwrap();
        let none = SubscriptionInfo::default();
        let (v1, v2, v3) = ("rules:\n  - MATCH,REJECT\n", "rules:\n  - MATCH,DIRECT\n", "rules:\n  - DOMAIN,a.test,REJECT\n  - MATCH,DIRECT\n");
        let meta = store.add(None, Some("https://sub.test/s".into()), v1, &none).unwrap();
        let held_file = dir.join(format!("{}.held.yaml", meta.id));
        assert!(store.held_content(&meta.id).is_err() && store.hold("missing", v2, &none, 0, vec![]).is_err());

        let info = SubscriptionInfo { usage: parse_userinfo("upload=1; download=2; total=3"), ..Default::default() };
        let held = store.hold(&meta.id, v2, &info, 0, vec![serde_json::json!({ "message": "why" })]).unwrap();
        assert_eq!(store.read(&meta.id).unwrap(), v1, "the profile's own file is not touched");
        assert_eq!(held.updated_at, meta.updated_at);
        assert_eq!(held.usage.as_ref().map(|u| u.total), Some(3), "what the server said about the quota is noted");
        assert!(held.checked().unwrap() >= held.updated().unwrap() && held.checked_at.is_some());
        assert_eq!(store.held_content(&meta.id).unwrap(), v2);
        // After a restart it is still there, with its reasons.
        let reopened = ProfileStore::open(&dir).unwrap();
        assert_eq!(reopened.get(&meta.id).unwrap().held, held.held);
        assert_eq!(reopened.held_content(&meta.id).unwrap(), v2);
        // A file that is not the one the entry describes is not handed out.
        std::fs::write(&held_file, v3).unwrap();
        assert!(store.held_content(&meta.id).is_err());

        // A newer one replaces it; discarding remembers which content it was.
        store.hold(&meta.id, v3, &none, 0, vec![]).unwrap();
        assert_eq!(store.held_content(&meta.id).unwrap(), v3);
        let dropped = store.discard_held(&meta.id, true).unwrap();
        assert!(dropped.held.is_none() && !held_file.exists());
        assert_eq!(dropped.dismissed.as_deref(), Some(fingerprint(v3).as_str()));
        assert_ne!(fingerprint(v2), fingerprint(v3));
        assert_eq!(store.read(&meta.id).unwrap(), v1);

        // Replacing the content ends a held update and remembers what was
        // accepted with it: each identity once, the newest last, the oldest
        // dropped beyond the limit.
        store.hold(&meta.id, v2, &none, 0, vec![]).unwrap();
        let replaced = store.replace_accepting(&meta.id, v2, &none, 0, &["a".into(), "b".into()]).unwrap();
        assert!(replaced.held.is_none() && replaced.dismissed.is_none() && replaced.checked_at.is_none() && !held_file.exists());
        assert_eq!(replaced.accepted, ["a", "b"]);
        let many: Vec<String> = (0..MAX_ACCEPTED).map(|i| format!("n{i}")).collect();
        store.replace_accepting(&meta.id, v2, &none, 0, &["a".into()]).unwrap();
        let full = store.replace_accepting(&meta.id, v2, &none, 0, &many).unwrap();
        assert_eq!(full.accepted.len(), MAX_ACCEPTED);
        assert_eq!((full.accepted[0].as_str(), full.accepted.last().map(String::as_str)), ("n0", Some("n99")));
        assert_eq!(ProfileStore::open(&dir).unwrap().get(&meta.id).unwrap().accepted, full.accepted);
        assert!(store.replace(&meta.id, v1, &none).unwrap().accepted.len() == MAX_ACCEPTED, "a plain update keeps them");

        // Removing the profile removes what was held for it.
        store.hold(&meta.id, v3, &none, 0, vec![]).unwrap();
        store.remove(&meta.id).unwrap();
        assert!(!held_file.exists());

        // An index written before these fields existed still reads.
        std::fs::write(
            dir.join("index.json"),
            r#"[{"id":"old","name":"n","url":null,"updatedAt":"2026-01-01T00:00:00Z","nodeCount":1}]"#,
        )
        .unwrap();
        let old = ProfileStore::open(&dir).unwrap().get("old").unwrap();
        assert!(old.held.is_none() && old.accepted.is_empty() && old.checked() == old.updated());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// When the index cannot be saved, a hold changes nothing that a
    /// restart would see, and the entry in memory says the same.
    #[test]
    fn a_hold_whose_index_cannot_be_saved_leaves_the_entry_as_it_was() {
        let dir = std::env::temp_dir().join(format!("ferry-held-ro-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
        let store = ProfileStore::open(&dir).unwrap();
        let none = SubscriptionInfo::default();
        let meta = store.add(None, None, "rules:\n  - MATCH,REJECT\n", &none).unwrap();
        // The held file can be written, the index cannot be replaced: a
        // directory with something in it stands in its place.
        std::fs::remove_file(dir.join("index.json")).unwrap();
        std::fs::create_dir(dir.join("index.json")).unwrap();
        std::fs::write(dir.join("index.json").join("x"), "x").unwrap();
        assert!(store.hold(&meta.id, "rules:\n  - MATCH,DIRECT\n", &none, 0, vec![]).is_err());
        assert!(store.get(&meta.id).unwrap().held.is_none(), "memory follows the disk");
        assert!(store.held_content(&meta.id).is_err());
        assert!(!dir.join(format!("{}.held.yaml", meta.id)).exists(), "no file is left behind");
        assert!(store.note_checked(&meta.id, &none).is_err() && store.get(&meta.id).unwrap().checked_at.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}


#[cfg(all(test, feature = "full"))]
#[path = "profiles_store_tests.rs"]
mod profiles_store_tests;

#[tokio::test]
async fn audit_download_error_omits_private_url() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private-path?token=test-secret", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move { drop(listener.accept().await.unwrap()); });
    let err = download(&url, None, Duration::from_secs(2)).await.err().unwrap();
    peer.await.unwrap();
    let message = format!("{err:#} {err:?}");
    assert!(!message.contains("test-secret") && !message.contains("private-path"));
}

#[test]
fn audit_idle_approval_expires_without_another_import() {
    let dir = crate::core::testing::TempDir::new("audit-staged");
    let store = ProfileStore::open(&dir.0).unwrap();
    let mut item = Staged::new(String::new(), Default::default(), None, None, None, Default::default());
    item.at -= STAGE_TTL;
    store.stage(item);
    assert_eq!(store.staged.lock().len(), 1);
    store.prune_staged();
    assert!(store.staged.lock().is_empty());
}
