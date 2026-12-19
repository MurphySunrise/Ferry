//! Stored profiles (subscriptions) and the HTTP client that downloads them.

use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// Downloads `url`, directly or through the local mixed port.
pub async fn download(url: &str, via_port: Option<u16>, timeout: Duration) -> Result<Vec<u8>> {
    let mut builder = reqwest::Client::builder().user_agent(USER_AGENT).timeout(timeout).no_proxy();
    if let Some(port) = via_port {
        builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
    }
    let response = builder.build()?.get(url).send().await?;
    if !response.status().is_success() {
        bail!("服务器返回 {}", response.status());
    }
    Ok(response.bytes().await?.to_vec())
}

/// Tries a direct download first and falls back to going through the proxy,
/// which helps when the server is only reachable that way.
pub async fn download_any(url: &str, proxy_port: Option<u16>, timeout: Duration) -> Result<Vec<u8>> {
    match download(url, None, timeout).await {
        Ok(body) => Ok(body),
        Err(direct) => match proxy_port {
            Some(port) => download(url, Some(port), timeout)
                .await
                .map_err(|proxied| anyhow!("直连下载失败（{direct:#}），经代理下载也失败（{proxied:#}）")),
            None => Err(direct),
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub url: Option<String>,
    pub updated_at: String,
    pub node_count: usize,
}

pub struct ProfileStore {
    dir: PathBuf,
    index: Mutex<Vec<ProfileMeta>>,
}

impl ProfileStore {
    pub fn open(dir: &Path) -> Result<ProfileStore> {
        fsutil::create_dir_all(dir)?;
        let index = match std::fs::read(dir.join("index.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        Ok(ProfileStore { dir: dir.to_path_buf(), index: Mutex::new(index) })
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
    pub fn add(&self, name: Option<String>, url: Option<String>, content: &str) -> Result<ProfileMeta> {
        let parsed = validate(content)?;
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        let name = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .or_else(|| url.as_deref().and_then(host_of))
            .unwrap_or_else(|| "未命名订阅".to_string());
        let meta = ProfileMeta { id, name, url, updated_at: now_rfc3339(), node_count: parsed.proxies.len() };
        fsutil::write_private(&self.path(&meta.id), content.as_bytes())?;
        let mut index = self.index.lock();
        index.push(meta.clone());
        self.save_index(&index)?;
        Ok(meta)
    }

    /// Replaces the content of an existing profile.
    pub fn replace(&self, id: &str, content: &str) -> Result<ProfileMeta> {
        let parsed = validate(content)?;
        let mut index = self.index.lock();
        let meta = index.iter_mut().find(|p| p.id == id).ok_or_else(|| anyhow!("没有这个订阅"))?;
        fsutil::write_private(&self.path(id), content.as_bytes())?;
        meta.updated_at = now_rfc3339();
        meta.node_count = parsed.proxies.len();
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
fn validate(content: &str) -> Result<Profile> {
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
    fn stores_updates_and_removes_profiles() {
        let dir = std::env::temp_dir().join(format!("ferry-profiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ProfileStore::open(&dir).unwrap();
        assert!(store.add(None, None, "hello").is_err());
        assert!(store.add(None, None, "mixed-port: 7890\n").is_err());

        let yaml = "proxies:\n  - {name: a, type: ss, server: s, port: 1, cipher: aes-128-gcm, password: p}\nrules:\n  - MATCH,DIRECT\n";
        let meta = store.add(None, Some("https://user:pw@sub.example.com:8443/api?token=x".into()), yaml).unwrap();
        assert_eq!(meta.name, "sub.example.com");
        assert_eq!(meta.node_count, 1);
        assert_eq!(store.read(&meta.id).unwrap(), yaml);

        let two = yaml.replace("rules:", "  - {name: b, type: trojan, server: s, port: 2, password: p}\nrules:");
        assert_eq!(store.replace(&meta.id, &two).unwrap().node_count, 2);
        assert!(store.replace("missing", &two).is_err());

        // Survives a restart.
        let reopened = ProfileStore::open(&dir).unwrap();
        assert_eq!(reopened.list().len(), 1);
        assert_eq!(reopened.get(&meta.id).unwrap().node_count, 2);
        reopened.remove(&meta.id).unwrap();
        assert!(reopened.list().is_empty() && !reopened.path(&meta.id).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
