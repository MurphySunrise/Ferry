//! The index is the commit point. A body stays in .next until its
//! fingerprint is published. Both the current process and a new process
//! after a crash can finish the rename. All callers hold the index lock.
use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

fn regular(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other("订阅文件位置被其他类型的文件占用")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn private(path: &Path) -> io::Result<()> {
    if regular(path)? {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn parse_index(path: &Path) -> Result<Vec<ProfileMeta>> {
    private(path)?;
    let items: Vec<ProfileMeta> = serde_json::from_slice(&fs::read(path)?)?;
    let mut ids = std::collections::HashSet::new();
    for m in &items {
        if m.id.is_empty()
            || !m
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || !ids.insert(&m.id)
        {
            bail!("订阅编号无效或重复");
        }
    }
    Ok(items)
}

fn next(path: &Path) -> PathBuf {
    path.with_added_extension("next")
}

fn finish(path: &Path, wanted: Option<&str>) -> io::Result<()> {
    let staged = next(path);
    if regular(&staged)? {
        if wanted.is_some() && Some(fingerprint(&fs::read_to_string(&staged)?)).as_deref() == wanted {
            fs::rename(staged, path)?;
        } else {
            fs::remove_file(staged)?;
        }
    }
    Ok(())
}

fn owned(name: &str) -> Option<(&str, &str)> {
    let (id, suffix) = name.split_once('.')?;
    (id.len() == 12
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && matches!(suffix, "yaml" | "yaml.next" | "held.yaml" | "held.yaml.next"))
    .then_some((id, suffix))
}

fn temporary(name: &str) -> bool {
    let Some((base, tag)) = name
        .strip_prefix('.')
        .and_then(|s| s.strip_suffix(".tmp"))
        .and_then(|s| s.rsplit_once('.'))
    else {
        return false;
    };
    tag.len() == 32
        && tag.bytes().all(|b| b.is_ascii_hexdigit())
        && (matches!(base, INDEX | INDEX_BACKUP) || owned(base).is_some())
}

impl ProfileStore {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let path = dir.join(INDEX);
        let backup = dir.join(INDEX_BACKUP);
        let mut notes = Vec::new();
        let entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
        let mut names: Vec<String> = entries
            .iter()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        let valid = regular(&path)? && parse_index(&path).is_ok();
        let mut index = if valid {
            parse_index(&path)?
        } else {
            if path.try_exists()? {
                let damaged = dir.join(format!("index.json.damaged-{}", uuid::Uuid::new_v4().simple()));
                fs::rename(&path, &damaged)?;
                notes.push("index.json 无法读取，原文件已单独保留".into());
            }
            let mut list = match parse_index(&backup) {
                Ok(list) => {
                    notes.push("已从备份恢复 index.json".into());
                    list
                }
                Err(_) => {
                    if !notes.is_empty() || names.iter().any(|n| matches!(owned(n), Some((_, "yaml")))) {
                        notes.push("没有可用的备份，已从订阅文件重建列表，需核对订阅地址".into());
                    }
                    vec![]
                }
            };
            for name in &names {
                let Some((id, "yaml")) = owned(name) else { continue };
                if list.iter().any(|m| m.id == id) {
                    continue;
                }
                private(&dir.join(name))?;
                let text = fs::read_to_string(dir.join(name))?;
                notes.push(format!("恢复了未列在索引中的订阅 {id}"));
                list.push(ProfileMeta {
                    id: id.into(),
                    name: format!("恢复的订阅 {id}"),
                    url: None,
                    fingerprint: Some(fingerprint(&text)),
                    transfer: None,
                    updated_at: now_rfc3339(),
                    node_count: 0,
                    usage: None,
                    update_interval_hours: None,
                    held: None,
                    checked_at: None,
                    dismissed: None,
                    accepted: vec![],
                });
            }
            list
        };
        let previous = parse_index(&backup).ok();
        for m in &mut index {
            let body = dir.join(format!("{}.yaml", m.id));
            finish(&body, m.fingerprint.as_deref())?;
            private(&body)?;
            if m.fingerprint.is_some() && body.try_exists()? {
                let hash = fingerprint(&fs::read_to_string(&body)?);
                if Some(&hash) != m.fingerprint.as_ref() {
                    notes.push(format!("订阅 {} 的文件和索引不一致，已保留现存文件，请核对内容", m.id));
                    m.fingerprint = Some(hash);
                    m.accepted.clear();
                }
            }
            if let Some(h) = &m.held {
                let held = dir.join(format!("{}.held.yaml", m.id));
                finish(&held, Some(&h.fingerprint))?;
                private(&held)?;
            }
        }
        for name in &names {
            let discard = if let Some((id, suffix)) = owned(name) {
                let meta = index.iter().find(|m| m.id == id);
                match suffix {
                    // Remove an obsolete body only when the preceding index
                    // identifies it as ours. Never remove arbitrary YAML.
                    "yaml" => {
                        valid && meta.is_none() && previous.as_ref().is_some_and(|old| old.iter().any(|m| m.id == id))
                    }
                    "held.yaml" => meta.is_some_and(|m| m.held.is_none()),
                    _ => true,
                }
            } else {
                temporary(name)
            };
            if discard && regular(&dir.join(name))? {
                fs::remove_file(dir.join(name))?;
            }
        }
        if !notes.is_empty() {
            let bytes = serde_json::to_vec_pretty(&index)?;
            fsutil::write_private(&path, &bytes)?;
            fsutil::write_private(&backup, &bytes)?;
        } else if valid && previous.is_none() {
            fsutil::write_private(&backup, &fs::read(path)?)?;
        }
        Ok(Self {
            dir: dir.into(),
            index: Mutex::new(index),
            staged: Mutex::default(),
            recovery: notes,
            #[cfg(test)]
            faults: Mutex::default(),
        })
    }

    fn checkpoint(&self) -> io::Result<()> {
        #[cfg(test)]
        {
            let mut faults = self.faults.lock();
            faults.step += 1;
            if faults.at == Some(faults.step) {
                faults.fired = true;
                return Err(faults.kind.unwrap().into());
            }
        }
        Ok(())
    }

    pub(super) fn publish(&self, items: &[ProfileMeta], body: Option<(&Path, &str, Option<&str>)>) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(items)?;
        if let Some((path, text, old)) = body {
            regular(path)?;
            finish(path, old)?;
            self.checkpoint()?;
            fsutil::write_private(&next(path), text.as_bytes())?;
        }
        if let Err(e) = self
            .checkpoint()
            .and_then(|_| fsutil::write_private(&self.dir.join(INDEX), &bytes))
        {
            if let Some((path, ..)) = body {
                let _ = fs::remove_file(next(path));
            }
            return Err(e.into());
        }
        // Never report a rollback after the commit point. Incomplete
        // renames are replayed on read, on the next write or on restart.
        if let Some((path, ..)) = body {
            if let Err(e) = self.checkpoint().and_then(|_| fs::rename(next(path), path)) {
                tracing::warn!("订阅内容已提交，文件更名待重试：{e}");
            }
        }
        if let Err(e) = self
            .checkpoint()
            .and_then(|_| fsutil::write_private(&self.dir.join(INDEX_BACKUP), &bytes))
        {
            tracing::warn!("订阅索引已保存，备份未更新：{e}");
        }
        Ok(())
    }

    pub(super) fn content(&self, path: &Path, wanted: Option<&str>) -> Result<String> {
        if let Err(e) = finish(path, wanted) {
            if let Ok(text) = fs::read_to_string(next(path)) {
                if Some(fingerprint(&text)).as_deref() == wanted {
                    return Ok(text);
                }
            }
            return Err(e.into());
        }
        private(path)?;
        Ok(fs::read_to_string(path)?)
    }
}
