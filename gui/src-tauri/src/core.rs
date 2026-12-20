//! Finding, starting and talking to the Ferry core process.
//!
//! The core is a separate program (`ferry run --dir <data_dir>`) that serves an
//! HTTP API on 127.0.0.1:9790. It may already be running as the root service;
//! in that case this app only talks to it. Otherwise the app starts it as a
//! child and stops it again on quit.
//!
//! The two modes keep separate data. The child uses the user's own data
//! directory. The service uses a directory only root can write to (a root
//! process must not work in a directory other programs can tamper with), and
//! from there this app reads the API secret and the recovery hint.
//! Subscriptions are carried over through the API when the service is
//! installed.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_API: &str = "127.0.0.1:9790";
/// Where the root service keeps its data, and the file that says it is installed.
const SERVICE_DIR: &str = "/Library/Application Support/Ferry";
const SERVICE_PLIST: &str = "/Library/LaunchDaemons/com.ferry.core.plist";

fn service_installed() -> bool {
    std::path::Path::new(SERVICE_PLIST).exists()
}
// A service can still be starting before its API binds, or restoring
// the network after closing it. Only trust an explicit stopped state.
fn service_stopped() -> bool {
    if !service_installed() {
        return true;
    }
    Command::new("/bin/launchctl").args(["print", "system/com.ferry.core"]).output()
        .is_ok_and(|out| out.status.success() && String::from_utf8_lossy(&out.stdout)
            .lines().find_map(|s| s.trim().strip_prefix("state = "))
            .is_some_and(|state| matches!(state, "not running" | "waiting" | "exited")))
}

const QUICK: Duration = Duration::from_millis(800);
/// Turning TUN on creates a device and rewrites routes; give it room.
pub const SLOW: Duration = Duration::from_secs(15);
/// Stop respawning after this many consecutive failed starts.
const MAX_FAILURES: u32 = 3;
/// How long the core may be unreachable before the system proxy is taken off
/// it. A restart of the core takes well under this.
const GUARD_GRACE: Duration = Duration::from_secs(6);
/// How long the core gets to put the system back on quit. Restoring the
/// system proxy exactly is a few dozen short commands on a machine with
/// several network services; cut short, it would be left half done.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// What is known about the system proxy, for [`Core::guard_system_proxy`].
#[derive(Default)]
struct Guard {
    /// The core last reported the system proxy as pointing at it.
    sys_proxy: bool,
    port: u16,
    /// Since when the core has not been answering.
    down_since: Option<Instant>,
    /// Already acted on this outage.
    handled: bool,
}

pub struct Core {
    pub data_dir: PathBuf,
    pub api: SocketAddr,
    candidates: Vec<PathBuf>,
    child: Mutex<Option<Child>>,
    /// Set while a service install/uninstall is in flight, so the watcher
    /// thread does not start a child that would fight the service for the port.
    busy: AtomicBool,
    quitting: AtomicBool,
    failures: AtomicU32,
    error: Mutex<Option<String>>,
    guard: Mutex<Guard>,
}

impl Core {
    pub fn new(data_dir: PathBuf, resource_dir: Option<PathBuf>) -> Self {
        let name = if cfg!(windows) { "ferry.exe" } else { "ferry" };
        let mut candidates = Vec::new();
        if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)) {
            candidates.push(dir.join(name));
        }
        if let Some(dir) = resource_dir {
            candidates.push(dir.join(name));
        }
        if let Some(path) = std::env::var_os("FERRY_CORE") {
            candidates.push(PathBuf::from(path));
        }
        let api = std::env::var("FERRY_API")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| DEFAULT_API.parse().expect("default API address"));
        // Before the core has answered once, go by what it last saved. This
        // covers a core that crashed with the proxy on and now cannot start.
        let settings_dir = if service_installed() { PathBuf::from(SERVICE_DIR) } else { data_dir.clone() };
        let saved: serde_json::Value = std::fs::read(settings_dir.join("settings.json"))
            .or_else(|_| std::fs::read(settings_dir.join("proxy-guard.json")))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let guard = Guard {
            sys_proxy: saved["sysProxy"].as_bool().unwrap_or(false),
            port: saved["mixedPort"].as_u64().unwrap_or(0) as u16,
            down_since: None,
            handled: false,
        };
        Self {
            data_dir,
            api,
            candidates,
            child: Mutex::new(None),
            busy: AtomicBool::new(false),
            quitting: AtomicBool::new(false),
            failures: AtomicU32::new(0),
            error: Mutex::new(None),
            guard: Mutex::new(guard),
        }
    }

    pub fn binary(&self) -> Option<PathBuf> {
        self.candidates.iter().find(|p| p.is_file()).cloned()
    }

    /// The directory of whichever core is in charge: the service's when it is
    /// installed, otherwise the user's.
    pub fn active_dir(&self) -> PathBuf {
        if service_installed() {
            PathBuf::from(SERVICE_DIR)
        } else {
            self.data_dir.clone()
        }
    }

    /// The API secret the core in charge wrote to its `secret` file; empty
    /// until that core has started once.
    pub fn secret(&self) -> String {
        std::fs::read_to_string(self.active_dir().join("secret"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().unwrap().clone()
    }

    /// True if anything speaking HTTP answers on the API port.
    pub fn answering(&self) -> bool {
        self.http("GET", "/version", None, QUICK).is_ok()
    }

    /// True while a core started by this app is alive.
    pub fn spawned(&self) -> bool {
        match self.child.lock().unwrap().as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    fn paused(&self) -> bool {
        self.busy.load(Ordering::SeqCst) || self.quitting.load(Ordering::SeqCst)
    }

    /// Starts the core as a child unless one is already answering or starting.
    pub fn ensure(&self) {
        self.ensure_known(false);
    }

    /// [`Core::ensure`] when the caller has just had an answer from the
    /// core (`answered`); otherwise the core is asked first.
    pub fn ensure_known(&self, answered: bool) {
        if self.paused() {
            return;
        }
        if answered || self.answering() {
            self.guard.lock().unwrap().down_since = None;
            self.failures.store(0, Ordering::SeqCst);
            *self.error.lock().unwrap() = None;
            return;
        }
        if service_installed() {
            // launchd keeps the service running; starting a child as well
            // would only fight it for the port and use the wrong data.
            *self.error.lock().unwrap() = Some("系统服务已安装但没有响应，可在设置里卸载后重新安装".into());
            return;
        }
        let mut guard = self.child.lock().unwrap();
        // A quit or install may have started while the probe was in flight.
        if self.paused() || service_installed() {
            return;
        }
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) | Err(_) => return, // not confirmed dead
                _ => {
                    *guard = None;
                    self.failures.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        if self.failures.load(Ordering::SeqCst) >= MAX_FAILURES {
            *self.error.lock().unwrap() = Some("内核连续启动失败，已停止重试".into());
            return;
        }
        match self.spawn() {
            Ok(child) => *guard = Some(child),
            Err(message) => *self.error.lock().unwrap() = Some(message),
        }
    }

    /// Records what a status poll found: `Some((system proxy on, mixed port))`
    /// when the core answered, `None` when it did not.
    pub fn note_status(&self, status: Option<(bool, u16)>) {
        let mut guard = self.guard.lock().unwrap();
        match status {
            Some((sys_proxy, port)) => {
                guard.sys_proxy = sys_proxy;
                guard.port = port;
                guard.down_since = None;
                guard.handled = false;
            }
            None => {
                guard.down_since.get_or_insert_with(Instant::now);
            }
        }
    }

    /// If the core has been gone for a while and left the system proxy
    /// pointing at its port, turns the system proxy off, so the rest of the
    /// machine keeps its network. The core turns it back on by itself when it
    /// next starts, because its saved setting is unchanged. Returns a message
    /// for the user when it acted.
    pub fn guard_system_proxy(&self) -> Option<String> {
        if self.paused() {
            return None;
        }
        let mut slot = self.child.lock().unwrap();
        if self.paused() {
            return None;
        }
        let port = {
            let mut guard = self.guard.lock().unwrap();
            let overdue = guard.down_since.is_some_and(|since| since.elapsed() >= GUARD_GRACE);
            if !overdue || guard.handled || !guard.sys_proxy || guard.port == 0 {
                return None;
            }
            // An open TCP listener (including a queued startup connection),
            // auth errors, timeouts and unknown process status are not death.
            let gone = slot.as_mut().is_none_or(|c| matches!(c.try_wait(), Ok(Some(_))))
                && TcpStream::connect_timeout(&self.api, QUICK)
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
                && service_stopped();
            if !gone || self.paused() {
                guard.down_since = None;
                return None;
            }
            guard.handled = true;
            guard.port
        };
        self.clear_system_proxy(&self.active_dir(), port)
            .then(|| "内核没有在运行，已先恢复系统代理设置，避免其他程序断网；内核恢复后会自动重新开启".to_string())
    }

    /// Runs the core binary's `sysproxy clear`. Given the data directory, it
    /// restores the original settings from the record the core left there;
    /// without a readable record it only switches off a proxy that still
    /// points at this port. Returns whether it changed anything.
    fn clear_system_proxy(&self, dir: &std::path::Path, port: u16) -> bool {
        let Some(bin) = self.binary() else { return false };
        let Ok(out) = Command::new(bin).args(clear_args(dir, port)).stdin(Stdio::null()).output() else {
            return false;
        };
        out.status.success() && String::from_utf8_lossy(&out.stdout).lines().next() == Some("cleared")
    }

    /// Clears the failure count and tries again.
    pub fn retry(&self) {
        self.failures.store(0, Ordering::SeqCst);
        *self.error.lock().unwrap() = None;
        self.ensure();
    }

    fn spawn(&self) -> Result<Child, String> {
        let bin = self.binary().ok_or_else(|| "找不到内核程序 ferry".to_string())?;
        std::fs::create_dir_all(&self.data_dir).map_err(|e| format!("无法创建数据目录：{e}"))?;
        // The pipe on stdin is never written to. It stays open for as long as
        // this process lives (the handle is kept inside `Child`), so the core
        // sees it close, and exits, whenever this app goes away, even if it is
        // force-quit and never gets to run `stop_child`.
        Command::new(&bin)
            .arg("run")
            .arg("--dir")
            .arg(&self.data_dir)
            .arg("--exit-with-parent")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("无法启动内核：{e}"))
    }

    /// Stops the child this app started, if any. Asks politely first so the
    /// core can put the system proxy settings and routes back.
    pub fn quit(&self) {
        self.stop_child(true);
    }

    fn stop_child(&self, quit: bool) {
        let mut slot = self.child.lock().unwrap();
        if quit {
            self.quitting.store(true, Ordering::SeqCst);
        }
        let Some(mut child) = slot.take() else {
            return;
        };
        drop(slot);
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        #[cfg(unix)]
        {
            let _ = Command::new("/bin/kill").arg("-TERM").arg(child.id().to_string()).status();
            let deadline = Instant::now() + STOP_GRACE;
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        // It did not get to finish putting things back. The record it left
        // says what the system proxy settings were.
        let port = {
            let guard = self.guard.lock().unwrap();
            if guard.sys_proxy { guard.port } else { 0 }
        };
        if port != 0 {
            self.clear_system_proxy(&self.data_dir, port);
        }
    }

    /// Installs or removes the root service by running the core's own
    /// `service` subcommand through macOS's administrator prompt. The password
    /// is typed into the system dialog; this app never sees it.
    #[cfg(target_os = "macos")]
    pub fn service(&self, install: bool) -> Result<(), String> {
        let bin = self.binary().ok_or_else(|| "找不到内核程序 ferry".to_string())?;
        let command = if install {
            // The service hands its API secret to this user.
            use std::os::unix::fs::MetadataExt;
            std::fs::create_dir_all(&self.data_dir).map_err(|e| format!("无法创建数据目录：{e}"))?;
            let uid = std::fs::metadata(&self.data_dir).map_err(|e| e.to_string())?.uid();
            format!("{} service install --uid {uid}", sh_quote(&bin.to_string_lossy()))
        } else {
            format!("{} service uninstall", sh_quote(&bin.to_string_lossy()))
        };
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            command.replace('\\', "\\\\").replace('"', "\\\"")
        );

        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("服务操作正在进行".into());
        }
        if install {
            // Free the API port for the service.
            self.stop_child(false);
        }
        let result = match Command::new("/usr/bin/osascript").arg("-e").arg(&script).output() {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if stderr.contains("-128") {
                    Err("已取消".to_string())
                } else {
                    Err(stderr)
                }
            }
            Err(e) => Err(format!("无法运行 osascript：{e}")),
        };
        if result.is_ok() {
            // Wait for the service to come up (install) or go away (uninstall).
            let deadline = Instant::now() + Duration::from_secs(8);
            while Instant::now() < deadline && self.answering() != install {
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        let result = if result.is_ok() && install {
            self.carry_over_to_service()
                .map_err(|e| format!("服务已安装，迁移未完成。请先不要开启代理。{e}"))
        } else {
            if result.is_ok() && !install {
                let _ = self.finish_transfer();
            }
            result
        };
        self.busy.store(false, Ordering::SeqCst);
        self.retry();
        result
    }

    fn journal(&self) -> PathBuf {
        self.data_dir.join("service-transfer.json")
    }

    pub fn service_present(&self) -> bool {
        service_installed()
    }

    pub fn transfer_pending(&self) -> bool {
        service_installed() && self.journal().exists()
    }

    fn finish_transfer(&self) -> Result<(), String> {
        match std::fs::remove_file(self.journal()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("无法清除迁移进度".into()),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn resume_transfer(&self) -> Result<(), String> {
        if !self.transfer_pending() || self.busy.swap(true, Ordering::SeqCst) {
            return Err("没有可恢复的迁移或服务正忙".into());
        }
        let result = self.carry_over_to_service();
        self.busy.store(false, Ordering::SeqCst);
        result
    }

    #[cfg(not(target_os = "macos"))]
    pub fn resume_transfer(&self) -> Result<(), String> {
        Err("仅支持 macOS 服务".into())
    }

    #[cfg(target_os = "macos")]
    fn carry_over_to_service(&self) -> Result<(), String> {
        use serde_json::Value;
        // A service may not yet answer after installation. Record that a
        // retry is needed even if the first read times out.
        if !self.journal().try_exists().map_err(|_| "无法检查迁移记录")? {
            self.write_journal(&serde_json::json!({}))?;
        }
        let call = |method: &str, path: &str, body: Option<&Value>| -> Result<Value, String> {
            let text = body.map(Value::to_string);
            let (status, reply) = self.http(method, path, text.as_deref(), Duration::from_secs(45)).map_err(|e| e.to_string())?;
            if status >= 300 {
                return Err(format!("服务未完成迁移请求（HTTP {status}）"));
            }
            Ok(serde_json::from_str(&reply).unwrap_or(Value::Null))
        };
        if call("GET", "/ferry/status", None)?["privileged"] != true {
            return Err("当前响应的内核不是管理员服务".into());
        }
        self.migrate(call)
    }

    #[cfg(target_os = "macos")]
    fn write_journal(&self, value: &serde_json::Value) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.journal();
        let temp = path.with_extension(uuid::Uuid::new_v4().simple().to_string());
        let mut file = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600)
            .open(&temp).map_err(|_| "无法建立迁移记录")?;
        file.write_all(value.to_string().as_bytes()).and_then(|_| file.sync_all())
            .and_then(|_| std::fs::rename(&temp, path)).map_err(|_| {
                let _ = std::fs::remove_file(temp);
                "无法保存迁移记录".to_string()
            })
    }

    #[cfg(target_os = "macos")]
    fn migrate(&self, mut call: impl FnMut(&str, &str, Option<&serde_json::Value>) -> Result<serde_json::Value, String>) -> Result<(), String> {
        use serde_json::{json, Value};
        use sha2::{Digest, Sha256};
        let existing = call("GET", "/ferry/profiles", None)?;
        let existing = existing.as_array().ok_or("无法核对服务端订阅")?;
        let read_json = |path: PathBuf, missing: Value| -> Result<Value, String> {
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_file() => {
                    let bytes = std::fs::read(path).map_err(|_| "无法读取迁移数据")?;
                    serde_json::from_slice(&bytes).map_err(|_| "迁移数据格式有误".into())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(missing),
                _ => Err("无法读取迁移数据".into()),
            }
        };
        let journal = read_json(self.journal(), json!({}))?;
        if !existing.is_empty() && journal.get("id").is_none() {
            // There is no evidence that these profiles belong to this batch.
            self.finish_transfer()?;
            return Err("服务已有独立订阅，已保留原设置，未执行迁移".into());
        }
        let dir = self.data_dir.join("profiles");
        let settings = read_json(self.data_dir.join("settings.json"), Value::Null)?;
        let index = read_json(dir.join("index.json"), json!([]))?;
        let items = index.as_array().ok_or("订阅索引格式有误")?;
        if settings.is_null() && items.is_empty() {
            if journal.get("id").is_some() { return Err("原迁移数据已不存在".into()); }
            return self.finish_transfer();
        }
        if !settings.is_object() || (!settings["appExits"].is_null() && !settings["appExits"].is_object()) {
            return Err("请先恢复普通模式的设置".into());
        }
        // Preflight every body before any PUT or POST. Let the ordinary
        // core finish interrupted file transactions instead of guessing.
        let active = settings["activeProfile"].as_str();
        let mut ids = std::collections::HashSet::new();
        let mut plan = Vec::new();
        for meta in items {
            let id = meta["id"].as_str().filter(|s| !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                .ok_or("订阅编号无效")?;
            if !ids.insert(id) { return Err("订阅编号重复".into()); }
            let path = dir.join(format!("{id}.yaml"));
            if path.with_added_extension("next").try_exists().unwrap_or(true) {
                return Err("请先在普通模式完成订阅恢复".into());
            }
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                return Err("订阅文件不完整".into());
            }
            let text = std::fs::read_to_string(path).map_err(|_| "订阅文件不完整")?;
            if let Some(wanted) = meta["fingerprint"].as_str() {
                // Same content marker as ferry_core::profiles::fingerprint.
                let h = text.bytes().fold(0xcbf2_9ce4_8422_2325u64,
                    |h, b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3));
                if format!("{h:016x}-{}", text.len()) != wanted {
                    return Err("订阅文件与索引不一致".into());
                }
            }
            plan.push((id, meta, text));
        }
        if active.is_some_and(|id| !ids.contains(id)) {
            return Err("找不到原来启用的订阅".into());
        }
        // The first POST activates automatically. Do not temporarily route
        // through an unrelated profile from the front of the saved list.
        plan.sort_by_key(|(id, _, _)| Some(*id) != active);
        // Keep only an opaque batch ID and a source digest locally. The
        // service commits each batch tag together with the profile index.
        let mut digest = Sha256::new();
        digest.update(json!([settings, index]).to_string());
        for (_, _, text) in &plan {
            digest.update(Sha256::digest(text.as_bytes()));
        }
        let source = json!(digest.finalize().as_slice());
        let batch = if let Some(id) = journal["id"].as_str() {
            if journal["source"] != source || id.len() != 32 {
                return Err("原配置已变化，已暂停迁移以免覆盖现有设置".into());
            }
            id.to_owned()
        } else {
            let id = uuid::Uuid::new_v4().simple().to_string();
            self.write_journal(&json!({"id":id,"source":source}))?;
            id
        };
        let verify = |rows: &[Value]| -> Result<(), String> {
            if rows.len() > plan.len() { return Err("服务端订阅数量已变化".into()); }
            for (i, row) in rows.iter().enumerate() {
                let (_, meta, _) = &plan[i];
                if row["transfer"]["id"] != batch || row["transfer"]["position"] != i
                    || row["id"].as_str().is_none_or(str::is_empty)
                    || row["active"] != (i == 0)
                    || meta["name"].as_str().is_some_and(|n| row["name"] != n.trim())
                    || row["url"] != meta["url"] {
                    return Err("服务端订阅或活动配置已变化，已停止迁移".into());
                }
            }
            Ok(())
        };
        verify(existing)?;
        let mut pinned = false;
        // Restore pinned identities before the first imported profile can
        // become active. Never silently trust a new server with the same name.
        for app in ["claude", "skydive"] {
            let pin = &settings["appExits"][app];
            if !pin.is_null() {
                let name = pin["name"].as_str().ok_or("应用出口记录不完整")?;
                pinned = true;
                // Restore is deliberately restricted to an empty service.
                if !existing.is_empty() { continue; }
                let state = call("GET", "/ferry/app-exits", None)?;
                let target = if app == "skydive" { settings["appExits"]["udpTarget"].clone() } else { Value::Null };
                let body = json!({"revision":state["revision"],"app":app,"name":name,"restore":pin,"udpTarget":target});
                call("PUT", "/ferry/app-exits", Some(&body))?;
            }
        }
        if settings["strictApps"].is_array() && settings["strictTargets"].is_array() {
            let scope = json!({"apps":settings["strictApps"], "targets":settings["strictTargets"]});
            call("PUT", "/ferry/tun/strict-scope", Some(&scope))?;
        }
        if settings["autoUpdate"] == false {
            call("PUT", "/ferry/autoupdate", Some(&json!({"enable":false})))?;
        }
        for (position, (_, meta, text)) in plan.iter().enumerate().skip(existing.len()) {
            let body = json!({ "name": meta["name"], "url": meta["url"], "content": text,
                "transfer":{"id":batch, "position":position} });
            let created = call("POST", "/ferry/profiles", Some(&body))?;
            if created["id"].as_str().is_none_or(str::is_empty)
                || created["transfer"] != body["transfer"] || created["active"] != (position == 0) {
                return Err("订阅迁移后活动配置不符".into());
            }
        }
        if let Some(rules) = settings["customRules"].as_array().filter(|r| !r.is_empty()) {
            let result = call("PUT", "/ferry/rules", Some(&json!({"rules": rules})))?;
            let stored = call("GET", "/ferry/rules", None)?;
            if result["skipped"].as_array().is_none_or(|s| !s.is_empty())
                || stored["rules"].as_array() != Some(rules)
                || stored["skipped"].as_array().is_none_or(|s| !s.is_empty()) {
                return Err("部分自定义规则未生效".into());
            }
        }
        if let Some(id) = active {
            for section in ["onFailure", "selected"] {
                if let Some(groups) = settings[section][id].as_object() {
                    for (group, value) in groups {
                        let path = encode_group(group);
                        let request = if section == "selected" {
                            call("PUT", &format!("/proxies/{path}"), Some(&json!({"name":value})))
                        } else {
                            call("PUT", &format!("/ferry/groups/{path}/failure"), Some(&json!({"policy":value})))
                        };
                        request.map_err(|e| format!("代理组「{group}」未能恢复，请核对当前订阅。{e}"))?;
                    }
                }
            }
        }
        if pinned {
            let check = call("GET", "/ferry/app-exits", None)?;
            for app in ["claude", "skydive"] {
                if let Some(name) = settings["appExits"][app]["name"].as_str() {
                    if check[app]["name"] != name || check[app]["verified"] != true {
                        return Err("服务端应用出口未通过复核".into());
                    }
                }
            }
            if settings["appExits"]["udpTarget"] != check["udpTarget"] {
                return Err("服务端 UDP 目标不一致".into());
            }
        }
        let mut configs = serde_json::Map::new();
        if let Some(port) = settings["mixedPort"].as_u64() {
            configs.insert("mixed-port".into(), json!(port));
        }
        if let Some(mode) = settings["mode"].as_str() {
            configs.insert("mode".into(), json!(mode));
        }
        if !configs.is_empty() {
            call("PATCH", "/configs", Some(&Value::Object(configs.clone())))?;
            let stored = call("GET", "/configs", None)?;
            if configs.iter().any(|(k,v)| stored.get(k) != Some(v)) {
                return Err("服务端端口或模式未通过复核".into());
            }
        }
        let final_rows = call("GET", "/ferry/profiles", None)?;
        let rows = final_rows.as_array().ok_or("无法复核服务端订阅")?;
        verify(rows)?;
        if rows.len() != plan.len() { return Err("服务端缺少订阅".into()); }
        self.finish_transfer()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn service(&self, _install: bool) -> Result<(), String> {
        Err("服务模式目前只支持 macOS".into())
    }

    /// One HTTP request to the core. Returns the status code and body.
    pub fn http(&self, method: &str, path: &str, body: Option<&str>, timeout: Duration) -> io::Result<(u16, String)> {
        let mut stream = TcpStream::connect_timeout(&self.api, timeout.min(Duration::from_secs(2)))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.api
        );
        let secret = self.secret();
        if !secret.is_empty() {
            request.push_str(&format!("Authorization: Bearer {secret}\r\n"));
        }
        if let Some(body) = body {
            request.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        if let Some(body) = body {
            request.push_str(body);
        }
        stream.write_all(request.as_bytes())?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(response) = parse_response(&raw, false) {
                return Ok(response);
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        parse_response(&raw, true).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))
    }
}

/// Arguments for the core binary's `sysproxy clear`.
fn clear_args(dir: &std::path::Path, port: u16) -> Vec<std::ffi::OsString> {
    vec!["sysproxy".into(), "clear".into(), "--port".into(), port.to_string().into(), "--dir".into(), dir.into()]
}

/// Parses an HTTP/1.1 response. Returns `None` while it is still incomplete;
/// `eof` says the peer has closed, which ends a body with no declared length.
fn parse_response(raw: &[u8], eof: bool) -> Option<(u16, String)> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..head_end]).ok()?;
    let body = &raw[head_end + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        }
    }

    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    if status == 204 || status == 304 {
        return Some((status, String::new()));
    }
    if chunked {
        return dechunk(body).map(|b| (status, text(&b)));
    }
    match content_length {
        Some(n) if body.len() >= n => Some((status, text(&body[..n]))),
        Some(_) => None,
        None if eof => Some((status, text(body))),
        None => None,
    }
}

fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&body[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if body.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(target_os = "macos")]
fn encode_group(group: &str) -> String {
    let mut out = String::new();
    for b in group.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Quotes a string for /bin/sh so that spaces and quotes stay literal.
#[cfg(target_os = "macos")]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn p54_incomplete_service_transfer_is_never_reported_as_success() {
        use serde_json::{json, Value};
        let dir = std::env::temp_dir().join(format!("ferry-transfer-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let profiles = dir.join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Clean(dir.clone());
        let c = Core::new(dir.clone(), None);
        std::fs::write(dir.join("settings.json"), r#"{"activeProfile":"live"}"#).unwrap();
        std::fs::write(profiles.join("index.json"), r#"[{"id":"spare"},{"id":"live"}]"#).unwrap();
        std::fs::write(profiles.join("spare.yaml"), "spare").unwrap();
        let mut posted = Vec::new();
        let mut rows = Vec::new();
        let mut api = |method: &str, path: &str, body: Option<&Value>| {
            if path == "/ferry/profiles" && method == "GET" { return Ok(json!(rows)); }
            if method == "POST" {
                posted.push(body.unwrap()["content"].as_str().unwrap().to_owned());
                let row = json!({"id":format!("new{}",rows.len()),"active":rows.is_empty(),
                    "transfer":body.unwrap()["transfer"]});
                rows.push(row.clone());
                return Ok(row);
            }
            Ok(Value::Null)
        };
        assert!(c.migrate(&mut api).is_err(), "missing active profile");
        std::fs::write(profiles.join("live.yaml"), "live").unwrap();
        c.migrate(&mut api).unwrap();
        assert_eq!(posted, ["live", "spare"]);
        assert!(c.migrate(|method,_,_| if method=="POST" { Err("refused".into()) } else { Ok(json!([])) }).is_err());
        assert!(c.journal().exists());
        c.finish_transfer().unwrap();
        std::fs::write(dir.join("settings.json"), r#"{
            "activeProfile":"live", "strictApps":["demo"], "strictTargets":[],
            "autoUpdate":false, "customRules":["MATCH,REJECT"],
            "appExits":{"skydive":{"name":"voice"},"udpTarget":"192.0.2.9:3478"},
            "selected":{"live":{"A/B":"voice"}}, "onFailure":{"live":{"A/B":"reject"}}
        }"#).unwrap();
        for verified in [true, false] {
            let mut trace = Vec::new();
            let mut rows = Vec::new();
            let result = c.migrate(|method,path,body| {
                trace.push(format!("{method} {path}"));
                Ok(match path {
                    "/ferry/profiles" if method == "GET" => json!(rows),
                    "/ferry/profiles" => {
                        let row = json!({"id":format!("new{}", rows.len()),"active":rows.is_empty(),
                            "transfer":body.unwrap()["transfer"]});
                        rows.push(row.clone());
                        row
                    },
                    "/ferry/app-exits" => json!({"revision":"test","skydive":{"name":"voice","verified":verified},
                        "udpTarget":"192.0.2.9:3478"}),
                    "/ferry/rules" => json!({"rules":["MATCH,REJECT"],"skipped":[]}),
                    _ => Value::Null,
                })
            });
            assert_eq!(result.is_ok(), verified);
            let pos = |value| trace.iter().position(|s| s == value).unwrap();
            assert!(pos("PUT /ferry/app-exits") < pos("POST /ferry/profiles"));
            assert!(pos("PUT /ferry/tun/strict-scope") < pos("POST /ferry/profiles"));
            assert!(pos("PUT /ferry/groups/A%2FB/failure") < pos("PUT /proxies/A%2FB"));
            assert_eq!(trace.last().unwrap(), if verified { "GET /ferry/profiles" } else { "GET /ferry/app-exits" });
        }
        std::fs::write(dir.join("settings.json"), "corrupt").unwrap();
        assert!(c.migrate(|_,_,_| Ok(json!([]))).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn p55_transfer_resumes_after_rejection_or_lost_reply() {
        use serde_json::{json, Value};
        for lost_reply in [false, true] {
            let fake = FakeCore::new(if lost_reply { "lost-reply" } else { "reject" });
            let c = &fake.core;
            let profiles = c.data_dir.join("profiles");
            std::fs::create_dir_all(&profiles).unwrap();
            std::fs::write(c.data_dir.join("settings.json"), r#"{"activeProfile":"live",
                "mixedPort":8123,"mode":"global","customRules":["MATCH,REJECT"],
                "appExits":{"claude":{"name":"fixed"}}}"#).unwrap();
            std::fs::write(profiles.join("index.json"), r#"[{"id":"spare"},{"id":"live"}]"#).unwrap();
            for name in ["live","spare"] {
                std::fs::write(profiles.join(format!("{name}.yaml")), name).unwrap();
            }
            let mut rows = Vec::<Value>::new();
            let mut fail = true;
            let mut pins = 0;
            let mut config = Value::Null;
            let mut rules = Value::Null;
            let mut api = |method: &str, path: &str, body: Option<&Value>| -> Result<Value, String> {
                let data = body.unwrap_or(&Value::Null);
                Ok(match (method, path) {
                    ("GET", "/ferry/profiles") => json!(rows),
                    ("POST", "/ferry/profiles") => {
                        assert_eq!(data["transfer"]["position"], rows.len());
                        let row = json!({"id":data["content"],"active":rows.is_empty(),
                            "transfer":data["transfer"]});
                        if rows.len() == 1 && fail {
                            fail = false;
                            if lost_reply { rows.push(row); }
                            return Err("503".into());
                        }
                        rows.push(row.clone());
                        row
                    }
                    ("PUT", "/ferry/app-exits") => { pins += 1; Value::Null }
                    ("GET", "/ferry/app-exits") => json!({"revision":"test","claude":{"name":"fixed","verified":true}}),
                    ("PUT", "/ferry/rules") => { rules = data["rules"].clone(); json!({"skipped":[]}) }
                    ("GET", "/ferry/rules") => json!({"rules":rules,"skipped":[]}),
                    ("PATCH", "/configs") => { config = data.clone(); Value::Null }
                    ("GET", "/configs") => config.clone(),
                    _ => panic!("unexpected call: {method} {path}"),
                })
            };
            assert!(c.migrate(&mut api).is_err());
            assert!(c.journal().exists());
            let restarted = Core::new(c.data_dir.clone(), None);
            std::fs::write(profiles.join("live.yaml"), "edited").unwrap();
            assert!(restarted.migrate(&mut api).is_err(), "changed source must not be replayed");
            std::fs::write(profiles.join("live.yaml"), "live").unwrap();
            restarted.migrate(&mut api).unwrap();
            assert!(!c.journal().exists());
            assert_eq!(pins, 1);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["id"], "live");
            assert_eq!(rows[1]["id"], "spare");
            assert_eq!(config, json!({"mixed-port":8123,"mode":"global"}));
            assert_eq!(rules, json!(["MATCH,REJECT"]));
            assert!(c.migrate(|verb,_,_| {
                assert_eq!(verb, "GET");
                Ok(json!(rows))
            }).is_err(), "unrelated existing installation stays untouched");
        }
    }

    #[test]
    fn parses_content_length_and_chunked() {
        let full = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(parse_response(full, false), Some((200, "hello".into())));
        assert_eq!(parse_response(&full[..full.len() - 2], false), None);

        let chunked = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked, false), Some((403, "abcde".into())));
        assert_eq!(parse_response(&chunked[..chunked.len() - 5], false), None);

        assert_eq!(parse_response(b"HTTP/1.1 204 No Content\r\n\r\n", false), Some((204, String::new())));
        let until_close = b"HTTP/1.0 200 OK\r\n\r\nbody";
        assert_eq!(parse_response(until_close, false), None);
        assert_eq!(parse_response(until_close, true), Some((200, "body".into())));
    }

    #[test]
    fn clear_is_given_the_data_directory() {
        let args = clear_args(std::path::Path::new("/Users/me/Library/Application Support/Ferry"), 7890);
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            ["sysproxy", "clear", "--port", "7890", "--dir", "/Users/me/Library/Application Support/Ferry"]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn quotes_paths_with_spaces_and_quotes() {
        assert_eq!(sh_quote("/a b/c"), "'/a b/c'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
    }

    // ------------------------------------------- 15.12: a core that dies

    /// A stand-in for the core binary: a shell script that notes every
    /// call in `calls` and, for `run`, behaves as the file `mode` says
    /// (`crash`: exits at once; `run`: stays up; `stubborn`: stays up and
    /// ignores SIGTERM). `sysproxy clear` answers as the real one does when
    /// it changed something. Nothing on the machine is touched.
    struct FakeCore {
        dir: PathBuf,
        core: Core,
    }

    impl FakeCore {
        fn new(tag: &str) -> FakeCore {
            let dir = std::env::temp_dir().join(format!("ferry-gui-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("data")).unwrap();
            let bin = dir.join("ferry");
            std::fs::write(
                &bin,
                "#!/bin/sh\nhere=$(dirname \"$0\")\necho \"$*\" >> \"$here/calls\"\n\
                 case \"$1\" in\n\
                 run) case $(cat \"$here/mode\") in\n\
                   crash) exit 1 ;;\n\
                   run) exec sleep 60 ;;\n\
                   stubborn) trap '' TERM; touch \"$here/trapped\"; while :; do sleep 1; done ;;\n\
                 esac ;;\n\
                 sysproxy) echo cleared ;;\n\
                 esac\n",
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            // An API address nothing answers on: the core is "not answering".
            let api = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let core = Core {
                data_dir: dir.join("data"),
                api,
                candidates: vec![bin],
                child: Mutex::new(None),
                busy: AtomicBool::new(false),
                quitting: AtomicBool::new(false),
                failures: AtomicU32::new(0),
                error: Mutex::new(None),
                guard: Mutex::new(Guard::default()),
            };
            FakeCore { dir, core }
        }

        fn mode(&self, mode: &str) {
            std::fs::write(self.dir.join("mode"), mode).unwrap();
        }

        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.join("calls")).unwrap_or_default().lines().map(str::to_string).collect()
        }

        fn starts(&self) -> usize {
            self.calls().iter().filter(|c| c.starts_with("run ")).count()
        }

        /// Waits until the script has noted `n` starts (it runs on its own).
        fn wait_starts(&self, n: usize) -> usize {
            for _ in 0..300 {
                if self.starts() >= n {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            self.starts()
        }

        /// Waits until the child has exited (or is gone).
        fn wait_exit(&self) {
            for _ in 0..200 {
                if !self.core.spawned() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the child did not exit");
        }

        fn child_pid(&self) -> u32 {
            self.core.child.lock().unwrap().as_ref().map(|c| c.id()).unwrap()
        }
    }

    impl Drop for FakeCore {
        fn drop(&mut self) {
            if let Some(mut child) = self.core.child.lock().unwrap().take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The GUI restarts a core that crashed, gives up after three starts in
    /// a row that die, says so, and starts again when asked.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_crashed_core_is_restarted_and_a_crash_loop_stops() {
        if service_installed() {
            return; // the app would leave the core to launchd
        }
        let fake = FakeCore::new("restart");
        fake.mode("run");
        fake.core.ensure();
        assert_eq!(fake.wait_starts(1), 1);
        assert!(fake.core.spawned());
        assert_eq!(fake.calls()[0], format!("run --dir {} --exit-with-parent", fake.core.data_dir.display()));
        fake.core.ensure();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(fake.starts(), 1, "a core that is still up is not started twice");

        // It crashes: the next round starts it again.
        let pid = fake.child_pid();
        assert!(Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status().unwrap().success());
        fake.wait_exit();
        fake.core.ensure();
        assert_eq!(fake.wait_starts(2), 2);
        assert!(fake.core.spawned() && fake.child_pid() != pid);
        assert_eq!(fake.core.error(), None);
        // An answer from the core clears the count of failed starts.
        fake.core.ensure_known(true);
        assert_eq!(fake.core.failures.load(Ordering::SeqCst), 0);

        // Now every start dies at once.
        fake.mode("crash");
        let pid = fake.child_pid();
        Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status().unwrap();
        fake.wait_exit();
        for _ in 0..6 {
            fake.core.ensure();
            fake.wait_exit();
        }
        std::thread::sleep(Duration::from_millis(100));
        // The crash just above is the first of three deaths in a row; two
        // more starts die, and then it stops.
        assert_eq!(fake.starts(), 2 + 2, "three deaths in a row, then no more starts");
        assert_eq!(fake.core.error().as_deref(), Some("内核连续启动失败，已停止重试"));
        // Asking again (the "retry" button) starts over.
        fake.mode("run");
        fake.core.retry();
        assert_eq!(fake.wait_starts(5), 5);
        assert!(fake.core.spawned());
        assert_eq!(fake.core.error(), None);
        fake.core.quit();
        assert!(!fake.core.spawned());
    }

    /// While the core is gone with the system proxy pointing at it, the GUI
    /// hands the system proxy back after the grace period, once per outage,
    /// through `ferry sysproxy clear` with the data directory (which
    /// restores from the core's record). Not while the core answers, not
    /// when the proxy was not on.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_system_proxy_is_handed_back_while_the_core_is_gone() {
        if service_installed() {
            return;
        }
        let fake = FakeCore::new("guard");
        let clears = || fake.calls().iter().filter(|c| c.starts_with("sysproxy clear")).cloned().collect::<Vec<_>>();
        let overdue = || fake.core.guard.lock().unwrap().down_since = Some(Instant::now() - GUARD_GRACE - Duration::from_secs(1));

        fake.core.note_status(Some((true, 17990)));
        assert_eq!(fake.core.guard_system_proxy(), None, "the core answers");
        fake.core.note_status(None);
        assert_eq!(fake.core.guard_system_proxy(), None, "inside the grace period");
        overdue();
        let message = fake.core.guard_system_proxy().expect("acted on");
        assert!(message.contains("恢复系统代理"), "{message}");
        assert_eq!(clears(), [format!("sysproxy clear --port 17990 --dir {}", fake.core.data_dir.display())]);
        assert_eq!(fake.core.guard_system_proxy(), None, "once per outage");
        assert_eq!(clears().len(), 1);

        // The core comes back, then goes again: a new outage.
        fake.core.note_status(Some((true, 17990)));
        fake.core.note_status(None);
        overdue();
        assert!(fake.core.guard_system_proxy().is_some());
        assert_eq!(clears().len(), 2);

        // With the system proxy off there is nothing to hand back.
        fake.core.note_status(Some((false, 17990)));
        fake.core.note_status(None);
        overdue();
        assert_eq!(fake.core.guard_system_proxy(), None);
        assert_eq!(clears().len(), 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn p55_http_errors_do_not_trigger_proxy_recovery() {
        for code in [401, 503] {
            let mut fake = FakeCore::new(&format!("guard-{code}"));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            fake.core.api = listener.local_addr().unwrap();
            fake.core.note_status(Some((true, 19000)));
            fake.core.guard.lock().unwrap().down_since = Some(Instant::now() - GUARD_GRACE);
            let reply = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0; 1024];
                conn.read(&mut buf).unwrap();
                write!(conn, "HTTP/1.1 {code} Error\r\nContent-Length: 0\r\n\r\n").unwrap();
            });
            fake.core.ensure_known(false);
            reply.join().unwrap();
            assert!(fake.core.guard_system_proxy().is_none());
            assert!(fake.calls().is_empty());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn p55_guard_leaves_a_silent_listener_and_live_child_alone() {
        if service_installed() { return; }
        let mut fake = FakeCore::new("slow-guard");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        fake.core.api = listener.local_addr().unwrap();
        fake.core.note_status(Some((true, 19000)));
        let overdue = || fake.core.guard.lock().unwrap().down_since = Some(Instant::now() - GUARD_GRACE);
        overdue();
        assert!(fake.core.guard_system_proxy().is_none());
        drop(listener);
        fake.mode("run");
        fake.core.ensure();
        assert_eq!(fake.wait_starts(1), 1);
        overdue();
        assert!(fake.core.guard_system_proxy().is_none());
        assert!(!fake.calls().iter().any(|s| s.starts_with("sysproxy")));
        fake.core.quit();
        fake.core.ensure_known(false);
        assert!(!fake.core.spawned());
    }

    /// On quit a core that does not stop when asked is killed after the
    /// grace period, and since it could not put the system proxy back
    /// itself, the GUI does it from the record.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_core_that_will_not_stop_is_killed_and_its_takeover_undone() {
        if service_installed() {
            return;
        }
        let fake = FakeCore::new("stop");
        fake.mode("stubborn");
        fake.core.ensure();
        assert!(fake.core.spawned());
        fake.core.note_status(Some((true, 17991)));
        for _ in 0..300 {
            if fake.dir.join("trapped").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fake.dir.join("trapped").exists(), "the stand-in ignores SIGTERM now");
        let started = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| fake.core.quit());
            while !fake.core.quitting.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            fake.core.ensure_known(false);
            assert!(!fake.core.spawned());
        });
        assert_eq!(fake.starts(), 1);
        assert!(started.elapsed() >= STOP_GRACE, "asked politely first");
        assert!(!fake.core.spawned());
        let calls = fake.calls();
        assert_eq!(calls.last().unwrap(), &format!("sysproxy clear --port 17991 --dir {}", fake.core.data_dir.display()));

        // A core that stops when asked has put things back itself.
        let fake = FakeCore::new("stop-polite");
        fake.mode("run");
        fake.core.ensure();
        fake.wait_starts(1);
        fake.core.note_status(Some((true, 17991)));
        fake.core.quit();
        assert!(!fake.calls().iter().any(|c| c.starts_with("sysproxy")));
    }
}
