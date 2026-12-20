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
//! from there this app can read just the API secret and the saved settings.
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

    /// Starts the core as a child unless one is already answering or starting.
    pub fn ensure(&self) {
        self.ensure_known(false);
    }

    /// [`Core::ensure`] when the caller has just had an answer from the
    /// core (`answered`); otherwise the core is asked first.
    pub fn ensure_known(&self, answered: bool) {
        if self.busy.load(Ordering::SeqCst) {
            return;
        }
        if answered || self.answering() {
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
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) => return, // still starting up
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
        if self.busy.load(Ordering::SeqCst) {
            return None;
        }
        let port = {
            let mut guard = self.guard.lock().unwrap();
            let overdue = guard.down_since.is_some_and(|since| since.elapsed() >= GUARD_GRACE);
            if !overdue || guard.handled || !guard.sys_proxy || guard.port == 0 {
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
    pub fn stop_child(&self) {
        let Some(mut child) = self.child.lock().unwrap().take() else {
            return;
        };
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

        self.busy.store(true, Ordering::SeqCst);
        if install {
            // Free the API port for the service.
            self.stop_child();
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
            self.carry_over_to_service().map_err(|_| "服务已安装，迁移未完成，请核对订阅和应用出口后再开启代理".to_owned())
        } else {
            result
        };
        self.busy.store(false, Ordering::SeqCst);
        self.retry();
        result
    }

    /// Gives a freshly installed service the user's subscriptions, port and
    /// mode, through its API. Does nothing if the service already has
    /// subscriptions (a reinstall).
    #[cfg(target_os = "macos")]
    fn carry_over_to_service(&self) -> Result<(), String> {
        use serde_json::{json, Value};
        let call = |method: &str, path: &str, body: Option<&Value>| -> Result<Value, String> {
            let text = body.map(Value::to_string);
            let (status, reply) = self.http(method, path, text.as_deref(), SLOW).map_err(|e| e.to_string())?;
            if status >= 300 {
                return Err(format!("{method} {path} -> {status}: {reply}"));
            }
            Ok(serde_json::from_str(&reply).unwrap_or(Value::Null))
        };
        if call("GET", "/ferry/profiles", None)?.as_array().is_some_and(|list| !list.is_empty()) {
            return Ok(());
        }
        let read_json = |path: PathBuf| -> Value {
            std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
        };
        let settings = read_json(self.data_dir.join("settings.json"));
        let index = read_json(self.data_dir.join("profiles").join("index.json"));
        // Restore pinned identities before the first imported profile can
        // become active. Never silently trust a new server with the same name.
        for app in ["claude", "skydive"] {
            let pin = &settings["appExits"][app];
            if let Some(name) = pin["name"].as_str() {
                let state = call("GET", "/ferry/app-exits", None)?;
                let target = if app == "skydive" { settings["appExits"]["udpTarget"].clone() } else { Value::Null };
                let body = json!({"revision":state["revision"],"app":app,"name":name,"restore":pin,"udpTarget":target});
                call("PUT", "/ferry/app-exits", Some(&body))?;
            }
        }
        let was_active = settings["activeProfile"].as_str().unwrap_or_default();

        let mut activate = None;
        for meta in index.as_array().into_iter().flatten() {
            let Some(id) = meta["id"].as_str().filter(|id| id.chars().all(|c| c.is_ascii_alphanumeric())) else {
                continue;
            };
            let Ok(content) = std::fs::read_to_string(self.data_dir.join("profiles").join(format!("{id}.yaml"))) else {
                continue;
            };
            let body = json!({ "name": meta["name"], "url": meta["url"], "content": content });
            match call("POST", "/ferry/profiles", Some(&body)) {
                Ok(created) if id == was_active => activate = created["id"].as_str().map(String::from),
                Ok(_) => {}
                Err(e) => eprintln!("subscription {id} was not carried over: {e}"),
            }
        }
        if let Some(id) = activate {
            call("PUT", &format!("/ferry/profiles/{id}/activate"), None)?;
        }
        let mut configs = serde_json::Map::new();
        if let Some(port) = settings["mixedPort"].as_u64().filter(|p| *p != 7890) {
            configs.insert("mixed-port".into(), json!(port));
        }
        if let Some(mode) = settings["mode"].as_str().filter(|m| *m != "rule") {
            configs.insert("mode".into(), json!(mode));
        }
        if !configs.is_empty() {
            call("PATCH", "/configs", Some(&Value::Object(configs)))?;
        }
        Ok(())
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

/// Quotes a string for /bin/sh so that spaces and quotes stay literal.
#[cfg(target_os = "macos")]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fake.core.stop_child();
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
        fake.core.stop_child();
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
        fake.core.stop_child();
        assert!(!fake.calls().iter().any(|c| c.starts_with("sysproxy")));
    }
}
