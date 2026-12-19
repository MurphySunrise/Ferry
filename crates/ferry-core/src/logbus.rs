//! Log fan-out: every event goes to stderr and to whoever is listening on the
//! `/logs` WebSocket.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

#[derive(Clone, Debug)]
pub struct LogLine {
    /// `debug`, `info`, `warning` or `error`, as Clash dashboards expect.
    pub level: &'static str,
    pub message: String,
}

pub struct LogBus {
    tx: broadcast::Sender<LogLine>,
    /// 0 debug, 1 info, 2 warning, 3 error, 4 silent.
    threshold: AtomicU8,
}

pub fn level_rank(name: &str) -> Option<u8> {
    Some(match name.to_ascii_lowercase().as_str() {
        "debug" => 0,
        "info" => 1,
        "warning" | "warn" => 2,
        "error" => 3,
        "silent" => 4,
        _ => return None,
    })
}

impl LogBus {
    pub fn new() -> Arc<LogBus> {
        Arc::new(LogBus { tx: broadcast::channel(512).0, threshold: AtomicU8::new(1) })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogLine> {
        self.tx.subscribe()
    }

    pub fn set_level(&self, name: &str) -> bool {
        match level_rank(name) {
            Some(rank) => {
                self.threshold.store(rank, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Installs this bus as the process-wide tracing subscriber.
    pub fn install(self: &Arc<Self>) {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let _ = tracing_subscriber::registry().with(BusLayer(self.clone())).try_init();
    }
}

struct BusLayer(Arc<LogBus>);

struct MessageVisitor(String);

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.0, " {}={}", field.name(), value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={:?}", field.name(), value);
        }
    }
}

impl<S: Subscriber> Layer<S> for BusLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let (rank, name) = match *meta.level() {
            Level::TRACE => return,
            Level::DEBUG => (0, "debug"),
            Level::INFO => (1, "info"),
            Level::WARN => (2, "warning"),
            Level::ERROR => (3, "error"),
        };
        // Libraries are only heard when something is wrong.
        let ours = meta.target().starts_with("ferry");
        if rank < self.0.threshold.load(Ordering::Relaxed) || (!ours && rank < 2) {
            return;
        }
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        let (h, m, s) = local_clock();
        eprintln!("{h:02}:{m:02}:{s:02} {name:<7} {}", visitor.0);
        stderr_written(visitor.0.len() + 18);
        let _ = self.0.tx.send(LogLine { level: name, message: visitor.0 });
    }
}

/// Wall-clock time in the machine's time zone.
fn local_clock() -> (i32, i32, i32) {
    // SAFETY: time() accepts a null pointer, and localtime_r only writes into
    // the tm we pass, which is fully initialised by zeroing.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        (tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

/// A log file larger than this is rotated (11.11). Only matters when stderr
/// is a file: the system service writes it to `/var/log/ferry-core.log`,
/// one line per connection at the default level, with nothing else ever
/// trimming it. The app discards the core's stderr.
const LOG_FILE_MAX: u64 = 8 * 1024 * 1024;
/// How much is written between looks at the file's size.
const LOG_CHECK_EVERY: u64 = 256 * 1024;

static STDERR_WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Counts what went to stderr and, every [`LOG_CHECK_EVERY`] bytes, keeps a
/// log file bounded: renamed to `<name>.1` (replacing the previous one) and
/// started afresh, so at most twice [`LOG_FILE_MAX`] is kept.
fn stderr_written(n: usize) {
    let before = STDERR_WRITTEN.fetch_add(n as u64, Ordering::Relaxed);
    if before / LOG_CHECK_EVERY != (before + n as u64) / LOG_CHECK_EVERY {
        rotate_stderr_if_large(LOG_FILE_MAX);
    }
}

/// See [`stderr_written`]. Returns whether it rotated.
#[cfg(target_os = "macos")]
fn rotate_stderr_if_large(max: u64) -> bool {
    use std::ffi::{CStr, CString};
    static ROTATING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_one) = ROTATING.try_lock() else { return false };
    // SAFETY: fstat, fcntl(F_GETPATH), rename, open, dup2, close and
    // ftruncate on stderr and on a descriptor this function opens; every
    // buffer is of the size the call expects.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(2, &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG || (st.st_size as u64) <= max {
            return false;
        }
        let mut path = [0 as libc::c_char; libc::PATH_MAX as usize];
        let rotated = libc::fcntl(2, libc::F_GETPATH, path.as_mut_ptr()) == 0 && {
            let current = CStr::from_ptr(path.as_ptr()).to_owned();
            let mut old = current.as_bytes().to_vec();
            old.extend_from_slice(b".1");
            let old = CString::new(old).unwrap_or_default();
            libc::rename(current.as_ptr(), old.as_ptr()) == 0 && {
                // A new file of the old one's mode, never through a link
                // someone put there in between.
                let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let fd = libc::open(current.as_ptr(), flags, (st.st_mode & 0o777) as libc::c_uint);
                fd >= 0 && {
                    let moved = libc::dup2(fd, 2) == 2;
                    libc::close(fd);
                    moved
                }
            }
        };
        if !rotated {
            // Could not rotate: keep the file bounded anyway.
            libc::ftruncate(2, 0);
        }
        let note = format!("日志超过 {} MB，较早的内容{}\n", max / (1024 * 1024), if rotated { "已移到 .1 文件" } else { "已清空" });
        libc::write(2, note.as_ptr().cast(), note.len());
        true
    }
}

#[cfg(not(target_os = "macos"))]
fn rotate_stderr_if_large(_max: u64) -> bool {
    false
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// Points stderr at a file in a temporary directory for the length of
    /// the test, and back afterwards.
    #[test]
    fn a_large_log_file_is_rotated() {
        let dir = std::env::temp_dir().join(format!("ferry-logrotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("core.log");
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: dup/dup2 on stderr and on a file this test opened.
        let saved = unsafe { libc::dup(2) };
        unsafe { libc::dup2(file.as_raw_fd(), 2) };
        let line = vec![b'x'; 1000];
        for _ in 0..100 {
            unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
        }
        let small = rotate_stderr_if_large(1024 * 1024);
        let rotated = rotate_stderr_if_large(50_000);
        unsafe { libc::write(2, b"after\n".as_ptr().cast(), 6) };
        unsafe { libc::dup2(saved, 2) };
        unsafe { libc::close(saved) };
        let old = std::fs::metadata(dir.join("core.log.1")).map(|m| m.len()).unwrap_or(0);
        let new = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!small, "under the limit nothing happens");
        assert!(rotated);
        assert_eq!(old, 100_000, "the old content moved aside whole");
        assert!(new.contains("已移到 .1 文件") && new.ends_with("after\n"), "{new:?}");
    }
}
