//! Log fan-out: every event goes to stderr and to whoever is listening on the
//! `/logs` WebSocket.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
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
