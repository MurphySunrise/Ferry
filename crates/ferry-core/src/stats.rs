//! Live connection table and traffic counters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ferry_common::Session;
use parking_lot::Mutex;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

pub struct Conn {
    pub id: Uuid,
    pub session: Session,
    /// Host name the connection is for, empty when only an IP is known.
    pub host: String,
    pub start: OffsetDateTime,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    close: watch::Sender<bool>,
    stats: Arc<Stats>,
}

impl Conn {
    pub fn add_upload(&self, n: usize) {
        self.upload.fetch_add(n as u64, Ordering::Relaxed);
        self.stats.upload_total.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn add_download(&self, n: usize) {
        self.download.fetch_add(n as u64, Ordering::Relaxed);
        self.stats.download_total.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Resolves once someone asks for this connection to be closed.
    pub async fn closed(&self) {
        let mut rx = self.close.subscribe();
        let _ = rx.wait_for(|closed| *closed).await;
    }

    pub fn close(&self) {
        let _ = self.close.send(true);
    }

    pub fn is_closed(&self) -> bool {
        *self.close.borrow()
    }
}

/// Removes the connection from the table when the relay task ends.
pub struct ConnGuard(pub Arc<Conn>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.stats.conns.lock().remove(&self.0.id);
    }
}

impl std::ops::Deref for ConnGuard {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.0
    }
}

#[derive(Default)]
pub struct Stats {
    conns: Mutex<HashMap<Uuid, Arc<Conn>>>,
    pub upload_total: AtomicU64,
    pub download_total: AtomicU64,
}

impl Stats {
    pub fn track(
        self: &Arc<Self>,
        session: Session,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
    ) -> ConnGuard {
        let host = session
            .target
            .domain_str()
            .or(session.sniffed_host.as_deref())
            .unwrap_or_default()
            .to_string();
        let conn = Arc::new(Conn {
            id: Uuid::new_v4(),
            session,
            host,
            start: OffsetDateTime::now_utc(),
            chains,
            rule,
            rule_payload,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            close: watch::channel(false).0,
            stats: self.clone(),
        });
        self.conns.lock().insert(conn.id, conn.clone());
        ConnGuard(conn)
    }

    pub fn snapshot(&self) -> Vec<Arc<Conn>> {
        let mut all: Vec<Arc<Conn>> = self.conns.lock().values().cloned().collect();
        all.sort_by_key(|c| std::cmp::Reverse(c.start));
        all
    }

    pub fn count(&self) -> usize {
        self.conns.lock().len()
    }

    pub fn close(&self, id: &Uuid) -> bool {
        match self.conns.lock().get(id) {
            Some(c) => {
                c.close();
                true
            }
            None => false,
        }
    }

    pub fn close_all(&self) {
        for c in self.conns.lock().values() {
            c.close();
        }
    }

    pub fn close_where(&self, predicate: impl Fn(&Conn) -> bool) {
        for c in self.conns.lock().values().filter(|c| predicate(c)) {
            c.close();
        }
    }

    pub fn totals(&self) -> (u64, u64) {
        (self.upload_total.load(Ordering::Relaxed), self.download_total.load(Ordering::Relaxed))
    }
}
