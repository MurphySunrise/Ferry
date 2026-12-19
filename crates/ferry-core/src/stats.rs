//! Live connection table, recently ended connections and traffic counters.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use ferry_common::net::DialNote;
use ferry_common::Session;
use parking_lot::Mutex;
use time::OffsetDateTime;
use tokio::sync::{watch, Notify};
use uuid::Uuid;

/// Ended connections kept for the connection list, per kind of ending. A
/// program retrying a blocked destination, or an ad blocker's REJECT rules,
/// can end hundreds of connections a second; each kind has its own room so
/// that one never pushes the others out.
const RECENT_CLOSED_MAX: usize = 250;
const RECENT_FAILED_MAX: usize = 200;
const RECENT_REJECTED_MAX: usize = 50;
/// And all of them together stay under this many bytes (an estimate of the
/// strings they hold), whatever the names and paths in them.
const RECENT_BYTES_MAX: usize = 1024 * 1024;
/// A failure reason is cut to this many characters.
const REASON_MAX_CHARS: usize = 300;

/// How a connection ended, or why it never started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Carried, and ended by one of its two ends.
    Closed,
    /// Closed on request: from the interface, or by Ferry itself (a changed
    /// selection, a reload, a listener switched off, quitting).
    ClosedByRequest,
    /// Carried for a while, then broken off by an error.
    Error,
    /// The way out could not be opened: the proxy server or the
    /// destination refused, did not answer in time, or failed the handshake.
    Failed,
    /// Not carried, because the configuration has nothing usable for it
    /// (fail closed), or because it is not allowed (a LAN device reaching
    /// this machine's own services, an expired fake address).
    Refused,
    /// Sent to REJECT by the user's own rules.
    Rejected,
}

impl Outcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Closed => "closed",
            Outcome::ClosedByRequest => "closedByRequest",
            Outcome::Error => "error",
            Outcome::Failed => "failed",
            Outcome::Refused => "refused",
            Outcome::Rejected => "rejected",
        }
    }

    /// Which of the recent lists an ending goes to.
    fn shelf(&self) -> usize {
        match self {
            Outcome::Closed | Outcome::ClosedByRequest | Outcome::Error => 0,
            Outcome::Failed | Outcome::Refused => 1,
            Outcome::Rejected => 2,
        }
    }
}

const SHELF_MAX: [usize; 3] = [RECENT_CLOSED_MAX, RECENT_FAILED_MAX, RECENT_REJECTED_MAX];

fn cut(reason: &str) -> String {
    match reason.char_indices().nth(REASON_MAX_CHARS) {
        Some((at, _)) => format!("{}…", &reason[..at]),
        None => reason.to_string(),
    }
}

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
    /// For one destination of a UDP association: the association it belongs
    /// to. A UDP socket that talks to several destinations is listed once
    /// per destination, each with its own route and byte counts.
    pub association: Option<Uuid>,
    /// Set once the way out is open: where it was dialled to, when that is
    /// known (see [`ferry_common::net::noting_dial`]).
    connected: OnceLock<Option<DialNote>>,
    /// Why the exit is DIRECT although a group was asked: its failure
    /// policy allowed it, and this is what failed.
    fallback: OnceLock<String>,
    /// How it ended, when the owner said so before letting go of it.
    ending: Mutex<Option<(Outcome, String)>>,
    close: watch::Sender<bool>,
    /// Woken when this entry is closed, for whoever has to drop it.
    on_close: Option<Arc<Notify>>,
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
        // `send` would drop the value when nobody is waiting yet (a UDP
        // entry never waits): the close would be lost.
        self.close.send_replace(true);
        if let Some(notify) = &self.on_close {
            notify.notify_one();
        }
    }

    pub fn is_closed(&self) -> bool {
        *self.close.borrow()
    }

    /// The way out is open; `dialled` is where it went, if known.
    pub fn set_connected(&self, dialled: Option<DialNote>) {
        let _ = self.connected.set(dialled);
    }

    /// Whether the way out is open yet.
    pub fn is_connected(&self) -> bool {
        self.connected.get().is_some()
    }

    /// Where the way out was dialled to, once open and if known.
    pub fn dialled(&self) -> Option<DialNote> {
        self.connected.get().copied().flatten()
    }

    pub fn set_fallback(&self, why: &str) {
        let _ = self.fallback.set(why.to_string());
    }

    pub fn fallback(&self) -> Option<&str> {
        self.fallback.get().map(String::as_str)
    }

    /// Says how the connection ended, for the list of ended connections.
    /// The first word counts.
    pub fn finish(&self, outcome: Outcome, reason: &str) {
        let mut ending = self.ending.lock();
        if ending.is_none() {
            *ending = Some((outcome, cut(reason)));
        }
    }

    pub fn view(&self) -> ConnView<'_> {
        ConnView {
            id: self.id,
            session: &self.session,
            host: &self.host,
            start: self.start,
            chains: &self.chains,
            rule: &self.rule,
            rule_payload: &self.rule_payload,
            association: self.association,
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
            connected: self.is_connected(),
            dialled: self.dialled(),
            fallback: self.fallback(),
            ended: None,
        }
    }

    /// What is kept of the connection once it has ended.
    fn ended(&self) -> Ended {
        let (outcome, reason) = match self.ending.lock().take() {
            Some(said) => said,
            None if self.is_closed() => (Outcome::ClosedByRequest, String::new()),
            None => (Outcome::Closed, String::new()),
        };
        Ended {
            id: self.id,
            session: self.session.clone(),
            host: self.host.clone(),
            start: self.start,
            end: OffsetDateTime::now_utc(),
            chains: self.chains.clone(),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
            association: self.association,
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
            connected: self.is_connected(),
            dialled: self.dialled(),
            fallback: self.fallback.get().cloned(),
            outcome,
            reason,
        }
    }
}

/// A connection that has ended (or never got going), as the connection list
/// shows it.
pub struct Ended {
    pub id: Uuid,
    pub session: Session,
    pub host: String,
    pub start: OffsetDateTime,
    pub end: OffsetDateTime,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub association: Option<Uuid>,
    pub upload: u64,
    pub download: u64,
    pub connected: bool,
    pub dialled: Option<DialNote>,
    pub fallback: Option<String>,
    pub outcome: Outcome,
    pub reason: String,
}

impl Ended {
    pub fn view(&self) -> ConnView<'_> {
        ConnView {
            id: self.id,
            session: &self.session,
            host: &self.host,
            start: self.start,
            chains: &self.chains,
            rule: &self.rule,
            rule_payload: &self.rule_payload,
            association: self.association,
            upload: self.upload,
            download: self.download,
            connected: self.connected,
            dialled: self.dialled,
            fallback: self.fallback.as_deref(),
            ended: Some((self.end, self.outcome, &self.reason)),
        }
    }

    /// Roughly what keeping this costs, strings included.
    fn weight(&self) -> usize {
        let s = &self.session;
        let opt = |v: &Option<String>| v.as_ref().map_or(0, String::len);
        let candidates = match &s.process_state {
            ferry_common::ProcessState::Ambiguous(all) => all.iter().map(|c| c.len() + 24).sum(),
            _ => 0,
        };
        std::mem::size_of::<Ended>()
            + self.host.len()
            + self.chains.iter().map(|c| c.len() + 24).sum::<usize>()
            + self.rule.len()
            + self.rule_payload.len()
            + self.reason.len()
            + self.fallback.as_ref().map_or(0, String::len)
            + s.target.domain_str().map_or(0, str::len)
            + opt(&s.process)
            + opt(&s.process_path)
            + s.process_origin.as_ref().map_or(0, |(a, b)| a.len() + b.len())
            + opt(&s.sniffed_host)
            + opt(&s.inbound_name)
            + opt(&s.special_proxy)
            + candidates
    }
}

/// One entry of the connection list, live or ended, for the API.
pub struct ConnView<'a> {
    pub id: Uuid,
    pub session: &'a Session,
    pub host: &'a str,
    pub start: OffsetDateTime,
    pub chains: &'a [String],
    pub rule: &'a str,
    pub rule_payload: &'a str,
    pub association: Option<Uuid>,
    pub upload: u64,
    pub download: u64,
    pub connected: bool,
    pub dialled: Option<DialNote>,
    pub fallback: Option<&'a str>,
    /// When it ended, how, and why: for ended entries.
    pub ended: Option<(OffsetDateTime, Outcome, &'a str)>,
}

/// Removes the connection from the table when the relay task ends, and
/// keeps a record of it among the recently ended ones.
pub struct ConnGuard(pub Arc<Conn>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let stats = &self.0.stats;
        stats.conns.lock().remove(&self.0.id);
        stats.keep(self.0.ended());
    }
}

impl std::ops::Deref for ConnGuard {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.0
    }
}

#[derive(Default)]
struct Recent {
    /// Oldest first, per [`Outcome::shelf`].
    shelves: [VecDeque<Arc<Ended>>; 3],
    bytes: usize,
}

impl Recent {
    fn push(&mut self, ended: Ended) {
        let shelf = ended.outcome.shelf();
        self.bytes += ended.weight();
        self.shelves[shelf].push_back(Arc::new(ended));
        while self.shelves[shelf].len() > SHELF_MAX[shelf] {
            self.pop(shelf);
        }
        while self.bytes > RECENT_BYTES_MAX {
            // The oldest entry of the fullest shelf goes.
            let Some(fullest) = (0..3).filter(|i| !self.shelves[*i].is_empty()).max_by_key(|i| self.shelves[*i].len()) else {
                break;
            };
            self.pop(fullest);
        }
    }

    fn pop(&mut self, shelf: usize) {
        if let Some(gone) = self.shelves[shelf].pop_front() {
            self.bytes = self.bytes.saturating_sub(gone.weight());
        }
    }
}

#[derive(Default)]
pub struct Stats {
    conns: Mutex<HashMap<Uuid, Arc<Conn>>>,
    recent: Mutex<Recent>,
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
        self.track_entry(session, chains, rule, rule_payload, None, None)
    }

    /// Lists one destination of a UDP association. `on_close` is woken when
    /// the entry is closed (from the API, or because its route changed).
    pub fn track_flow(
        self: &Arc<Self>,
        session: Session,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
        association: Uuid,
        on_close: Arc<Notify>,
    ) -> ConnGuard {
        self.track_entry(session, chains, rule, rule_payload, Some(association), Some(on_close))
    }

    fn host_of(session: &Session) -> String {
        session.target.domain_str().or(session.sniffed_host.as_deref()).unwrap_or_default().to_string()
    }

    fn track_entry(
        self: &Arc<Self>,
        session: Session,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
        association: Option<Uuid>,
        on_close: Option<Arc<Notify>>,
    ) -> ConnGuard {
        let host = Self::host_of(&session);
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
            association,
            connected: OnceLock::new(),
            fallback: OnceLock::new(),
            ending: Mutex::new(None),
            close: watch::channel(false).0,
            on_close,
            stats: self.clone(),
        });
        self.conns.lock().insert(conn.id, conn.clone());
        ConnGuard(conn)
    }

    /// Records a connection that is not carried at all (refused, or sent to
    /// REJECT): it never enters the live table, only the ended list.
    /// `chains` and the rule are what decided, as far as known.
    pub fn record_unrouted(
        &self,
        session: Session,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
        association: Option<Uuid>,
        outcome: Outcome,
        reason: &str,
    ) {
        let now = OffsetDateTime::now_utc();
        let host = Self::host_of(&session);
        self.keep(Ended {
            id: Uuid::new_v4(),
            session,
            host,
            start: now,
            end: now,
            chains,
            rule,
            rule_payload,
            association,
            upload: 0,
            download: 0,
            connected: false,
            dialled: None,
            fallback: None,
            outcome,
            reason: cut(reason),
        });
    }

    fn keep(&self, ended: Ended) {
        self.recent.lock().push(ended);
    }

    pub fn snapshot(&self) -> Vec<Arc<Conn>> {
        let mut all: Vec<Arc<Conn>> = self.conns.lock().values().cloned().collect();
        all.sort_by_key(|c| std::cmp::Reverse(c.start));
        all
    }

    /// The recently ended connections, the last to end first.
    pub fn recent(&self) -> Vec<Arc<Ended>> {
        let mut all: Vec<Arc<Ended>> = self.recent.lock().shelves.iter().flatten().cloned().collect();
        all.sort_by_key(|e| std::cmp::Reverse(e.end));
        all
    }

    pub fn clear_recent(&self) {
        *self.recent.lock() = Recent::default();
    }

    pub fn count(&self) -> usize {
        self.conns.lock().len()
    }

    /// How many entries `predicate` says yes to.
    pub fn count_where(&self, predicate: impl Fn(&Conn) -> bool) -> usize {
        self.conns.lock().values().filter(|c| predicate(c)).count()
    }

    /// Bytes that reached an application without belonging to any listed
    /// entry (a reply from an address nothing was sent to). They still
    /// count in the totals.
    pub fn add_unattributed_download(&self, n: usize) {
        self.download_total.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Closes one connection on the user's request.
    pub fn close(&self, id: &Uuid) -> bool {
        let found = self.conns.lock().get(id).cloned();
        match found {
            Some(c) => {
                c.finish(Outcome::ClosedByRequest, "在界面里手动关闭");
                c.close();
                true
            }
            None => false,
        }
    }

    pub fn close_all(&self) {
        let all: Vec<Arc<Conn>> = self.conns.lock().values().cloned().collect();
        for c in all {
            c.close();
        }
    }

    /// Closes every connection on the user's request.
    pub fn close_all_by_user(&self) {
        let all: Vec<Arc<Conn>> = self.conns.lock().values().cloned().collect();
        for c in all {
            c.finish(Outcome::ClosedByRequest, "在界面里关闭全部");
            c.close();
        }
    }

    pub fn close_where(&self, predicate: impl Fn(&Conn) -> bool) {
        let chosen: Vec<Arc<Conn>> = self.conns.lock().values().filter(|c| predicate(c)).cloned().collect();
        // Outside the table's lock: closing wakes the owners of the entries.
        for c in chosen {
            c.close();
        }
    }

    pub fn totals(&self) -> (u64, u64) {
        (self.upload_total.load(Ordering::Relaxed), self.download_total.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_common::{InboundKind, Network, Target};

    fn session(host: &str) -> Session {
        Session::new(Network::Tcp, InboundKind::Http, "127.0.0.1:5000".parse().unwrap(), Target::domain(host, 443))
    }

    #[test]
    fn ended_connections_are_kept_with_how_they_ended() {
        let stats = Arc::new(Stats::default());
        let a = stats.track(session("a.test"), vec!["node".into(), "PROXY".into()], "Match".into(), String::new());
        a.add_upload(10);
        a.set_connected(Some(DialNote { addr: "203.0.113.9:443".parse().unwrap(), reused: true }));
        drop(a);
        let b = stats.track(session("b.test"), vec!["node".into()], "Match".into(), String::new());
        b.finish(Outcome::Failed, "connection refused");
        drop(b);
        let c = stats.track(session("c.test"), vec!["node".into()], "Match".into(), String::new());
        let id = c.id;
        assert!(stats.close(&id));
        drop(c);
        stats.record_unrouted(session("d.test"), vec![], "Match".into(), String::new(), None, Outcome::Refused, "no rule");

        assert_eq!(stats.count(), 0);
        let recent = stats.recent();
        let by_host = |h: &str| recent.iter().find(|e| e.host == h).unwrap().clone();
        let a = by_host("a.test");
        assert_eq!((a.outcome, a.upload, a.connected), (Outcome::Closed, 10, true));
        assert_eq!(a.dialled.unwrap().addr.to_string(), "203.0.113.9:443");
        assert_eq!((by_host("b.test").outcome, by_host("b.test").reason.as_str()), (Outcome::Failed, "connection refused"));
        assert!(!by_host("b.test").connected);
        assert_eq!(by_host("c.test").outcome, Outcome::ClosedByRequest);
        assert_eq!(by_host("d.test").outcome, Outcome::Refused);
        stats.clear_recent();
        assert!(stats.recent().is_empty());
    }

    #[test]
    fn the_ended_list_is_bounded_per_kind_and_in_bytes() {
        let stats = Arc::new(Stats::default());
        for i in 0..2000 {
            stats.record_unrouted(session(&format!("r{i}.test")), vec![], "DOMAIN".into(), String::new(), None, Outcome::Rejected, "");
        }
        for i in 0..600 {
            stats.record_unrouted(session(&format!("f{i}.test")), vec![], "Match".into(), String::new(), None, Outcome::Refused, "x");
        }
        for i in 0..600 {
            drop(stats.track(session(&format!("c{i}.test")), vec!["DIRECT".into()], "Match".into(), String::new()));
        }
        let recent = stats.recent();
        let count = |o: &[Outcome]| recent.iter().filter(|e| o.contains(&e.outcome)).count();
        assert_eq!(count(&[Outcome::Rejected]), RECENT_REJECTED_MAX, "rejections do not push failures out");
        assert_eq!(count(&[Outcome::Refused]), RECENT_FAILED_MAX);
        assert_eq!(count(&[Outcome::Closed]), RECENT_CLOSED_MAX);
        assert!(recent.iter().any(|e| e.host == "f599.test") && !recent.iter().any(|e| e.host == "f0.test"), "the newest stay");

        // Long reasons are cut, and huge strings cannot grow the list past
        // its byte budget.
        let long = "x".repeat(100_000);
        for _ in 0..50 {
            let mut s = session(&long);
            s.process_path = Some(long.clone());
            stats.record_unrouted(s, vec![long.clone()], long.clone(), long.clone(), None, Outcome::Refused, &long);
        }
        let kept = stats.recent.lock().bytes;
        assert!(kept <= RECENT_BYTES_MAX, "{kept}");
        assert!(stats.recent().iter().all(|e| e.reason.chars().count() <= REASON_MAX_CHARS + 1));
    }
}
