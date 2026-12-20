//! AnyTLS: multiplexed streams inside TLS, with the sizes of the first few TLS
//! records shaped by a padding scheme the server can replace.
//!
//! After the TLS handshake the client sends `SHA256(password) | u16 length |
//! padding` and then frames: `command u8 | stream id u32 | length u16 | data`,
//! all big-endian. A session starts with a settings frame; a stream is opened
//! with SYN and its first data is the destination in SOCKS5 address form.
//!
//! Sessions are reused the way the reference client (anytls-go, and mihomo's
//! port of it) reuses them: a session carries one stream at a time. Opening a
//! stream takes the most recently used idle session of the node, or opens a
//! new one; when the stream ends the session goes back to the node's idle
//! pool. Idle sessions are checked every `idle-session-check-interval`
//! seconds: those idle longer than `idle-session-timeout` are closed, except
//! the `min-idle-session` most recently used. One stream per session means a
//! stream that is not being read holds back nobody but itself.
//!
//! A session is never handed out once its connection has ended, a write on
//! it has failed or the server has sent an alert; idle sessions of a version 2
//! server are also sent heart requests, and one that leaves a request
//! unanswered is closed. Should a reused session turn out dead after a stream
//! was put on it, but before any of the application's data went out and
//! before the server sent any data for it, the stream is moved to a new
//! session, once.
//!
//! A stream has no half-close: FIN ends both directions at once (the server
//! drops what it still had to send). Shutting the write side down therefore
//! sends nothing; the stream ends, with a FIN, when it is dropped, after
//! everything written to it has gone out.
//!
//! UDP rides on streams to [`UOT_MAGIC`], in sing-box's UDP-over-TCP version 2
//! framing. Destinations given as addresses share one stream, each packet
//! carrying its address. That stream is bound to what its first packet was:
//! sing-box's direct outbound drops later packets to a name, and closes the
//! stream on a packet to the other address family. So a destination given by
//! name, or of the other family, gets a stream of its own in the "connect"
//! form, where the server resolves or binds once for that destination.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, OutboundDatagram, ProxyConfig, Target};
use serde::de::Deserializer;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::Instant;

use crate::crypto::{fast_random, hex, md5, sha256};
use crate::tls::parse_fingerprint;
use crate::transport::{check_target, invalid, lenient_bool, options, string_list, unsupported, StreamOpts, Transport};
use crate::udp::{Connect, PerTargetDatagram};

pub(crate) const CMD_WASTE: u8 = 0;
pub(crate) const CMD_SYN: u8 = 1;
pub(crate) const CMD_PSH: u8 = 2;
pub(crate) const CMD_FIN: u8 = 3;
pub(crate) const CMD_SETTINGS: u8 = 4;
pub(crate) const CMD_ALERT: u8 = 5;
pub(crate) const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
/// Version 2: the server's outbound connection succeeded (no data) or failed (the reason).
pub(crate) const CMD_SYNACK: u8 = 7;
pub(crate) const CMD_HEART_REQUEST: u8 = 8;
pub(crate) const CMD_HEART_RESPONSE: u8 = 9;
pub(crate) const CMD_SERVER_SETTINGS: u8 = 10;

const HEADER_LEN: usize = 7;
const MAX_FRAME_DATA: usize = u16::MAX as usize;
const READ_CHUNK: usize = 32 * 1024;

/// Most that one `write` takes; more is left for the next call.
const MAX_WRITE: usize = 2 * MAX_FRAME_DATA;
/// Writes (TCP) or packets (UDP) that may wait for the connection.
const TCP_QUEUE: usize = 8;
const UDP_QUEUE: usize = 128;
/// Received chunks that may wait for the application.
const INBOX: usize = 16;
/// Heart responses that may wait for the connection; more requests than that
/// from a server that does not read are not answered.
const REPLIES: usize = 4;

/// Defaults of the reference client, which also puts any interval or timeout
/// of 5 seconds or less back to these.
const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SHORTEST_TIMING: Duration = Duration::from_secs(5);
/// Sessions (busy, idle and being opened) one node may have; Ferry's own
/// limit, set with `ferry-max-sessions`.
const DEFAULT_MAX_SESSIONS: usize = 1024;
/// How long opening a stream waits for a session when all of them are busy.
const ACQUIRE_WAIT: Duration = Duration::from_secs(10);
/// A heart request unanswered for this long marks the session as dead.
const HEART_GRACE: Duration = Duration::from_secs(3);

/// After the application lets go of a stream, what it wrote gets this long
/// to reach the server, and the server as long again to close the connection.
const LINGER: Duration = Duration::from_secs(10);
/// Time allowed for the TLS goodbye when a session ends.
const GOODBYE: Duration = Duration::from_secs(1);
/// How long opening a UDP tunnel waits for the server's first frame, which
/// shows that the password was accepted. A server of protocol version 1
/// sends nothing until there is data, so the wait must stay short.
const GREETING_WAIT: Duration = Duration::from_secs(1);

/// The destination that asks the server for UDP over TCP, version 2.
pub(crate) const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

/// What a client uses until the server sends its own scheme.
pub(crate) const DEFAULT_PADDING_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

// ---- Frames ----

/// Appends one frame. `data` must fit the 16-bit length.
pub(crate) fn put_frame(cmd: u8, stream: u32, data: &[u8], dst: &mut BytesMut) {
    debug_assert!(data.len() <= MAX_FRAME_DATA);
    dst.reserve(HEADER_LEN + data.len());
    dst.put_u8(cmd);
    dst.put_u32(stream);
    dst.put_u16(data.len() as u16);
    dst.put_slice(data);
}

/// Appends `data` as PSH frames, as many as its length needs.
fn put_data(stream: u32, data: &[u8], dst: &mut BytesMut) {
    for part in data.chunks(MAX_FRAME_DATA) {
        put_frame(CMD_PSH, stream, part, dst);
    }
}

fn frame(cmd: u8, stream: u32, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::new();
    put_frame(cmd, stream, data, &mut buf);
    buf.freeze()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) cmd: u8,
    pub(crate) stream: u32,
    pub(crate) data: Bytes,
}

/// Takes one whole frame off the front of `src`, if it is all there.
pub(crate) fn take_frame(src: &mut BytesMut) -> Option<Frame> {
    if src.len() < HEADER_LEN {
        return None;
    }
    let len = u16::from_be_bytes([src[5], src[6]]) as usize;
    if src.len() < HEADER_LEN + len {
        return None;
    }
    let cmd = src[0];
    let stream = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
    src.advance(HEADER_LEN);
    Some(Frame { cmd, stream, data: src.split_to(len).freeze() })
}

/// The first thing on the connection: the password hash and some padding.
pub(crate) fn auth_block(password: &[u8; 32], padding: usize) -> Bytes {
    let padding = padding.min(u16::MAX as usize);
    let mut block = BytesMut::with_capacity(32 + 2 + padding);
    block.put_slice(password);
    block.put_u16(padding as u16);
    block.put_bytes(0, padding);
    block.freeze()
}

/// The settings every session starts with: `key=value` lines.
pub(crate) fn settings(padding_md5: &str) -> String {
    format!("v=2\nclient=ferry/{}\npadding-md5={padding_md5}", env!("CARGO_PKG_VERSION"))
}

// ---- Padding scheme ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    /// A TLS record of `min..max` bytes (exactly `min` when they are equal).
    Size { min: usize, max: usize },
    /// Stop here if no data is left.
    Check,
}

/// How the first `stop` writes of a session are cut up and padded.
///
/// Text form: one `key=value` per line. `stop=N` covers writes `0..N`, where
/// write 0 is the authentication block; `K=a-b,c,a-b...` lists the sizes of
/// the TLS records write `K` becomes, `c` being a point where the write ends
/// early if its data has run out.
#[derive(Debug)]
struct PaddingScheme {
    stop: u32,
    packets: HashMap<u32, Vec<Piece>>,
    /// MD5 of the text, lowercase hex: how the server knows which scheme we have.
    md5: String,
}

impl PaddingScheme {
    /// `None` if the text has no usable `stop` line. Pieces that make no
    /// sense are left out, as the reference implementation does.
    fn parse(text: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut packets = HashMap::new();
        for line in String::from_utf8_lossy(text).split('\n') {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            if key == "stop" {
                stop = value.trim().parse::<u32>().ok();
            } else if let Ok(packet) = key.parse::<u32>() {
                packets.insert(packet, value.split(',').filter_map(Self::piece).collect());
            }
        }
        Some(Self { stop: stop?, packets, md5: hex(&md5(&[text])) })
    }

    fn piece(text: &str) -> Option<Piece> {
        let text = text.trim();
        if text == "c" {
            return Some(Piece::Check);
        }
        let (a, b) = text.split_once('-')?;
        let (a, b) = (a.trim().parse::<usize>().ok()?, b.trim().parse::<usize>().ok()?);
        let (min, max) = (a.min(b), a.max(b));
        // A waste frame cannot be longer than its 16-bit length says.
        (min > 0 && max <= MAX_FRAME_DATA).then_some(Piece::Size { min, max })
    }

    fn standard() -> Arc<Self> {
        static STANDARD: OnceLock<Arc<PaddingScheme>> = OnceLock::new();
        STANDARD
            .get_or_init(|| Arc::new(Self::parse(DEFAULT_PADDING_SCHEME.as_bytes()).expect("built-in scheme")))
            .clone()
    }

    /// Record sizes for write number `packet`, drawn anew each time; `None`
    /// stands for a check point.
    fn sizes(&self, packet: u32) -> Vec<Option<usize>> {
        let pieces = self.packets.get(&packet).map(Vec::as_slice).unwrap_or_default();
        pieces
            .iter()
            .map(|piece| match *piece {
                Piece::Check => None,
                Piece::Size { min, max } if min == max => Some(min),
                Piece::Size { min, max } => Some(min + (fast_random() % (max - min) as u64) as usize),
            })
            .collect()
    }

    /// Length of the padding in the authentication block (write 0).
    fn auth_padding(&self) -> usize {
        self.sizes(0).into_iter().flatten().next().unwrap_or(0)
    }
}

/// Writes the stream id into every frame of `frames`, which the stream built
/// with a placeholder: the id is chosen by the session the stream lands on.
fn set_stream_id(frames: &mut [u8], id: u32) {
    let mut at = 0;
    while at + HEADER_LEN <= frames.len() {
        frames[at + 1..at + 5].copy_from_slice(&id.to_be_bytes());
        at += HEADER_LEN + u16::from_be_bytes([frames[at + 5], frames[at + 6]]) as usize;
    }
}

/// One TLS record of a shaped write. Padding is described rather than
/// allocated, so a scheme of many large pieces (the server chooses it) costs
/// memory one record at a time.
#[derive(Debug)]
enum Record {
    Data(Bytes),
    /// Data followed by a waste frame carrying this many zero bytes.
    Padded(Bytes, usize),
    /// A waste frame alone, carrying this many zero bytes.
    Waste(usize),
}

impl Record {
    fn into_bytes(self) -> Bytes {
        let (data, waste) = match self {
            Record::Data(data) => return data,
            Record::Padded(data, waste) => (data, waste),
            Record::Waste(waste) => (Bytes::new(), waste),
        };
        let mut record = BytesMut::with_capacity(data.len() + HEADER_LEN + waste);
        record.put_slice(&data);
        record.put_u8(CMD_WASTE);
        record.put_u32(0);
        record.put_u16(waste as u16);
        record.put_bytes(0, waste);
        record.freeze()
    }
}

/// Cuts one write into the TLS records the scheme asks for. Data that is
/// shorter than a record is filled up with a waste frame, records with no
/// data left are all waste, and data left over after the last size goes out
/// as it is. The cuts may fall anywhere, also inside a frame.
fn shape(sizes: &[Option<usize>], mut data: Bytes) -> Vec<Record> {
    let mut records = Vec::with_capacity(sizes.len() + 1);
    for size in sizes {
        let Some(size) = *size else {
            if data.is_empty() {
                break;
            }
            continue;
        };
        if data.len() > size {
            records.push(Record::Data(data.split_to(size)));
        } else if !data.is_empty() {
            let last = std::mem::take(&mut data);
            // Room for a waste frame's header and at least one byte.
            if size > last.len() + HEADER_LEN {
                let waste = size - last.len() - HEADER_LEN;
                records.push(Record::Padded(last, waste));
            } else {
                records.push(Record::Data(last));
            }
        } else {
            records.push(Record::Waste(size));
        }
    }
    if !data.is_empty() {
        records.push(Record::Data(data));
    }
    records
}

/// What all sessions of one node share: the padding scheme, which the server
/// may replace at any time.
struct Shared {
    name: String,
    scheme: Mutex<Arc<PaddingScheme>>,
}

impl Shared {
    fn scheme(&self) -> Arc<PaddingScheme> {
        self.scheme.lock().unwrap().clone()
    }
}


// ---- Sessions ----

/// How a stream or a session ended.
#[derive(Clone, Debug)]
enum Ended {
    /// In an orderly way.
    Fin,
    Failed(io::ErrorKind, String),
}

impl Ended {
    fn failed(e: &io::Error) -> Self {
        Ended::Failed(e.kind(), e.to_string())
    }

    fn error(&self) -> io::Error {
        match self {
            Ended::Failed(kind, message) => io::Error::new(*kind, message.clone()),
            Ended::Fin => io::Error::new(io::ErrorKind::ConnectionAborted, "the AnyTLS session closed"),
        }
    }
}

#[derive(Default)]
struct End(Mutex<Option<Ended>>);

impl End {
    fn set(&self, ended: Ended) {
        self.0.lock().unwrap().get_or_insert(ended);
    }

    fn get(&self) -> Option<Ended> {
        self.0.lock().unwrap().clone()
    }

    /// The error for an operation on a stream that is over.
    fn error(&self) -> io::Error {
        match self.get() {
            Some(Ended::Failed(kind, message)) => io::Error::new(kind, message),
            _ => io::Error::new(io::ErrorKind::BrokenPipe, "the AnyTLS stream is closed"),
        }
    }
}

type Greeting = oneshot::Sender<io::Result<()>>;

/// The application's side of a stream.
struct Handle {
    /// PSH frames on their way to the server, with a placeholder stream id.
    /// One message is one write to the TLS connection, which is what the
    /// padding scheme counts.
    outgoing: mpsc::Sender<BytesMut>,
    /// Stream data from the server; closed when the stream is over.
    incoming: mpsc::Receiver<Bytes>,
    end: Arc<End>,
    /// Resolves once the server has been heard from on the stream's session,
    /// or with why it never was.
    greeted: oneshot::Receiver<io::Result<()>>,
}

/// A stream on its way to a session.
struct Assignment {
    /// The destination in SOCKS5 form: the stream's first data.
    destination: Bytes,
    from_app: mpsc::Receiver<BytesMut>,
    to_app: mpsc::Sender<Bytes>,
    end: Arc<End>,
    greeting: Option<Greeting>,
    /// The session had carried streams before.
    reused: bool,
    /// This is the second session the stream is put on.
    retried: bool,
    /// The session's own link, which it hands back to the pool when the
    /// stream is over.
    link: Option<SessionLink>,
}

impl Assignment {
    fn fail(self, e: io::Error) {
        self.end.set(Ended::failed(&e));
        if let Some(greeting) = self.greeting {
            let _ = greeting.send(Err(e));
        }
    }
}

/// What the pool and the session's task both know about a session.
struct SessionState {
    generation: u64,
    /// The server address the connection went to.
    peer: std::net::SocketAddr,
    /// The connection has ended, or is ending.
    dead: AtomicBool,
    /// The server announced its settings (protocol version 2 or later), so
    /// it answers heart requests.
    v2: AtomicBool,
    /// Some frame has come from the server.
    heard: AtomicBool,
    last_heard: Mutex<Instant>,
    /// When the last heart request was sent; `None` if none is outstanding.
    heart_sent: Mutex<Option<Instant>>,
    /// Asks the session's task to send a heart request.
    heart: Notify,
    /// Asks the session's task to drop the connection at once.
    kill: Notify,
    /// The session still counts against the node's session limit.
    slot: AtomicBool,
    /// The session may go back to the pool when its stream is over.
    poolable: AtomicBool,
}

impl SessionState {
    fn new(peer: std::net::SocketAddr, generation: u64) -> Self {
        Self {
            generation,
            peer,
            dead: AtomicBool::new(false),
            v2: AtomicBool::new(false),
            heard: AtomicBool::new(false),
            last_heard: Mutex::new(Instant::now()),
            heart_sent: Mutex::new(None),
            heart: Notify::new(),
            kill: Notify::new(),
            slot: AtomicBool::new(true),
            poolable: AtomicBool::new(true),
        }
    }

    fn heard_from(&self) {
        self.heard.store(true, Ordering::SeqCst);
        *self.last_heard.lock().unwrap() = Instant::now();
    }

    /// A heart request sent at least `grace` ago is still unanswered.
    fn heart_overdue(&self, now: Instant, grace: Duration) -> bool {
        match *self.heart_sent.lock().unwrap() {
            Some(sent) => *self.last_heard.lock().unwrap() < sent && now.duration_since(sent) >= grace,
            None => false,
        }
    }

    /// No heart request is waiting for its answer.
    fn heart_due(&self) -> bool {
        match *self.heart_sent.lock().unwrap() {
            Some(sent) => *self.last_heard.lock().unwrap() >= sent,
            None => true,
        }
    }
}

/// A session that carries no stream, or the right to put one on it. The
/// session closes when its link is dropped while it carries no stream.
struct SessionLink {
    assign: mpsc::Sender<Assignment>,
    state: Arc<SessionState>,
}

/// The stream a session carries, as the reading side sees it.
struct Current {
    id: u32,
    to_app: mpsc::Sender<Bytes>,
    end: Arc<End>,
    greeting: Option<Greeting>,
    destination: Bytes,
    reused: bool,
    retried: bool,
    /// Some of the application's data has been written to the connection.
    sent: bool,
    /// Some stream data has come from the server.
    answered: bool,
}

/// The stream a session carries, as the writing side sees it.
struct Active {
    id: u32,
    from_app: mpsc::Receiver<BytesMut>,
    link: Option<SessionLink>,
}

fn take_current(current: &Mutex<Option<Current>>, id: u32) -> Option<Current> {
    let mut current = current.lock().unwrap();
    if current.as_ref().is_some_and(|c| c.id == id) {
        current.take()
    } else {
        None
    }
}

/// The next message of the stream being carried; never resolves without one.
async fn next_data(active: &mut Option<Active>) -> Option<BytesMut> {
    match active {
        Some(active) => active.from_app.recv().await,
        None => std::future::pending().await,
    }
}

/// Gives a session whose stream is over back to its pool. Without a pool to
/// take it, the link is dropped and the session closes.
fn hand_back(pool: &Weak<Pool>, link: Option<SessionLink>) {
    if let (Some(link), Some(pool)) = (link, pool.upgrade()) {
        pool.release(link);
    }
}

fn free_slot(pool: &Weak<Pool>, state: &SessionState) {
    if state.slot.swap(false, Ordering::SeqCst) {
        if let Some(pool) = pool.upgrade() {
            pool.free_slot();
        }
    }
}

/// Serves one session on a fresh TLS connection: carries the streams it is
/// given, one at a time, answers the server's control frames, and closes the
/// connection when its link is dropped while idle, or when the connection
/// fails.
async fn run_session(
    stream: BoxStream,
    pool: Weak<Pool>,
    shared: Arc<Shared>,
    password: [u8; 32],
    mut assignments: mpsc::Receiver<Assignment>,
    state: Arc<SessionState>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let (replies, mut to_reply) = mpsc::channel(REPLIES);
    let current: Mutex<Option<Current>> = Mutex::new(None);
    // The id of the stream being carried (0 for none), and of the last one
    // the server ended.
    let (current_id, _) = watch::channel(0u32);
    let (server_ended, mut ended_by_server) = watch::channel(0u32);
    let mut active: Option<Active> = None;
    let mut writer = Shaper { io: writer, shared: &shared, packet: 0, shaping: true };
    let name = shared.name.clone();

    let (ended, said_goodbye) = {
        let writing = async {
            let mut next_id = 0u32;
            let mut started = false;
            loop {
                tokio::select! {
                    biased;
                    Some(reply) = to_reply.recv() => writer.write(reply).await?,
                    _ = ended_by_server.changed(), if active.is_some() => {
                        let id = *ended_by_server.borrow_and_update();
                        if active.as_ref().is_some_and(|a| a.id == id) {
                            let link = active.take().and_then(|a| a.link);
                            hand_back(&pool, link);
                        }
                    }
                    data = next_data(&mut active) => {
                        let id = active.as_ref().map_or(0, |a| a.id);
                        match data {
                            Some(mut frames) => {
                                if let Some(c) = current.lock().unwrap().as_mut().filter(|c| c.id == id) {
                                    c.sent = true;
                                }
                                set_stream_id(&mut frames, id);
                                writer.write(frames.freeze()).await?;
                            }
                            // The application let go of the stream, and all
                            // it wrote is out: end it, unless the server did.
                            None => {
                                let link = active.take().and_then(|a| a.link);
                                if let Some(c) = take_current(&current, id) {
                                    current_id.send_replace(0);
                                    c.end.set(Ended::Fin);
                                    drop(c);
                                    writer.write(frame(CMD_FIN, id, &[])).await?;
                                }
                                hand_back(&pool, link);
                            }
                        }
                    }
                    _ = state.heart.notified(), if active.is_none() && started => {
                        *state.heart_sent.lock().unwrap() = Some(Instant::now());
                        writer.write(frame(CMD_HEART_REQUEST, 0, &[])).await?;
                    }
                    assignment = assignments.recv(), if active.is_none() => {
                        // No link left: the pool let go of the session.
                        let Some(assignment) = assignment else { break };
                        next_id += 1;
                        let id = next_id;
                        let mut first = BytesMut::new();
                        let mut auth = None;
                        if !started {
                            started = true;
                            let scheme = shared.scheme();
                            auth = Some(auth_block(&password, scheme.auth_padding()));
                            // Settings, SYN and destination go out in one
                            // write: write 1 of the padding scheme.
                            put_frame(CMD_SETTINGS, 0, settings(&scheme.md5).as_bytes(), &mut first);
                        }
                        put_frame(CMD_SYN, id, &[], &mut first);
                        put_frame(CMD_PSH, id, &assignment.destination, &mut first);
                        let mut greeting = assignment.greeting;
                        if state.heard.load(Ordering::SeqCst) {
                            if let Some(greeting) = greeting.take() {
                                let _ = greeting.send(Ok(()));
                            }
                        }
                        *current.lock().unwrap() = Some(Current {
                            id,
                            to_app: assignment.to_app,
                            end: assignment.end,
                            greeting,
                            destination: assignment.destination,
                            reused: assignment.reused,
                            retried: assignment.retried,
                            sent: false,
                            answered: false,
                        });
                        current_id.send_replace(id);
                        active = Some(Active { id, from_app: assignment.from_app, link: assignment.link });
                        // The stream is registered first, so that a failure
                        // from here on is reported on it.
                        if let Some(auth) = auth {
                            writer.io.write_all(&auth).await?;
                            writer.io.flush().await?;
                        }
                        writer.write(first.freeze()).await?;
                    }
                }
            }
            let _ = tokio::time::timeout(GOODBYE, writer.io.shutdown()).await;
            Ok::<(), io::Error>(())
        };
        let reading = read_frames(reader, &shared, &state, &current, &current_id, &server_ended, &replies);
        // The application let go of a stream whose data cannot get out (the
        // server does not read): give up on the session after a while.
        let abandoned = async {
            let mut ids = current_id.subscribe();
            loop {
                let id = *ids.borrow_and_update();
                let to_app = current.lock().unwrap().as_ref().filter(|c| c.id == id).map(|c| c.to_app.clone());
                let Some(to_app) = to_app else {
                    if ids.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    continue;
                };
                tokio::select! {
                    _ = to_app.closed() => {}
                    _ = ids.changed() => continue,
                }
                drop(to_app);
                tokio::select! {
                    _ = tokio::time::sleep(LINGER) => if *ids.borrow() == id {
                        return;
                    },
                    _ = ids.changed() => {}
                }
            }
        };
        tokio::pin!(writing, reading, abandoned);
        tokio::select! {
            // Reading first: a connection the server has closed is noticed
            // before the data of a stream just put on the session is written.
            biased;
            ended = &mut reading => (ended, false),
            written = &mut writing => match written {
                Ok(()) => {
                    // Closing while the server still sends makes the system
                    // reset the connection, and a reset can cost the server
                    // what it has not read yet. So wait for it to close.
                    state.dead.store(true, Ordering::SeqCst);
                    free_slot(&pool, &state);
                    let _ = tokio::time::timeout(LINGER, &mut reading).await;
                    (Ended::Fin, true)
                }
                // The reason is usually still on its way in (an alert, or the
                // plain end of the connection): prefer it to "broken pipe".
                Err(e) => match tokio::time::timeout(GOODBYE, &mut reading).await {
                    Ok(Ended::Failed(kind, message)) => (Ended::Failed(kind, message), true),
                    _ => (Ended::failed(&e), true),
                },
            },
            _ = &mut abandoned => (Ended::Fin, true),
            _ = state.kill.notified() => (
                Ended::Failed(io::ErrorKind::ConnectionAborted, format!("AnyTLS server {name} stopped answering")),
                true,
            ),
        }
    };
    state.dead.store(true, Ordering::SeqCst);
    free_slot(&pool, &state);

    // The stream on the session, if any, learns of the end now, not after
    // the goodbye; or it moves to a new session.
    let stream = current.lock().unwrap().take();
    let active = active.take();
    if let Some(c) = stream {
        let pool = pool.upgrade();
        let movable = matches!(ended, Ended::Failed(..))
            && c.reused
            && !c.retried
            && !c.sent
            && !c.answered
            && !c.to_app.is_closed();
        match (active, pool) {
            (Some(a), Some(pool)) if movable && a.id == c.id => {
                let assignment = Assignment {
                    destination: c.destination,
                    from_app: a.from_app,
                    to_app: c.to_app,
                    end: c.end,
                    greeting: c.greeting,
                    reused: false,
                    retried: true,
                    link: None,
                };
                tokio::spawn(pool.retry(assignment, (state.peer, state.generation)));
            }
            _ => {
                c.end.set(ended.clone());
                if let Some(greeting) = c.greeting {
                    let _ = greeting.send(Err(ended.error()));
                }
            }
        }
    }
    // A stream given to the session just as it died never got onto it, and
    // nothing of it was sent: it goes to a new session too.
    assignments.close();
    while let Ok(mut assignment) = assignments.try_recv() {
        assignment.link = None;
        match pool.upgrade() {
            Some(pool) if !assignment.retried && !assignment.to_app.is_closed() => {
                assignment.reused = false;
                assignment.retried = true;
                tokio::spawn(pool.retry(assignment, (state.peer, state.generation)));
            }
            _ => assignment.fail(ended.error()),
        }
    }
    drop((replies, to_reply, assignments));
    if !said_goodbye {
        let _ = tokio::time::timeout(GOODBYE, writer.io.shutdown()).await;
    }
}

/// Writes to the TLS connection, shaping the first writes of the session by
/// the padding scheme.
struct Shaper<'a, W> {
    io: W,
    shared: &'a Shared,
    /// Writes so far, the authentication block being number 0.
    packet: u32,
    shaping: bool,
}

impl<W: AsyncWrite + Unpin> Shaper<'_, W> {
    async fn write(&mut self, data: Bytes) -> io::Result<()> {
        if self.shaping {
            self.packet += 1;
            // Read every time: the server may have sent a new scheme.
            let scheme = self.shared.scheme();
            if self.packet < scheme.stop {
                for record in shape(&scheme.sizes(self.packet), data) {
                    // One write and flush each, so each is a TLS record.
                    self.io.write_all(&record.into_bytes()).await?;
                    self.io.flush().await?;
                }
                return Ok(());
            }
            self.shaping = false;
        }
        self.io.write_all(&data).await?;
        self.io.flush().await
    }
}

/// Ends the stream `id`, if it is the one being carried.
fn end_stream(
    current: &Mutex<Option<Current>>,
    id: u32,
    how: Ended,
    current_id: &watch::Sender<u32>,
    server_ended: &watch::Sender<u32>,
) {
    if let Some(c) = take_current(current, id) {
        c.end.set(how);
        current_id.send_replace(0);
        server_ended.send_replace(id);
    }
}

/// Reads frames until the connection ends, and says how.
async fn read_frames<R: AsyncRead + Unpin>(
    mut reader: R,
    shared: &Shared,
    state: &SessionState,
    current: &Mutex<Option<Current>>,
    current_id: &watch::Sender<u32>,
    server_ended: &watch::Sender<u32>,
    replies: &mpsc::Sender<Bytes>,
) -> Ended {
    let name = &shared.name;
    let mut buf = BytesMut::with_capacity(READ_CHUNK);
    loop {
        while let Some(frame) = take_frame(&mut buf) {
            state.heard_from();
            let text = || String::from_utf8_lossy(&frame.data).trim().to_owned();
            match frame.cmd {
                CMD_PSH => {
                    let to_app = {
                        let mut current = current.lock().unwrap();
                        match current.as_mut() {
                            Some(c) if c.id == frame.stream => {
                                c.answered = true;
                                Some(c.to_app.clone())
                            }
                            // Late data of a stream that is over.
                            _ => None,
                        }
                    };
                    // Waits while the application is not reading, which holds
                    // the server back in turn. If the application is gone,
                    // the data has nowhere to go.
                    if let Some(to_app) = to_app {
                        let _ = to_app.send(frame.data).await;
                    }
                }
                CMD_FIN => end_stream(current, frame.stream, Ended::Fin, current_id, server_ended),
                CMD_SYNACK if !frame.data.is_empty() => {
                    let failed = Ended::Failed(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS server {name} could not reach the destination: {}", text()),
                    );
                    end_stream(current, frame.stream, failed, current_id, server_ended);
                }
                CMD_ALERT => {
                    return Ended::Failed(
                        io::ErrorKind::ConnectionAborted,
                        format!("AnyTLS server {name} ended the session: {}", text()),
                    );
                }
                CMD_UPDATE_PADDING_SCHEME => {
                    // Used by this session from its next write, and by every
                    // later session of this node.
                    if let Some(scheme) = PaddingScheme::parse(&frame.data) {
                        *shared.scheme.lock().unwrap() = Arc::new(scheme);
                    }
                }
                CMD_SERVER_SETTINGS => state.v2.store(true, Ordering::SeqCst),
                CMD_HEART_REQUEST => {
                    // One answer waiting is as good as many.
                    let _ = replies.try_send(self::frame(CMD_HEART_RESPONSE, frame.stream, &[]));
                }
                // Nothing to do for padding, a successful SYNACK and heart
                // responses (hearing from the server is what counts); nor
                // for commands of later versions.
                _ => {}
            }
            // The server has answered, and not with the end of the session.
            let greeting = current.lock().unwrap().as_mut().and_then(|c| c.greeting.take());
            if let Some(greeting) = greeting {
                let _ = greeting.send(Ok(()));
            }
        }
        buf.reserve(READ_CHUNK);
        let closed = match reader.read_buf(&mut buf).await {
            Ok(0) => None,
            Ok(_) => continue,
            Err(e) => Some(e),
        };
        state.dead.store(true, Ordering::SeqCst);
        // A server that does not know the password hangs up without a
        // frame, with or without a TLS goodbye, or resets the connection.
        return match closed {
            _ if !state.heard.load(Ordering::SeqCst) => {
                let how = closed.map(|e| format!(" ({e})")).unwrap_or_default();
                Ended::Failed(
                    io::ErrorKind::ConnectionRefused,
                    format!("AnyTLS server {name} closed the connection without an answer{how}: wrong password, or not an AnyTLS server"),
                )
            }
            None => Ended::Failed(io::ErrorKind::UnexpectedEof, format!("AnyTLS server {name} closed the connection")),
            Some(e) => Ended::failed(&e),
        };
    }
}

// ---- The pool ----

/// How a node keeps its sessions.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PoolConfig {
    /// Put sessions back into the pool when their stream is over (unless
    /// `disable-reuse`).
    pub(crate) reuse: bool,
    pub(crate) check_interval: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) min_idle: usize,
    pub(crate) max_sessions: usize,
    /// How long a heart request may go unanswered.
    pub(crate) heart_grace: Duration,
    /// How long opening a stream waits for a session at the limit.
    pub(crate) acquire_wait: Duration,
}

struct Idle {
    link: SessionLink,
    since: Instant,
}

#[derive(Default)]
struct PoolState {
    /// Least recently used first.
    idle: Vec<Idle>,
    /// Sessions that count against the limit: busy, idle and being opened.
    open: usize,
    /// The node was replaced or dropped: sessions are no longer kept.
    retired: bool,
    /// The task that checks the idle sessions is running.
    reaper: bool,
}

#[derive(Default)]
struct Counters {
    created: AtomicU64,
    streams: AtomicU64,
    reused: AtomicU64,
    dead: AtomicU64,
    reaped: AtomicU64,
    retried: AtomicU64,
}

/// What it takes to open a session; cheap to clone.
#[derive(Clone)]
struct Connector {
    transport: Transport,
    /// SHA-256 of the password.
    password: [u8; 32],
    shared: Arc<Shared>,
}

/// The sessions of one node.
struct Pool {
    connector: Connector,
    config: PoolConfig,
    state: Mutex<PoolState>,
    /// Woken when a session goes idle or stops counting against the limit.
    changed: Notify,
    counters: Counters,
}

/// Gives back a slot taken for a session that never came to be.
struct SlotGuard<'a>(Option<&'a Pool>);

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(pool) = self.0 {
            pool.free_slot();
        }
    }
}

impl Pool {
    fn generation(&self) -> u64 {
        self.connector.transport.dialer().network_generation()
    }

    fn name(&self) -> &str {
        &self.connector.shared.name
    }

    /// Opens a stream to `destination`, with `first` queued as its first data.
    async fn open_stream(self: &Arc<Self>, destination: &Target, queue: usize, first: Option<BytesMut>) -> io::Result<Handle> {
        let (outgoing, from_app) = mpsc::channel(queue);
        if let Some(first) = first {
            // The queue is new and empty, so this cannot fail.
            let _ = outgoing.try_send(first);
        }
        let (to_app, incoming) = mpsc::channel(INBOX);
        let (greeting, greeted) = oneshot::channel();
        let end = Arc::new(End::default());
        let mut address = BytesMut::with_capacity(destination.socks_len());
        destination.write_socks(&mut address);
        let mut assignment = Assignment {
            destination: address.freeze(),
            from_app,
            to_app,
            end: end.clone(),
            greeting: Some(greeting),
            reused: false,
            retried: false,
            link: None,
        };
        // A test of one particular server address must reach that address:
        // it gets a session of its own, which is not kept afterwards.
        let pinned = self.connector.transport.server().domain_str().is_some()
            && pinned(self.connector.transport.dialer()).await;
        loop {
            let (link, reused) = self.acquire(pinned, None).await?;
            if pinned {
                link.state.poolable.store(false, Ordering::SeqCst);
            }
            let assign = link.assign.clone();
            // For the connection list: which server address this stream's
            // session is on, and whether it was reused rather than dialled.
            ferry_common::net::note_dial(link.state.peer, reused);
            assignment.reused = reused;
            assignment.link = Some(link);
            match assign.try_send(assignment) {
                Ok(()) => break,
                // The session ended between the check and now.
                Err(e) => {
                    assignment = e.into_inner();
                    assignment.link = None;
                    if !reused {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("AnyTLS server {} closed a new session at once", self.name()),
                        ));
                    }
                    self.counters.dead.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.counters.streams.fetch_add(1, Ordering::Relaxed);
        Ok(Handle { outgoing, incoming, end, greeted })
    }

    /// An idle session (most recently used first) unless `fresh`, else a new
    /// one; the flag says which. Waits while the node is at its limit. A new
    /// session is dialled in this task (the caller's), by name, unless `via`
    /// gives the address to use.
    async fn acquire(self: &Arc<Self>, fresh: bool, via: Option<(std::net::SocketAddr, u64)>) -> io::Result<(SessionLink, bool)> {
        let deadline = Instant::now() + self.config.acquire_wait;
        let probe = (fresh && via.is_none()) || ferry_common::net::is_probe();
        let mut reclaimed = false;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut discarded = Vec::new();
            let (found, may_open) = {
                let mut state = self.state.lock().unwrap();
                let mut found = None;
                if !fresh && self.config.reuse {
                    let now = Instant::now();
                    while let Some(idle) = state.idle.pop() {
                        let s = &idle.link.state;
                        // Checked here, not only by the timer: a session the
                        // server closed a moment ago is not handed out.
                        if s.generation != self.generation() || s.dead.load(Ordering::SeqCst) || s.heart_overdue(now, self.config.heart_grace) {
                            discarded.push(idle.link);
                        } else {
                            found = Some(idle.link);
                            break;
                        }
                    }
                }
                // A pinned measurement needs a fresh connection. Reclaim
                // one idle session and wait for its task to release the slot.
                // Never spend a probe timeout waiting for active streams.
                if fresh && state.open >= self.config.max_sessions && !reclaimed {
                    if !state.idle.is_empty() {
                        discarded.push(state.idle.remove(0).link);
                        reclaimed = true;
                    }
                }
                let may_open = found.is_none() && state.open < self.config.max_sessions;
                if may_open {
                    state.open += 1;
                }
                (found, may_open)
            };
            let retiring = !discarded.is_empty();
            self.counters.dead.fetch_add(discarded.len() as u64, Ordering::Relaxed);
            for link in discarded {
                link.state.kill.notify_one();
            }
            if let Some(link) = found {
                self.counters.reused.fetch_add(1, Ordering::Relaxed);
                return Ok((link, true));
            }
            if may_open {
                break;
            }
            if probe && !retiring {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "AnyTLS 本地连接池繁忙，未执行测速"));
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                if probe {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "AnyTLS 本地连接池回收超时"));
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("AnyTLS node {}: all {} sessions are busy", self.name(), self.config.max_sessions),
                ));
            }
        }
        let mut slot = SlotGuard(Some(self));
        let link = self.connect_session(via).await?;
        // The session's task gives the slot back when it ends.
        slot.0 = None;
        Ok((link, false))
    }

    /// A new TLS connection with a session task on it, waiting for a stream.
    /// The connection is made here, in the calling task, so that the dial
    /// and the resolution of the server's name see the caller's task-local
    /// context (a pinned address, the DNS layer's loop detection); the
    /// session's task starts only once the connection exists.
    async fn connect_session(self: &Arc<Self>, via: Option<(std::net::SocketAddr, u64)>) -> io::Result<SessionLink> {
        let generation = self.generation();
        let (stream, peer) = match via {
            Some((addr, previous)) if previous == generation => (self.connector.transport.connect_addr(addr).await?, addr),
            _ => self.connector.transport.connect_with_peer().await?,
        };
        if self.generation() != generation {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "建立连接时网络已切换"));
        }
        let state = Arc::new(SessionState::new(peer, generation));
        let (assign, assignments) = mpsc::channel(1);
        tokio::spawn(run_session(
            stream,
            Arc::downgrade(self),
            self.connector.shared.clone(),
            self.connector.password,
            assignments,
            state.clone(),
        ));
        self.counters.created.fetch_add(1, Ordering::Relaxed);
        Ok(SessionLink { assign, state })
    }

    fn free_slot(&self) {
        {
            let mut state = self.state.lock().unwrap();
            state.open = state.open.saturating_sub(1);
        }
        self.changed.notify_waiters();
    }

    /// Takes back a session whose stream is over; closes it instead if
    /// sessions are not kept.
    fn release(self: &Arc<Self>, link: SessionLink) {
        if link.state.generation != self.generation() || !self.config.reuse || link.state.dead.load(Ordering::SeqCst) || !link.state.poolable.load(Ordering::SeqCst) {
            return;
        }
        *link.state.heart_sent.lock().unwrap() = None;
        let start_reaper = {
            let mut state = self.state.lock().unwrap();
            if state.retired {
                return;
            }
            state.idle.push(Idle { link, since: Instant::now() });
            !std::mem::replace(&mut state.reaper, true)
        };
        if start_reaper {
            tokio::spawn(reap(Arc::downgrade(self), self.config.check_interval));
        }
        self.changed.notify_waiters();
    }

    /// One round of the idle check, as the reference client does it: going
    /// from the most recently used, sessions idle for less than the timeout
    /// stay; of the others, enough to make up `min_idle` stay (and count as
    /// fresh again) and the rest are closed. Dead sessions go too, and the
    /// ones that stay are sent a heart request. False once there is nothing
    /// left to check.
    fn tick(&self) -> bool {
        let now = Instant::now();
        let mut closing = Vec::new();
        let more = {
            let mut state = self.state.lock().unwrap();
            if state.retired {
                state.reaper = false;
                return false;
            }
            let expired_before = now.checked_sub(self.config.idle_timeout);
            let mut kept = Vec::with_capacity(state.idle.len());
            for mut idle in state.idle.drain(..).rev() {
                let s = &idle.link.state;
                if s.generation != self.generation() || s.dead.load(Ordering::SeqCst) || s.heart_overdue(now, self.config.heart_grace) {
                    self.counters.dead.fetch_add(1, Ordering::Relaxed);
                    s.kill.notify_one();
                    closing.push(idle);
                    continue;
                }
                let expired = expired_before.is_some_and(|before| idle.since < before);
                if expired && kept.len() >= self.config.min_idle {
                    self.counters.reaped.fetch_add(1, Ordering::Relaxed);
                    closing.push(idle);
                    continue;
                }
                if expired {
                    idle.since = now;
                }
                kept.push(idle);
            }
            kept.reverse();
            for idle in &kept {
                let s = &idle.link.state;
                if s.v2.load(Ordering::SeqCst) && s.heart_due() {
                    *s.heart_sent.lock().unwrap() = Some(now);
                    s.heart.notify_one();
                }
            }
            state.idle = kept;
            if state.idle.is_empty() {
                state.reaper = false;
            }
            !state.idle.is_empty()
        };
        drop(closing);
        more
    }

    /// The node is gone (a new profile, or shutdown): idle sessions close
    /// now, busy ones when their stream is over.
    fn retire(&self) {
        let idle = {
            let mut state = self.state.lock().unwrap();
            state.retired = true;
            std::mem::take(&mut state.idle)
        };
        drop(idle);
        self.changed.notify_waiters();
    }

    /// Puts a stream whose reused session died under it on a new session,
    /// to `peer`, the address the dead one went to. This runs in a task of
    /// its own, without the context of the task that opened the stream, so
    /// it dials that address rather than resolve the server's name again.
    /// (Boxed: a session task starts this, and this starts a session task.)
    fn retry(self: Arc<Self>, assignment: Assignment, peer: (std::net::SocketAddr, u64)) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(self.retry_now(assignment, peer))
    }

    async fn retry_now(self: Arc<Self>, mut assignment: Assignment, peer: (std::net::SocketAddr, u64)) {
        self.counters.retried.fetch_add(1, Ordering::Relaxed);
        match self.acquire(true, Some(peer)).await {
            Ok((link, _)) => {
                let assign = link.assign.clone();
                assignment.link = Some(link);
                if let Err(e) = assign.try_send(assignment) {
                    let assignment = e.into_inner();
                    let name = self.name().to_owned();
                    assignment.fail(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("AnyTLS server {name} closed a new session at once"),
                    ));
                }
            }
            Err(e) => assignment.fail(e),
        }
    }

    /// Opens a UoT stream in the "connect" form: every packet goes to
    /// `target` (resolved by the server, if it is a name) and travels as
    /// `u16 length | payload`.
    async fn open_uot_to(self: Arc<Self>, target: Target) -> io::Result<BoxStream> {
        let mut request = BytesMut::with_capacity(1 + target.socks_len());
        uot_request(true, &target, &mut request);
        let mut first = BytesMut::new();
        put_frame(CMD_PSH, 0, &request, &mut first);
        let handle = self.open_stream(&Target::domain(UOT_MAGIC, 0), UDP_QUEUE, Some(first)).await?;
        Ok(Box::new(AnyTlsStream::new(handle)))
    }

    fn stats(&self) -> AnyTlsSessionStats {
        let (open, idle, retired) = {
            let state = self.state.lock().unwrap();
            (state.open, state.idle.len(), state.retired)
        };
        let counter = |c: &AtomicU64| c.load(Ordering::Relaxed);
        AnyTlsSessionStats {
            node: self.name().to_owned(),
            retired,
            sessions_open: open,
            sessions_idle: idle,
            sessions_created: counter(&self.counters.created),
            streams_opened: counter(&self.counters.streams),
            sessions_reused: counter(&self.counters.reused),
            discarded_dead: counter(&self.counters.dead),
            reaped_idle: counter(&self.counters.reaped),
            streams_retried: counter(&self.counters.retried),
        }
    }
}

/// Whether this task runs under `ferry_common::with_pinned_ip`, i.e. tests
/// one particular address of the server.
async fn pinned(_dialer: &Dialer) -> bool {
    ferry_common::net::pinned_ip().is_some()
}

/// Checks the idle sessions every `interval` while there are any.
async fn reap(pool: Weak<Pool>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        match pool.upgrade() {
            Some(pool) if pool.tick() => {}
            _ => return,
        }
    }
}

/// Session figures of one AnyTLS node, from [`anytls_session_stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnyTlsSessionStats {
    pub node: String,
    /// The node belongs to a profile that was replaced (or was dropped): its
    /// sessions are closing as their streams end.
    pub retired: bool,
    /// Sessions that exist now: carrying a stream, idle, or being opened.
    pub sessions_open: usize,
    /// Of those, idle in the pool.
    pub sessions_idle: usize,
    /// TLS connections opened so far.
    pub sessions_created: u64,
    pub streams_opened: u64,
    /// Streams that were put on an idle session instead of a new one.
    pub sessions_reused: u64,
    /// Idle sessions found dead (closed by the server, failed, or not
    /// answering heart requests) and closed rather than used.
    pub discarded_dead: u64,
    /// Idle sessions closed for having been idle too long.
    pub reaped_idle: u64,
    /// Streams moved to a new session because the reused one died first.
    pub streams_retried: u64,
}

fn registry() -> &'static Mutex<Vec<Weak<Pool>>> {
    static REGISTRY: OnceLock<Mutex<Vec<Weak<Pool>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

/// The session figures of every AnyTLS node that still exists, including
/// nodes of a replaced profile whose sessions are still closing.
pub fn anytls_session_stats() -> Vec<AnyTlsSessionStats> {
    let pools: Vec<Arc<Pool>> = {
        let mut registry = registry().lock().unwrap();
        registry.retain(|pool| pool.strong_count() > 0);
        registry.iter().filter_map(Weak::upgrade).collect()
    };
    pools.iter().map(|pool| pool.stats()).collect()
}

// ---- TCP ----

type Reserving = Pin<Box<dyn Future<Output = Result<OwnedPermit<BytesMut>, SendError<()>>> + Send>>;

/// A stream through an AnyTLS server.
struct AnyTlsStream {
    outgoing: mpsc::Sender<BytesMut>,
    /// A place in the queue being waited for.
    reserving: Option<Reserving>,
    incoming: mpsc::Receiver<Bytes>,
    /// Received data the application has not taken yet.
    unread: Bytes,
    end: Arc<End>,
}

impl AnyTlsStream {
    fn new(handle: Handle) -> Self {
        let Handle { outgoing, incoming, end, .. } = handle;
        Self { outgoing, reserving: None, incoming, unread: Bytes::new(), end }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.unread.is_empty() {
                let n = this.unread.len().min(out.remaining());
                out.put_slice(&this.unread[..n]);
                this.unread.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(this.incoming.poll_recv(cx)) {
                Some(data) => this.unread = data,
                None => {
                    return Poll::Ready(match this.end.get() {
                        Some(Ended::Failed(kind, message)) => Err(io::Error::new(kind, message)),
                        _ => Ok(()),
                    });
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let permit = match this.reserving.as_mut() {
            Some(reserving) => {
                let reserved = ready!(reserving.as_mut().poll(cx));
                this.reserving = None;
                reserved.ok()
            }
            // Usually there is room, and no need to wait for it.
            None => match this.outgoing.clone().try_reserve_owned() {
                Ok(permit) => Some(permit),
                Err(TrySendError::Closed(_)) => None,
                Err(TrySendError::Full(outgoing)) => {
                    let reserving = this.reserving.insert(Box::pin(outgoing.reserve_owned()));
                    let reserved = ready!(reserving.as_mut().poll(cx));
                    this.reserving = None;
                    reserved.ok()
                }
            },
        };
        let Some(permit) = permit else {
            return Poll::Ready(Err(this.end.error()));
        };
        let n = buf.len().min(MAX_WRITE);
        let mut frames = BytesMut::with_capacity(n + 2 * HEADER_LEN);
        put_data(0, &buf[..n], &mut frames);
        permit.send(frames);
        Poll::Ready(Ok(n))
    }

    /// Nothing to do: the session's task writes and flushes whatever is
    /// queued, also after this stream has been dropped.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends nothing, see the module documentation.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---- UDP over TCP, version 2 ----

/// The request a UoT stream starts with: whether all packets go to one
/// destination, and that destination (the first one, when they do not).
pub(crate) fn uot_request(connect: bool, destination: &Target, dst: &mut BytesMut) {
    dst.put_u8(connect as u8);
    destination.write_socks(dst);
}

/// Appends one packet in the form used when the request said "not connect":
/// `address | u16 length | payload`. The address is not the SOCKS5 form: the
/// type byte is 0 for IPv4, 1 for IPv6, 2 for a domain.
pub(crate) fn uot_put_packet(target: &Target, data: &[u8], dst: &mut BytesMut) {
    dst.reserve(target.socks_len() + 2 + data.len());
    match &target.host {
        Host::Ip(std::net::IpAddr::V4(ip)) => {
            dst.put_u8(0);
            dst.put_slice(&ip.octets());
        }
        Host::Ip(std::net::IpAddr::V6(ip)) => {
            dst.put_u8(1);
            dst.put_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            dst.put_u8(2);
            dst.put_u8(domain.len() as u8);
            dst.put_slice(domain.as_bytes());
        }
    }
    dst.put_u16(target.port);
    dst.put_u16(data.len() as u16);
    dst.put_slice(data);
}

/// Takes one whole packet off the front of `src`, if it is all there.
pub(crate) fn uot_take_packet(src: &mut BytesMut) -> io::Result<Option<(Target, Bytes)>> {
    let Some(&kind) = src.first() else {
        return Ok(None);
    };
    let address_len = match kind {
        0 => 4,
        1 => 16,
        2 => match src.get(1) {
            Some(len) => 1 + *len as usize,
            None => return Ok(None),
        },
        other => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown UoT address type {other}")));
        }
    };
    let head = 1 + address_len + 2 + 2;
    if src.len() < head {
        return Ok(None);
    }
    let len = u16::from_be_bytes([src[head - 2], src[head - 1]]) as usize;
    if src.len() < head + len {
        return Ok(None);
    }
    let port = u16::from_be_bytes([src[head - 4], src[head - 3]]);
    let address = &src[1..1 + address_len];
    let from = match kind {
        0 => Target::ip(std::net::Ipv4Addr::new(address[0], address[1], address[2], address[3]).into(), port),
        1 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(address);
            Target::ip(std::net::Ipv6Addr::from(octets).into(), port)
        }
        _ => match std::str::from_utf8(&address[1..]) {
            Ok(domain) => Target::from_host_port(domain, port),
            Err(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT domain is not UTF-8")),
        },
    };
    src.advance(head);
    Ok(Some((from, src.split_to(len).freeze())))
}

struct UotSender {
    outgoing: mpsc::Sender<BytesMut>,
    /// Whether the first packet, which the request precedes, went to an IPv6
    /// address; `None` until there has been one.
    v6: Option<bool>,
}

struct UotReceiver {
    /// The shared stream's data; `None` once that stream is gone.
    incoming: Option<mpsc::Receiver<Bytes>>,
    /// Stream data not yet cut into packets.
    buf: BytesMut,
}

/// UDP through an AnyTLS server.
///
/// When the shared stream ends after it has carried packets, so does this
/// socket: receiving fails and the dispatcher opens a new one. The streams
/// of single destinations are replaced one by one as they end.
struct UotDatagram {
    /// The shared stream, for addresses of the family of its first packet.
    sender: Mutex<UotSender>,
    receiver: tokio::sync::Mutex<UotReceiver>,
    end: Arc<End>,
    /// One stream for each destination the shared stream cannot serve.
    apart: PerTargetDatagram,
}

impl UotDatagram {
    fn closed(&self) -> io::Error {
        match self.end.get() {
            Some(Ended::Failed(kind, message)) => io::Error::new(kind, message),
            _ => io::Error::new(io::ErrorKind::ConnectionAborted, "UDP tunnel closed"),
        }
    }
}

#[async_trait]
impl OutboundDatagram for UotDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        let v6 = match &target.host {
            Host::Ip(ip) => ip.is_ipv6(),
            Host::Domain(_) => return self.apart.send_to(data, target).await,
        };
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        let sent = {
            let mut sender = self.sender.lock().unwrap();
            if sender.v6.is_some_and(|first| first != v6) {
                None
            } else {
                let mut payload = BytesMut::with_capacity(2 * target.socks_len() + 3 + data.len());
                if sender.v6.is_none() {
                    uot_request(false, target, &mut payload);
                }
                uot_put_packet(target, data, &mut payload);
                let mut frames = BytesMut::with_capacity(payload.len() + 2 * HEADER_LEN);
                put_data(0, &payload, &mut frames);
                let sent = sender.outgoing.try_send(frames);
                if sent.is_ok() {
                    sender.v6 = Some(v6);
                }
                Some(sent)
            }
        };
        match sent {
            None => self.apart.send_to(data, target).await,
            // The connection is not keeping up: the packet is lost, as on a
            // congested path.
            Some(Ok(())) | Some(Err(TrySendError::Full(_))) => Ok(()),
            Some(Err(TrySendError::Closed(_))) => Err(self.closed()),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let mut receiver = self.receiver.lock().await;
        let (data, from) = loop {
            if let Some((from, data)) = uot_take_packet(&mut receiver.buf)? {
                break (data, from);
            }
            let Some(incoming) = receiver.incoming.as_mut() else {
                match self.apart.recv().await {
                    Some(packet) => break packet,
                    None => return Err(self.closed()),
                }
            };
            tokio::select! {
                data = incoming.recv() => match data {
                    Some(data) => receiver.buf.extend_from_slice(&data),
                    // A shared stream that ends before anything went through
                    // it (a server tired of waiting for the request) takes
                    // nothing with it: the other streams go on. Should an
                    // address need it later, sending fails and says so.
                    None if self.sender.lock().unwrap().v6.is_none() => receiver.incoming = None,
                    None => return Err(self.closed()),
                },
                Some(packet) = self.apart.recv() => break packet,
            }
        };
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }
}

// ---- The node ----

/// A whole number of seconds or sessions, written as a number or a string.
fn lenient_count<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    password: String,
    sni: Option<String>,
    #[serde(deserialize_with = "lenient_bool")]
    skip_cert_verify: bool,
    #[serde(deserialize_with = "string_list")]
    alpn: Vec<String>,
    /// SHA-256 of the server's certificate, pinned.
    fingerprint: Option<String>,
    /// uTLS browser mimicry: accepted and not used, rustls cannot do it.
    #[allow(dead_code)]
    client_fingerprint: Option<String>,
    ech_opts: Option<Value>,
    /// Seconds.
    #[serde(deserialize_with = "lenient_count")]
    idle_session_check_interval: Option<u64>,
    /// Seconds.
    #[serde(deserialize_with = "lenient_count")]
    idle_session_timeout: Option<u64>,
    #[serde(deserialize_with = "lenient_count")]
    min_idle_session: Option<u64>,
    /// mihomo: one session per stream, closed with it.
    #[serde(deserialize_with = "lenient_bool")]
    disable_reuse: bool,
    /// Ferry's own: the most sessions the node may have at once.
    #[serde(deserialize_with = "lenient_count")]
    ferry_max_sessions: Option<u64>,
}

/// Seconds as the reference client takes them: anything of 5 seconds or
/// less, missing included, means the default.
fn timing(seconds: Option<u64>, default: Duration) -> Duration {
    match seconds.map(Duration::from_secs) {
        Some(d) if d > SHORTEST_TIMING => d,
        _ => default,
    }
}

impl Options {
    fn pool(&self) -> PoolConfig {
        let check_interval = timing(self.idle_session_check_interval, DEFAULT_CHECK_INTERVAL);
        PoolConfig {
            reuse: !self.disable_reuse,
            check_interval,
            idle_timeout: timing(self.idle_session_timeout, DEFAULT_IDLE_TIMEOUT),
            min_idle: self.min_idle_session.unwrap_or(0).min(usize::MAX as u64) as usize,
            max_sessions: match self.ferry_max_sessions {
                Some(n) if n > 0 => n.min(usize::MAX as u64) as usize,
                _ => DEFAULT_MAX_SESSIONS,
            },
            heart_grace: HEART_GRACE.min(check_interval),
            acquire_wait: ACQUIRE_WAIT,
        }
    }

    /// Whether `ech-opts` asks for Encrypted Client Hello.
    fn ech_enabled(&self) -> bool {
        match &self.ech_opts {
            Some(Value::Object(map)) => map.get("enable").is_some_and(|v| match v {
                Value::Bool(b) => *b,
                Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
                Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
                _ => false,
            }),
            _ => false,
        }
    }
}

pub struct AnyTls {
    pool: Arc<Pool>,
    udp: bool,
}

/// The node's idle sessions close with it, so a replaced profile leaves
/// nothing open; streams still running keep their sessions until they end.
impl Drop for AnyTls {
    fn drop(&mut self) {
        self.pool.retire();
    }
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    build_with(cfg, dialer, |_| {})
}

/// [`build`], with a chance to change the pool's settings beyond what the
/// configuration allows (tests use intervals shorter than 5 seconds).
pub(crate) fn build_with(cfg: &ProxyConfig, dialer: Dialer, tune: impl FnOnce(&mut PoolConfig)) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    if opts.password.is_empty() {
        return Err(invalid(cfg, "missing field `password`"));
    }
    if opts.ech_enabled() {
        // Going on without it would show the server name the user meant to hide.
        return Err(unsupported(cfg, "Encrypted Client Hello (`ech-opts`) is not supported"));
    }
    let pin = match opts.fingerprint.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
        Some(text) => Some(parse_fingerprint(text).map_err(|e| invalid(cfg, e))?),
        None => None,
    };
    let mut config = opts.pool();
    tune(&mut config);
    let stream = StreamOpts {
        tls: true,
        sni: opts.sni,
        skip_cert_verify: opts.skip_cert_verify,
        alpn: opts.alpn,
        pin,
        ..StreamOpts::default()
    };
    let connector = Connector {
        transport: Transport::from_opts(cfg, dialer, &stream, true, &[])?,
        password: sha256(opts.password.as_bytes()),
        shared: Arc::new(Shared { name: cfg.name.clone(), scheme: Mutex::new(PaddingScheme::standard()) }),
    };
    let pool = Arc::new(Pool {
        connector,
        config,
        state: Mutex::new(PoolState::default()),
        changed: Notify::new(),
        counters: Counters::default(),
    });
    {
        let mut registry = registry().lock().unwrap();
        registry.retain(|pool| pool.strong_count() > 0);
        registry.push(Arc::downgrade(&pool));
    }
    Ok(Arc::new(AnyTls { pool, udp: cfg.udp }))
}

#[async_trait]
impl Outbound for AnyTls {
    fn name(&self) -> &str {
        self.pool.name()
    }

    fn kind(&self) -> &'static str {
        "AnyTLS"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        Ok(Box::new(AnyTlsStream::new(self.pool.open_stream(target, TCP_QUEUE, None).await?)))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name())));
        }
        let Handle { outgoing, incoming, end, greeted } =
            self.pool.open_stream(&Target::domain(UOT_MAGIC, 0), UDP_QUEUE, None).await?;
        // A wrong password shows as the connection closing right away. Catch
        // that here, where it is reported and retried at a sane pace, rather
        // than in a receive that fails for every new socket.
        if let Ok(Ok(Err(e))) = tokio::time::timeout(GREETING_WAIT, greeted).await {
            return Err(e);
        }
        let pool = self.pool.clone();
        let connect: Connect = Box::new(move |target| Box::pin(pool.clone().open_uot_to(target)));
        Ok(Box::new(UotDatagram {
            sender: Mutex::new(UotSender { outgoing, v6: None }),
            receiver: tokio::sync::Mutex::new(UotReceiver { incoming: Some(incoming), buf: BytesMut::new() }),
            end,
            apart: PerTargetDatagram::new(connect, true),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames_of(mut wire: BytesMut) -> Vec<Frame> {
        let mut frames = Vec::new();
        while let Some(frame) = take_frame(&mut wire) {
            frames.push(frame);
        }
        assert!(wire.is_empty(), "{} bytes that are not a frame", wire.len());
        frames
    }

    #[test]
    fn frame_layout_and_round_trip() {
        let mut wire = BytesMut::new();
        put_frame(CMD_PSH, 0x0102_0304, b"hello", &mut wire);
        assert_eq!(&wire[..], &[2, 1, 2, 3, 4, 0, 5, b'h', b'e', b'l', b'l', b'o']);
        put_frame(CMD_SYN, 7, &[], &mut wire);
        assert_eq!(&wire[12..], &[1, 0, 0, 0, 7, 0, 0]);
        put_frame(CMD_WASTE, 0, &[0u8; MAX_FRAME_DATA], &mut wire);
        let frames = frames_of(wire);
        assert_eq!(frames[0], Frame { cmd: CMD_PSH, stream: 0x0102_0304, data: Bytes::from_static(b"hello") });
        assert_eq!(frames[1], Frame { cmd: CMD_SYN, stream: 7, data: Bytes::new() });
        assert_eq!((frames[2].cmd, frames[2].data.len()), (CMD_WASTE, MAX_FRAME_DATA));
        assert_eq!(&frame(CMD_FIN, 1, &[])[..], &[3, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn the_session_writes_its_stream_id_into_every_frame() {
        let data = vec![5u8; 150_000];
        let mut wire = BytesMut::new();
        put_data(0, &data, &mut wire);
        set_stream_id(&mut wire, 0x0A0B_0C0D);
        let frames = frames_of(wire);
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|f| f.cmd == CMD_PSH && f.stream == 0x0A0B_0C0D));
        assert_eq!(frames.iter().map(|f| f.data.len()).sum::<usize>(), 150_000);
        // Nothing to do for nothing.
        set_stream_id(&mut [], 9);
    }

    #[test]
    fn padding_is_produced_one_record_at_a_time() {
        // A scheme the server chose to be absurd: the records are described,
        // and only materialised as they are written.
        let sizes = vec![Some(MAX_FRAME_DATA); 10_000];
        let records = shape(&sizes, Bytes::from_static(b"x"));
        assert_eq!(records.len(), 10_000);
        assert!(matches!(records[0], Record::Padded(ref d, n) if d.len() == 1 && n == MAX_FRAME_DATA - 1 - HEADER_LEN));
        assert!(records[1..].iter().all(|r| matches!(r, Record::Waste(n) if *n == MAX_FRAME_DATA)));
    }

    #[test]
    fn a_frame_arriving_in_pieces_waits_until_it_is_whole() {
        let mut wire = BytesMut::new();
        put_frame(CMD_SETTINGS, 0, b"v=2", &mut wire);
        put_frame(CMD_PSH, 1, &[0xAB; 300], &mut wire);
        put_frame(CMD_FIN, 1, &[], &mut wire);
        // Byte by byte: nothing comes out before a frame's last byte.
        let mut buf = BytesMut::new();
        let mut frames = Vec::new();
        let mut complete_at = Vec::new();
        for (i, byte) in wire.iter().enumerate() {
            buf.put_u8(*byte);
            while let Some(frame) = take_frame(&mut buf) {
                frames.push(frame);
                complete_at.push(i + 1);
            }
        }
        assert_eq!(complete_at, [10, 10 + 307, 10 + 307 + 7]);
        assert_eq!((frames[0].cmd, &frames[0].data[..]), (CMD_SETTINGS, &b"v=2"[..]));
        assert_eq!((frames[1].cmd, frames[1].stream, frames[1].data.len()), (CMD_PSH, 1, 300));
        assert_eq!((frames[2].cmd, frames[2].data.len()), (CMD_FIN, 0));
        assert!(buf.is_empty());
    }

    #[test]
    fn data_longer_than_a_frame_is_split_across_psh_frames() {
        let data: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
        let mut wire = BytesMut::new();
        put_data(9, &data, &mut wire);
        let frames = frames_of(wire);
        assert_eq!(frames.iter().map(|f| f.data.len()).collect::<Vec<_>>(), [65_535, 65_535, 18_930]);
        assert!(frames.iter().all(|f| f.cmd == CMD_PSH && f.stream == 9));
        let joined: Vec<u8> = frames.iter().flat_map(|f| f.data.to_vec()).collect();
        assert!(joined == data);
        // Exactly one frame's worth is one frame, and nothing is no frame.
        let mut wire = BytesMut::new();
        put_data(9, &data[..MAX_FRAME_DATA], &mut wire);
        assert_eq!(frames_of(wire).len(), 1);
        let mut wire = BytesMut::new();
        put_data(9, &[], &mut wire);
        assert!(wire.is_empty());
    }

    #[test]
    fn authentication_block_layout() {
        // SHA-256("abc") from FIPS 180-2.
        let hash = sha256(b"abc");
        assert_eq!(hex(&hash), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let block = auth_block(&hash, 30);
        assert_eq!(block.len(), 32 + 2 + 30);
        assert_eq!(&block[..32], &hash);
        assert_eq!(&block[32..34], &[0, 30]);
        assert!(block[34..].iter().all(|b| *b == 0));
        assert_eq!(&auth_block(&hash, 0)[32..], &[0, 0]);
        // The built-in scheme asks for 30 bytes.
        assert_eq!(PaddingScheme::standard().auth_padding(), 30);
    }

    #[test]
    fn settings_name_the_version_the_client_and_the_scheme() {
        let scheme = PaddingScheme::standard();
        // sing-box 1.14.7 sends no new scheme to a client that reports this
        // digest, and does to any other: it is the digest of its default.
        assert_eq!(scheme.md5, "75cff2ad89aadf5e257059ee571ebe11");
        let text = settings(&scheme.md5);
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines[0], "v=2");
        assert!(lines[1].starts_with("client=ferry/"), "{text}");
        assert_eq!(lines[2], "padding-md5=75cff2ad89aadf5e257059ee571ebe11");
    }

    #[test]
    fn padding_scheme_parsing() {
        let scheme = PaddingScheme::standard();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.packets[&0], [Piece::Size { min: 30, max: 30 }]);
        assert_eq!(scheme.packets[&1], [Piece::Size { min: 100, max: 400 }]);
        let big = Piece::Size { min: 500, max: 1000 };
        assert_eq!(
            scheme.packets[&2],
            [Piece::Size { min: 400, max: 500 }, Piece::Check, big, Piece::Check, big, Piece::Check, big, Piece::Check, big]
        );
        assert_eq!(scheme.packets[&3], [Piece::Size { min: 9, max: 9 }, big]);
        assert_eq!(scheme.packets.len(), 8);
        assert!(!scheme.packets.contains_key(&8));

        // Sizes are drawn from the ranges, the upper end excluded.
        for _ in 0..200 {
            let sizes = scheme.sizes(2);
            assert_eq!(sizes.len(), 9);
            assert!(matches!(sizes[0], Some(n) if (400..500).contains(&n)));
            for i in [1, 3, 5, 7] {
                assert_eq!(sizes[i], None);
                assert!(matches!(sizes[i + 1], Some(n) if (500..1000).contains(&n)));
            }
        }
        assert_eq!(scheme.sizes(3)[0], Some(9));
        assert!(scheme.sizes(8).is_empty() && scheme.sizes(100).is_empty());

        // Sloppy text: CRLF, spaces, reversed and useless ranges, junk lines.
        let scheme = PaddingScheme::parse(b"stop=3\r\n0 = 20-10\r\n1=0-5,c,7,x-y,300-300, c ,70000-80000\r\nnonsense\r\n\r\n").unwrap();
        assert_eq!(scheme.stop, 3);
        assert_eq!(scheme.packets[&1], [Piece::Check, Piece::Size { min: 300, max: 300 }, Piece::Check]);
        assert!(!scheme.packets.contains_key(&0), "`0 ` with a space is not a packet number");
        assert_eq!(scheme.auth_padding(), 0);
        // The digest is of the text exactly as received.
        assert_eq!(PaddingScheme::parse(b"stop=1").unwrap().md5, hex(&md5(&[b"stop=1"])));
        assert_ne!(PaddingScheme::parse(b"stop=1\n").unwrap().md5, PaddingScheme::parse(b"stop=1").unwrap().md5);

        // Without a usable `stop` there is no scheme.
        assert!(PaddingScheme::parse(b"0=30-30\n1=100-400").is_none());
        assert!(PaddingScheme::parse(b"stop=many").is_none());
        assert!(PaddingScheme::parse(b"").is_none());
    }

    /// Lengths of the records, and what they carry once the waste is taken out.
    fn shaped(sizes: &[Option<usize>], data: &[u8]) -> (Vec<usize>, Vec<u8>) {
        let records: Vec<Bytes> = shape(sizes, Bytes::copy_from_slice(data)).into_iter().map(Record::into_bytes).collect();
        let lengths = records.iter().map(Bytes::len).collect();
        let mut wire = BytesMut::new();
        records.iter().for_each(|r| wire.extend_from_slice(r));
        // The cuts fall anywhere, so only the whole is a sequence of frames.
        let mut wire_data = BytesMut::new();
        for frame in frames_of(wire) {
            if frame.cmd == CMD_WASTE {
                assert!(frame.data.iter().all(|b| *b == 0) && frame.stream == 0);
            } else {
                put_frame(frame.cmd, frame.stream, &frame.data, &mut wire_data);
            }
        }
        (lengths, wire_data.to_vec())
    }

    #[test]
    fn writes_are_cut_and_padded_as_the_scheme_says() {
        let mut data = BytesMut::new();
        put_frame(CMD_PSH, 1, &[7u8; 1493], &mut data);
        assert_eq!(data.len(), 1500);

        // More data than the sizes cover: cut at each, the rest goes as it is.
        let (lengths, kept) = shaped(&[Some(400), None, Some(600), None, Some(300)], &data);
        assert_eq!(lengths, [400, 600, 300, 200]);
        assert!(kept == data);

        // Data runs out inside a record: that record is filled with waste,
        // and the check point after it ends the write.
        let (lengths, kept) = shaped(&[Some(1000), None, Some(800), None, Some(900), None, Some(900)], &data);
        assert_eq!(lengths, [1000, 800]);
        assert!(kept == data);

        // No check point: the remaining records are all waste, which is the
        // size plus the header of the waste frame.
        let (lengths, kept) = shaped(&[Some(1000), Some(800), Some(900)], &data);
        assert_eq!(lengths, [1000, 800, 907]);
        assert!(kept == data);

        // Too little room for a waste frame: the data goes alone.
        let (lengths, kept) = shaped(&[Some(1504)], &data);
        assert_eq!(lengths, [1500]);
        assert!(kept == data);
        let (lengths, _) = shaped(&[Some(1508)], &data);
        assert_eq!(lengths, [1508]);
        // A record the size of the data is that data, and nothing follows.
        let (lengths, _) = shaped(&[Some(1500), None, Some(700)], &data);
        assert_eq!(lengths, [1500]);

        // No sizes for this write: untouched.
        let (lengths, kept) = shaped(&[], &data);
        assert_eq!(lengths, [1500]);
        assert!(kept == data);
        // The built-in scheme's write 3: nine bytes first.
        let (lengths, kept) = shaped(&[Some(9), Some(700)], &data);
        assert_eq!(lengths, [9, 700, 791]);
        assert!(kept == data);
    }

    /// Records the length of every write it is given.
    #[derive(Default)]
    struct Records(Vec<usize>);

    impl AsyncWrite for Records {
        fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.get_mut().0.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn shared_with(scheme: &str) -> Shared {
        Shared { name: "n".into(), scheme: Mutex::new(Arc::new(PaddingScheme::parse(scheme.as_bytes()).unwrap())) }
    }

    #[tokio::test]
    async fn only_the_first_writes_of_a_session_are_shaped() {
        // Write 0 is the authentication block, which the session sends itself.
        let shared = shared_with("stop=4\n1=100-100\n2=50-50,c,60-60,c,70-70\n3=20-20");
        let mut shaper = Shaper { io: Records::default(), shared: &shared, packet: 0, shaping: true };
        shaper.write(Bytes::from(vec![1u8; 40])).await.unwrap();
        assert_eq!(shaper.io.0, [100], "write 1: filled up to 100");
        shaper.write(Bytes::from(vec![2u8; 150])).await.unwrap();
        assert_eq!(shaper.io.0[1..], [50, 60, 70], "write 2: 50 + 60 + the last 40 filled up to 70");
        shaper.write(Bytes::from(vec![3u8; 500])).await.unwrap();
        assert_eq!(shaper.io.0[4..], [20, 480], "write 3: 20, then the rest");
        // Write 4 is the first one past `stop`: as it is, from now on.
        shaper.write(Bytes::from(vec![4u8; 500])).await.unwrap();
        shaper.write(Bytes::from(vec![5u8; 3])).await.unwrap();
        assert_eq!(shaper.io.0[6..], [500, 3]);
        assert!(!shaper.shaping);

        // A scheme the server sends in the middle applies from the next write.
        let shared = shared_with("stop=3\n1=100-100\n2=100-100");
        let mut shaper = Shaper { io: Records::default(), shared: &shared, packet: 0, shaping: true };
        shaper.write(Bytes::from(vec![1u8; 40])).await.unwrap();
        *shared.scheme.lock().unwrap() = Arc::new(PaddingScheme::parse(b"stop=3\n2=64-64").unwrap());
        shaper.write(Bytes::from(vec![2u8; 40])).await.unwrap();
        assert_eq!(shaper.io.0, [100, 64]);
    }

    #[test]
    fn uot_request_and_packet_layout() {
        let v4 = Target::from_host_port("8.8.8.8", 53);
        let v6 = Target::from_host_port("2001:db8::1", 443);
        let name = Target::domain("example.com", 3478);

        // The request carries its destination in SOCKS5 form...
        let mut request = BytesMut::new();
        uot_request(false, &v4, &mut request);
        assert_eq!(&request[..], &[0, 1, 8, 8, 8, 8, 0, 53]);
        let mut request = BytesMut::new();
        uot_request(true, &name, &mut request);
        assert_eq!(&request[..3], &[1, 3, 11]);
        assert_eq!(&request[3..14], b"example.com");
        assert_eq!(&request[14..], &3478u16.to_be_bytes());

        // ...and the packets do not: 0 is IPv4, 1 is IPv6, 2 is a name.
        let mut packet = BytesMut::new();
        uot_put_packet(&v4, b"ping", &mut packet);
        assert_eq!(&packet[..], &[0, 8, 8, 8, 8, 0, 53, 0, 4, b'p', b'i', b'n', b'g']);
        let mut packet = BytesMut::new();
        uot_put_packet(&v6, b"", &mut packet);
        assert_eq!(packet[0], 1);
        assert_eq!(packet.len(), 1 + 16 + 2 + 2);
        assert_eq!(&packet[17..], &[1, 187, 0, 0]);
        let mut packet = BytesMut::new();
        uot_put_packet(&name, b"x", &mut packet);
        assert_eq!(&packet[..2], &[2, 11]);
        assert_eq!(&packet[13..], &[0x0d, 0x96, 0, 1, b'x']);
    }

    #[test]
    fn uot_packets_keep_their_boundaries_however_the_stream_is_cut() {
        let packets: Vec<(Target, Vec<u8>)> = vec![
            (Target::from_host_port("8.8.8.8", 53), b"one".to_vec()),
            (Target::from_host_port("2001:db8::1", 443), Vec::new()),
            (Target::domain("example.com", 3478), vec![0x5A; 2000]),
            (Target::from_host_port("10.0.0.1", 1), vec![1]),
        ];
        let mut wire = BytesMut::new();
        for (to, data) in &packets {
            uot_put_packet(to, data, &mut wire);
        }
        for step in [1usize, 2, 3, 7, 1000, wire.len()] {
            let mut buf = BytesMut::new();
            let mut got = Vec::new();
            for piece in wire.chunks(step) {
                buf.extend_from_slice(piece);
                while let Some((from, data)) = uot_take_packet(&mut buf).unwrap() {
                    got.push((from, data.to_vec()));
                }
            }
            assert!(buf.is_empty());
            assert!(got == packets, "fed {step} bytes at a time");
        }
        // Not the SOCKS5 numbering: 3 and 4 mean nothing here.
        let error = uot_take_packet(&mut BytesMut::from(&[3u8, 1, b'a', 0, 1, 0, 0][..])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(uot_take_packet(&mut BytesMut::new()).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_stream_reports_how_its_session_ended() {
        let stream_with = |ended: Option<Ended>| {
            let (outgoing, _) = mpsc::channel::<BytesMut>(1);
            let (to_app, incoming) = mpsc::channel(1);
            let end = Arc::new(End::default());
            if let Some(ended) = ended {
                end.set(ended);
            }
            (AnyTlsStream { outgoing, reserving: None, incoming, unread: Bytes::new(), end }, to_app)
        };
        let mut buf = [0u8; 8];

        // What arrived before the end is still delivered, then the end.
        let (mut stream, to_app) = stream_with(Some(Ended::Fin));
        to_app.send(Bytes::from_static(b"tail")).await.unwrap();
        drop(to_app);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 4);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(stream.write(b"x").await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);

        let failed = Ended::Failed(io::ErrorKind::ConnectionRefused, "no".into());
        let (mut stream, to_app) = stream_with(Some(failed));
        drop(to_app);
        assert_eq!(stream.read(&mut buf).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(stream.write(b"x").await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        // Shutting down asks nothing of the session.
        stream.shutdown().await.unwrap();
    }
}
