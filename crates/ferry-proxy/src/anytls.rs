//! AnyTLS: multiplexed streams inside TLS, with the sizes of the first few TLS
//! records shaped by a padding scheme the server can replace.
//!
//! After the TLS handshake the client sends `SHA256(password) | u16 length |
//! padding` and then frames: `command u8 | stream id u32 | length u16 | data`,
//! all big-endian. A session starts with a settings frame; a stream is opened
//! with SYN and its first data is the destination in SOCKS5 address form.
//!
//! Every connection gets a TLS connection and a session of its own, with one
//! stream in it. Idle sessions are not kept for reuse, so the
//! `idle-session-*` and `min-idle-session` options are accepted and unused.
//!
//! A stream has no half-close: FIN ends both directions at once (the server
//! drops what it still had to send). Shutting the write side down therefore
//! sends nothing, and the stream ends when it is dropped.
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
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, OutboundDatagram, ProxyConfig, Target};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::{mpsc, oneshot};

use crate::crypto::{fast_random, hex, md5, sha256};
use crate::transport::{check_target, invalid, lenient_bool, options, string_list, StreamOpts, Transport};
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

/// The only stream of a session. Ids count up from 1.
const STREAM_ID: u32 = 1;
/// Most that one `write` takes; more is left for the next call.
const MAX_WRITE: usize = 2 * MAX_FRAME_DATA;
/// Writes (TCP) or packets (UDP) that may wait for the connection.
const TCP_QUEUE: usize = 8;
const UDP_QUEUE: usize = 128;
/// Received chunks that may wait for the application.
const INBOX: usize = 16;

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

/// Cuts one write into the TLS records the scheme asks for. Data that is
/// shorter than a record is filled up with a waste frame, records with no
/// data left are all waste, and data left over after the last size goes out
/// as it is. The cuts may fall anywhere, also inside a frame.
fn shape(sizes: &[Option<usize>], mut data: Bytes) -> Vec<Bytes> {
    let mut records = Vec::with_capacity(sizes.len() + 1);
    for size in sizes {
        let Some(size) = *size else {
            if data.is_empty() {
                break;
            }
            continue;
        };
        if data.len() > size {
            records.push(data.split_to(size));
        } else if !data.is_empty() {
            let mut last = BytesMut::from(&data[..]);
            // Room for a waste frame's header and at least one byte.
            if size > data.len() + HEADER_LEN {
                put_frame(CMD_WASTE, 0, &vec![0u8; size - data.len() - HEADER_LEN], &mut last);
            }
            records.push(last.freeze());
            data.clear();
        } else {
            records.push(frame(CMD_WASTE, 0, &vec![0u8; size]));
        }
    }
    if !data.is_empty() {
        records.push(data);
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

// ---- Session ----

/// How a session ended.
#[derive(Clone, Debug)]
enum Ended {
    /// The server closed the stream in an orderly way.
    Fin,
    Failed(io::ErrorKind, String),
}

impl Ended {
    fn failed(e: &io::Error) -> Self {
        Ended::Failed(e.kind(), e.to_string())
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

type Greeting = Mutex<Option<oneshot::Sender<io::Result<()>>>>;

/// The application's side of a session's one stream.
struct Handle {
    /// Framed data on its way to the server. One message is one write to the
    /// TLS connection, which is what the padding scheme counts.
    outgoing: mpsc::Sender<Bytes>,
    /// Stream data from the server; closed when the session is over.
    incoming: mpsc::Receiver<Bytes>,
    end: Arc<End>,
    /// Resolves with the server's first frame, or with why none came.
    greeted: oneshot::Receiver<io::Result<()>>,
}

/// Starts a session on a fresh TLS connection and opens its stream to
/// `destination`. Nothing is awaited here: the authentication, the settings
/// and the stream request are written by the session's task.
fn open_session(stream: BoxStream, password: &[u8; 32], shared: Arc<Shared>, destination: &Target, queue: usize) -> Handle {
    let scheme = shared.scheme();
    let auth = auth_block(password, scheme.auth_padding());
    // Settings, SYN and destination go out in one write: it is write 1 of
    // the padding scheme, and the application's first data is write 2.
    let mut first = BytesMut::new();
    put_frame(CMD_SETTINGS, 0, settings(&scheme.md5).as_bytes(), &mut first);
    put_frame(CMD_SYN, STREAM_ID, &[], &mut first);
    let mut address = BytesMut::with_capacity(destination.socks_len());
    destination.write_socks(&mut address);
    put_frame(CMD_PSH, STREAM_ID, &address, &mut first);

    let (outgoing, from_app) = mpsc::channel(queue);
    let (to_app, incoming) = mpsc::channel(INBOX);
    let (greeting, greeted) = oneshot::channel();
    let end = Arc::new(End::default());
    tokio::spawn(run_session(stream, auth, first.freeze(), shared, from_app, to_app, end.clone(), greeting));
    Handle { outgoing, incoming, end, greeted }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    stream: BoxStream,
    auth: Bytes,
    first: Bytes,
    shared: Arc<Shared>,
    mut from_app: mpsc::Receiver<Bytes>,
    to_app: mpsc::Sender<Bytes>,
    end: Arc<End>,
    greeting: oneshot::Sender<io::Result<()>>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let (replies, mut to_send) = mpsc::unbounded_channel();
    let greeting: Greeting = Mutex::new(Some(greeting));
    let mut writer = Shaper { io: writer, shared: &shared, packet: 0, shaping: true };

    let (ended, said_goodbye) = {
        let writing = async {
            writer.io.write_all(&auth).await?;
            writer.io.flush().await?;
            writer.write(first).await?;
            loop {
                tokio::select! {
                    biased;
                    Some(reply) = to_send.recv() => writer.write(reply).await?,
                    data = from_app.recv() => match data {
                        Some(data) => writer.write(data).await?,
                        // The application dropped the stream; all it wrote is out.
                        None => break,
                    },
                }
            }
            let _ = tokio::time::timeout(GOODBYE, writer.io.shutdown()).await;
            Ok::<(), io::Error>(())
        };
        let reading = read_frames(reader, &shared, &to_app, &replies, &greeting);
        let abandoned = async {
            to_app.closed().await;
            tokio::time::sleep(LINGER).await;
        };
        tokio::pin!(writing, reading);
        tokio::select! {
            ended = &mut reading => (ended, false),
            written = &mut writing => match written {
                Ok(()) => {
                    // Closing while the server still sends (and it always
                    // answers the settings) makes the system reset the
                    // connection, and a reset can cost the server what it
                    // has not read yet. So wait for the server to close.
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
            _ = abandoned => (Ended::Fin, true),
        }
    };
    if let Some(greeting) = greeting.lock().unwrap().take() {
        let _ = greeting.send(match &ended {
            Ended::Failed(kind, message) => Err(io::Error::new(*kind, message.clone())),
            Ended::Fin => Ok(()),
        });
    }
    end.set(ended);
    // The application learns of the end now, not after the goodbye.
    drop((to_app, from_app));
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
                    self.io.write_all(&record).await?;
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

/// Reads frames until the stream or the connection ends, and says how.
async fn read_frames<R: AsyncRead + Unpin>(
    mut reader: R,
    shared: &Shared,
    to_app: &mpsc::Sender<Bytes>,
    replies: &mpsc::UnboundedSender<Bytes>,
    greeting: &Greeting,
) -> Ended {
    let name = &shared.name;
    let mut buf = BytesMut::with_capacity(READ_CHUNK);
    let mut greeted = false;
    loop {
        while let Some(frame) = take_frame(&mut buf) {
            greeted = true;
            let text = || String::from_utf8_lossy(&frame.data).trim().to_owned();
            match frame.cmd {
                CMD_PSH if frame.stream == STREAM_ID => {
                    // Waits while the application is not reading, which holds
                    // the server back in turn. If the application is gone,
                    // the data has nowhere to go.
                    let _ = to_app.send(frame.data).await;
                }
                CMD_FIN if frame.stream == STREAM_ID => return Ended::Fin,
                CMD_SYNACK if frame.stream == STREAM_ID && !frame.data.is_empty() => {
                    return Ended::Failed(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS server {name} could not reach the destination: {}", text()),
                    );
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
                CMD_HEART_REQUEST => {
                    let _ = replies.send(self::frame(CMD_HEART_RESPONSE, frame.stream, &[]));
                }
                // Nothing to do for padding, the server's version (the
                // version 2 frames are understood whether announced or not),
                // a successful SYNACK and heart responses; nor for frames of
                // streams we do not have and commands of later versions.
                CMD_WASTE | CMD_SERVER_SETTINGS | CMD_SYNACK | CMD_HEART_RESPONSE => {}
                _ => {}
            }
            // The server has answered, and not with the end of the session.
            if let Some(greeting) = greeting.lock().unwrap().take() {
                let _ = greeting.send(Ok(()));
            }
        }
        buf.reserve(READ_CHUNK);
        let closed = match reader.read_buf(&mut buf).await {
            Ok(0) => None,
            Ok(_) => continue,
            Err(e) => Some(e),
        };
        // A server that does not know the password hangs up without a
        // frame, with or without a TLS goodbye, or resets the connection.
        return match closed {
            _ if !greeted => {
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

// ---- TCP ----

type Reserving = Pin<Box<dyn Future<Output = Result<OwnedPermit<Bytes>, SendError<()>>> + Send>>;

/// A stream through an AnyTLS server.
struct AnyTlsStream {
    outgoing: mpsc::Sender<Bytes>,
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
        put_data(STREAM_ID, &buf[..n], &mut frames);
        permit.send(frames.freeze());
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
    outgoing: mpsc::Sender<Bytes>,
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
                put_data(STREAM_ID, &payload, &mut frames);
                let sent = sender.outgoing.try_send(frames.freeze());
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

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    password: String,
    sni: Option<String>,
    #[serde(deserialize_with = "lenient_bool")]
    skip_cert_verify: bool,
    #[serde(deserialize_with = "string_list")]
    alpn: Vec<String>,
}

/// What it takes to open a stream; cheap to clone into a task.
#[derive(Clone)]
struct Connector {
    transport: Transport,
    /// SHA-256 of the password.
    password: [u8; 32],
    shared: Arc<Shared>,
}

impl Connector {
    /// A TLS connection to the server with a session and its stream to
    /// `destination` on it.
    async fn open(&self, destination: &Target, queue: usize) -> io::Result<Handle> {
        let stream = self.transport.connect().await?;
        Ok(open_session(stream, &self.password, self.shared.clone(), destination, queue))
    }

    /// A UoT stream in the "connect" form: every packet goes to `target`
    /// (resolved by the server, if it is a name) and travels as
    /// `u16 length | payload`.
    async fn open_uot_to(self, target: Target) -> io::Result<BoxStream> {
        let handle = self.open(&Target::domain(UOT_MAGIC, 0), UDP_QUEUE).await?;
        let mut request = BytesMut::with_capacity(1 + target.socks_len());
        uot_request(true, &target, &mut request);
        // The queue is new and empty, so this cannot fail.
        let _ = handle.outgoing.try_send(frame(CMD_PSH, STREAM_ID, &request));
        Ok(Box::new(AnyTlsStream::new(handle)))
    }
}

pub struct AnyTls {
    connector: Connector,
    udp: bool,
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    if opts.password.is_empty() {
        return Err(invalid(cfg, "missing field `password`"));
    }
    let stream = StreamOpts {
        tls: true,
        sni: opts.sni,
        skip_cert_verify: opts.skip_cert_verify,
        alpn: opts.alpn,
        ..StreamOpts::default()
    };
    let connector = Connector {
        transport: Transport::from_opts(cfg, dialer, &stream, true, &[])?,
        password: sha256(opts.password.as_bytes()),
        shared: Arc::new(Shared { name: cfg.name.clone(), scheme: Mutex::new(PaddingScheme::standard()) }),
    };
    Ok(Arc::new(AnyTls { connector, udp: cfg.udp }))
}

#[async_trait]
impl Outbound for AnyTls {
    fn name(&self) -> &str {
        &self.connector.shared.name
    }

    fn kind(&self) -> &'static str {
        "AnyTLS"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        Ok(Box::new(AnyTlsStream::new(self.connector.open(target, TCP_QUEUE).await?)))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name())));
        }
        let Handle { outgoing, incoming, end, greeted } =
            self.connector.open(&Target::domain(UOT_MAGIC, 0), UDP_QUEUE).await?;
        // A wrong password shows as the connection closing right away. Catch
        // that here, where it is reported and retried at a sane pace, rather
        // than in a receive that fails for every new socket.
        if let Ok(Ok(Err(e))) = tokio::time::timeout(GREETING_WAIT, greeted).await {
            return Err(e);
        }
        let connector = self.connector.clone();
        let connect: Connect = Box::new(move |target| Box::pin(connector.clone().open_uot_to(target)));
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
        let records = shape(sizes, Bytes::copy_from_slice(data));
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
            let (outgoing, _) = mpsc::channel(1);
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
