//! Building blocks for UDP carried over a stream (Trojan, VLESS, VMess, and
//! AnyTLS for destinations that need a stream of their own).
//!
//! Each tunnelled stream is a [`Link`]: one background task that opens the
//! stream, then writes queued frames and reads packets until the stream ends,
//! fails, or has carried nothing in either direction for [`STREAM_IDLE`].
//! `send_to` only queues, so it never waits for the network and dropping it
//! half-way can never leave a partial frame on the stream. A link that has
//! ended is replaced by the next packet sent through it.
//!
//! [`NamesApart`] serves the protocols whose every packet names its
//! destination (Trojan, Shadowsocks, SOCKS5) and gives each destination name
//! an association of its own; see there why.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Host, OutboundDatagram, Target};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::transport::check_target;

/// A tunnelled UDP stream with no traffic in either direction for this long is closed.
pub const STREAM_IDLE: Duration = Duration::from_secs(120);
const QUEUE: usize = 128;
/// Most streams one association may hold open (one per destination).
const MAX_STREAMS: usize = 64;

pub type Inbox = mpsc::Sender<(Bytes, Target)>;
pub type Connecting = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// How packets coming back on a stream are framed.
pub enum Incoming {
    /// `u16 length | payload`, all from this address (VLESS, VMess).
    LenPrefixed(Target),
    /// `address | u16 length | CRLF | payload` (Trojan).
    Addressed,
}

/// When a stream last carried a packet, in either direction.
struct Activity(Mutex<Instant>);

impl Activity {
    fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    /// Returns once nothing has been sent or received for `STREAM_IDLE`.
    async fn idle(&self) {
        loop {
            let deadline = *self.0.lock().unwrap() + STREAM_IDLE;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Writes every queued frame, one `write_all` per frame.
async fn write_frames<W>(mut writer: W, mut frames: mpsc::Receiver<Bytes>, active: &Activity) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while let Some(frame) = frames.recv().await {
        writer.write_all(&frame).await?;
        writer.flush().await?;
        active.touch();
    }
    Ok(())
}

async fn read_packets<R>(mut reader: R, incoming: Incoming, inbox: Inbox, active: &Activity) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        let from = match &incoming {
            Incoming::LenPrefixed(from) => from.clone(),
            Incoming::Addressed => Target::read_socks(&mut reader).await?,
        };
        let len = reader.read_u16().await? as usize;
        if matches!(incoming, Incoming::Addressed) {
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
        }
        let mut payload = BytesMut::zeroed(len);
        reader.read_exact(&mut payload).await?;
        active.touch();
        if inbox.send((payload.freeze(), from)).await.is_err() {
            return Ok(());
        }
    }
}

/// One tunnelled stream and the task that serves it. Dropping it closes the stream.
pub struct Link {
    frames: mpsc::Sender<Bytes>,
    /// Why the stream could not be opened, if it could not.
    failure: Arc<Mutex<Option<io::Error>>>,
    task: AbortHandle,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Link {
    /// Opens the stream in the background and queues `first` in front of
    /// everything else. Both directions stop as soon as either one does, so a
    /// link is never half alive.
    pub fn open(connecting: Connecting, first: Bytes, incoming: Incoming, inbox: Inbox) -> Self {
        let (frames, queue) = mpsc::channel(QUEUE);
        let _ = frames.try_send(first);
        let failure = Arc::new(Mutex::new(None));
        let report = failure.clone();
        let task = tokio::spawn(async move {
            let stream = match connecting.await {
                Ok(stream) => stream,
                Err(e) => {
                    *report.lock().unwrap() = Some(e);
                    return;
                }
            };
            let (reader, writer) = tokio::io::split(stream);
            let active = Activity(Mutex::new(Instant::now()));
            tokio::select! {
                _ = write_frames(writer, queue, &active) => {}
                _ = read_packets(reader, incoming, inbox, &active) => {}
                _ = active.idle() => {}
            }
        })
        .abort_handle();
        Self { frames, failure, task }
    }

    /// Queues a frame; false if the link has ended. A full queue drops the
    /// frame, as a congested UDP path would.
    pub fn send(&self, frame: Bytes) -> bool {
        !matches!(self.frames.try_send(frame), Err(mpsc::error::TrySendError::Closed(_)))
    }

    /// The error that kept an ended link from ever opening its stream; the
    /// packets queued on it were lost.
    pub fn take_failure(&self) -> Option<io::Error> {
        self.failure.lock().unwrap().take()
    }
}

/// Copies a queued packet into the caller's buffer, truncating if needed.
pub async fn recv_into(
    inbox: &tokio::sync::Mutex<mpsc::Receiver<(Bytes, Target)>>,
    buf: &mut [u8],
) -> io::Result<(usize, Target)> {
    let mut inbox = inbox.lock().await;
    match inbox.recv().await {
        Some((data, from)) => {
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, from))
        }
        None => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "UDP tunnel closed")),
    }
}

pub type Connect = Box<dyn Fn(Target) -> Connecting + Send + Sync>;

struct Conns<L> {
    by_target: HashMap<Target, L>,
    /// Least recently used first.
    order: VecDeque<Target>,
}

impl<L> Conns<L> {
    fn new() -> Self {
        Self { by_target: HashMap::new(), order: VecDeque::new() }
    }

    fn forget(&mut self, target: &Target) {
        self.by_target.remove(target);
        self.order.retain(|t| t != target);
    }

    fn used(&mut self, target: &Target) {
        if self.order.back() != Some(target) {
            self.order.retain(|t| t != target);
            self.order.push_back(target.clone());
        }
    }
}

/// UDP for protocols whose UDP stream is bound to a single destination
/// (VLESS and VMess command 2): one stream per destination, opened on first
/// use. Each stream must take one packet per `write` and yield
/// `u16 length | payload` on read.
pub struct PerTargetDatagram {
    connect: Connect,
    /// Whether packets are written with a `u16` length prefix (VLESS) or as-is
    /// (VMess, where the chunk layer keeps packet boundaries).
    len_prefix: bool,
    conns: Mutex<Conns<Link>>,
    inbox_tx: Inbox,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Target)>>,
}

impl PerTargetDatagram {
    pub fn new(connect: Connect, len_prefix: bool) -> Self {
        let (inbox_tx, inbox) = mpsc::channel(QUEUE);
        Self {
            connect,
            len_prefix,
            conns: Mutex::new(Conns::new()),
            inbox_tx,
            inbox: tokio::sync::Mutex::new(inbox),
        }
    }
}

impl PerTargetDatagram {
    /// The next packet from any of the streams, for a caller that has other
    /// sources of packets to watch as well. Safe to drop half-way.
    pub async fn recv(&self) -> Option<(Bytes, Target)> {
        self.inbox.lock().await.recv().await
    }
}

#[async_trait]
impl OutboundDatagram for PerTargetDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        check_target(target)?;
        if data.len() > u16::MAX as usize - 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        let mut frame = BytesMut::with_capacity(data.len() + 2);
        if self.len_prefix {
            frame.put_u16(data.len() as u16);
        }
        frame.put_slice(data);
        let frame = frame.freeze();

        let mut conns = self.conns.lock().unwrap();
        if let Some(link) = conns.by_target.get(target) {
            if link.send(frame.clone()) {
                conns.used(target);
                return Ok(());
            }
            let failure = link.take_failure();
            conns.forget(target);
            // The stream never opened, so what was queued on it is gone: say
            // so, and let the next packet try again.
            if let Some(e) = failure {
                return Err(e);
            }
        }
        if conns.order.len() >= MAX_STREAMS {
            if let Some(idlest) = conns.order.pop_front() {
                conns.by_target.remove(&idlest);
            }
        }
        let link = Link::open(
            (self.connect)(target.clone()),
            frame,
            Incoming::LenPrefixed(target.clone()),
            self.inbox_tx.clone(),
        );
        conns.order.push_back(target.clone());
        conns.by_target.insert(target.clone(), link);
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        recv_into(&self.inbox, buf).await
    }
}

/// Opens one more UDP association of the same node.
pub type OpenDatagram = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<BoxDatagram>> + Send>> + Send + Sync>;

/// An association of its own for one destination name, served by a task
/// that sends what is queued and passes replies on. Dropping it ends both.
struct NameLink {
    packets: mpsc::Sender<Bytes>,
    /// Why the association could not be opened, if it could not.
    failure: Arc<Mutex<Option<io::Error>>>,
    task: AbortHandle,
}

impl Drop for NameLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NameLink {
    fn open(open: &OpenDatagram, first: Bytes, target: Target, inbox: Inbox) -> Self {
        let (packets, mut queue) = mpsc::channel::<Bytes>(QUEUE);
        let _ = packets.try_send(first);
        let failure = Arc::new(Mutex::new(None));
        let report = failure.clone();
        // A test of one server address pins it for the task that runs the
        // test; the association is opened in a task of its own.
        let opening = match ferry_common::net::pinned_ip() {
            Some(ip) => Box::pin(ferry_common::with_pinned_ip(ip, open())),
            None => open(),
        };
        let task = tokio::spawn(async move {
            let datagram = match opening.await {
                Ok(datagram) => datagram,
                Err(e) => {
                    *report.lock().unwrap() = Some(e);
                    return;
                }
            };
            let mut buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    packet = queue.recv() => {
                        let Some(packet) = packet else { return };
                        if datagram.send_to(&packet, &target).await.is_err() {
                            return;
                        }
                    }
                    received = datagram.recv_from(&mut buf) => {
                        let Ok((n, from)) = received else { return };
                        // Servers report the address they got the reply
                        // from, which for a name is what they resolved it
                        // to. This association carries packets to the one
                        // name only, so a reply from an address on the
                        // name's port answers the name, and is reported
                        // as coming from it: the dispatcher matches replies
                        // to what was sent by the exact destination.
                        let from = match from.host {
                            Host::Ip(_) if from.port == target.port => target.clone(),
                            _ => from,
                        };
                        if inbox.send((Bytes::copy_from_slice(&buf[..n]), from)).await.is_err() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(STREAM_IDLE) => return,
                }
            }
        })
        .abort_handle();
        Self { packets, failure, task }
    }
}

/// UDP for protocols whose every packet carries its destination (Trojan,
/// Shadowsocks, SOCKS5), shaped by what sing-box, the most common server,
/// does with them: it ties an association to the destination of its first
/// packet, resolving that one if it is a name, and silently drops every later
/// packet to a name (checked against sing-box 1.14.7 in `interop_tests`).
/// So destinations given as addresses share the association `connect_udp`
/// opened, and each destination name gets an association of its own, opened
/// on its first packet, in which it is the first destination. Names come
/// from the fake-IP DNS, so this is the usual case under TUN.
///
/// Replies on a name's own association are reported as coming from the
/// name (see `NameLink::open`), so that two names served by the same
/// address on the same port are never confused with each other or with
/// that address.
pub struct NamesApart {
    shared: BoxDatagram,
    open: OpenDatagram,
    names: Mutex<Conns<NameLink>>,
    inbox_tx: Inbox,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Target)>>,
}

impl NamesApart {
    pub fn new(shared: BoxDatagram, open: OpenDatagram) -> Self {
        let (inbox_tx, inbox) = mpsc::channel(QUEUE);
        Self { shared, open, names: Mutex::new(Conns::new()), inbox_tx, inbox: tokio::sync::Mutex::new(inbox) }
    }
}

#[async_trait]
impl OutboundDatagram for NamesApart {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        if !matches!(target.host, Host::Domain(_)) {
            return self.shared.send_to(data, target).await;
        }
        check_target(target)?;
        // The association's own check comes later, in its task; this is the
        // smallest of their limits (SOCKS5 over IPv4, header included).
        if 3 + target.socks_len() + data.len() > 65_507 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        let packet = Bytes::copy_from_slice(data);
        let mut names = self.names.lock().unwrap();
        if let Some(link) = names.by_target.get(target) {
            // A full queue drops the packet, as a congested path would.
            if !matches!(link.packets.try_send(packet.clone()), Err(mpsc::error::TrySendError::Closed(_))) {
                names.used(target);
                return Ok(());
            }
            let failure = link.failure.lock().unwrap().take();
            names.forget(target);
            // It never opened, so what was queued on it is gone: say so,
            // and let the next packet try again.
            if let Some(e) = failure {
                return Err(e);
            }
        }
        if names.order.len() >= MAX_STREAMS {
            if let Some(idlest) = names.order.pop_front() {
                names.by_target.remove(&idlest);
            }
        }
        let link = NameLink::open(&self.open, packet, target.clone(), self.inbox_tx.clone());
        names.order.push_back(target.clone());
        names.by_target.insert(target.clone(), link);
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let mut inbox = self.inbox.lock().await;
        let named = tokio::select! {
            received = self.shared.recv_from(buf) => Err(received),
            named = inbox.recv() => Ok(named),
        };
        match named {
            Err(received) => received,
            // `self` holds a sender, so the inbox never closes.
            Ok(None) => unreachable!("the inbox of a live datagram closed"),
            Ok(Some((data, from))) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, from))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::DuplexStream;

    /// What the far end of a tunnelled stream sees: the destination and the stream.
    type ServerSide = (Target, DuplexStream);

    /// A datagram whose streams are in-memory pipes. Streams to `slow_port`
    /// take `delay` to open; streams to port 9 fail to open.
    fn datagram(slow: Option<(u16, Duration)>) -> (PerTargetDatagram, mpsc::UnboundedReceiver<ServerSide>, Arc<AtomicUsize>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let opened = Arc::new(AtomicUsize::new(0));
        let count = opened.clone();
        let connect = move |target: Target| {
            let (tx, count) = (tx.clone(), count.clone());
            Box::pin(async move {
                if let Some((port, delay)) = slow {
                    if target.port == port {
                        tokio::time::sleep(delay).await;
                    }
                }
                if target.port == 9 {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "no server"));
                }
                count.fetch_add(1, Ordering::SeqCst);
                let (ours, theirs) = tokio::io::duplex(1 << 16);
                let _ = tx.send((target, theirs));
                Ok(Box::new(ours) as BoxStream)
            }) as Connecting
        };
        (PerTargetDatagram::new(Box::new(connect), true), rx, opened)
    }

    async fn read_packet(stream: &mut DuplexStream) -> io::Result<Vec<u8>> {
        let len = stream.read_u16().await? as usize;
        let mut packet = vec![0u8; len];
        stream.read_exact(&mut packet).await?;
        Ok(packet)
    }

    async fn write_packet(stream: &mut DuplexStream, packet: &[u8]) {
        stream.write_all(&(packet.len() as u16).to_be_bytes()).await.unwrap();
        stream.write_all(packet).await.unwrap();
    }

    /// True if the client has closed the stream. Discards unread packets.
    async fn closed(stream: &mut DuplexStream) -> bool {
        let mut sink = [0u8; 256];
        loop {
            match tokio::time::timeout(Duration::from_millis(1), stream.read(&mut sink)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => continue,
                Err(_) => return false,
            }
        }
    }

    fn target(port: u16) -> Target {
        Target::from_host_port("10.0.0.1", port)
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_after_two_quiet_minutes_still_arrives_while_the_client_keeps_sending() {
        let (dg, mut servers, opened) = datagram(None);
        dg.send_to(b"hello", &target(5000)).await.unwrap();
        let (_, mut server) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut server).await.unwrap(), b"hello");
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_secs(26)).await;
            dg.send_to(b"keepalive", &target(5000)).await.unwrap();
            assert_eq!(read_packet(&mut server).await.unwrap(), b"keepalive");
        }
        // 156 s without a single packet from the server.
        write_packet(&mut server, b"late reply").await;
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(1), dg.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!((&buf[..n], from), (&b"late reply"[..], target(5000)));
        assert_eq!(opened.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_receive_only_flow_is_not_cut_and_a_silent_stream_is_closed() {
        let (dg, mut servers, opened) = datagram(None);
        dg.send_to(b"subscribe", &target(5000)).await.unwrap();
        let (_, mut server) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut server).await.unwrap(), b"subscribe");
        let mut buf = [0u8; 64];
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert!(!closed(&mut server).await, "the client closed a stream that is still receiving");
            write_packet(&mut server, b"tick").await;
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), dg.recv_from(&mut buf)).await.unwrap().unwrap();
            assert_eq!(&buf[..n], b"tick");
        }
        // Nothing either way: the stream goes after STREAM_IDLE, and the next
        // packet opens a new one.
        tokio::time::sleep(STREAM_IDLE + Duration::from_secs(1)).await;
        assert!(closed(&mut server).await);
        dg.send_to(b"again", &target(5000)).await.unwrap();
        let (_, mut server) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut server).await.unwrap(), b"again");
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_the_server_closed_is_replaced_by_the_next_packet() {
        let (dg, mut servers, _) = datagram(None);
        dg.send_to(b"one", &target(5000)).await.unwrap();
        let (_, mut server) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut server).await.unwrap(), b"one");
        drop(server);
        tokio::time::sleep(Duration::from_millis(10)).await;
        dg.send_to(b"two", &target(5000)).await.unwrap();
        let (_, mut server) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut server).await.unwrap(), b"two");
    }

    #[tokio::test(start_paused = true)]
    async fn opening_a_stream_does_not_hold_up_other_destinations() {
        let (dg, mut servers, _) = datagram(Some((6000, Duration::from_secs(7))));
        dg.send_to(b"a0", &target(5000)).await.unwrap();
        let (_, mut fast) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut fast).await.unwrap(), b"a0");

        let start = Instant::now();
        dg.send_to(b"b0", &target(6000)).await.unwrap();
        dg.send_to(b"a1", &target(5000)).await.unwrap();
        dg.send_to(b"b1", &target(6000)).await.unwrap();
        assert_eq!(read_packet(&mut fast).await.unwrap(), b"a1");
        assert!(start.elapsed() < Duration::from_millis(100), "send_to waited for a connect");

        // The packets sent meanwhile go out, in order, once the stream is open.
        let (to, mut slow) = servers.recv().await.unwrap();
        assert_eq!(to, target(6000));
        assert_eq!(read_packet(&mut slow).await.unwrap(), b"b0");
        assert_eq!(read_packet(&mut slow).await.unwrap(), b"b1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_cannot_open_is_reported_and_retried() {
        let (dg, _servers, _) = datagram(None);
        // The first packet only starts the attempt.
        dg.send_to(b"lost", &target(9)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let error = dg.send_to(b"x", &target(9)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        // The failure is reported once; the packet after it tries again.
        dg.send_to(b"retry", &target(9)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(dg.send_to(b"x", &target(9)).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_stream_in_use_survives_when_the_limit_is_reached() {
        let (dg, mut servers, opened) = datagram(None);
        dg.send_to(b"busy", &target(5000)).await.unwrap();
        let (_, mut busy) = servers.recv().await.unwrap();
        assert_eq!(read_packet(&mut busy).await.unwrap(), b"busy");
        let (_, mut first_other) = {
            dg.send_to(b"x", &target(7000)).await.unwrap();
            servers.recv().await.unwrap()
        };
        for i in 1..MAX_STREAMS as u16 {
            dg.send_to(b"busy", &target(5000)).await.unwrap();
            assert_eq!(read_packet(&mut busy).await.unwrap(), b"busy");
            dg.send_to(b"x", &target(7000 + i)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        // 65 destinations: the one dropped is the one unused for longest.
        assert!(!closed(&mut busy).await, "the busy stream was evicted");
        assert!(closed(&mut first_other).await);
        dg.send_to(b"busy", &target(5000)).await.unwrap();
        assert_eq!(read_packet(&mut busy).await.unwrap(), b"busy");
        assert_eq!(opened.load(Ordering::SeqCst), MAX_STREAMS + 1);
    }

    /// Stands in for one association of a protocol whose packets carry
    /// their destination: notes which association each packet went out on
    /// and echoes it back from where it was sent.
    struct Association {
        id: usize,
        log: Arc<Mutex<Vec<(usize, Target)>>>,
        echo: mpsc::UnboundedSender<(Vec<u8>, Target)>,
        echoed: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, Target)>>,
    }

    #[async_trait]
    impl OutboundDatagram for Association {
        async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
            self.log.lock().unwrap().push((self.id, target.clone()));
            let _ = self.echo.send((data.to_vec(), target.clone()));
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
            let (data, from) = self.echoed.lock().await.recv().await.ok_or(io::ErrorKind::ConnectionAborted)?;
            buf[..data.len()].copy_from_slice(&data);
            Ok((data.len(), from))
        }
    }

    /// The first association (number 0) and a way to open more, numbered
    /// from 1; with `refuse`, opening fails.
    fn associations(refuse: bool) -> (BoxDatagram, OpenDatagram, Arc<Mutex<Vec<(usize, Target)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let make = |id: usize, log: Arc<Mutex<Vec<(usize, Target)>>>| -> BoxDatagram {
            let (echo, echoed) = mpsc::unbounded_channel();
            Box::new(Association { id, log, echo, echoed: tokio::sync::Mutex::new(echoed) })
        };
        let opened = Arc::new(AtomicUsize::new(1));
        let more = log.clone();
        let open: OpenDatagram = Arc::new(move || {
            let (id, log) = (opened.fetch_add(1, Ordering::SeqCst), more.clone());
            Box::pin(async move {
                if refuse {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "no server"));
                }
                Ok(make(id, log))
            })
        });
        (make(0, log.clone()), open, log)
    }

    #[tokio::test]
    async fn names_get_an_association_each_and_addresses_share_the_first() {
        let (first, open, log) = associations(false);
        let dg = NamesApart::new(first, open);
        let a = Target::from_host_port("10.0.0.1", 1);
        let b = Target::from_host_port("2001:db8::1", 2);
        let (one, two) = (Target::domain("one.test", 3), Target::domain("two.test", 4));
        let mut buf = [0u8; 64];
        for round in 0..3 {
            for target in [&one, &a, &two, &b] {
                let packet = format!("{round} {target}");
                dg.send_to(packet.as_bytes(), target).await.unwrap();
                let (n, from) = tokio::time::timeout(Duration::from_secs(1), dg.recv_from(&mut buf)).await.unwrap().unwrap();
                assert_eq!((&buf[..n], &from), (packet.as_bytes(), target));
            }
        }
        let log = log.lock().unwrap();
        let on = |target: &Target| -> Vec<usize> { log.iter().filter(|(_, t)| t == target).map(|(id, _)| *id).collect() };
        assert_eq!(on(&a), [0, 0, 0]);
        assert_eq!(on(&b), [0, 0, 0]);
        assert_eq!(on(&one), [1, 1, 1]);
        assert_eq!(on(&two), [2, 2, 2]);
    }

    #[tokio::test]
    async fn a_name_whose_association_cannot_open_is_reported_and_tried_again() {
        let (first, open, log) = associations(true);
        let dg = NamesApart::new(first, open);
        let name = Target::domain("one.test", 3);
        dg.send_to(b"lost", &name).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(dg.send_to(b"x", &name).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        dg.send_to(b"again", &name).await.unwrap();
        // Addresses are not held up by it.
        let a = Target::from_host_port("10.0.0.1", 1);
        dg.send_to(b"fine", &a).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = dg.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"fine"[..], a));
        assert!(log.lock().unwrap().iter().all(|(id, _)| *id == 0));
        assert!(dg.send_to(b"x", &Target::domain("a".repeat(256), 53)).await.is_err());
    }

    #[tokio::test]
    async fn a_domain_too_long_for_the_wire_is_refused() {
        let (dg, _servers, opened) = datagram(None);
        let error = dg.send_to(b"x", &Target::domain("a".repeat(256), 53)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(opened.load(Ordering::SeqCst), 0);
    }
}
