//! The userspace network stack behind the TUN device.
//!
//! One task owns everything: it reads IP packets from the device, runs TCP
//! through smoltcp, and handles UDP itself. Each TCP connection and each UDP
//! source address is handed to the [`InboundHandler`] as a stream or an
//! association; those talk to this task through bounded channels, so a slow
//! handler pushes back on its own connection only.
//!
//! IPv4 is always handled. IPv6 is handled when [`StackConfig::address6`] is
//! set, in the same way and in the same tables (one connection limit, one
//! association limit for both families); otherwise IPv6 packets are dropped.
//! Of ICMPv6 only echo requests to unicast addresses are answered (like IPv4
//! echo requests, to any such address, and without checking the checksum of
//! what this machine's own kernel sent): neighbour discovery has no
//! place on a point-to-point utun (smoltcp ignores it on an IP medium
//! anyway), and router solicitations, MLD reports and the kernel's duplicate
//! address detection probes are dropped unanswered, which is what lets the
//! kernel's own address on the device become usable.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use ferry_common::{InboundHandler, InboundKind, Network, Session, Target, UdpAssociation};
use ferry_dns::Dns;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TryRecvError, error::TrySendError};
use tokio::sync::Notify;
use tokio_util::sync::{CancellationToken, PollSender};

use crate::device::PacketDevice;
use crate::packet::{self, ICMPV6_ECHO_REQUEST, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};

/// Bytes the local application may have in flight towards us.
const TCP_RX_BUFFER: usize = 64 * 1024;
/// Bytes we may have in flight towards the local application.
const TCP_TX_BUFFER: usize = 64 * 1024;
const MAX_TCP_CONNS: usize = 4096;
const MAX_UDP_ASSOCS: usize = 4096;
/// The other end of every handshake is this machine's own kernel, which
/// answers within milliseconds; a connection still half-open after this long
/// has been abandoned.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// A connection whose handler has finished is reset after this long even if
/// the application still has not taken everything that was sent to it.
const LINGER_HARD_LIMIT: Duration = Duration::from_secs(300);
const TO_APP_CHUNKS: usize = 8;
const FROM_APP_CHUNKS: usize = 4;
const MAX_WRITE_CHUNK: usize = 32 * 1024;
const UDP_QUEUE: usize = 64;
/// Packets taken from the device before sockets are serviced again.
const RX_BATCH: usize = 64;
const MAX_IDLE_WAIT: Duration = Duration::from_secs(1);

pub(crate) struct StackConfig {
    /// The device's own address.
    pub address: Ipv4Addr,
    pub prefix: u8,
    /// The device's own IPv6 address and the prefix length of its network.
    /// `None` turns IPv6 off: IPv6 packets are dropped.
    pub address6: Option<(Ipv6Addr, u8)>,
    pub mtu: usize,
    pub dns_hijack: bool,
    pub udp_idle: Duration,
    /// How long a connection whose handler has finished, and whose data has
    /// all been taken by the application, may stay half-open before it is
    /// reset.
    pub linger: Duration,
    /// Told about IPv4 flows whose source is not the device's own address.
    /// IPv6 flows are never reported: strict mode steers IPv4 only.
    pub observer: Option<Arc<dyn FlowObserver>>,
}

/// Hears of traffic that reached the device with a source address other
/// than the device's own. What the routes send into the tunnel has the
/// device's address as its source; anything else was put there some other
/// way, which for a physical interface's address means strict mode's
/// `route-to` rules.
///
/// Called on the stack's own task, for every such UDP packet and for every
/// packet that opens such a TCP connection: it must be quick and must not
/// block.
pub(crate) trait FlowObserver: Send + Sync {
    fn foreign_source(&self, source: Ipv4Addr, destination: Ipv4Addr);
}

// ---------------------------------------------------------------------------
// smoltcp device adapter
// ---------------------------------------------------------------------------

/// Presents at most one received packet to smoltcp and writes whatever
/// smoltcp transmits straight to the real device, without queueing.
struct Phy<'a, D: PacketDevice> {
    dev: &'a D,
    mtu: usize,
    rx: Option<&'a [u8]>,
    tx: &'a mut [u8],
}

struct RxTok<'a>(&'a [u8]);

struct TxTok<'a, D: PacketDevice> {
    dev: &'a D,
    buf: &'a mut [u8],
}

impl RxToken for RxTok<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.0)
    }
}

impl<D: PacketDevice> TxToken for TxTok<'_, D> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let buf = &mut self.buf[..len];
        let result = f(buf);
        if let Err(e) = self.dev.send(buf) {
            tracing::debug!("tun write failed: {e}");
        }
        result
    }
}

impl<'a, D: PacketDevice> Device for Phy<'a, D> {
    type RxToken<'b>
        = RxTok<'a>
    where
        Self: 'b;
    type TxToken<'b>
        = TxTok<'b, D>
    where
        Self: 'b;

    fn receive(&mut self, _now: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.take()?;
        Some((RxTok(packet), TxTok { dev: self.dev, buf: &mut *self.tx }))
    }

    fn transmit(&mut self, _now: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTok { dev: self.dev, buf: &mut *self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Packets come from this machine's own kernel and cannot be corrupted
        // on the way; skip verifying them and only compute checksums on output.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        caps
    }
}

// ---------------------------------------------------------------------------
// TCP stream handed to the handler
// ---------------------------------------------------------------------------

pub(crate) struct TunTcpStream {
    rx: mpsc::Receiver<Bytes>,
    current: Bytes,
    tx: PollSender<Bytes>,
    wake: Arc<Notify>,
}

impl AsyncRead for TunTcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.current.is_empty() {
            match ready!(self.rx.poll_recv(cx)) {
                Some(chunk) => {
                    self.current = chunk;
                    // Room was freed: the stack can pull more from the socket.
                    self.wake.notify_one();
                }
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = self.current.len().min(buf.remaining());
        buf.put_slice(&self.current[..n]);
        self.current.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "connection closed");
        ready!(self.tx.poll_reserve(cx)).map_err(|_| closed())?;
        let n = buf.len().min(MAX_WRITE_CHUNK);
        self.tx.send_item(Bytes::copy_from_slice(&buf[..n])).map_err(|_| closed())?;
        self.wake.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.close();
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        self.tx.close();
        self.rx.close();
        self.wake.notify_one();
    }
}

// ---------------------------------------------------------------------------
// UDP association handed to the handler
// ---------------------------------------------------------------------------

struct TunUdp<D: PacketDevice> {
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
    dev: Arc<D>,
    /// The local application's socket.
    peer: SocketAddr,
    mtu: usize,
    idle: Duration,
    /// The stack's epoch.
    epoch: Instant,
    /// Milliseconds since `epoch` of the last packet in either direction.
    /// Shared with the stack, which uses it to pick the association to drop
    /// when the table is full.
    last_active: Arc<AtomicU64>,
    ident: Arc<AtomicU16>,
}

impl<D: PacketDevice> TunUdp<D> {
    fn touch(&self) {
        self.last_active.store(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

#[async_trait]
impl<D: PacketDevice> UdpAssociation for TunUdp<D> {
    async fn recv(&self) -> io::Result<(Bytes, Target)> {
        let mut rx = self.rx.lock().await;
        loop {
            let last = Duration::from_millis(self.last_active.load(Ordering::Relaxed));
            let idle_for = self.epoch.elapsed().saturating_sub(last);
            if idle_for >= self.idle {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP association idle"));
            }
            match tokio::time::timeout(self.idle - idle_for, rx.recv()).await {
                Ok(Some((data, dst))) => {
                    self.touch();
                    return Ok((data, Target::from(dst)));
                }
                Ok(None) => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN stopped")),
                // Replies may have kept the association alive meanwhile; look again.
                Err(_) => continue,
            }
        }
    }

    async fn send(&self, data: &[u8], from: &Target) -> io::Result<()> {
        // The application can only be shown a source address of its own
        // family; anything else (a domain, an IPv4 address for an IPv6
        // socket) is dropped like a packet that could not be routed.
        let Some(from) = from.socket_addr().and_then(|from| reply_source(from, self.peer)) else {
            return Ok(());
        };
        self.touch();
        send_udp(&*self.dev, self.mtu, from, self.peer, data, &self.ident)
    }
}

/// `from` as the application at `peer` can be shown it, if it can: of the
/// same family, an IPv4-mapped IPv6 address counting as IPv4.
fn reply_source(from: SocketAddr, peer: SocketAddr) -> Option<SocketAddr> {
    match (from, peer) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => Some(from),
        (SocketAddr::V6(v6), SocketAddr::V4(_)) => {
            v6.ip().to_ipv4_mapped().map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, v6.port())))
        }
        (SocketAddr::V4(_), SocketAddr::V6(_)) => None,
    }
}

fn send_udp<D: PacketDevice>(
    dev: &D,
    mtu: usize,
    from: SocketAddr,
    to: SocketAddr,
    payload: &[u8],
    ident: &AtomicU16,
) -> io::Result<()> {
    let mut on_stack = [0u8; 1600];
    let mut on_heap;
    let scratch: &mut [u8] = if mtu <= on_stack.len() {
        &mut on_stack
    } else {
        on_heap = vec![0u8; mtu];
        &mut on_heap
    };
    let mut result = Ok(());
    let id = ident.fetch_add(1, Ordering::Relaxed);
    let fits = packet::write_udp_any(scratch, mtu, from, to, payload, id, |p| {
        if let Err(e) = dev.send(p) {
            result = Err(e);
        }
    });
    if !fits {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "datagram too large, or addresses of two families"));
    }
    result
}

// ---------------------------------------------------------------------------
// The stack
// ---------------------------------------------------------------------------

/// (application address, destination address), always of one family.
type Flow = (SocketAddr, SocketAddr);

struct Io {
    /// Stack to handler. `None` once end-of-stream was delivered or the
    /// handler dropped the stream.
    to_app: Option<mpsc::Sender<Bytes>>,
    /// Handler to stack. `None` once the handler finished writing.
    from_app: Option<mpsc::Receiver<Bytes>>,
    /// A chunk from the handler that did not fit the send buffer yet.
    pending: Option<Bytes>,
    app_gone: bool,
    /// When the handler was first seen to have finished with the connection.
    done_since: Option<Instant>,
    /// Since when, after that, nothing has been waiting to be sent to the
    /// application.
    drained_since: Option<Instant>,
}

enum Phase {
    /// Waiting for the three-way handshake.
    Pending,
    Active(Io),
    /// Reset requested; removed once the reset has been sent.
    Dying,
}

struct Conn {
    handle: SocketHandle,
    flow: Flow,
    created: Instant,
    phase: Phase,
}

struct Stack<D: PacketDevice> {
    device: Arc<D>,
    cfg: StackConfig,
    handler: Arc<dyn InboundHandler>,
    dns: Arc<Dns>,
    iface: Interface,
    sockets: SocketSet<'static>,
    conns: Vec<Conn>,
    /// Every live connection by address pair.
    flows: HashMap<Flow, SocketHandle>,
    udp: HashMap<SocketAddr, UdpEntry>,
    wake: Arc<Notify>,
    txbuf: Vec<u8>,
    scratch: BytesMut,
    epoch: Instant,
    ident: Arc<AtomicU16>,
}

struct UdpEntry {
    tx: mpsc::Sender<(Bytes, SocketAddr)>,
    /// See [`TunUdp::last_active`].
    last_active: Arc<AtomicU64>,
}

enum Event {
    Stop,
    Packet(io::Result<usize>),
    Tick,
}

/// Runs the stack until `cancel` fires or the device fails.
pub(crate) async fn run<D: PacketDevice>(
    device: Arc<D>,
    cfg: StackConfig,
    handler: Arc<dyn InboundHandler>,
    dns: Arc<Dns>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut rxbuf = vec![0u8; cfg.mtu.max(1500) + 64];
    let mut stack = Stack::new(device.clone(), cfg, handler, dns);
    let wake = stack.wake.clone();
    let mut last_sweep = Instant::now();
    let result = loop {
        stack.pump();
        let emitted = stack.egress();
        let mut delay = stack.next_delay();
        if delay.is_zero() && !emitted {
            // smoltcp wants another turn but had nothing to send; do not spin.
            delay = Duration::from_millis(1);
        }
        let event = tokio::select! {
            biased;
            _ = cancel.cancelled() => Event::Stop,
            r = device.recv(&mut rxbuf) => Event::Packet(r),
            _ = wake.notified() => Event::Tick,
            _ = tokio::time::sleep(delay) => Event::Tick,
        };
        match event {
            Event::Stop => break Ok(()),
            Event::Packet(Err(e)) => break Err(e),
            Event::Packet(Ok(n)) => {
                stack.ingress(&rxbuf[..n]);
                for _ in 1..RX_BATCH {
                    match device.try_recv(&mut rxbuf) {
                        Ok(Some(n)) => stack.ingress(&rxbuf[..n]),
                        Ok(None) => break,
                        Err(e) => {
                            tracing::debug!("tun read failed: {e}");
                            break;
                        }
                    }
                }
            }
            Event::Tick => {}
        }
        if last_sweep.elapsed() >= MAX_IDLE_WAIT {
            last_sweep = Instant::now();
            stack.udp.retain(|_, entry| !entry.tx.is_closed());
        }
    };
    stack.shutdown();
    result
}

impl<D: PacketDevice> Stack<D> {
    fn new(device: Arc<D>, cfg: StackConfig, handler: Arc<dyn InboundHandler>, dns: Arc<Dns>) -> Self {
        let mut txbuf = vec![0u8; cfg.mtu];
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed();
        let mut iface = {
            let mut phy = Phy { dev: &*device, mtu: cfg.mtu, rx: None, tx: &mut txbuf };
            Interface::new(config, &mut phy, SmolInstant::from_micros(0))
        };
        // Accept packets for every destination: the whole point of a TUN
        // inbound is to terminate connections addressed to other hosts.
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(cfg.address), cfg.prefix));
            if let Some((address6, prefix6)) = cfg.address6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(address6), prefix6));
            }
        });
        // Replies go back to whatever address the application used; with
        // these, smoltcp finds a way to every one of them.
        let _ = iface.routes_mut().add_default_ipv4_route(cfg.address);
        if let Some((address6, _)) = cfg.address6 {
            let _ = iface.routes_mut().add_default_ipv6_route(address6);
        }
        Self {
            device,
            cfg,
            handler,
            dns,
            iface,
            sockets: SocketSet::new(Vec::new()),
            conns: Vec::new(),
            flows: HashMap::new(),
            udp: HashMap::new(),
            wake: Arc::new(Notify::new()),
            txbuf,
            scratch: BytesMut::with_capacity(TCP_RX_BUFFER),
            epoch: Instant::now(),
            ident: Arc::new(AtomicU16::new(seed() as u16)),
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    /// Handles one IP packet from the host.
    fn ingress(&mut self, packet: &[u8]) {
        match packet.first().map(|b| b >> 4) {
            Some(4) => self.ingress4(packet),
            Some(6) if self.cfg.address6.is_some() => self.ingress6(packet),
            // IPv6 while it is off, and anything else, is noise.
            _ => {}
        }
    }

    fn ingress4(&mut self, packet: &[u8]) {
        let Some(ip) = packet::parse_ipv4(packet) else {
            return;
        };
        if ip.fragment {
            tracing::trace!(src = %ip.src, dst = %ip.dst, "dropping IP fragment");
            return;
        }
        match ip.protocol {
            PROTO_UDP => {
                self.observe(ip.src, ip.dst);
                self.udp_in(ip.src.into(), ip.dst.into(), ip.payload)
            }
            PROTO_TCP => {
                let Some((src_port, dst_port, syn)) = packet::parse_tcp(ip.payload) else {
                    return;
                };
                if syn {
                    self.observe(ip.src, ip.dst);
                    self.ensure_listener((
                        SocketAddr::new(ip.src.into(), src_port),
                        SocketAddr::new(ip.dst.into(), dst_port),
                    ));
                }
                self.feed(packet);
            }
            PROTO_ICMP => self.feed(packet),
            _ => {}
        }
    }

    fn ingress6(&mut self, packet: &[u8]) {
        let Some(ip) = packet::parse_ipv6(packet) else {
            return;
        };
        if ip.fragment {
            tracing::trace!(src = %ip.src, dst = %ip.dst, "dropping IPv6 fragment");
            return;
        }
        // smoltcp drops these too; UDP never reaches smoltcp.
        if ip.src.is_unspecified() || ip.src.is_multicast() {
            return;
        }
        match ip.next_header {
            PROTO_UDP => self.udp_in(ip.src.into(), ip.dst.into(), ip.payload),
            PROTO_TCP => {
                let Some((src_port, dst_port, syn)) = packet::parse_tcp(ip.payload) else {
                    return;
                };
                if syn {
                    if !packet::is_flow_destination(ip.dst.into()) {
                        return;
                    }
                    self.ensure_listener((
                        SocketAddr::new(ip.src.into(), src_port),
                        SocketAddr::new(ip.dst.into(), dst_port),
                    ));
                }
                self.feed(packet);
            }
            // Only echo requests, and only to addresses a flow could go to:
            // see the module documentation.
            PROTO_ICMPV6
                if ip.payload.first() == Some(&ICMPV6_ECHO_REQUEST) && packet::is_flow_destination(ip.dst.into()) =>
            {
                self.feed(packet)
            }
            _ => {}
        }
    }

    /// Reports a flow that did not come from the device's own address.
    fn observe(&self, source: Ipv4Addr, destination: Ipv4Addr) {
        if source != self.cfg.address {
            if let Some(observer) = &self.cfg.observer {
                observer.foreign_source(source, destination);
            }
        }
    }

    /// Passes one packet through smoltcp. Immediate replies (resets, echo
    /// replies) are written to the device right away.
    fn feed(&mut self, packet: &[u8]) {
        let now = self.now();
        let mut phy = Phy { dev: &*self.device, mtu: self.cfg.mtu, rx: Some(packet), tx: &mut self.txbuf };
        self.iface.poll_ingress_single(now, &mut phy, &mut self.sockets);
    }

    /// smoltcp only accepts a SYN if a socket is listening on its destination,
    /// so one is created per new flow just before the SYN is fed in.
    fn ensure_listener(&mut self, flow: Flow) {
        if let Some(&handle) = self.flows.get(&flow) {
            // Usually a retransmitted SYN, which the existing socket handles.
            // But if that connection is already over, this SYN opens a new one
            // on the same address pair (it can follow the old connection's
            // last ACK within one batch): retire the old socket now instead of
            // waiting for the next pump, or the SYN would be reset.
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            if !matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
                return;
            }
            match self.conns.iter().position(|c| c.handle == handle) {
                Some(index) => self.remove_conn(index),
                None => {
                    self.flows.remove(&flow);
                }
            }
        }
        if self.conns.len() >= MAX_TCP_CONNS && !self.evict_conn() {
            tracing::warn!("TUN connection limit reached, refusing {} -> {}", flow.0, flow.1);
            return; // smoltcp answers with a reset
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUFFER]),
        );
        socket.set_nagle_enabled(false);
        // Probe idle connections, and give up on one whose peer has not
        // answered anything (data or probe) for three minutes.
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(60)));
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(180)));
        let endpoint = IpListenEndpoint { addr: Some(IpAddress::from(flow.1.ip())), port: flow.1.port() };
        if socket.listen(endpoint).is_err() {
            return; // port 0
        }
        let handle = self.sockets.add(socket);
        self.conns.push(Conn { handle, flow, created: Instant::now(), phase: Phase::Pending });
        self.flows.insert(flow, handle);
    }

    /// Forgets the connection at `index` together with its socket.
    fn remove_conn(&mut self, index: usize) {
        let conn = self.conns.swap_remove(index);
        self.sockets.remove(conn.handle);
        if self.flows.get(&conn.flow) == Some(&conn.handle) {
            self.flows.remove(&conn.flow);
        }
    }

    /// Makes room in a full table, so that one program opening connections
    /// it never completes cannot lock every other program out. Gives up a
    /// connection that is over on both sides and only waiting out its
    /// TIME-WAIT; failing that, the longest-waiting half-open one. Returns
    /// false if there is neither.
    fn evict_conn(&mut self) -> bool {
        let mut finished = None;
        let mut oldest_pending: Option<(usize, Instant)> = None;
        for (index, conn) in self.conns.iter().enumerate() {
            match conn.phase {
                Phase::Pending | Phase::Dying => {
                    if oldest_pending.is_none_or(|(_, created)| conn.created < created) {
                        oldest_pending = Some((index, conn.created));
                    }
                }
                Phase::Active(_) => {
                    if self.sockets.get::<tcp::Socket>(conn.handle).state() == tcp::State::TimeWait {
                        finished = Some(index);
                        break;
                    }
                }
            }
        }
        match finished.or(oldest_pending.map(|(index, _)| index)) {
            Some(index) => {
                self.remove_conn(index);
                true
            }
            None => false,
        }
    }

    /// Moves data between every socket and its handler, and retires finished
    /// connections.
    fn pump(&mut self) {
        let mut i = 0;
        while i < self.conns.len() {
            if self.pump_one(i) {
                i += 1;
            } else {
                self.remove_conn(i);
            }
        }
    }

    /// Returns false when the connection is finished and must be removed.
    fn pump_one(&mut self, index: usize) -> bool {
        let conn = &mut self.conns[index];
        let socket = self.sockets.get_mut::<tcp::Socket>(conn.handle);
        match &mut conn.phase {
            Phase::Dying => false,
            Phase::Pending => match socket.state() {
                tcp::State::Closed => false,
                tcp::State::Listen | tcp::State::SynReceived => {
                    if conn.created.elapsed() > HANDSHAKE_TIMEOUT {
                        socket.abort();
                        conn.phase = Phase::Dying;
                    }
                    true
                }
                _ => {
                    let (Some(remote), Some(local)) = (socket.remote_endpoint(), socket.local_endpoint()) else {
                        return false;
                    };
                    let src = SocketAddr::from(remote);
                    let dst = SocketAddr::from(local);
                    self.flows.remove(&conn.flow);
                    conn.flow = (src, dst);
                    self.flows.insert(conn.flow, conn.handle);

                    let (to_app, app_rx) = mpsc::channel(TO_APP_CHUNKS);
                    let (app_tx, from_app) = mpsc::channel(FROM_APP_CHUNKS);
                    let stream = TunTcpStream {
                        rx: app_rx,
                        current: Bytes::new(),
                        tx: PollSender::new(app_tx),
                        wake: self.wake.clone(),
                    };
                    let session = Session::new(Network::Tcp, InboundKind::Tun, src, dst.into());
                    let handler = self.handler.clone();
                    tokio::spawn(async move { handler.handle_tcp(Box::new(stream), session).await });
                    conn.phase = Phase::Active(Io {
                        to_app: Some(to_app),
                        from_app: Some(from_app),
                        pending: None,
                        app_gone: false,
                        done_since: None,
                        drained_since: None,
                    });
                    // Data may already be waiting (it can ride on the final ACK).
                    self.wake.notify_one();
                    true
                }
            },
            Phase::Active(io) => {
                // Handler -> local application.
                loop {
                    if io.pending.is_none() {
                        let Some(rx) = io.from_app.as_mut() else { break };
                        match rx.try_recv() {
                            Ok(chunk) => io.pending = Some(chunk),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                // The handler finished writing: send FIN after the data.
                                io.from_app = None;
                                socket.close();
                                break;
                            }
                        }
                    }
                    if !socket.may_send() {
                        // The connection can no longer carry data in this
                        // direction; make the handler's writes fail.
                        io.pending = None;
                        io.from_app = None;
                        break;
                    }
                    let chunk = io.pending.as_mut().expect("set above");
                    match socket.send_slice(chunk) {
                        Ok(n) if n == chunk.len() => io.pending = None,
                        Ok(n) => {
                            chunk.advance(n);
                            break; // send buffer full; continue after the next ACK
                        }
                        Err(_) => {
                            io.pending = None;
                            io.from_app = None;
                            break;
                        }
                    }
                }

                // Local application -> handler.
                if let Some(tx) = io.to_app.as_ref() {
                    let mut drop_tx = tx.is_closed();
                    while !drop_tx && socket.can_recv() {
                        match tx.try_reserve() {
                            Ok(permit) => {
                                let scratch = &mut self.scratch;
                                let _ = socket.recv(|data| {
                                    scratch.extend_from_slice(data);
                                    (data.len(), ())
                                });
                                permit.send(scratch.split().freeze());
                            }
                            Err(TrySendError::Full(())) => break,
                            Err(TrySendError::Closed(())) => drop_tx = true,
                        }
                    }
                    if drop_tx {
                        io.app_gone = true;
                        io.to_app = None;
                    } else if !socket.may_recv() && !socket.can_recv() {
                        // The application closed its side and everything it
                        // sent was delivered: end of stream for the handler.
                        io.to_app = None;
                    }
                }
                if io.to_app.is_none() {
                    // Nobody reads any more; keep acknowledging so the
                    // application's close is not held up by a full window.
                    while socket.can_recv() {
                        let _ = socket.recv(|data| (data.len(), ()));
                    }
                }

                // A closed socket can still hold data the application sent
                // before it closed; the connection stays until the handler
                // has been given all of it (or has gone).
                if socket.state() == tcp::State::Closed && !(io.to_app.is_some() && socket.can_recv()) {
                    return false;
                }
                if io.app_gone || (io.to_app.is_none() && io.from_app.is_none() && io.pending.is_none()) {
                    // The handler is done. Give the application time to close
                    // its side, but count that time only while nothing is
                    // waiting to be sent to it: one that reads slowly, or has
                    // paused, must not lose the end of what it was sent.
                    let done = *io.done_since.get_or_insert_with(Instant::now);
                    if socket.send_queue() > 0 {
                        io.drained_since = None;
                    }
                    let drained = (socket.send_queue() == 0).then(|| *io.drained_since.get_or_insert_with(Instant::now));
                    if drained.is_some_and(|since| since.elapsed() > self.cfg.linger)
                        || done.elapsed() > LINGER_HARD_LIMIT
                    {
                        socket.abort();
                        conn.phase = Phase::Dying;
                    }
                }
                true
            }
        }
    }

    /// Lets smoltcp send what it has. Returns whether anything went out.
    fn egress(&mut self) -> bool {
        let now = self.now();
        let mut emitted = false;
        // Each call sends at most one segment per socket.
        for _ in 0..(2 * TCP_TX_BUFFER / 1024) {
            let mut phy = Phy { dev: &*self.device, mtu: self.cfg.mtu, rx: None, tx: &mut self.txbuf };
            if self.iface.poll_egress(now, &mut phy, &mut self.sockets) == PollResult::None {
                break;
            }
            emitted = true;
        }
        emitted
    }

    fn next_delay(&mut self) -> Duration {
        let now = self.now();
        match self.iface.poll_delay(now, &self.sockets) {
            Some(d) => Duration::from_micros(d.total_micros()).min(MAX_IDLE_WAIT),
            None => MAX_IDLE_WAIT,
        }
    }

    fn udp_in(&mut self, src_ip: IpAddr, dst_ip: IpAddr, segment: &[u8]) {
        let Some((src_port, dst_port, payload)) = packet::parse_udp(segment) else {
            return;
        };
        if !packet::is_flow_destination(dst_ip) || dst_port == 0 {
            return;
        }
        let src = SocketAddr::new(src_ip, src_port);
        let dst = SocketAddr::new(dst_ip, dst_port);

        if self.cfg.dns_hijack && dst_port == 53 {
            let dns = self.dns.clone();
            let dev = self.device.clone();
            let ident = self.ident.clone();
            let mtu = self.cfg.mtu;
            let query = Bytes::copy_from_slice(payload);
            tokio::spawn(async move {
                if let Some(answer) = dns.handle_query(&query).await {
                    // The answer must appear to come from the server that was asked.
                    if let Err(e) = send_udp(&*dev, mtu, dst, src, &answer, &ident) {
                        tracing::debug!("DNS answer could not be written to the TUN: {e}");
                    }
                }
            });
            return;
        }

        self.scratch.extend_from_slice(payload);
        let data = self.scratch.split().freeze();
        let data = match self.udp.get(&src) {
            Some(entry) => match entry.tx.try_send((data, dst)) {
                Ok(()) | Err(TrySendError::Full(_)) => return, // a full queue is packet loss
                // The previous association ended; start a new one.
                Err(TrySendError::Closed((data, _))) => data,
            },
            None => data,
        };
        self.udp.remove(&src);
        self.start_association(src, dst, data);
    }

    fn start_association(&mut self, src: SocketAddr, dst: SocketAddr, first: Bytes) {
        if self.udp.len() >= MAX_UDP_ASSOCS {
            self.udp.retain(|_, entry| !entry.tx.is_closed());
            if self.udp.len() >= MAX_UDP_ASSOCS {
                // Full of live associations: the one that has been quiet the
                // longest makes room, so that one program using thousands of
                // sockets cannot keep every other program from using UDP.
                let quietest = self.udp.iter().min_by_key(|(_, entry)| entry.last_active.load(Ordering::Relaxed));
                if let Some(victim) = quietest.map(|(addr, _)| *addr) {
                    tracing::debug!("TUN UDP association limit reached, dropping the association of {victim}");
                    self.udp.remove(&victim);
                }
            }
        }
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        let _ = tx.try_send((first, dst));
        let last_active = Arc::new(AtomicU64::new(self.epoch.elapsed().as_millis() as u64));
        self.udp.insert(src, UdpEntry { tx, last_active: last_active.clone() });
        let assoc = TunUdp {
            rx: tokio::sync::Mutex::new(rx),
            dev: self.device.clone(),
            peer: src,
            mtu: self.cfg.mtu,
            idle: self.cfg.udp_idle,
            epoch: self.epoch,
            last_active,
            ident: self.ident.clone(),
        };
        let session = Session::new(Network::Udp, InboundKind::Tun, src, dst.into());
        let handler = self.handler.clone();
        tokio::spawn(async move { handler.handle_udp(Box::new(assoc), session).await });
    }

    /// Resets every connection so local applications notice at once instead
    /// of waiting for their own timeouts.
    fn shutdown(&mut self) {
        for conn in &self.conns {
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
        }
        self.egress();
        self.conns.clear();
        self.udp.clear();
    }
}

fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    // RandomState is seeded from the OS; good enough for sequence numbers.
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}
