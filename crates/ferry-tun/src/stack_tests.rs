//! End-to-end tests of the stack without a real device: packets go in and out
//! through an in-memory device. TCP is driven two ways: by hand-built
//! segments, and by a second, independent smoltcp instance acting as the
//! local application's kernel (which also verifies every checksum we emit).

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferry_common::{BoxStream, Host, InboundHandler, InboundKind, Network, Session, Target, UdpAssociation};
use ferry_dns::{Dns, DnsConfig};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr, IpProtocol, Ipv4Packet,
    Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::device::PacketDevice;
use crate::packet::{self, tests::udp_packet};
use crate::stack::{self, FlowObserver, StackConfig};

const APP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
/// The device's own IPv6 address in these tests.
const OWN6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
const APP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
const REMOTE6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);
const REMOTE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

const PORT_ECHO: u16 = 7;
const PORT_DROP: u16 = 9;
const PORT_SOURCE: u16 = 19;
const PORT_REPLY_AT_EOF: u16 = 80;
const PORT_LATE_READER: u16 = 81;
const PORT_WRITE_AND_LEAVE: u16 = 82;
const LEAVE_BYTES: usize = 120_000;
const SOURCE_BYTES: usize = 150_000;

// ---------------------------------------------------------------------------
// In-memory device
// ---------------------------------------------------------------------------

struct MemDevice {
    inbound: Mutex<VecDeque<Vec<u8>>>,
    ready: Notify,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
}

impl MemDevice {
    /// A packet "from the host" for the stack to read.
    fn inject(&self, packet: Vec<u8>) {
        self.inbound.lock().unwrap().push_back(packet);
        self.ready.notify_one();
    }
}

impl PacketDevice for MemDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(n) = self.try_recv(buf)? {
                return Ok(n);
            }
            self.ready.notified().await;
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.inbound.lock().unwrap().pop_front() {
            Some(p) => {
                assert!(p.len() <= buf.len(), "test injected a packet larger than the MTU");
                buf[..p.len()].copy_from_slice(&p);
                Ok(Some(p.len()))
            }
            None => Ok(None),
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        let _ = self.outbound.send(packet.to_vec());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Handler: behaviour chosen by destination port
// ---------------------------------------------------------------------------

struct TestHandler {
    tcp: mpsc::UnboundedSender<Session>,
    udp: mpsc::UnboundedSender<Session>,
    udp_ended: mpsc::UnboundedSender<io::ErrorKind>,
    /// Bytes the PORT_LATE_READER handler read before end-of-stream.
    late_read: mpsc::UnboundedSender<usize>,
}

#[async_trait]
impl InboundHandler for TestHandler {
    async fn handle_tcp(&self, mut stream: BoxStream, session: Session) {
        let port = session.target.port;
        let _ = self.tcp.send(session);
        match port {
            PORT_DROP => {}
            PORT_SOURCE => {
                let data: Vec<u8> = (0..SOURCE_BYTES).map(|i| (i % 251) as u8).collect();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
                // Stay until the application closes too.
                let mut sink = Vec::new();
                let _ = stream.read_to_end(&mut sink).await;
            }
            PORT_LATE_READER => {
                // A relay whose remote side answered and closed while the
                // upload was still backed up: it closes its write side first
                // and only then gets round to reading.
                tokio::time::sleep(Duration::from_millis(300)).await;
                stream.shutdown().await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut upload = Vec::new();
                let _ = stream.read_to_end(&mut upload).await;
                let _ = self.late_read.send(upload.len());
            }
            PORT_WRITE_AND_LEAVE => {
                let _ = stream.write_all(&pattern(LEAVE_BYTES)).await;
                let _ = stream.shutdown().await;
            }
            PORT_REPLY_AT_EOF => {
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream.write_all(format!("got {} bytes", request.len()).as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            _ => {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            }
        }
    }

    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session) {
        let _ = self.udp.send(session);
        loop {
            match assoc.recv().await {
                Ok((data, dst)) => {
                    // "domain" asks for a reply that cannot be delivered,
                    // "big" for one that does not fit in a single packet.
                    let from = if &data[..] == b"domain" { Target::domain("example.com", dst.port) } else { dst };
                    let reply = if &data[..] == b"big" { pattern(3000) } else { data.to_vec() };
                    assoc.send(&reply, &from).await.unwrap();
                }
                Err(e) => {
                    let _ = self.udp_ended.send(e.kind());
                    break;
                }
            }
        }
    }
}

struct Harness {
    dev: Arc<MemDevice>,
    out: mpsc::UnboundedReceiver<Vec<u8>>,
    tcp_sessions: mpsc::UnboundedReceiver<Session>,
    udp_sessions: mpsc::UnboundedReceiver<Session>,
    udp_ended: mpsc::UnboundedReceiver<io::ErrorKind>,
    late_read: mpsc::UnboundedReceiver<usize>,
    dns: Arc<Dns>,
    cancel: CancellationToken,
    task: JoinHandle<io::Result<()>>,
}

fn harness_with(dns_hijack: bool, udp_idle: Duration) -> Harness {
    harness_full(dns_hijack, udp_idle, Duration::from_secs(30))
}

fn harness_full(dns_hijack: bool, udp_idle: Duration, linger: Duration) -> Harness {
    harness_observed(dns_hijack, udp_idle, linger, None)
}

fn harness_observed(
    dns_hijack: bool,
    udp_idle: Duration,
    linger: Duration,
    observer: Option<Arc<dyn FlowObserver>>,
) -> Harness {
    harness_v6(dns_hijack, udp_idle, linger, observer, true, DnsConfig::default())
}

fn harness_v6(
    dns_hijack: bool,
    udp_idle: Duration,
    linger: Duration,
    observer: Option<Arc<dyn FlowObserver>>,
    ipv6: bool,
    dns: DnsConfig,
) -> Harness {
    harness_mode(dns_hijack, udp_idle, linger, observer, ipv6, false, dns)
}

/// A stack that takes IPv6 in and refuses it (`Ipv6Mode::Block`).
fn harness_block6(dns: DnsConfig) -> Harness {
    harness_mode(true, Duration::from_secs(60), Duration::from_secs(30), None, true, true, dns)
}

fn harness_mode(
    dns_hijack: bool,
    udp_idle: Duration,
    linger: Duration,
    observer: Option<Arc<dyn FlowObserver>>,
    ipv6: bool,
    block6: bool,
    dns: DnsConfig,
) -> Harness {
    let (out_tx, out) = mpsc::unbounded_channel();
    let dev = Arc::new(MemDevice { inbound: Mutex::new(VecDeque::new()), ready: Notify::new(), outbound: out_tx });
    let (tcp, tcp_sessions) = mpsc::unbounded_channel();
    let (udp, udp_sessions) = mpsc::unbounded_channel();
    let (ended, udp_ended) = mpsc::unbounded_channel();
    let (late, late_read) = mpsc::unbounded_channel();
    let handler = Arc::new(TestHandler { tcp, udp, udp_ended: ended, late_read: late });
    let dns = Dns::new(dns).unwrap();
    let cancel = CancellationToken::new();
    let cfg = StackConfig {
        address: Ipv4Addr::new(198, 18, 0, 1),
        prefix: 16,
        address6: ipv6.then_some((OWN6, 64)),
        block6,
        mtu: 1500,
        dns_hijack,
        udp_idle,
        linger,
        observer,
    };
    let task = tokio::spawn(stack::run(dev.clone(), cfg, handler, dns.clone(), cancel.clone()));
    Harness { dev, out, tcp_sessions, udp_sessions, udp_ended, late_read, dns, cancel, task }
}

fn harness() -> Harness {
    harness_with(true, Duration::from_secs(60))
}

impl Harness {
    /// The next packet the stack writes to the device.
    async fn next_out(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(3), self.out.recv())
            .await
            .expect("the stack sent nothing")
            .expect("stack gone")
    }

    /// Asserts the stack stays silent for a moment.
    async fn expect_silence(&mut self) {
        let got = tokio::time::timeout(Duration::from_millis(150), self.out.recv()).await;
        assert!(got.is_err(), "unexpected packet from the stack: {:02x?}", got.unwrap());
    }
}

// ---------------------------------------------------------------------------
// A real TCP peer: smoltcp playing the local application's kernel
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ClientDev {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct ClientRx(Vec<u8>);
struct ClientTx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for ClientRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for ClientTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for ClientDev {
    type RxToken<'a> = ClientRx;
    type TxToken<'a> = ClientTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(ClientRx, ClientTx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((ClientRx(p), ClientTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<ClientTx<'_>> {
        Some(ClientTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        // Default checksum settings: verify everything received.
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct Client {
    dev: ClientDev,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: Instant,
}

impl Client {
    fn new() -> Self {
        Self::with_addr6(APP6)
    }

    /// A client whose IPv6 address is `addr6` (its IPv4 address is `APP`).
    fn with_addr6(addr6: Ipv6Addr) -> Self {
        let mut dev = ClientDev::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x5eed;
        let mut iface = Interface::new(config, &mut dev, SmolInstant::from_micros(0));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(APP), 24)).unwrap();
            a.push(IpCidr::new(IpAddress::Ipv6(addr6), 64)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(192, 168, 1, 1)).unwrap();
        // Any address of the client's own network will do as a gateway: the
        // medium is IP, so it is never looked up.
        let gateway = Ipv6Addr::from(u128::from(addr6) ^ 0xff);
        iface.routes_mut().add_default_ipv6_route(gateway).unwrap();
        Self { dev, iface, sockets: SocketSet::new(Vec::new()), epoch: Instant::now() }
    }

    fn connect(&mut self, local_port: u16, remote: impl Into<SocketAddr>) -> SocketHandle {
        let remote = remote.into();
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        socket.connect(self.iface.context(), (IpAddress::from(remote.ip()), remote.port()), local_port).unwrap();
        self.sockets.add(socket)
    }

    /// Like [`Client::connect`], with `buf` bytes for each of the client's
    /// own socket buffers (the benchmarks keep the client's share small).
    fn connect_sized(&mut self, local_port: u16, remote: impl Into<SocketAddr>, buf: usize) -> SocketHandle {
        let remote = remote.into();
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; buf]), tcp::SocketBuffer::new(vec![0u8; buf]));
        socket.connect(self.iface.context(), (IpAddress::from(remote.ip()), remote.port()), local_port).unwrap();
        self.sockets.add(socket)
    }

    /// One exchange without the fixed pause of [`Client::step`]: the stack
    /// and handler tasks get a few turns of the (single-threaded) runtime.
    async fn step_fast(&mut self, h: &mut Harness) {
        let now = SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        for p in self.dev.tx.drain(..) {
            h.dev.inject(p);
        }
        for _ in 0..6 {
            tokio::task::yield_now().await;
        }
        while let Ok(p) = h.out.try_recv() {
            self.dev.rx.push_back(p);
        }
        let now = SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    /// One exchange: send what the client has, let the stack work, take what
    /// it produced.
    async fn step(&mut self, h: &mut Harness) {
        let now = SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        for p in self.dev.tx.drain(..) {
            h.dev.inject(p);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        while let Ok(p) = h.out.try_recv() {
            self.dev.rx.push_back(p);
        }
        let now = SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    async fn until(&mut self, h: &mut Harness, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.step(h).await;
            if done(self) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        }
    }

    /// Keeps the exchange going until the handler has been given a new TCP
    /// session (the handshake's last ACK has to reach the stack first).
    async fn session(&mut self, h: &mut Harness) -> Session {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.step(h).await;
            if let Ok(session) = h.tcp_sessions.try_recv() {
                return session;
            }
            assert!(Instant::now() < deadline, "no TCP session reached the handler");
        }
    }

    /// Sends `data` and reads until `expect_len` bytes came back.
    async fn exchange(&mut self, h: &mut Harness, handle: SocketHandle, data: &[u8], expect_len: usize) -> Vec<u8> {
        let mut sent = 0;
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while got.len() < expect_len {
            let s = self.socket(handle);
            if sent < data.len() && s.can_send() {
                sent += s.send_slice(&data[sent..]).unwrap();
            }
            while s.can_recv() {
                s.recv(|chunk| {
                    got.extend_from_slice(chunk);
                    (chunk.len(), ())
                })
                .unwrap();
            }
            self.step(h).await;
            assert!(Instant::now() < deadline, "exchange stalled: sent {sent}, got {}", got.len());
        }
        got
    }
}

fn remote(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(REMOTE, port)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 253) as u8).collect()
}

// ---------------------------------------------------------------------------
// Hand-built packets
// ---------------------------------------------------------------------------

fn tcp_packet(src: SocketAddrV4, dst: SocketAddrV4, control: TcpControl, seq: i32, ack: Option<i32>) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let tcp = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack.map(TcpSeqNumber),
        window_len: 65535,
        window_scale: None,
        max_seg_size: if control == TcpControl::Syn { Some(1460) } else { None },
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: *src.ip(),
        dst_addr: *dst.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut buf[..]), &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut buf[ip.buffer_len()..]),
        &IpAddress::Ipv4(*src.ip()),
        &IpAddress::Ipv4(*dst.ip()),
        &caps,
    );
    buf
}

/// Checks the IPv4 and UDP checksums and returns (src, dst, payload).
fn check_udp(packet: &[u8]) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    assert!(ip.verify_checksum());
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    (
        SocketAddrV4::new(ip.src_addr(), udp.src_port()),
        SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
        udp.payload().to_vec(),
    )
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn syn_is_answered_and_stray_segments_are_reset() {
    let mut h = harness();
    let src = SocketAddrV4::new(APP, 51000);
    let dst = remote(PORT_ECHO);

    h.dev.inject(tcp_packet(src, dst, TcpControl::Syn, 1000, None));
    let reply = h.next_out().await;
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    assert!(ip.verify_checksum());
    // The answer claims to come from the remote host the application dialled.
    assert_eq!((ip.src_addr(), ip.dst_addr()), (REMOTE, APP));
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.verify_checksum(&REMOTE.into(), &APP.into()));
    assert_eq!((tcp.src_port(), tcp.dst_port()), (PORT_ECHO, 51000));
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    assert_eq!(tcp.ack_number(), TcpSeqNumber(1001));

    // No handler until the handshake completes.
    assert!(h.tcp_sessions.try_recv().is_err());
    let server_seq = tcp.seq_number().0;
    h.dev.inject(tcp_packet(src, dst, TcpControl::None, 1001, Some(server_seq.wrapping_add(1))));
    let session = tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert_eq!(session.network, Network::Tcp);
    assert_eq!(session.inbound, InboundKind::Tun);
    assert_eq!(session.source, SocketAddr::V4(src));
    assert_eq!(session.target, Target::ip(REMOTE.into(), PORT_ECHO));

    // A segment for a connection that does not exist gets a reset.
    let stray_src = SocketAddrV4::new(APP, 52000);
    h.dev.inject(tcp_packet(stray_src, dst, TcpControl::None, 5, Some(77)));
    let reply = loop {
        let p = h.next_out().await;
        let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
        if TcpPacket::new_checked(ip.payload()).unwrap().dst_port() == 52000 {
            break p;
        }
    };
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.rst());
    assert!(tcp.verify_checksum(&REMOTE.into(), &APP.into()));
}

#[tokio::test]
async fn tcp_echo_small_and_large() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40000, remote(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;

    let session = c.session(&mut h).await;
    assert_eq!(session.source, SocketAddr::V4(SocketAddrV4::new(APP, 40000)));
    assert_eq!(session.target.host, Host::Ip(REMOTE.into()));
    assert_eq!(session.target.port, PORT_ECHO);

    assert_eq!(c.exchange(&mut h, s, b"hello", 5).await, b"hello");

    // Far more than any buffer on the way: exercises flow control both ways.
    let big = pattern(400_000);
    let echoed = c.exchange(&mut h, s, &big, big.len()).await;
    assert!(echoed == big, "echoed data differs");

    // The application closes; the handler sees end-of-stream and closes too.
    c.socket(s).close();
    c.until(&mut h, "both sides closed", |c| {
        matches!(c.socket(s).state(), tcp::State::TimeWait | tcp::State::Closed)
    })
    .await;

    // The flow is forgotten: the same address pair can connect again.
    c.sockets.remove(s);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let s2 = c.connect(40000, remote(PORT_ECHO));
    c.until(&mut h, "second handshake", |c| c.socket(s2).may_send()).await;
    assert_eq!(c.exchange(&mut h, s2, b"again", 5).await, b"again");
}

#[tokio::test]
async fn half_close_reply_after_application_fin() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40001, remote(PORT_REPLY_AT_EOF));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    c.socket(s).send_slice(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    c.socket(s).close();

    // The reply arrives after our FIN, then the handler's FIN.
    let mut got = Vec::new();
    c.until(&mut h, "reply and FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got.extend_from_slice(chunk);
                (chunk.len(), ())
            })
            .unwrap();
        }
        !s.may_recv()
    })
    .await;
    assert_eq!(got, b"got 18 bytes");
}

#[tokio::test]
async fn handler_writes_first_then_closes() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40002, remote(PORT_SOURCE));
    let mut got = Vec::new();
    c.until(&mut h, "all data and FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got.extend_from_slice(chunk);
                (chunk.len(), ())
            })
            .unwrap();
        }
        s.state() == tcp::State::CloseWait
    })
    .await;
    assert_eq!(got.len(), SOURCE_BYTES);
    assert!(got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
}

#[tokio::test]
async fn dropped_stream_closes_the_connection() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40003, remote(PORT_DROP));
    c.until(&mut h, "FIN from the stack", |c| c.socket(s).state() == tcp::State::CloseWait).await;
    // Data sent afterwards is still acknowledged, so the application can
    // finish its own close.
    c.socket(s).send_slice(&pattern(5000)).unwrap();
    c.socket(s).close();
    c.until(&mut h, "closed", |c| c.socket(s).state() == tcp::State::Closed).await;
}

#[tokio::test]
async fn many_connections_at_once() {
    let mut h = harness();
    let mut c = Client::new();
    let handles: Vec<SocketHandle> = (0..40).map(|i| c.connect(41000 + i, remote(PORT_ECHO))).collect();
    let data = pattern(20_000);
    let mut sent = vec![0usize; handles.len()];
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); handles.len()];
    let deadline = Instant::now() + Duration::from_secs(30);
    while got.iter().any(|g| g.len() < data.len()) {
        for (i, handle) in handles.iter().enumerate() {
            let s = c.socket(*handle);
            if sent[i] < data.len() && s.can_send() {
                sent[i] += s.send_slice(&data[sent[i]..]).unwrap();
            }
            while s.can_recv() {
                s.recv(|chunk| {
                    got[i].extend_from_slice(chunk);
                    (chunk.len(), ())
                })
                .unwrap();
            }
        }
        c.step(&mut h).await;
        assert!(Instant::now() < deadline, "stalled");
    }
    assert!(got.iter().all(|g| *g == data));
    // Forty distinct sessions were handed out.
    let mut ports = Vec::new();
    while let Ok(s) = h.tcp_sessions.try_recv() {
        ports.push(s.source.port());
    }
    ports.sort_unstable();
    assert_eq!(ports, (41000..41040).collect::<Vec<u16>>());
}

#[tokio::test]
async fn stopping_resets_open_connections() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40004, remote(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    h.cancel.cancel();
    c.until(&mut h, "reset", |c| c.socket(s).state() == tcp::State::Closed).await;
    assert!(h.task.await.unwrap().is_ok());
}

#[tokio::test]
async fn upload_is_delivered_in_full_when_the_connection_closes_first() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(42000, remote(PORT_LATE_READER));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    // Nine small writes in separate rounds fill the handler's queue (it is
    // not reading yet); the rest stays in the socket's receive buffer. Then
    // the application closes, the handler closes, and the socket is done
    // while it still holds data.
    let total = 9 * 1000 + 30_000;
    for _ in 0..9 {
        c.socket(s).send_slice(&pattern(1000)).unwrap();
        for _ in 0..3 {
            c.step(&mut h).await;
        }
    }
    c.socket(s).send_slice(&pattern(30_000)).unwrap();
    c.socket(s).close();
    let deadline = Instant::now() + Duration::from_secs(5);
    let got = loop {
        c.step(&mut h).await;
        if let Ok(got) = h.late_read.try_recv() {
            break got;
        }
        assert!(Instant::now() < deadline, "the handler never saw end-of-stream");
    };
    assert_eq!(got, total, "the handler must be given everything the application sent");
}

#[tokio::test]
async fn slow_reader_still_gets_everything_after_the_handler_has_gone() {
    // A short linger, so that the application's pause outlasts it.
    let mut h = harness_full(true, Duration::from_secs(60), Duration::from_millis(300));
    let mut c = Client::new();
    let s = c.connect(44000, remote(PORT_WRITE_AND_LEAVE));
    // The application stops reading; its window closes with part of the
    // data still waiting in the stack, and the handler is long gone.
    c.until(&mut h, "receive buffer full", |c| c.socket(s).recv_queue() >= 60_000).await;
    let paused = Instant::now();
    while paused.elapsed() < Duration::from_millis(1200) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.step(&mut h).await; // answers window probes, reads nothing
    }
    let mut got = 0;
    c.until(&mut h, "the rest and the FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got += chunk.len();
                (chunk.len(), ())
            })
            .unwrap();
        }
        !s.may_recv()
    })
    .await;
    assert_eq!(got, LEAVE_BYTES);
    assert_eq!(c.socket(s).state(), tcp::State::CloseWait, "ended by FIN, not by a reset");

    // With nothing left to send, an application that never closes its side
    // is reset once the linger has passed.
    c.until(&mut h, "reset after the linger", |c| c.socket(s).state() == tcp::State::Closed).await;
}

#[tokio::test]
async fn half_open_flood_does_not_lock_other_connections_out() {
    let mut h = harness();
    // One program opens as many connections as the table holds and completes none.
    for i in 0..4096u32 {
        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 10000 + i as u16);
        h.dev.inject(tcp_packet(src, remote(PORT_DROP), TcpControl::Syn, 1, None));
    }
    // Another one then connects as usual.
    let src = SocketAddrV4::new(APP, 51000);
    let dst = remote(PORT_ECHO);
    h.dev.inject(tcp_packet(src, dst, TcpControl::Syn, 1000, None));
    let reply = loop {
        let p = h.next_out().await;
        let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
        if ip.dst_addr() == APP {
            break p;
        }
    };
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst(), "the connection must be accepted, not reset");
    h.dev.inject(tcp_packet(src, dst, TcpControl::None, 1001, Some(tcp.seq_number().0.wrapping_add(1))));
    let session = tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert_eq!(session.source, SocketAddr::V4(src));
}

// ---------------------------------------------------------------------------
// UDP, DNS, ICMP, noise
// ---------------------------------------------------------------------------

#[tokio::test]
async fn udp_flood_does_not_lock_other_sockets_out() {
    let mut h = harness();
    let dst = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 9999);
    // One program uses as many sockets as the table holds.
    for i in 0..4096u32 {
        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 10000 + i as u16);
        h.dev.inject(udp_packet(src, dst, b"flood"));
    }
    // Another socket still gets an association of its own.
    let src = SocketAddrV4::new(APP, 5000);
    h.dev.inject(udp_packet(src, dst, b"hello"));
    loop {
        let (_, to, payload) = check_udp(&h.next_out().await);
        if to == src {
            assert_eq!(payload, b"hello");
            break;
        }
    }
    // The quietest association made room for it.
    let ended = tokio::time::timeout(Duration::from_secs(3), h.udp_ended.recv()).await.unwrap().unwrap();
    assert_eq!(ended, io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn udp_association_per_source_socket() {
    let mut h = harness();
    let src = SocketAddrV4::new(APP, 5000);
    let dst1 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 9999);
    let dst2 = SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 1234);

    h.dev.inject(udp_packet(src, dst1, b"ping"));
    assert_eq!(check_udp(&h.next_out().await), (dst1, src, b"ping".to_vec()));
    let session = h.udp_sessions.recv().await.unwrap();
    assert_eq!(session.network, Network::Udp);
    assert_eq!(session.inbound, InboundKind::Tun);
    assert_eq!(session.source, SocketAddr::V4(src));
    assert_eq!(session.target, Target::from(SocketAddr::V4(dst1)));

    // Another destination from the same socket: same association, and the
    // reply's source is that destination.
    h.dev.inject(udp_packet(src, dst2, b"pong"));
    assert_eq!(check_udp(&h.next_out().await), (dst2, src, b"pong".to_vec()));
    assert!(h.udp_sessions.try_recv().is_err());

    // Another source socket: a new association.
    let src2 = SocketAddrV4::new(APP, 5001);
    h.dev.inject(udp_packet(src2, dst1, b"x"));
    assert_eq!(check_udp(&h.next_out().await), (dst1, src2, b"x".to_vec()));
    assert_eq!(h.udp_sessions.recv().await.unwrap().source, SocketAddr::V4(src2));

    // A reply "from" a domain cannot be shown to the application: dropped.
    h.dev.inject(udp_packet(src, dst1, b"domain"));
    h.expect_silence().await;

    // A reply too large for one packet comes back as fragments.
    let big = pattern(3000);
    h.dev.inject(udp_packet(src, dst1, b"big"));
    let mut datagram = Vec::new();
    loop {
        let p = h.next_out().await;
        let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
        assert!(ip.verify_checksum() && p.len() <= 1500);
        datagram.extend_from_slice(ip.payload());
        if !ip.more_frags() {
            break;
        }
    }
    assert_eq!(UdpPacket::new_checked(&datagram[..]).unwrap().payload(), &big[..]);
}

#[tokio::test]
async fn udp_association_ends_when_idle() {
    let mut h = harness_with(true, Duration::from_millis(200));
    let src = SocketAddrV4::new(APP, 5000);
    let dst = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 9999);
    h.dev.inject(udp_packet(src, dst, b"one"));
    h.next_out().await;
    h.udp_sessions.recv().await.unwrap();

    let started = Instant::now();
    let kind = tokio::time::timeout(Duration::from_secs(3), h.udp_ended.recv()).await.unwrap().unwrap();
    assert_eq!(kind, io::ErrorKind::TimedOut);
    assert!(started.elapsed() >= Duration::from_millis(150));

    // The same socket speaking again starts a fresh association.
    h.dev.inject(udp_packet(src, dst, b"two"));
    assert_eq!(check_udp(&h.next_out().await).2, b"two");
    h.udp_sessions.recv().await.unwrap();
}

fn dns_query(name: &str) -> Vec<u8> {
    use ferry_dns::message::{build_query, Question, CLASS_IN, TYPE_A};
    build_query(0x7777, &Question { name: name.into(), qtype: TYPE_A, qclass: CLASS_IN }).unwrap()
}

#[tokio::test]
async fn dns_is_hijacked_on_port_53() {
    let mut h = harness();
    let src = SocketAddrV4::new(APP, 6000);
    // Whatever server the application asks, the answer comes "from" it.
    let server = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 53);
    h.dev.inject(udp_packet(src, server, &dns_query("www.example.com")));
    let (from, to, payload) = check_udp(&h.next_out().await);
    assert_eq!((from, to), (server, src));
    let answer = ferry_dns::message::parse_response(&payload).unwrap();
    assert_eq!(answer.id, 0x7777);
    assert_eq!(answer.addrs.len(), 1);
    assert!(h.dns.is_fake_ip(answer.addrs[0]));
    assert_eq!(h.dns.fake_to_domain(answer.addrs[0]).as_deref(), Some("www.example.com"));
    // The handler never saw it.
    assert!(h.udp_sessions.try_recv().is_err());

    // Not a DNS message: dropped, and still not passed on.
    h.dev.inject(udp_packet(src, server, b"junk"));
    h.expect_silence().await;
    assert!(h.udp_sessions.try_recv().is_err());
}

#[tokio::test]
async fn dns_reaches_the_handler_when_hijack_is_off() {
    let mut h = harness_with(false, Duration::from_secs(60));
    let src = SocketAddrV4::new(APP, 6000);
    let server = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 53);
    let query = dns_query("www.example.com");
    h.dev.inject(udp_packet(src, server, &query));
    // The test handler echoes.
    assert_eq!(check_udp(&h.next_out().await), (server, src, query));
    assert_eq!(h.udp_sessions.recv().await.unwrap().target.port, 53);
}

#[tokio::test]
async fn ping_to_any_address_is_answered() {
    let mut h = harness();
    let caps = ChecksumCapabilities::default();
    let icmp = Icmpv4Repr::EchoRequest { ident: 42, seq_no: 7, data: b"abcdefgh" };
    let ip = Ipv4Repr {
        src_addr: APP,
        dst_addr: REMOTE,
        next_header: IpProtocol::Icmp,
        payload_len: icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip.buffer_len() + icmp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut buf[..]), &caps);
    icmp.emit(&mut Icmpv4Packet::new_unchecked(&mut buf[ip.buffer_len()..]), &caps);
    h.dev.inject(buf);

    let reply = h.next_out().await;
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    assert!(ip.verify_checksum());
    assert_eq!((ip.src_addr(), ip.dst_addr()), (REMOTE, APP));
    let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(
        Icmpv4Repr::parse(&icmp, &caps).unwrap(),
        Icmpv4Repr::EchoReply { ident: 42, seq_no: 7, data: b"abcdefgh" }
    );
}

#[tokio::test]
async fn noise_is_ignored_and_the_stack_survives() {
    let mut h = harness();
    let src = SocketAddrV4::new(APP, 7000);
    let dst = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 9999);

    h.dev.inject(vec![]);
    h.dev.inject(vec![0x45]);
    h.dev.inject(vec![0x60; 60]); // IPv6
    h.dev.inject(vec![0xff; 100]);
    // A fragment (more-fragments flag set).
    let mut fragment = udp_packet(src, dst, b"fragment");
    fragment[6] |= 0x20;
    h.dev.inject(fragment);
    // Multicast and broadcast destinations.
    h.dev.inject(udp_packet(src, SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353), b"mdns"));
    h.dev.inject(udp_packet(src, SocketAddrV4::new(Ipv4Addr::BROADCAST, 67), b"dhcp"));
    // Truncated UDP and TCP headers.
    let mut short = udp_packet(src, dst, b"");
    short.truncate(24);
    short[2..4].copy_from_slice(&24u16.to_be_bytes());
    h.dev.inject(short);
    let mut short_tcp = tcp_packet(src, dst, TcpControl::Syn, 1, None);
    short_tcp.truncate(30);
    short_tcp[2..4].copy_from_slice(&30u16.to_be_bytes());
    h.dev.inject(short_tcp);
    // An unknown protocol (GRE).
    let mut gre = udp_packet(src, dst, b"gre");
    gre[9] = 47;
    h.dev.inject(gre);

    h.expect_silence().await;
    assert!(h.udp_sessions.try_recv().is_err());
    assert!(h.tcp_sessions.try_recv().is_err());

    // Still working.
    h.dev.inject(udp_packet(src, dst, b"alive"));
    assert_eq!(check_udp(&h.next_out().await).2, b"alive");
    assert!(!h.task.is_finished());
    let _ = packet::parse_ipv4(&[]);
}

// ---------------------------------------------------------------------------
// Flows from foreign source addresses (strict mode's record of steered flows)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SeenFlows(Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>);

impl FlowObserver for SeenFlows {
    fn foreign_source(&self, source: Ipv4Addr, destination: Ipv4Addr) {
        self.0.lock().unwrap().push((source, destination));
    }
}

#[tokio::test]
async fn flows_from_foreign_sources_are_reported() {
    let seen = Arc::new(SeenFlows::default());
    let mut h = harness_observed(true, Duration::from_secs(60), Duration::from_secs(30), Some(seen.clone()));
    let own = Ipv4Addr::new(198, 18, 0, 1);
    let udp_dst = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 9999);

    // Routed traffic has the device's own address as its source: not
    // reported.
    h.dev.inject(udp_packet(SocketAddrV4::new(own, 5000), udp_dst, b"routed"));
    assert_eq!(check_udp(&h.next_out().await).2, b"routed");
    assert!(seen.0.lock().unwrap().is_empty());

    // A packet with another source (as a route-to rule delivers it): every
    // UDP packet is reported.
    let foreign = SocketAddrV4::new(APP, 5000);
    h.dev.inject(udp_packet(foreign, udp_dst, b"one"));
    assert_eq!(check_udp(&h.next_out().await).2, b"one");
    h.dev.inject(udp_packet(foreign, udp_dst, b"two"));
    assert_eq!(check_udp(&h.next_out().await).2, b"two");
    assert_eq!(*seen.0.lock().unwrap(), vec![(APP, *udp_dst.ip()); 2]);
    seen.0.lock().unwrap().clear();

    // TCP: the opening segment is reported, the rest is not.
    let src = SocketAddrV4::new(APP, 51000);
    let dst = remote(PORT_ECHO);
    h.dev.inject(tcp_packet(src, dst, TcpControl::Syn, 1000, None));
    let reply = h.next_out().await;
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    let server_seq = TcpPacket::new_checked(ip.payload()).unwrap().seq_number().0;
    h.dev.inject(tcp_packet(src, dst, TcpControl::None, 1001, Some(server_seq.wrapping_add(1))));
    tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert_eq!(*seen.0.lock().unwrap(), vec![(APP, REMOTE)]);
    h.cancel.cancel();
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

fn remote6(port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(REMOTE6, port, 0, 0)
}

fn app6(port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(APP6, port, 0, 0)
}

/// An IPv6 packet carrying `payload` as protocol `next_header`.
fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: IpProtocol, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let ip = Ipv6Repr { src_addr: src, dst_addr: dst, next_header, payload_len: payload.len(), hop_limit };
    let mut buf = vec![0u8; ip.buffer_len() + payload.len()];
    ip.emit(&mut Ipv6Packet::new_unchecked(&mut buf[..]));
    buf[ip.buffer_len()..].copy_from_slice(payload);
    buf
}

fn tcp_packet6(src: SocketAddrV6, dst: SocketAddrV6, control: TcpControl, seq: i32, ack: Option<i32>) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let tcp = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack.map(TcpSeqNumber),
        window_len: 65535,
        window_scale: None,
        max_seg_size: if control == TcpControl::Syn { Some(1440) } else { None },
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let mut segment = vec![0u8; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut segment[..]),
        &IpAddress::Ipv6(*src.ip()),
        &IpAddress::Ipv6(*dst.ip()),
        &caps,
    );
    ipv6_packet(*src.ip(), *dst.ip(), IpProtocol::Tcp, 64, &segment)
}

fn icmp6_packet(src: Ipv6Addr, dst: Ipv6Addr, hop_limit: u8, icmp: &Icmpv6Repr) -> Vec<u8> {
    let mut body = vec![0u8; icmp.buffer_len()];
    icmp.emit(&src, &dst, &mut Icmpv6Packet::new_unchecked(&mut body[..]), &ChecksumCapabilities::default());
    ipv6_packet(src, dst, IpProtocol::Icmpv6, hop_limit, &body)
}

/// An ICMPv6 message of type `kind` with `body` after the checksum, its
/// checksum filled in. For the neighbour discovery messages smoltcp only
/// builds on an Ethernet medium.
fn icmp6_raw(src: Ipv6Addr, dst: Ipv6Addr, hop_limit: u8, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut msg = vec![kind, 0, 0, 0];
    msg.extend_from_slice(body);
    let mut acc: u32 = 0;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            acc += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(msg.len() as u32).to_be_bytes());
    add(&[0, 0, 0, 58]);
    add(&msg);
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    msg[2..4].copy_from_slice(&(!(acc as u16)).to_be_bytes());
    ipv6_packet(src, dst, IpProtocol::Icmpv6, hop_limit, &msg)
}

/// Checks the UDP checksum of an unfragmented IPv6 datagram and returns
/// (src, dst, payload).
fn check_udp6(packet: &[u8]) -> (SocketAddrV6, SocketAddrV6, Vec<u8>) {
    let ip = Ipv6Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    assert_eq!(ip.payload_len() as usize + 40, packet.len());
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    (
        SocketAddrV6::new(ip.src_addr(), udp.src_port(), 0, 0),
        SocketAddrV6::new(ip.dst_addr(), udp.dst_port(), 0, 0),
        udp.payload().to_vec(),
    )
}

/// The TCP segment in an IPv6 packet from the stack, its checksum checked.
fn tcp6_of(packet: &[u8]) -> (Ipv6Addr, Ipv6Addr, TcpPacket<&[u8]>) {
    let ip = Ipv6Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    let tcp = TcpPacket::new_checked(&packet[40..]).unwrap();
    assert!(tcp.verify_checksum(&src.into(), &dst.into()));
    (src, dst, tcp)
}

#[tokio::test]
async fn ipv6_syn_is_answered_and_stray_segments_are_reset() {
    let mut h = harness();
    let src = app6(51000);
    let dst = remote6(PORT_ECHO);

    h.dev.inject(tcp_packet6(src, dst, TcpControl::Syn, 1000, None));
    let reply = h.next_out().await;
    let (from, to, tcp) = tcp6_of(&reply);
    // The answer claims to come from the remote host the application dialled.
    assert_eq!((from, to), (REMOTE6, APP6));
    assert_eq!((tcp.src_port(), tcp.dst_port()), (PORT_ECHO, 51000));
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    assert_eq!(tcp.ack_number(), TcpSeqNumber(1001));
    // The MSS leaves room for the larger IPv6 header.
    let server_seq = tcp.seq_number().0;

    assert!(h.tcp_sessions.try_recv().is_err());
    h.dev.inject(tcp_packet6(src, dst, TcpControl::None, 1001, Some(server_seq.wrapping_add(1))));
    let session = tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert_eq!(session.network, Network::Tcp);
    assert_eq!(session.inbound, InboundKind::Tun);
    assert_eq!(session.source, SocketAddr::V6(src));
    assert_eq!(session.target, Target::ip(REMOTE6.into(), PORT_ECHO));

    // A segment for a connection that does not exist gets a reset.
    h.dev.inject(tcp_packet6(app6(52000), dst, TcpControl::None, 5, Some(77)));
    let reply = loop {
        let p = h.next_out().await;
        if tcp6_of(&p).2.dst_port() == 52000 {
            break p;
        }
    };
    assert!(tcp6_of(&reply).2.rst());
}

#[tokio::test]
async fn ipv6_tcp_echo_small_and_large_then_close() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40000, remote6(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;

    let session = c.session(&mut h).await;
    assert_eq!(session.source, SocketAddr::V6(app6(40000)));
    assert_eq!(session.target.host, Host::Ip(REMOTE6.into()));
    assert_eq!(session.target.port, PORT_ECHO);

    assert_eq!(c.exchange(&mut h, s, b"hello", 5).await, b"hello");
    let big = pattern(400_000);
    let echoed = c.exchange(&mut h, s, &big, big.len()).await;
    assert!(echoed == big, "echoed data differs");

    c.socket(s).close();
    c.until(&mut h, "both sides closed", |c| {
        matches!(c.socket(s).state(), tcp::State::TimeWait | tcp::State::Closed)
    })
    .await;

    // The flow is forgotten: the same address pair can connect again.
    c.sockets.remove(s);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let s2 = c.connect(40000, remote6(PORT_ECHO));
    c.until(&mut h, "second handshake", |c| c.socket(s2).may_send()).await;
    assert_eq!(c.exchange(&mut h, s2, b"again", 5).await, b"again");
}

#[tokio::test]
async fn ipv6_handler_writes_first_and_half_close_works() {
    let mut h = harness();
    let mut c = Client::new();
    // The handler sends everything, then FIN.
    let s = c.connect(40002, remote6(PORT_SOURCE));
    let mut got = Vec::new();
    c.until(&mut h, "all data and FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got.extend_from_slice(chunk);
                (chunk.len(), ())
            })
            .unwrap();
        }
        s.state() == tcp::State::CloseWait
    })
    .await;
    assert_eq!(got.len(), SOURCE_BYTES);
    assert!(got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));

    // The application half-closes and still gets the reply.
    let s = c.connect(40001, remote6(PORT_REPLY_AT_EOF));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    c.socket(s).send_slice(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    c.socket(s).close();
    let mut got = Vec::new();
    c.until(&mut h, "reply and FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got.extend_from_slice(chunk);
                (chunk.len(), ())
            })
            .unwrap();
        }
        !s.may_recv()
    })
    .await;
    assert_eq!(got, b"got 18 bytes");
}

#[tokio::test]
async fn ipv6_tcp_from_the_device_address() {
    // What the split routes deliver: the kernel picks the device's own IPv6
    // address as the source.
    let mut h = harness();
    let mut c = Client::with_addr6(OWN6);
    let s = c.connect(40010, remote6(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    assert_eq!(c.session(&mut h).await.source, SocketAddr::V6(SocketAddrV6::new(OWN6, 40010, 0, 0)));
    assert_eq!(c.exchange(&mut h, s, b"own", 3).await, b"own");
    // And to an address in the device's own network (a fake IPv6 address).
    let fake = SocketAddrV6::new(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0x55), 443, 0, 0);
    let s = c.connect(40011, fake);
    c.until(&mut h, "handshake to a fake address", |c| c.socket(s).may_send()).await;
    let session = c.session(&mut h).await;
    assert_eq!(session.target, Target::from(SocketAddr::V6(fake)));
    assert_eq!(c.exchange(&mut h, s, b"fake", 4).await, b"fake");
}

#[tokio::test]
async fn ipv6_dropped_stream_and_stop_reset_connections() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(40003, remote6(PORT_DROP));
    c.until(&mut h, "FIN from the stack", |c| c.socket(s).state() == tcp::State::CloseWait).await;
    c.socket(s).send_slice(&pattern(5000)).unwrap();
    c.socket(s).close();
    c.until(&mut h, "closed", |c| c.socket(s).state() == tcp::State::Closed).await;

    let s = c.connect(40004, remote6(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    h.cancel.cancel();
    c.until(&mut h, "reset", |c| c.socket(s).state() == tcp::State::Closed).await;
    assert!(h.task.await.unwrap().is_ok());
}

#[tokio::test]
async fn ipv6_slow_reader_gets_everything_and_is_reset_after_the_linger() {
    let mut h = harness_full(true, Duration::from_secs(60), Duration::from_millis(300));
    let mut c = Client::new();
    let s = c.connect(44000, remote6(PORT_WRITE_AND_LEAVE));
    c.until(&mut h, "receive buffer full", |c| c.socket(s).recv_queue() >= 60_000).await;
    let paused = Instant::now();
    while paused.elapsed() < Duration::from_millis(1200) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.step(&mut h).await;
    }
    let mut got = 0;
    c.until(&mut h, "the rest and the FIN", |c| {
        let s = c.socket(s);
        while s.can_recv() {
            s.recv(|chunk| {
                got += chunk.len();
                (chunk.len(), ())
            })
            .unwrap();
        }
        !s.may_recv()
    })
    .await;
    assert_eq!(got, LEAVE_BYTES);
    assert_eq!(c.socket(s).state(), tcp::State::CloseWait, "ended by FIN, not by a reset");
    c.until(&mut h, "reset after the linger", |c| c.socket(s).state() == tcp::State::Closed).await;
}

#[tokio::test]
async fn ipv6_udp_round_trip() {
    let mut h = harness();
    let src = app6(5000);
    let dst1 = remote6(9999);
    let dst2 = SocketAddrV6::new("2001:4860:4860::8844".parse().unwrap(), 1234, 0, 0);

    h.dev.inject(packet::tests::udp_packet6(src, dst1, b"ping"));
    assert_eq!(check_udp6(&h.next_out().await), (dst1, src, b"ping".to_vec()));
    let session = h.udp_sessions.recv().await.unwrap();
    assert_eq!(session.network, Network::Udp);
    assert_eq!(session.inbound, InboundKind::Tun);
    assert_eq!(session.source, SocketAddr::V6(src));
    assert_eq!(session.target, Target::from(SocketAddr::V6(dst1)));

    // Another destination from the same socket: same association.
    h.dev.inject(packet::tests::udp_packet6(src, dst2, b"pong"));
    assert_eq!(check_udp6(&h.next_out().await), (dst2, src, b"pong".to_vec()));
    assert!(h.udp_sessions.try_recv().is_err());

    // Another source socket: a new association.
    let src2 = app6(5001);
    h.dev.inject(packet::tests::udp_packet6(src2, dst1, b"x"));
    assert_eq!(check_udp6(&h.next_out().await), (dst1, src2, b"x".to_vec()));
    assert_eq!(h.udp_sessions.recv().await.unwrap().source, SocketAddr::V6(src2));

    // A reply "from" a domain cannot be shown to the application: dropped.
    h.dev.inject(packet::tests::udp_packet6(src, dst1, b"domain"));
    h.expect_silence().await;

    // A reply too large for one packet comes back as IPv6 fragments.
    let big = pattern(3000);
    h.dev.inject(packet::tests::udp_packet6(src, dst1, b"big"));
    let mut datagram = Vec::new();
    loop {
        let p = h.next_out().await;
        assert!(p.len() <= 1500);
        let ip = Ipv6Packet::new_checked(&p[..]).unwrap();
        assert_eq!(ip.next_header(), IpProtocol::Ipv6Frag);
        let frag = &ip.payload()[..8];
        assert_eq!(u16::from_be_bytes([frag[2], frag[3]]) as usize & !7, datagram.len());
        datagram.extend_from_slice(&ip.payload()[8..]);
        if frag[3] & 1 == 0 {
            break;
        }
    }
    let udp = UdpPacket::new_checked(&datagram[..]).unwrap();
    assert!(udp.verify_checksum(&(*dst1.ip()).into(), &(*src.ip()).into()));
    assert_eq!(udp.payload(), &big[..]);
}

#[tokio::test]
async fn ipv6_udp_association_ends_when_idle() {
    let mut h = harness_with(true, Duration::from_millis(200));
    let src = app6(5000);
    let dst = remote6(9999);
    h.dev.inject(packet::tests::udp_packet6(src, dst, b"one"));
    h.next_out().await;
    h.udp_sessions.recv().await.unwrap();
    let started = Instant::now();
    let kind = tokio::time::timeout(Duration::from_secs(3), h.udp_ended.recv()).await.unwrap().unwrap();
    assert_eq!(kind, io::ErrorKind::TimedOut);
    assert!(started.elapsed() >= Duration::from_millis(150));
    h.dev.inject(packet::tests::udp_packet6(src, dst, b"two"));
    assert_eq!(check_udp6(&h.next_out().await).2, b"two");
    h.udp_sessions.recv().await.unwrap();
}

#[tokio::test]
async fn ipv6_dns_is_hijacked_on_port_53() {
    use ferry_dns::message::{build_query, parse_response, Question, CLASS_IN, TYPE_AAAA};
    let dns = DnsConfig {
        ipv6_policy: Some(ferry_dns::Ipv6Policy::Proxy),
        fake_ip_range6: Some("fdfe:dcba:9876::/64".into()),
        ..DnsConfig::default()
    };
    let mut h = harness_v6(true, Duration::from_secs(60), Duration::from_secs(30), None, true, dns);
    let src = app6(6000);
    let server = SocketAddrV6::new("2001:4860:4860::8888".parse().unwrap(), 53, 0, 0);
    let query = build_query(0x6666, &Question { name: "www.example.com".into(), qtype: TYPE_AAAA, qclass: CLASS_IN })
        .unwrap();
    h.dev.inject(packet::tests::udp_packet6(src, server, &query));
    let (from, to, payload) = check_udp6(&h.next_out().await);
    assert_eq!((from, to), (server, src));
    let answer = parse_response(&payload).unwrap();
    assert_eq!(answer.id, 0x6666);
    assert_eq!(answer.addrs.len(), 1);
    assert!(answer.addrs[0].is_ipv6() && h.dns.is_fake_ip(answer.addrs[0]));
    assert_eq!(h.dns.fake_to_domain(answer.addrs[0]).as_deref(), Some("www.example.com"));
    assert!(h.udp_sessions.try_recv().is_err());

    // A over IPv6 transport, too.
    h.dev.inject(packet::tests::udp_packet6(src, server, &dns_query("www.example.org")));
    let answer = parse_response(&check_udp6(&h.next_out().await).2).unwrap();
    assert!(answer.addrs[0].is_ipv4() && h.dns.is_fake_ip(answer.addrs[0]));
}

#[tokio::test]
async fn ipv4_and_ipv6_at_once() {
    let mut h = harness();
    let mut c = Client::new();
    // Ten connections of each family, interleaved, with the same local ports.
    let mut handles = Vec::new();
    for i in 0..10u16 {
        handles.push(c.connect(43000 + i, remote(PORT_ECHO)));
        handles.push(c.connect(43000 + i, remote6(PORT_ECHO)));
    }
    let data = pattern(30_000);
    let mut sent = vec![0usize; handles.len()];
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); handles.len()];
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut udp_round = 0u16;
    while got.iter().any(|g| g.len() < data.len()) {
        for (i, handle) in handles.iter().enumerate() {
            let s = c.socket(*handle);
            if sent[i] < data.len() && s.can_send() {
                sent[i] += s.send_slice(&data[sent[i]..]).unwrap();
            }
            while s.can_recv() {
                s.recv(|chunk| {
                    got[i].extend_from_slice(chunk);
                    (chunk.len(), ())
                })
                .unwrap();
            }
        }
        // UDP of both families from the same port number alongside.
        if udp_round < 5 {
            h.dev.inject(udp_packet(SocketAddrV4::new(APP, 7000), SocketAddrV4::new(REMOTE, 53000), b"v4"));
            h.dev.inject(packet::tests::udp_packet6(app6(7000), remote6(53000), b"v6"));
            udp_round += 1;
        }
        c.step(&mut h).await;
        assert!(Instant::now() < deadline, "stalled");
    }
    assert!(got.iter().all(|g| *g == data));

    let mut sources = Vec::new();
    while let Ok(s) = h.tcp_sessions.try_recv() {
        sources.push(s.source);
    }
    assert_eq!(sources.len(), 20);
    assert_eq!(sources.iter().filter(|s| s.is_ipv6()).count(), 10);
    // Two UDP associations: one per family, although the port is the same.
    let mut udp = Vec::new();
    while let Ok(s) = h.udp_sessions.try_recv() {
        udp.push(s.source);
    }
    udp.sort();
    assert_eq!(udp, vec![SocketAddr::V4(SocketAddrV4::new(APP, 7000)), SocketAddr::V6(app6(7000))]);
}

#[tokio::test]
async fn ipv6_half_open_flood_does_not_lock_other_connections_out() {
    let mut h = harness();
    // One program fills the whole table (shared by both families) with
    // IPv6 connections it never completes.
    for i in 0..4096u32 {
        let src = SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x77), 10000 + i as u16, 0, 0);
        h.dev.inject(tcp_packet6(src, remote6(PORT_DROP), TcpControl::Syn, 1, None));
    }
    // An IPv6 connection and an IPv4 one are still accepted.
    let src = app6(51000);
    let dst = remote6(PORT_ECHO);
    h.dev.inject(tcp_packet6(src, dst, TcpControl::Syn, 1000, None));
    let reply = loop {
        let p = h.next_out().await;
        if p[0] >> 4 == 6 && tcp6_of(&p).1 == APP6 {
            break p;
        }
    };
    let (_, _, tcp) = tcp6_of(&reply);
    assert!(tcp.syn() && tcp.ack() && !tcp.rst(), "the connection must be accepted, not reset");
    h.dev.inject(tcp_packet6(src, dst, TcpControl::None, 1001, Some(tcp.seq_number().0.wrapping_add(1))));
    let session = tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert_eq!(session.source, SocketAddr::V6(src));

    let src4 = SocketAddrV4::new(APP, 51001);
    h.dev.inject(tcp_packet(src4, remote(PORT_ECHO), TcpControl::Syn, 1000, None));
    let reply = loop {
        let p = h.next_out().await;
        if p[0] >> 4 == 4 && Ipv4Packet::new_checked(&p[..]).unwrap().dst_addr() == APP {
            break p;
        }
    };
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
}

#[tokio::test]
async fn ipv6_udp_flood_does_not_lock_other_sockets_out() {
    let mut h = harness();
    let dst = remote6(9999);
    for i in 0..4096u32 {
        let src = SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x77), 10000 + i as u16, 0, 0);
        h.dev.inject(packet::tests::udp_packet6(src, dst, b"flood"));
    }
    let src = app6(5000);
    h.dev.inject(packet::tests::udp_packet6(src, dst, b"hello"));
    loop {
        let (_, to, payload) = check_udp6(&h.next_out().await);
        if to == src {
            assert_eq!(payload, b"hello");
            break;
        }
    }
    let ended = tokio::time::timeout(Duration::from_secs(3), h.udp_ended.recv()).await.unwrap().unwrap();
    assert_eq!(ended, io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn ipv6_ping_is_answered_and_neighbour_discovery_is_not() {
    let mut h = harness();
    let caps = ChecksumCapabilities::default();
    for dst in [REMOTE6, OWN6] {
        let echo = Icmpv6Repr::EchoRequest { ident: 42, seq_no: 7, data: b"abcdefgh" };
        h.dev.inject(icmp6_packet(APP6, dst, 64, &echo));
        let reply = h.next_out().await;
        let ip = Ipv6Packet::new_checked(&reply[..]).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (dst, APP6));
        let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(
            Icmpv6Repr::parse(&ip.src_addr(), &ip.dst_addr(), &icmp, &caps).unwrap(),
            Icmpv6Repr::EchoReply { ident: 42, seq_no: 7, data: b"abcdefgh" }
        );
    }

    // What the kernel sends on an interface that gets an IPv6 address:
    // duplicate address detection for that very address (from ::), a
    // neighbour solicitation, a router solicitation, an MLD report. None of
    // it is answered; an answer to the first would make the kernel give up
    // its address.
    let solicited = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1);
    let mut ns = vec![0u8; 4];
    ns.extend_from_slice(&OWN6.octets());
    h.dev.inject(icmp6_raw(Ipv6Addr::UNSPECIFIED, solicited, 255, 135, &ns));
    let fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x99);
    h.dev.inject(icmp6_raw(fe80, solicited, 255, 135, &ns));
    h.dev.inject(icmp6_raw(fe80, OWN6, 255, 135, &ns));
    h.dev.inject(icmp6_raw(fe80, Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2), 255, 133, &[0; 4]));
    let mld = [143u8, 0, 0, 0, 0, 0, 0, 0];
    h.dev.inject(ipv6_packet(fe80, Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16), IpProtocol::Icmpv6, 1, &mld));
    // An echo request to a multicast group is not answered either.
    let echo = Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"" };
    h.dev.inject(icmp6_packet(APP6, Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 64, &echo));
    h.expect_silence().await;
}

#[tokio::test]
async fn ipv6_is_dropped_when_off() {
    let mut h = harness_v6(true, Duration::from_secs(60), Duration::from_secs(30), None, false, DnsConfig::default());
    h.dev.inject(packet::tests::udp_packet6(app6(5000), remote6(9999), b"v6"));
    h.dev.inject(tcp_packet6(app6(51000), remote6(PORT_ECHO), TcpControl::Syn, 1, None));
    let echo = Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"" };
    h.dev.inject(icmp6_packet(APP6, REMOTE6, 64, &echo));
    h.expect_silence().await;
    assert!(h.udp_sessions.try_recv().is_err());
    assert!(h.tcp_sessions.try_recv().is_err());
    // IPv4 as usual.
    let src = SocketAddrV4::new(APP, 5000);
    let dst = SocketAddrV4::new(REMOTE, 9999);
    h.dev.inject(udp_packet(src, dst, b"v4"));
    assert_eq!(check_udp(&h.next_out().await), (dst, src, b"v4".to_vec()));
}

#[tokio::test]
async fn ipv6_flows_are_never_reported_to_the_observer() {
    let seen = Arc::new(SeenFlows::default());
    let mut h = harness_observed(true, Duration::from_secs(60), Duration::from_secs(30), Some(seen.clone()));
    h.dev.inject(packet::tests::udp_packet6(app6(5000), remote6(9999), b"one"));
    assert_eq!(check_udp6(&h.next_out().await).2, b"one");
    let src = app6(51000);
    h.dev.inject(tcp_packet6(src, remote6(PORT_ECHO), TcpControl::Syn, 1000, None));
    let server_seq = tcp6_of(&h.next_out().await).2.seq_number().0;
    h.dev.inject(tcp_packet6(src, remote6(PORT_ECHO), TcpControl::None, 1001, Some(server_seq.wrapping_add(1))));
    tokio::time::timeout(Duration::from_secs(3), h.tcp_sessions.recv()).await.unwrap().unwrap();
    assert!(seen.0.lock().unwrap().is_empty());
}

/// A small deterministic generator, so a failure can be replayed.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[tokio::test]
async fn malformed_ipv6_packets_do_not_panic() {
    let mut h = harness();
    let src = app6(7000);
    let dst = remote6(9999);

    // Hand-made oddities first.
    let udp = packet::tests::udp_packet6(src, dst, b"payload");
    let mut fragment = udp.clone();
    fragment[6] = 44; // a Fragment header in front
    let mut hop_by_hop = udp.clone();
    hop_by_hop[6] = 0;
    let mut short_payload_len = udp.clone();
    short_payload_len[4..6].copy_from_slice(&3u16.to_be_bytes()); // shorter than a UDP header
    let mut long_payload_len = udp.clone();
    long_payload_len[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut from_unspecified = udp.clone();
    from_unspecified[8..24].fill(0);
    let mut from_multicast = udp.clone();
    from_multicast[8] = 0xff;
    let to_link_local =
        packet::tests::udp_packet6(src, SocketAddrV6::new("fe80::1".parse().unwrap(), 9999, 0, 0), b"ll");
    let to_multicast =
        packet::tests::udp_packet6(src, SocketAddrV6::new("ff02::fb".parse().unwrap(), 5353, 0, 0), b"mdns");
    let to_port_zero = packet::tests::udp_packet6(src, remote6(0), b"zero");
    let syn_to_multicast = tcp_packet6(src, SocketAddrV6::new("ff05::1".parse().unwrap(), 80, 0, 0), TcpControl::Syn, 1, None);
    let mut short_tcp = tcp_packet6(src, remote6(80), TcpControl::Syn, 1, None);
    short_tcp.truncate(40 + 12);
    short_tcp[4..6].copy_from_slice(&12u16.to_be_bytes());
    let empty_icmp = ipv6_packet(APP6, REMOTE6, IpProtocol::Icmpv6, 64, &[]);
    let gre = ipv6_packet(APP6, REMOTE6, IpProtocol::Unknown(47), 64, b"gre");
    for p in [
        vec![0x60],
        vec![0x60; 39],
        vec![0x60; 40],
        vec![0x6f; 200],
        fragment,
        hop_by_hop,
        short_payload_len,
        long_payload_len,
        from_unspecified,
        from_multicast,
        to_link_local,
        to_multicast,
        to_port_zero,
        syn_to_multicast,
        short_tcp,
        empty_icmp,
        gre,
    ] {
        h.dev.inject(p);
    }
    h.expect_silence().await;
    assert!(h.udp_sessions.try_recv().is_err());
    assert!(h.tcp_sessions.try_recv().is_err());

    // Then random damage to valid packets of every kind the stack handles.
    let echo = Icmpv6Repr::EchoRequest { ident: 9, seq_no: 9, data: b"fuzz" };
    let seeds = [
        packet::tests::udp_packet6(src, dst, b"fuzz me please"),
        tcp_packet6(src, remote6(PORT_ECHO), TcpControl::Syn, 1, None),
        tcp_packet6(src, remote6(PORT_ECHO), TcpControl::None, 2, Some(3)),
        icmp6_packet(APP6, REMOTE6, 64, &echo),
        packet::tests::udp_packet6(src, SocketAddrV6::new(REMOTE6, 53, 0, 0), &dns_query("fuzz.example")),
    ];
    let mut rng = Lcg(0x6006_1e55);
    for round in 0..5000 {
        let mut p = seeds[round % seeds.len()].clone();
        match rng.below(4) {
            0 => p.truncate(rng.below(p.len() + 1)),
            1 => {
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(p.len());
                    p[at] = rng.next() as u8;
                }
            }
            2 => {
                // Damage the header fields the parsers look at.
                let at = [4, 5, 6, 40, 41, 44, 45, 53][rng.below(8)];
                if at < p.len() {
                    p[at] = rng.next() as u8;
                }
            }
            _ => p.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
        }
        // Keep it an IPv6 packet for the most part.
        if !p.is_empty() && rng.below(10) != 0 {
            p[0] = 0x60 | (p[0] & 0x0f);
        }
        h.dev.inject(p);
        if round % 256 == 0 {
            tokio::task::yield_now().await;
        }
    }
    // Let it all be processed; replies (resets, echoes) may come out.
    tokio::time::sleep(Duration::from_millis(300)).await;
    while h.out.try_recv().is_ok() {}
    assert!(!h.task.is_finished(), "the stack must survive");

    // Still working, for both families.
    h.dev.inject(packet::tests::udp_packet6(app6(7100), dst, b"alive6"));
    loop {
        let p = h.next_out().await;
        if p[0] >> 4 == 6 && Ipv6Packet::new_checked(&p[..]).unwrap().next_header() == IpProtocol::Udp {
            let (_, to, payload) = check_udp6(&p);
            if to == app6(7100) {
                assert_eq!(payload, b"alive6");
                break;
            }
        }
    }
    let src4 = SocketAddrV4::new(APP, 7100);
    h.dev.inject(udp_packet(src4, SocketAddrV4::new(REMOTE, 9999), b"alive4"));
    loop {
        let p = h.next_out().await;
        if p[0] >> 4 == 4 {
            let (_, to, payload) = check_udp(&p);
            if to == src4 {
                assert_eq!(payload, b"alive4");
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Benchmarks (11.1, 11.6, 11.15): throughput, memory and CPU of the stack with
// the in-memory device. Run one at a time, in release mode:
//
//   cargo test --release -p ferry-tun --lib -- --ignored --nocapture --test-threads=1 bench_
//
// The client (a second smoltcp) and the echo handler run in the same process
// and on the same thread, so every figure includes their share; the numbers
// are for comparing versions of the stack, not absolute costs.
// ---------------------------------------------------------------------------

/// This process's physical footprint, the figure Activity Monitor shows.
fn footprint() -> u64 {
    // SAFETY: the buffer is a zeroed rusage_info_v2, which is what flavor
    // RUSAGE_INFO_V2 writes; the call only fills it.
    unsafe {
        let mut info: libc::rusage_info_v2 = std::mem::zeroed();
        let ptr = &mut info as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t;
        if libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V2, ptr) == 0 {
            return info.ri_phys_footprint;
        }
    }
    0
}

/// CPU time (user + system) this process has used.
fn cpu_time() -> Duration {
    // SAFETY: getrusage fills the zeroed struct it is given.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
        tv(usage.ru_utime) + tv(usage.ru_stime)
    }
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Moves `total` bytes each way through the echo handler on one connection.
#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn bench_throughput() {
    let mut h = harness();
    let mut c = Client::new();
    let s = c.connect(45000, remote(PORT_ECHO));
    c.until(&mut h, "handshake", |c| c.socket(s).may_send()).await;
    c.session(&mut h).await;
    let total: usize = 256 << 20;
    let chunk = pattern(64 * 1024);
    let (mut sent, mut got) = (0usize, 0usize);
    let started = Instant::now();
    let cpu = cpu_time();
    while got < total {
        let sock = c.socket(s);
        while sent < total && sock.can_send() {
            let n = sock.send_slice(&chunk[..(total - sent).min(chunk.len())]).unwrap();
            sent += n;
            if n == 0 {
                break;
            }
        }
        while sock.can_recv() {
            got += sock.recv(|d| (d.len(), d.len())).unwrap();
        }
        c.step_fast(&mut h).await;
        assert!(started.elapsed() < Duration::from_secs(120), "stalled at {got}");
    }
    let secs = started.elapsed().as_secs_f64();
    println!(
        "BENCH throughput: {} MiB each way in {:.2} s = {:.0} MiB/s per direction; CPU {:.2} s; footprint {:.1} MiB",
        total >> 20,
        secs,
        (total >> 20) as f64 / secs,
        (cpu_time() - cpu).as_secs_f64(),
        mib(footprint())
    );
}

/// 1000 connections: established with a small exchange, then a bulk
/// exchange on every one, then idle, then closed. Footprint after each.
#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn bench_memory_1000() {
    const N: u16 = 1000;
    const CLIENT_BUF: usize = 4096;
    const BULK: usize = 128 * 1024;
    let mut h = harness();
    let mut c = Client::new();
    let base = footprint();
    let handles: Vec<SocketHandle> = (0..N).map(|i| c.connect_sized(20000 + i, remote(PORT_ECHO), CLIENT_BUF)).collect();
    c.until(&mut h, "all handshakes", |c| handles.iter().all(|s| c.socket(*s).may_send())).await;

    // Everything the handler sends back, per connection.
    async fn echo_all(c: &mut Client, h: &mut Harness, handles: &[SocketHandle], data: &[u8]) {
        let mut sent = vec![0usize; handles.len()];
        let mut got = vec![0usize; handles.len()];
        let deadline = Instant::now() + Duration::from_secs(300);
        while got.iter().any(|g| *g < data.len()) {
            for (i, handle) in handles.iter().enumerate() {
                let s = c.socket(*handle);
                if sent[i] < data.len() && s.can_send() {
                    sent[i] += s.send_slice(&data[sent[i]..]).unwrap();
                }
                while s.can_recv() {
                    got[i] += s.recv(|d| (d.len(), d.len())).unwrap();
                }
            }
            c.step_fast(h).await;
            assert!(Instant::now() < deadline, "stalled");
        }
    }
    let started = Instant::now();
    echo_all(&mut c, &mut h, &handles, &pattern(100)).await;
    let small = footprint();
    let cpu = cpu_time();
    echo_all(&mut c, &mut h, &handles, &pattern(BULK)).await;
    let bulk_secs = started.elapsed().as_secs_f64();
    let bulk_cpu = (cpu_time() - cpu).as_secs_f64();
    let after_bulk = footprint();

    // Idle: nothing sent for a while; the client keeps answering.
    let cpu = cpu_time();
    let idle_from = Instant::now();
    while idle_from.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        c.step(&mut h).await;
    }
    let idle_cpu = (cpu_time() - cpu).as_secs_f64();
    let idle = footprint();

    for handle in &handles {
        c.socket(*handle).close();
    }
    c.until(&mut h, "all closed", |c| {
        handles.iter().all(|s| matches!(c.socket(*s).state(), tcp::State::TimeWait | tcp::State::Closed))
    })
    .await;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.step(&mut h).await;
    }
    let closed = footprint();
    let per = |x: u64| (x.saturating_sub(base)) as f64 / N as f64 / 1024.0;
    println!(
        "BENCH memory {N} conns (client buffers {CLIENT_BUF} B each way, in the same process): \
         base {:.1} MiB; after small exchange {:.1} MiB ({:.1} KiB/conn); after {} KiB echo each {:.1} MiB ({:.1} KiB/conn, \
         {:.1} s, CPU {:.1} s); idle 10 s {:.1} MiB ({:.1} KiB/conn, CPU {:.3} s); after close {:.1} MiB",
        mib(base),
        mib(small),
        per(small),
        BULK / 1024,
        mib(after_bulk),
        per(after_bulk),
        bulk_secs,
        bulk_cpu,
        mib(idle),
        per(idle),
        idle_cpu,
        mib(closed)
    );
}

// ---------------------------------------------------------------------------
// IPv6 blocked (P5 item 06): taken in, refused at once, never handed on
// ---------------------------------------------------------------------------

/// The ICMPv6 error in a packet from the stack, its checksum checked: who
/// sent it to whom, its type and code, and the packet it quotes.
fn icmp6_error_of(packet: &[u8]) -> (Ipv6Addr, Ipv6Addr, u8, u8, Vec<u8>) {
    let ip = Ipv6Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()), "bad ICMPv6 checksum");
    let body = ip.payload();
    (ip.src_addr(), ip.dst_addr(), body[0], body[1], body[8..].to_vec())
}

#[tokio::test]
async fn blocked_ipv6_tcp_is_reset_at_once_and_never_reaches_the_handler() {
    let mut h = harness_block6(DnsConfig::default());
    let started = Instant::now();
    // An address literal, from an application's own address and (what the
    // split routes deliver) from the device's address; a fake address in
    // the device's own network; port 53.
    let fake = SocketAddrV6::new(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0x55), 443, 0, 0);
    let own = SocketAddrV6::new(OWN6, 41000, 0, 0);
    for (src, dst) in [(app6(40000), remote6(443)), (own, remote6(443)), (app6(40001), fake), (app6(40002), remote6(53))] {
        h.dev.inject(tcp_packet6(src, dst, TcpControl::Syn, 1000, None));
        let reply = h.next_out().await;
        let (from, to, tcp) = tcp6_of(&reply);
        assert_eq!((from, to), (*dst.ip(), *src.ip()));
        assert_eq!((tcp.src_port(), tcp.dst_port()), (dst.port(), src.port()));
        assert!(tcp.rst() && !tcp.syn(), "refused, not accepted: {dst}");
        assert_eq!(tcp.ack_number(), TcpSeqNumber(1001));
    }
    assert!(started.elapsed() < Duration::from_secs(1), "refusals are immediate, not timeouts");
    // A segment of a connection made before the block gets a reset as well.
    h.dev.inject(tcp_packet6(app6(40003), remote6(443), TcpControl::None, 5, Some(77)));
    assert!(tcp6_of(&h.next_out().await).2.rst());
    h.expect_silence().await;
    assert!(h.tcp_sessions.try_recv().is_err(), "nothing IPv6 was handed on, so nothing was dialled");

    // IPv4 is not affected.
    h.dev.inject(tcp_packet(SocketAddrV4::new(APP, 50000), remote(PORT_ECHO), TcpControl::Syn, 1000, None));
    let reply = h.next_out().await;
    let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
}

#[tokio::test]
async fn blocked_ipv6_udp_gets_an_error_at_once_and_never_reaches_the_handler() {
    let dns = DnsConfig {
        fake_ip_range6: Some("fdfe:dcba:9876::/64".into()),
        ipv6_policy: Some(ferry_dns::Ipv6Policy::Block),
        ..DnsConfig::default()
    };
    let mut h = harness_block6(dns);
    let started = Instant::now();
    // QUIC to an address literal, and DNS to an IPv6 server (which the
    // hijack would otherwise answer).
    let query = dns_query("example.com");
    for (src, dst, payload) in [(app6(5000), remote6(443), &b"quic"[..]), (app6(5001), remote6(53), &query[..])] {
        let sent = packet::tests::udp_packet6(src, dst, payload);
        h.dev.inject(sent.clone());
        let (from, to, kind, code, quoted) = icmp6_error_of(&h.next_out().await);
        assert_eq!((from, to), (OWN6, *src.ip()));
        assert_eq!((kind, code), (1, 1), "destination unreachable, administratively prohibited");
        assert_eq!(quoted, sent, "it quotes the packet, so the kernel can tell the socket");
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    // Multicast is not answered (and not handed on either).
    let mdns = SocketAddrV6::new("ff02::fb".parse().unwrap(), 5353, 0, 0);
    h.dev.inject(packet::tests::udp_packet6(app6(5353), mdns, b"mdns"));
    h.expect_silence().await;
    assert!(h.udp_sessions.try_recv().is_err(), "nothing IPv6 was handed on, so nothing was dialled");

    // A large packet is quoted only up to the 1280 bytes an error may have.
    let big = packet::tests::udp_packet6(app6(5002), remote6(443), &pattern(1400));
    h.dev.inject(big.clone());
    let reply = h.next_out().await;
    assert_eq!(reply.len(), 1280);
    assert_eq!(icmp6_error_of(&reply).4, big[..1280 - 48]);

    // IPv4 is not affected: UDP round trip, and DNS still answered.
    h.dev.inject(udp_packet(SocketAddrV4::new(APP, 5000), remote(9999), b"ping"));
    assert_eq!(check_udp(&h.next_out().await), (remote(9999), SocketAddrV4::new(APP, 5000), b"ping".to_vec()));
    assert_eq!(h.udp_sessions.recv().await.unwrap().source, SocketAddr::V4(SocketAddrV4::new(APP, 5000)));
}

/// A ping that came back would look like IPv6 working.
#[tokio::test]
async fn blocked_ipv6_answers_no_ping_but_its_own() {
    let mut h = harness_block6(DnsConfig::default());
    let echo = Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"abcdefgh" };
    h.dev.inject(icmp6_packet(APP6, REMOTE6, 64, &echo));
    h.expect_silence().await;
    h.dev.inject(icmp6_packet(APP6, OWN6, 64, &echo));
    let reply = h.next_out().await;
    let ip = Ipv6Packet::new_checked(&reply[..]).unwrap();
    assert_eq!((ip.src_addr(), ip.dst_addr(), ip.next_header()), (OWN6, APP6, IpProtocol::Icmpv6));
    assert_eq!(ip.payload()[0], 129, "echo reply");
}

/// A flood of blocked packets is answered up to a limit, not one for one.
#[tokio::test]
async fn blocked_ipv6_errors_are_rate_limited() {
    let mut h = harness_block6(DnsConfig::default());
    const SENT: usize = 4000;
    for i in 0..SENT {
        h.dev.inject(packet::tests::udp_packet6(app6(6000 + (i % 1000) as u16), remote6(443), b"x"));
    }
    let mut answered = 0;
    while tokio::time::timeout(Duration::from_millis(300), h.out.recv()).await.is_ok_and(|p| p.is_some()) {
        answered += 1;
    }
    assert!((256..SENT).contains(&answered), "{answered} errors for {SENT} packets");
    assert!(h.udp_sessions.try_recv().is_err());
}
