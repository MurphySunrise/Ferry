//! End-to-end tests of the stack without a real device: packets go in and out
//! through an in-memory device. TCP is driven two ways: by hand-built
//! segments, and by a second, independent smoltcp instance acting as the
//! local application's kernel (which also verifies every checksum we emit).

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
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
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::device::PacketDevice;
use crate::packet::{self, tests::udp_packet};
use crate::stack::{self, FlowObserver, StackConfig};

const APP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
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
    let (out_tx, out) = mpsc::unbounded_channel();
    let dev = Arc::new(MemDevice { inbound: Mutex::new(VecDeque::new()), ready: Notify::new(), outbound: out_tx });
    let (tcp, tcp_sessions) = mpsc::unbounded_channel();
    let (udp, udp_sessions) = mpsc::unbounded_channel();
    let (ended, udp_ended) = mpsc::unbounded_channel();
    let (late, late_read) = mpsc::unbounded_channel();
    let handler = Arc::new(TestHandler { tcp, udp, udp_ended: ended, late_read: late });
    let dns = Dns::new(DnsConfig::default()).unwrap();
    let cancel = CancellationToken::new();
    let cfg = StackConfig {
        address: Ipv4Addr::new(198, 18, 0, 1),
        prefix: 16,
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
        let mut dev = ClientDev::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x5eed;
        let mut iface = Interface::new(config, &mut dev, SmolInstant::from_micros(0));
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(APP), 24)).unwrap());
        iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(192, 168, 1, 1)).unwrap();
        Self { dev, iface, sockets: SocketSet::new(Vec::new()), epoch: Instant::now() }
    }

    fn connect(&mut self, local_port: u16, remote: SocketAddrV4) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        socket.connect(self.iface.context(), (IpAddress::Ipv4(*remote.ip()), remote.port()), local_port).unwrap();
        self.sockets.add(socket)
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
