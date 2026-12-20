//! Just enough IPv4/IPv6/UDP/TCP header handling for the paths that do not go
//! through smoltcp: classifying incoming packets and writing UDP replies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
/// IPv6 Fragment extension header.
const PROTO_IPV6_FRAGMENT: u8 = 44;
/// ICMPv6 Echo Request.
pub const ICMPV6_ECHO_REQUEST: u8 = 128;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const IPV6_FRAGMENT_HEADER: usize = 8;
const UDP_HEADER: usize = 8;
const FLAG_MORE_FRAGMENTS: u16 = 0x2000;

/// The fields of an IPv4 header Ferry looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4View<'a> {
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// True for any fragment (first, middle or last) of a fragmented datagram.
    pub fragment: bool,
    pub payload: &'a [u8],
}

pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4View<'_>> {
    if packet.len() < IPV4_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_len < IPV4_HEADER || total_len < header_len || total_len > packet.len() {
        return None;
    }
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    Some(Ipv4View {
        protocol: packet[9],
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        fragment: frag & FLAG_MORE_FRAGMENTS != 0 || frag & 0x1fff != 0,
        payload: &packet[header_len..total_len],
    })
}

/// The fields of an IPv6 header Ferry looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6View<'a> {
    /// The fixed header's Next Header field. Extension headers are not
    /// walked: the kernel puts none on the TCP and UDP it routes into a
    /// utun, apart from the Fragment header of an oversized datagram, and a
    /// packet that carries one is not passed on (see `fragment`).
    pub next_header: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    /// True when the first extension header is a Fragment header.
    pub fragment: bool,
    pub payload: &'a [u8],
}

pub fn parse_ipv6(packet: &[u8]) -> Option<Ipv6View<'_>> {
    if packet.len() < IPV6_HEADER || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    // Zero would announce a jumbogram (hop-by-hop option); never on a utun.
    if payload_len == 0 || IPV6_HEADER + payload_len > packet.len() {
        return None;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    dst.copy_from_slice(&packet[24..40]);
    Some(Ipv6View {
        next_header: packet[6],
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
        fragment: packet[6] == PROTO_IPV6_FRAGMENT,
        payload: &packet[IPV6_HEADER..IPV6_HEADER + payload_len],
    })
}

/// Source port, destination port and payload of a UDP datagram.
pub fn parse_udp(segment: &[u8]) -> Option<(u16, u16, &[u8])> {
    if segment.len() < UDP_HEADER {
        return None;
    }
    let len = u16::from_be_bytes([segment[4], segment[5]]) as usize;
    if len < UDP_HEADER || len > segment.len() {
        return None;
    }
    Some((
        u16::from_be_bytes([segment[0], segment[1]]),
        u16::from_be_bytes([segment[2], segment[3]]),
        &segment[UDP_HEADER..len],
    ))
}

/// Ports of a TCP segment and whether it opens a connection (SYN without ACK).
pub fn parse_tcp(segment: &[u8]) -> Option<(u16, u16, bool)> {
    if segment.len() < 20 {
        return None;
    }
    let flags = segment[13];
    Some((
        u16::from_be_bytes([segment[0], segment[1]]),
        u16::from_be_bytes([segment[2], segment[3]]),
        flags & 0x02 != 0 && flags & 0x10 == 0,
    ))
}

/// Adds `data` to a running one's-complement sum.
fn sum(mut acc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        acc += (*last as u32) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn write_ipv4_header(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    frag_field: u16,
    payload_len: usize,
) {
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&((IPV4_HEADER + payload_len) as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&ident.to_be_bytes());
    buf[6..8].copy_from_slice(&frag_field.to_be_bytes());
    buf[8] = 64;
    buf[9] = PROTO_UDP;
    buf[10..12].copy_from_slice(&[0, 0]);
    buf[12..16].copy_from_slice(&src.octets());
    buf[16..20].copy_from_slice(&dst.octets());
    let checksum = fold(sum(0, &buf[..IPV4_HEADER]));
    buf[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// Writes a UDP datagram from `src` to `dst` as one IPv4 packet, or as several
/// fragments when it does not fit in `mtu`. Each finished packet is passed to
/// `emit`. `scratch` must hold at least `mtu` bytes. Returns false if the
/// payload cannot be sent at all (longer than a UDP datagram can be).
pub fn write_udp(
    scratch: &mut [u8],
    mtu: usize,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
    ident: u16,
    mut emit: impl FnMut(&[u8]),
) -> bool {
    let udp_len = UDP_HEADER + payload.len();
    if udp_len > u16::MAX as usize - IPV4_HEADER || mtu < IPV4_HEADER + UDP_HEADER + 8 {
        return false;
    }
    let mut udp_header = [0u8; UDP_HEADER];
    udp_header[0..2].copy_from_slice(&src.port().to_be_bytes());
    udp_header[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp_header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let mut acc = sum(0, &src.ip().octets());
    acc = sum(acc, &dst.ip().octets());
    acc += PROTO_UDP as u32 + udp_len as u32;
    acc = sum(acc, &udp_header);
    acc = sum(acc, payload);
    let checksum = match fold(acc) {
        // Zero means "no checksum" on the wire; the all-ones form is its equal.
        0 => 0xffff,
        c => c,
    };
    udp_header[6..8].copy_from_slice(&checksum.to_be_bytes());

    if IPV4_HEADER + udp_len <= mtu {
        let total = IPV4_HEADER + udp_len;
        write_ipv4_header(scratch, *src.ip(), *dst.ip(), ident, 0, udp_len);
        scratch[IPV4_HEADER..IPV4_HEADER + UDP_HEADER].copy_from_slice(&udp_header);
        scratch[IPV4_HEADER + UDP_HEADER..total].copy_from_slice(payload);
        emit(&scratch[..total]);
        return true;
    }

    // Fragment. Every fragment but the last carries a multiple of 8 bytes.
    let per_fragment = (mtu - IPV4_HEADER) & !7;
    let mut offset = 0usize;
    while offset < udp_len {
        let len = per_fragment.min(udp_len - offset);
        let more = offset + len < udp_len;
        let frag_field = (offset / 8) as u16 | if more { FLAG_MORE_FRAGMENTS } else { 0 };
        write_ipv4_header(scratch, *src.ip(), *dst.ip(), ident, frag_field, len);
        let body = &mut scratch[IPV4_HEADER..IPV4_HEADER + len];
        if offset == 0 {
            body[..UDP_HEADER].copy_from_slice(&udp_header);
            body[UDP_HEADER..].copy_from_slice(&payload[..len - UDP_HEADER]);
        } else {
            let start = offset - UDP_HEADER;
            body.copy_from_slice(&payload[start..start + len]);
        }
        emit(&scratch[..IPV4_HEADER + len]);
        offset += len;
    }
    true
}

fn write_ipv6_header(buf: &mut [u8], src: &Ipv6Addr, dst: &Ipv6Addr, next_header: u8, payload_len: usize) {
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    buf[6] = next_header;
    buf[7] = 64;
    buf[8..24].copy_from_slice(&src.octets());
    buf[24..40].copy_from_slice(&dst.octets());
}

/// Writes a UDP datagram from `src` to `dst` as one IPv6 packet, or, when it
/// does not fit in `mtu`, as fragments with a Fragment header (IPv6 routers
/// never fragment, so the sender does; the kernel reassembles). Each finished
/// packet is passed to `emit`. `scratch` must hold at least `mtu` bytes.
/// Returns false if the payload cannot be sent at all.
pub fn write_udp6(
    scratch: &mut [u8],
    mtu: usize,
    src: SocketAddrV6,
    dst: SocketAddrV6,
    payload: &[u8],
    ident: u32,
    mut emit: impl FnMut(&[u8]),
) -> bool {
    let udp_len = UDP_HEADER + payload.len();
    // No jumbograms: the UDP length field and the IPv6 payload length are 16 bits.
    if udp_len > u16::MAX as usize - IPV6_FRAGMENT_HEADER || mtu < IPV6_HEADER + IPV6_FRAGMENT_HEADER + UDP_HEADER + 8 {
        return false;
    }
    let mut udp_header = [0u8; UDP_HEADER];
    udp_header[0..2].copy_from_slice(&src.port().to_be_bytes());
    udp_header[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp_header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // Pseudo-header: addresses, upper-layer length (32 bits), next header.
    let mut acc = sum(0, &src.ip().octets());
    acc = sum(acc, &dst.ip().octets());
    acc += udp_len as u32 + PROTO_UDP as u32;
    acc = sum(acc, &udp_header);
    acc = sum(acc, payload);
    // A zero checksum is not allowed over IPv6; the all-ones form is its equal.
    let checksum = match fold(acc) {
        0 => 0xffff,
        c => c,
    };
    udp_header[6..8].copy_from_slice(&checksum.to_be_bytes());

    if IPV6_HEADER + udp_len <= mtu {
        let total = IPV6_HEADER + udp_len;
        write_ipv6_header(scratch, src.ip(), dst.ip(), PROTO_UDP, udp_len);
        scratch[IPV6_HEADER..IPV6_HEADER + UDP_HEADER].copy_from_slice(&udp_header);
        scratch[IPV6_HEADER + UDP_HEADER..total].copy_from_slice(payload);
        emit(&scratch[..total]);
        return true;
    }

    // Fragment. Every fragment but the last carries a multiple of 8 bytes.
    let head = IPV6_HEADER + IPV6_FRAGMENT_HEADER;
    let per_fragment = (mtu - head) & !7;
    let mut offset = 0usize;
    while offset < udp_len {
        let len = per_fragment.min(udp_len - offset);
        let more = offset + len < udp_len;
        write_ipv6_header(scratch, src.ip(), dst.ip(), PROTO_IPV6_FRAGMENT, IPV6_FRAGMENT_HEADER + len);
        let frag = &mut scratch[IPV6_HEADER..head];
        frag[0] = PROTO_UDP;
        frag[1] = 0;
        frag[2..4].copy_from_slice(&((offset as u16) | more as u16).to_be_bytes());
        frag[4..8].copy_from_slice(&ident.to_be_bytes());
        let body = &mut scratch[head..head + len];
        if offset == 0 {
            body[..UDP_HEADER].copy_from_slice(&udp_header);
            body[UDP_HEADER..].copy_from_slice(&payload[..len - UDP_HEADER]);
        } else {
            let start = offset - UDP_HEADER;
            body.copy_from_slice(&payload[start..start + len]);
        }
        emit(&scratch[..head + len]);
        offset += len;
    }
    true
}

/// [`write_udp`] or [`write_udp6`], by the family of the two addresses.
/// Returns false when they are of different families.
pub fn write_udp_any(
    scratch: &mut [u8],
    mtu: usize,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    ident: u16,
    emit: impl FnMut(&[u8]),
) -> bool {
    match (src, dst) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => write_udp(scratch, mtu, src, dst, payload, ident, emit),
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            write_udp6(scratch, mtu, src, dst, payload, u32::from(ident), emit)
        }
        _ => false,
    }
}

/// ICMPv6 Destination Unreachable.
pub const ICMPV6_DST_UNREACHABLE: u8 = 1;
/// Its code "communication with destination administratively prohibited".
pub const ICMPV6_ADMIN_PROHIBITED: u8 = 1;
/// No ICMPv6 error may be larger than the minimum IPv6 MTU (RFC 4443 2.4).
const ICMPV6_ERROR_MAX: usize = 1280;

/// Writes an ICMPv6 Destination Unreachable error with `code` from `src`
/// to `dst` about the packet `invoking` (as much of it as the size limit
/// leaves room for), and returns the length of what was written. `buf`
/// must hold at least 1280 bytes.
pub fn write_icmp6_unreachable(buf: &mut [u8], src: &Ipv6Addr, dst: &Ipv6Addr, code: u8, invoking: &[u8]) -> usize {
    const HEAD: usize = IPV6_HEADER + 8;
    let quoted = invoking.len().min(ICMPV6_ERROR_MAX.min(buf.len()) - HEAD);
    let len = 8 + quoted;
    write_ipv6_header(buf, src, dst, PROTO_ICMPV6, len);
    let msg = &mut buf[IPV6_HEADER..IPV6_HEADER + len];
    msg[..8].copy_from_slice(&[ICMPV6_DST_UNREACHABLE, code, 0, 0, 0, 0, 0, 0]);
    msg[8..].copy_from_slice(&invoking[..quoted]);
    let mut acc = sum(0, &src.octets());
    acc = sum(acc, &dst.octets());
    acc += len as u32 + PROTO_ICMPV6 as u32;
    acc = sum(acc, msg);
    let checksum = fold(acc);
    msg[2..4].copy_from_slice(&checksum.to_be_bytes());
    HEAD + quoted
}

/// Whether an address can be the destination of a captured flow: unicast,
/// and not link-local (an IPv6 link-local address means nothing without its
/// interface, so it cannot be dialled from elsewhere).
pub fn is_flow_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !(ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified()),
        IpAddr::V6(ip) => !(ip.is_multicast() || ip.is_unspecified() || ip.is_unicast_link_local()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use smoltcp::wire::{Ipv4Packet, UdpPacket};

    fn v4(a: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(a), port)
    }

    /// Builds one unfragmented UDP packet (test helper shared with the stack tests).
    pub(crate) fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
        let mut scratch = vec![0u8; 65535];
        let mut out = Vec::new();
        assert!(write_udp(&mut scratch, 65535, src, dst, payload, 1, |p| out = p.to_vec()));
        out
    }

    #[test]
    fn udp_packet_is_valid_per_smoltcp() {
        let src = v4([8, 8, 8, 8], 53);
        let dst = v4([198, 18, 0, 1], 50000);
        for payload in [&b""[..], b"x", b"hello world", &[0xabu8; 1001]] {
            let packet = udp_packet(src, dst, payload);
            let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.src_addr(), *src.ip());
            assert_eq!(ip.dst_addr(), *dst.ip());
            assert_eq!(ip.total_len() as usize, packet.len());
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            assert!(udp.verify_checksum(&(*src.ip()).into(), &(*dst.ip()).into()));
            assert_eq!((udp.src_port(), udp.dst_port()), (53, 50000));
            assert_eq!(udp.payload(), payload);

            // And our own parser agrees.
            let view = parse_ipv4(&packet).unwrap();
            assert_eq!((view.protocol, view.src, view.dst, view.fragment), (PROTO_UDP, *src.ip(), *dst.ip(), false));
            assert_eq!(parse_udp(view.payload).unwrap(), (53, 50000, payload));
        }
    }

    #[test]
    fn large_datagram_is_fragmented_and_reassembles() {
        let src = v4([1, 1, 1, 1], 443);
        let dst = v4([198, 18, 0, 1], 40000);
        let payload: Vec<u8> = (0..4000u32).map(|i| (i * 7) as u8).collect();
        let mut scratch = [0u8; 1500];
        let mut fragments: Vec<Vec<u8>> = Vec::new();
        assert!(write_udp(&mut scratch, 1500, src, dst, &payload, 77, |p| fragments.push(p.to_vec())));
        assert_eq!(fragments.len(), 3);

        let mut datagram = Vec::new();
        for (i, f) in fragments.iter().enumerate() {
            assert!(f.len() <= 1500);
            let ip = Ipv4Packet::new_checked(&f[..]).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.ident(), 77);
            assert_eq!(ip.more_frags(), i + 1 < fragments.len());
            assert_eq!(ip.frag_offset() as usize, datagram.len());
            assert!(parse_ipv4(f).unwrap().fragment);
            datagram.extend_from_slice(ip.payload());
        }
        let udp = UdpPacket::new_checked(&datagram[..]).unwrap();
        assert!(udp.verify_checksum(&(*src.ip()).into(), &(*dst.ip()).into()));
        assert_eq!(udp.payload(), &payload[..]);
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(parse_ipv4(&[]).is_none());
        assert!(parse_ipv4(&[0x60; 40]).is_none()); // IPv6
        let mut packet = udp_packet(v4([1, 2, 3, 4], 1), v4([5, 6, 7, 8], 2), b"abc");
        // Total length larger than the buffer.
        packet[2..4].copy_from_slice(&1000u16.to_be_bytes());
        assert!(parse_ipv4(&packet).is_none());
        assert!(parse_udp(&[0u8; 7]).is_none());
        assert!(parse_udp(&[0, 1, 0, 2, 0, 3, 0, 0]).is_none()); // length field below 8
        assert!(parse_tcp(&[0u8; 19]).is_none());
        // Oversized payload.
        let mut scratch = [0u8; 1500];
        assert!(!write_udp(&mut scratch, 1500, v4([1; 4], 1), v4([2; 4], 2), &vec![0u8; 70000], 0, |_| {}));
    }

    fn v6(s: &str, port: u16) -> SocketAddrV6 {
        SocketAddrV6::new(s.parse().unwrap(), port, 0, 0)
    }

    /// Builds one unfragmented IPv6 UDP packet (shared with the stack tests).
    pub(crate) fn udp_packet6(src: SocketAddrV6, dst: SocketAddrV6, payload: &[u8]) -> Vec<u8> {
        let mut scratch = vec![0u8; 65535];
        let mut out = Vec::new();
        assert!(write_udp6(&mut scratch, 65535, src, dst, payload, 1, |p| out = p.to_vec()));
        out
    }

    #[test]
    fn udp6_packet_is_valid_per_smoltcp() {
        use smoltcp::wire::Ipv6Packet;
        let src = v6("2001:4860:4860::8888", 53);
        let dst = v6("fdfe:dcba:9876::1", 50000);
        for payload in [&b""[..], b"x", b"hello world", &[0xabu8; 1001]] {
            let packet = udp_packet6(src, dst, payload);
            let ip = Ipv6Packet::new_checked(&packet[..]).unwrap();
            assert_eq!(ip.version(), 6);
            assert_eq!((ip.src_addr(), ip.dst_addr()), (*src.ip(), *dst.ip()));
            assert_eq!(ip.payload_len() as usize + 40, packet.len());
            assert_eq!(ip.hop_limit(), 64);
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            assert!(udp.verify_checksum(&(*src.ip()).into(), &(*dst.ip()).into()));
            assert_ne!(udp.checksum(), 0, "a zero UDP checksum is invalid over IPv6");
            assert_eq!((udp.src_port(), udp.dst_port()), (53, 50000));
            assert_eq!(udp.payload(), payload);

            let view = parse_ipv6(&packet).unwrap();
            assert_eq!((view.next_header, view.src, view.dst, view.fragment), (PROTO_UDP, *src.ip(), *dst.ip(), false));
            assert_eq!(parse_udp(view.payload).unwrap(), (53, 50000, payload));
            // Not IPv4.
            assert!(parse_ipv4(&packet).is_none());
        }
        // Families must match.
        let mut scratch = [0u8; 1500];
        assert!(!write_udp_any(
            &mut scratch,
            1500,
            SocketAddr::V4(v4([1, 1, 1, 1], 1)),
            SocketAddr::V6(dst),
            b"x",
            0,
            |_| panic!("nothing may be written")
        ));
    }

    #[test]
    fn large_datagram6_is_fragmented_and_reassembles() {
        use smoltcp::wire::Ipv6Packet;
        let src = v6("2606:4700::1111", 443);
        let dst = v6("fdfe:dcba:9876::1", 40000);
        let payload: Vec<u8> = (0..4000u32).map(|i| (i * 7) as u8).collect();
        let mut scratch = [0u8; 1500];
        let mut fragments: Vec<Vec<u8>> = Vec::new();
        assert!(write_udp6(&mut scratch, 1500, src, dst, &payload, 0xdead_beef, |p| fragments.push(p.to_vec())));
        assert_eq!(fragments.len(), 3);

        let mut datagram = Vec::new();
        for (i, f) in fragments.iter().enumerate() {
            assert!(f.len() <= 1500);
            let ip = Ipv6Packet::new_checked(&f[..]).unwrap();
            assert_eq!(ip.next_header(), smoltcp::wire::IpProtocol::Ipv6Frag);
            assert_eq!(ip.payload_len() as usize + 40, f.len());
            let view = parse_ipv6(f).unwrap();
            assert!(view.fragment);
            let header = &ip.payload()[..8];
            assert_eq!(header[0], PROTO_UDP);
            let field = u16::from_be_bytes([header[2], header[3]]);
            assert_eq!((field & !7) as usize, datagram.len(), "offset of fragment {i}");
            assert_eq!(field & 1 == 1, i + 1 < fragments.len(), "more-fragments flag of fragment {i}");
            assert_eq!(u32::from_be_bytes([header[4], header[5], header[6], header[7]]), 0xdead_beef);
            if i + 1 < fragments.len() {
                assert_eq!((ip.payload().len() - 8) % 8, 0);
            }
            datagram.extend_from_slice(&ip.payload()[8..]);
        }
        let udp = UdpPacket::new_checked(&datagram[..]).unwrap();
        assert!(udp.verify_checksum(&(*src.ip()).into(), &(*dst.ip()).into()));
        assert_eq!(udp.payload(), &payload[..]);

        // Too large for any datagram.
        assert!(!write_udp6(&mut scratch, 1500, src, dst, &vec![0u8; 65530], 0, |_| {}));
    }

    #[test]
    fn rejects_malformed_ipv6_packets() {
        let good = udp_packet6(v6("fdfe:dcba:9876::1", 1), v6("2001:db8::1", 2), b"abc");
        assert!(parse_ipv6(&good).is_some());
        assert!(parse_ipv6(&good[..39]).is_none());
        // Payload length larger than the buffer.
        let mut long = good.clone();
        long[4..6].copy_from_slice(&1000u16.to_be_bytes());
        assert!(parse_ipv6(&long).is_none());
        // Jumbogram announcement.
        let mut jumbo = good.clone();
        jumbo[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse_ipv6(&jumbo).is_none());
        // Wrong version.
        let mut v5 = good.clone();
        v5[0] = 0x50;
        assert!(parse_ipv6(&v5).is_none());
        // Trailing bytes past the payload length are ignored.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0xee; 9]);
        assert_eq!(parse_ipv6(&padded).unwrap().payload.len(), 11);
    }

    #[test]
    fn flow_destinations() {
        let ok = |s: &str| is_flow_destination(s.parse().unwrap());
        assert!(ok("93.184.216.34") && ok("2001:db8::1") && ok("fdfe:dcba:9876::5"));
        assert!(!ok("224.0.0.251") && !ok("255.255.255.255") && !ok("0.0.0.0"));
        assert!(!ok("ff02::fb") && !ok("::") && !ok("fe80::1"));
    }

    #[test]
    fn tcp_syn_detection() {
        let mut seg = [0u8; 20];
        seg[0..2].copy_from_slice(&1234u16.to_be_bytes());
        seg[2..4].copy_from_slice(&443u16.to_be_bytes());
        seg[13] = 0x02;
        assert_eq!(parse_tcp(&seg), Some((1234, 443, true)));
        seg[13] = 0x12; // SYN+ACK
        assert_eq!(parse_tcp(&seg), Some((1234, 443, false)));
        seg[13] = 0x10; // ACK
        assert_eq!(parse_tcp(&seg), Some((1234, 443, false)));
    }
}
