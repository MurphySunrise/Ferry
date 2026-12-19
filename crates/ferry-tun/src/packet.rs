//! Just enough IPv4/UDP/TCP header handling for the paths that do not go
//! through smoltcp: classifying incoming packets and writing UDP replies.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const IPV4_HEADER: usize = 20;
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
