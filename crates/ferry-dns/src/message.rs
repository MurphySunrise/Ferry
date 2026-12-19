//! The small part of the DNS wire format Ferry needs: read a query's first
//! question, build a query, build an address answer, and pull addresses and
//! TTLs out of a response.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
/// EDNS pseudo-record; its "TTL" field holds flags, not a lifetime.
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

const HEADER_LEN: usize = 12;
const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// Lower-case, no trailing dot. The root is the empty string.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// A parsed query header plus its first question.
#[derive(Clone, Debug)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
    /// Offset just past the first question in the packet.
    pub question_end: usize,
}

impl Query {
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

fn be32(p: &[u8], at: usize) -> Option<u32> {
    let b = p.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reads a possibly compressed name starting at `pos`. Returns the name and
/// the offset of the first byte after it in the original (uncompressed) flow.
pub fn read_name(packet: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *packet.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let label = packet.get(pos + 1..pos + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    // Keep it printable; anything odd is escaped so the name
                    // stays a valid cache key.
                    if b.is_ascii_graphic() && b != b'.' {
                        name.push(b.to_ascii_lowercase() as char);
                    } else {
                        name.push_str(&format!("\\{b:03}"));
                    }
                }
                if name.len() > 255 * 4 {
                    return None;
                }
                pos += 1 + len;
            }
            0xc0 => {
                let target = (len & 0x3f) << 8 | *packet.get(pos + 1)? as usize;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 16 || target >= packet.len() {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
    Some((name, end.unwrap_or(pos)))
}

/// Skips a name without decoding it.
fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *packet.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                pos += 1 + len;
                if len == 0 {
                    return Some(pos);
                }
            }
            0xc0 => return Some(pos + 2),
            _ => return None,
        }
    }
}

/// The first question of a query or a response, and the offset just past it.
fn first_question(packet: &[u8]) -> Option<(Question, usize)> {
    if packet.len() < HEADER_LEN || be16(packet, 4)? == 0 {
        return None;
    }
    let (name, pos) = read_name(packet, HEADER_LEN)?;
    let qtype = be16(packet, pos)?;
    let qclass = be16(packet, pos + 2)?;
    Some((Question { name, qtype, qclass }, pos + 4))
}

/// Parses a query packet. Returns `None` for responses, packets without a
/// question, or anything malformed.
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    let id = be16(packet, 0)?;
    let flags = be16(packet, 2)?;
    if flags & FLAG_QR != 0 {
        return None;
    }
    let (question, question_end) = first_question(packet)?;
    Some(Query { id, flags, question, question_end })
}

/// Whether `response` is a response that repeats the question `query` asked
/// (compared without regard to letter case). Without this check an answer
/// about some other name would be accepted, and cached, under the name that
/// was asked for.
pub fn same_question(query: &[u8], response: &[u8]) -> bool {
    let is_response = be16(response, 2).is_some_and(|flags| flags & FLAG_QR != 0);
    is_response
        && match (first_question(query), first_question(response)) {
            (Some((asked, _)), Some((answered, _))) => asked == answered,
            _ => false,
        }
}

/// Whether `response` is the answer to `query` on a transport where anyone
/// can send packets (UDP): the same question and the same transaction id.
pub fn answers(query: &[u8], response: &[u8]) -> bool {
    be16(query, 0).is_some() && be16(query, 0) == be16(response, 0) && same_question(query, response)
}

fn write_name(out: &mut Vec<u8>, name: &str) -> Option<()> {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(())
}

/// Builds a recursive query with one question and no EDNS record.
pub fn build_query(id: u16, q: &Question) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER_LEN + q.name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    write_name(&mut out, &q.name)?;
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    Some(out)
}

/// Builds a response to `query` (the raw packet `parsed` came from) carrying
/// the given addresses. Addresses whose family does not fit the question type
/// are left out. With no addresses this is an empty answer with `rcode`.
pub fn build_response(packet: &[u8], parsed: &Query, rcode: u8, addrs: &[IpAddr], ttl: u32) -> Vec<u8> {
    let question = &packet[HEADER_LEN..parsed.question_end];
    let mut out = Vec::with_capacity(parsed.question_end + addrs.len() * 28);
    out.extend_from_slice(&parsed.id.to_be_bytes());
    let flags = FLAG_QR | FLAG_RA | (parsed.flags & (FLAG_RD | 0x7800)) | rcode as u16;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(question);
    let mut count = 0u16;
    for addr in addrs {
        match (addr, parsed.question.qtype) {
            (IpAddr::V4(ip), TYPE_A) => {
                out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&ip.octets());
                count += 1;
            }
            (IpAddr::V6(ip), TYPE_AAAA) => {
                out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
                out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&ip.octets());
                count += 1;
            }
            _ => {}
        }
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
}

/// Builds a PTR answer to `query`: the address asked about stands for `target`.
/// `None` when `target` cannot be written as a DNS name.
pub fn build_ptr_response(packet: &[u8], parsed: &Query, target: &str, ttl: u32) -> Option<Vec<u8>> {
    let mut rdata = Vec::with_capacity(target.len() + 2);
    write_name(&mut rdata, target)?;
    if rdata.len() > 255 {
        return None;
    }
    let mut out = build_response(packet, parsed, RCODE_NOERROR, &[], 0);
    out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
    out.extend_from_slice(&TYPE_PTR.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// What Ferry reads out of an upstream response.
#[derive(Clone, Debug)]
pub struct Response {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub addrs: Vec<IpAddr>,
    /// Smallest TTL among the answer records; `None` when there are none.
    pub min_ttl: Option<u32>,
    /// How long "no such name" / "no such record" may be remembered, from the
    /// SOA record in the authority section (RFC 2308: the smaller of the
    /// record's TTL and its MINIMUM field). `None` when there is no SOA.
    pub negative_ttl: Option<u32>,
    /// Offset just past the question section.
    pub question_end: usize,
}

/// The negative-caching TTL an SOA record in the authority section gives.
/// `pos` is the offset just past the answer section.
fn soa_negative_ttl(packet: &[u8], mut pos: usize, nscount: u16) -> Option<u32> {
    for _ in 0..nscount {
        pos = skip_name(packet, pos)?;
        let rtype = be16(packet, pos)?;
        let ttl = be32(packet, pos + 4)?;
        let rdlen = be16(packet, pos + 8)? as usize;
        let rdata_at = pos + 10;
        if rdata_at + rdlen > packet.len() {
            return None;
        }
        if rtype == TYPE_SOA {
            // MNAME, RNAME, then SERIAL REFRESH RETRY EXPIRE MINIMUM.
            let after_names = skip_name(packet, skip_name(packet, rdata_at)?)?;
            let minimum = be32(packet, after_names + 16)?;
            return Some(ttl.min(minimum));
        }
        pos = rdata_at + rdlen;
    }
    None
}

pub fn parse_response(packet: &[u8]) -> Option<Response> {
    if packet.len() < HEADER_LEN {
        return None;
    }
    let id = be16(packet, 0)?;
    let flags = be16(packet, 2)?;
    if flags & FLAG_QR == 0 {
        return None;
    }
    let qdcount = be16(packet, 4)?;
    let ancount = be16(packet, 6)?;
    let nscount = be16(packet, 8)?;
    let mut pos = HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_name(packet, pos)? + 4;
    }
    if pos > packet.len() {
        return None;
    }
    let question_end = pos;
    let mut addrs = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        pos = skip_name(packet, pos)?;
        let rtype = be16(packet, pos)?;
        let ttl = be32(packet, pos + 4)?;
        let rdlen = be16(packet, pos + 8)? as usize;
        let rdata = packet.get(pos + 10..pos + 10 + rdlen)?;
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        match (rtype, rdlen) {
            (TYPE_A, 4) => addrs.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
            (TYPE_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                addrs.push(IpAddr::V6(Ipv6Addr::from(o)));
            }
            _ => {}
        }
        pos += 10 + rdlen;
    }
    Some(Response {
        id,
        rcode: (flags & 0x000f) as u8,
        truncated: flags & FLAG_TC != 0,
        addrs,
        min_ttl,
        // A damaged authority section does not spoil the answer itself.
        negative_ttl: soa_negative_ttl(packet, pos, nscount),
        question_end,
    })
}

/// Lowers every record's TTL in a response to at most `cap` seconds, so that
/// an answer served from the cache does not outlive the cache entry. Returns
/// false (leaving the records it has already visited changed) if the packet
/// cannot be walked.
pub fn cap_ttls(packet: &mut [u8], cap: u32) -> bool {
    let walk = |packet: &mut [u8]| -> Option<()> {
        let qdcount = be16(packet, 4)?;
        let records = be16(packet, 6)? as usize + be16(packet, 8)? as usize + be16(packet, 10)? as usize;
        let mut pos = HEADER_LEN;
        for _ in 0..qdcount {
            pos = skip_name(packet, pos)? + 4;
        }
        for _ in 0..records {
            pos = skip_name(packet, pos)?;
            let rtype = be16(packet, pos)?;
            let ttl = be32(packet, pos + 4)?;
            let rdlen = be16(packet, pos + 8)? as usize;
            if pos + 10 + rdlen > packet.len() {
                return None;
            }
            if rtype != TYPE_OPT && ttl > cap {
                packet[pos + 4..pos + 8].copy_from_slice(&cap.to_be_bytes());
            }
            pos += 10 + rdlen;
        }
        Some(())
    };
    packet.len() >= HEADER_LEN && walk(packet).is_some()
}

/// Overwrites the transaction id of a packet.
pub fn set_id(packet: &mut [u8], id: u16) {
    if packet.len() >= 2 {
        packet[..2].copy_from_slice(&id.to_be_bytes());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn q(name: &str, qtype: u16) -> Question {
        Question { name: name.into(), qtype, qclass: CLASS_IN }
    }

    #[test]
    fn query_round_trip() {
        let packet = build_query(0x1234, &q("www.example.com", TYPE_A)).unwrap();
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.question, q("www.example.com", TYPE_A));
        assert_eq!(parsed.question_end, packet.len());
        assert_eq!(parsed.opcode(), 0);
    }

    #[test]
    fn query_name_is_lowercased() {
        let mut packet = build_query(1, &q("WWW.Example.COM", TYPE_A)).unwrap();
        assert_eq!(parse_query(&packet).unwrap().question.name, "www.example.com");
        // A response is not a query.
        packet[2] |= 0x80;
        assert!(parse_query(&packet).is_none());
    }

    #[test]
    fn response_round_trip() {
        let packet = build_query(7, &q("a.example", TYPE_A)).unwrap();
        let parsed = parse_query(&packet).unwrap();
        let addrs = ["1.2.3.4".parse().unwrap(), "::1".parse().unwrap(), "5.6.7.8".parse().unwrap()];
        let resp = build_response(&packet, &parsed, RCODE_NOERROR, &addrs, 30);
        let r = parse_response(&resp).unwrap();
        assert_eq!(r.id, 7);
        assert_eq!(r.rcode, RCODE_NOERROR);
        assert!(!r.truncated);
        // The IPv6 address does not belong in an A answer.
        assert_eq!(r.addrs, vec![addrs[0], addrs[2]]);
        assert_eq!(r.min_ttl, Some(30));
        assert_eq!(r.question_end, packet.len());
    }

    #[test]
    fn empty_and_error_responses() {
        let packet = build_query(9, &q("nope.example", TYPE_AAAA)).unwrap();
        let parsed = parse_query(&packet).unwrap();
        let r = parse_response(&build_response(&packet, &parsed, RCODE_NXDOMAIN, &[], 0)).unwrap();
        assert_eq!(r.rcode, RCODE_NXDOMAIN);
        assert!(r.addrs.is_empty());
        assert_eq!(r.min_ttl, None);
    }

    #[test]
    fn compressed_names_and_loops() {
        // "example.com" at offset 12, then a pointer to it at offset 25.
        let mut p = vec![0u8; 12];
        p.extend_from_slice(b"\x07example\x03com\x00");
        p.extend_from_slice(&[0x03, b'w', b'w', b'w', 0xc0, 12]);
        let (name, end) = read_name(&p, 25).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(end, p.len());
        // A pointer that points at itself must not loop forever.
        let mut bad = vec![0u8; 12];
        bad.extend_from_slice(&[0xc0, 12]);
        assert!(read_name(&bad, 12).is_none());
        // Truncated packets.
        assert!(read_name(&p[..20], 12).is_none());
        assert!(parse_response(&[0u8; 5]).is_none());
    }

    #[test]
    fn an_answer_must_repeat_the_id_and_the_question() {
        let query = build_query(0x1234, &q("www.example.com", TYPE_A)).unwrap();
        let parsed = parse_query(&query).unwrap();
        let good = build_response(&query, &parsed, RCODE_NOERROR, &["1.2.3.4".parse().unwrap()], 60);
        assert!(answers(&query, &good));
        // The server may spell the name in another case.
        let mut shouting = good.clone();
        shouting[13..16].make_ascii_uppercase();
        assert!(answers(&query, &shouting));

        // Not a response at all.
        assert!(!answers(&query, &query));
        // Another id: fine on a stream, where the connection ties the answer
        // to the query (a DoH server may normalise it), but not over UDP.
        let mut other_id = good.clone();
        other_id[0] ^= 0xff;
        assert!(!answers(&query, &other_id));
        assert!(same_question(&query, &other_id));
        assert!(!same_question(&query, &query));
        // Another name, another type.
        for (name, qtype) in [("www.example.org", TYPE_A), ("www.example.com", TYPE_AAAA)] {
            let other = build_query(0x1234, &q(name, qtype)).unwrap();
            let other_parsed = parse_query(&other).unwrap();
            assert!(!answers(&query, &build_response(&other, &other_parsed, RCODE_NOERROR, &[], 60)));
        }
        // No question section, or cut short.
        let mut no_question = good[..12].to_vec();
        no_question[5] = 0;
        assert!(!answers(&query, &no_question));
        assert!(!answers(&query, &good[..14]));
        assert!(!answers(&query, &[]));
    }

    /// A response with no answer and an SOA record in the authority section.
    pub(crate) fn negative_response(query: &[u8], rcode: u8, soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let parsed = parse_query(query).unwrap();
        let mut out = build_response(query, &parsed, rcode, &[], 0);
        out[8..10].copy_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
        out.extend_from_slice(&TYPE_SOA.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&soa_ttl.to_be_bytes());
        let mut rdata = Vec::new();
        write_name(&mut rdata, "ns.example").unwrap();
        rdata.extend_from_slice(&[0xc0, HEADER_LEN as u8]); // RNAME: a pointer
        for value in [1u32, 7200, 900, 1209600, minimum] {
            rdata.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        out
    }

    #[test]
    fn negative_ttl_comes_from_the_soa_record() {
        let query = build_query(3, &q("nope.example", TYPE_A)).unwrap();
        let r = parse_response(&negative_response(&query, RCODE_NXDOMAIN, 900, 60)).unwrap();
        assert_eq!((r.rcode, r.min_ttl, r.negative_ttl), (RCODE_NXDOMAIN, None, Some(60)));
        // The record's own TTL counts when it is the smaller one.
        let r = parse_response(&negative_response(&query, RCODE_NOERROR, 20, 3600)).unwrap();
        assert_eq!(r.negative_ttl, Some(20));
        // No SOA, or an authority section cut short: no value, but still a response.
        let parsed = parse_query(&query).unwrap();
        assert_eq!(parse_response(&build_response(&query, &parsed, RCODE_NXDOMAIN, &[], 0)).unwrap().negative_ttl, None);
        let cut = negative_response(&query, RCODE_NXDOMAIN, 900, 60);
        let r = parse_response(&cut[..cut.len() - 3]).unwrap();
        assert_eq!((r.rcode, r.negative_ttl), (RCODE_NXDOMAIN, None));
    }

    #[test]
    fn ttls_are_capped_in_place() {
        let query = build_query(7, &q("a.example", TYPE_A)).unwrap();
        let parsed = parse_query(&query).unwrap();
        let addrs = ["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap()];
        let mut resp = build_response(&query, &parsed, RCODE_NOERROR, &addrs, 300);
        assert!(cap_ttls(&mut resp, 42));
        let r = parse_response(&resp).unwrap();
        assert_eq!((r.min_ttl, r.addrs.len()), (Some(42), 2));
        // A smaller TTL is left alone.
        assert!(cap_ttls(&mut resp, 1000));
        assert_eq!(parse_response(&resp).unwrap().min_ttl, Some(42));
        // The SOA record of a negative answer is covered as well.
        let mut neg = negative_response(&query, RCODE_NXDOMAIN, 900, 60);
        assert!(cap_ttls(&mut neg, 5));
        assert_eq!(parse_response(&neg).unwrap().negative_ttl, Some(5));
        assert!(!cap_ttls(&mut [0u8; 4], 5));
    }

    #[test]
    fn ptr_answer() {
        let query = build_query(5, &q("3.0.18.198.in-addr.arpa", TYPE_PTR)).unwrap();
        let parsed = parse_query(&query).unwrap();
        let resp = build_ptr_response(&query, &parsed, "www.example.com", 1).unwrap();
        let r = parse_response(&resp).unwrap();
        assert_eq!((r.rcode, r.min_ttl), (RCODE_NOERROR, Some(1)));
        // The record data is the name, starting right after the fixed part.
        let rdata_at = parsed.question_end + 12;
        assert_eq!(read_name(&resp, rdata_at).unwrap().0, "www.example.com");
        assert!(build_ptr_response(&query, &parsed, &"a".repeat(64), 1).is_none());
    }

    #[test]
    fn rejects_oversized_label() {
        let long = "a".repeat(64);
        assert!(build_query(1, &q(&long, TYPE_A)).is_none());
    }
}
