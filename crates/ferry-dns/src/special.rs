//! Names that are answered on the spot instead of being sent to a server:
//! `localhost`, names that only mean something on the local link, and reverse
//! lookups of addresses that are private to this machine or this network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `localhost` and everything under it (RFC 6761).
pub(crate) fn is_localhost(name: &str) -> bool {
    name == "localhost" || name.ends_with(".localhost")
}

/// Top-level names no public server can answer and whose queries give away
/// what is being looked for: `.local` is multicast DNS (RFC 6762 asks
/// resolvers not to forward it), `.onion` is Tor (RFC 7686), `.invalid`
/// never exists (RFC 6761). They are only sent to a server that a
/// `nameserver-policy` entry names for them.
pub(crate) fn never_forwarded(name: &str) -> bool {
    ["local", "onion", "invalid"]
        .iter()
        .any(|tld| name == *tld || name.strip_suffix(tld).is_some_and(|rest| rest.ends_with('.')))
}

/// The addresses a reverse-lookup name covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Arpa {
    pub lo: IpAddr,
    pub hi: IpAddr,
    /// The name is exactly one address written out in full, the form a PTR
    /// lookup uses.
    pub full: bool,
}

/// Reads a name under `in-addr.arpa` or `ip6.arpa`.
///
/// Besides full addresses this understands names that cover a whole block
/// (`168.192.in-addr.arpa`) and names with other labels in front
/// (`lb._dns-sd._udp.0.1.168.192.in-addr.arpa`, which macOS asks for every
/// network it joins).
pub(crate) fn parse_arpa(name: &str) -> Option<Arpa> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        let mut octets = Vec::with_capacity(4);
        // Least significant octet first in the name; read from the right.
        for label in labels.iter().rev().take(4) {
            // "08" is not how an octet is written.
            let plain = !label.is_empty() && (label.len() == 1 || !label.starts_with('0'));
            match label.parse::<u8>() {
                Ok(octet) if plain && label.bytes().all(|b| b.is_ascii_digit()) => octets.push(octet),
                _ => break,
            }
        }
        if octets.is_empty() {
            return None;
        }
        let full = octets.len() == 4 && labels.len() == 4;
        let mut lo = [0u8; 4];
        let mut hi = [255u8; 4];
        for (i, octet) in octets.iter().enumerate() {
            lo[i] = *octet;
            hi[i] = *octet;
        }
        return Some(Arpa { lo: Ipv4Addr::from(lo).into(), hi: Ipv4Addr::from(hi).into(), full });
    }
    if let Some(rest) = name.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        let mut nibbles = Vec::with_capacity(32);
        for label in labels.iter().rev().take(32) {
            match (label.len(), u8::from_str_radix(label, 16)) {
                (1, Ok(nibble)) => nibbles.push(nibble),
                _ => break,
            }
        }
        if nibbles.is_empty() {
            return None;
        }
        let full = nibbles.len() == 32 && labels.len() == 32;
        let mut lo = 0u128;
        let mut hi = u128::MAX;
        for (i, nibble) in nibbles.iter().enumerate() {
            let shift = 124 - 4 * i as u32;
            lo |= (*nibble as u128) << shift;
            hi &= !(0xf_u128 << shift) | ((*nibble as u128) << shift);
        }
        return Some(Arpa { lo: Ipv6Addr::from(lo).into(), hi: Ipv6Addr::from(hi).into(), full });
    }
    None
}

/// Addresses that mean something only on this machine or this network, so a
/// public server has nothing to say about them: this-network, loopback,
/// RFC 1918, carrier-grade NAT, link-local, unique-local.
pub(crate) fn is_local_scope(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_unspecified() || ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    }
}

/// Whether every address a reverse-lookup name covers is local in the sense
/// of [`is_local_scope`]. The local blocks are aligned to octets and
/// nibbles, so checking the two ends is enough.
pub(crate) fn arpa_is_local(arpa: &Arpa) -> bool {
    is_local_scope(arpa.lo) && is_local_scope(arpa.hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn local_only_names() {
        assert!(is_localhost("localhost") && is_localhost("app.localhost"));
        assert!(!is_localhost("localhost.example.com") && !is_localhost("notlocalhost"));
        for name in ["printer.local", "local", "a.b.local", "abc.onion", "x.invalid"] {
            assert!(never_forwarded(name), "{name}");
        }
        for name in ["local.example.com", "mylocal", "notonion", "example.com", "router.lan"] {
            assert!(!never_forwarded(name), "{name}");
        }
    }

    #[test]
    fn reverse_names_for_ipv4() {
        let a = parse_arpa("3.0.18.198.in-addr.arpa").unwrap();
        assert_eq!((a.lo, a.hi, a.full), (ip("198.18.0.3"), ip("198.18.0.3"), true));
        let a = parse_arpa("168.192.in-addr.arpa").unwrap();
        assert_eq!((a.lo, a.hi, a.full), (ip("192.168.0.0"), ip("192.168.255.255"), false));
        // Labels in front of the address part: the block, not a PTR name.
        let a = parse_arpa("lb._dns-sd._udp.0.1.168.192.in-addr.arpa").unwrap();
        assert_eq!((a.lo, a.hi, a.full), (ip("192.168.1.0"), ip("192.168.1.0"), false));
        let a = parse_arpa("b._dns-sd._udp.10.in-addr.arpa").unwrap();
        assert_eq!((a.lo, a.hi), (ip("10.0.0.0"), ip("10.255.255.255")));
        assert!(parse_arpa("in-addr.arpa").is_none());
        assert!(parse_arpa("x.in-addr.arpa").is_none());
        assert!(parse_arpa("256.in-addr.arpa").is_none());
        assert!(parse_arpa("01.in-addr.arpa").is_none());
        assert!(parse_arpa("www.example.com").is_none());
    }

    #[test]
    fn reverse_names_for_ipv6() {
        // fdfe:dcba:9876::3
        let name = "3.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.7.8.9.a.b.c.d.e.f.d.f.ip6.arpa";
        let a = parse_arpa(name).unwrap();
        assert_eq!((a.lo, a.hi, a.full), (ip("fdfe:dcba:9876::3"), ip("fdfe:dcba:9876::3"), true));
        let a = parse_arpa("d.f.ip6.arpa").unwrap();
        assert_eq!((a.lo, a.hi, a.full), (ip("fd00::"), ip("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false));
        assert!(parse_arpa("ip6.arpa").is_none());
        assert!(parse_arpa("zz.ip6.arpa").is_none());
        assert!(parse_arpa("10.ip6.arpa").is_none(), "a nibble is one digit");
    }

    #[test]
    fn local_address_space() {
        for local in ["10.1.2.3", "127.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "169.254.1.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(is_local_scope(ip(local)), "{local}");
        }
        for public in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "198.18.0.3", "2001:db8::1", "fec0::1"] {
            assert!(!is_local_scope(ip(public)), "{public}");
        }
        assert!(arpa_is_local(&parse_arpa("168.192.in-addr.arpa").unwrap()));
        assert!(arpa_is_local(&parse_arpa("20.172.in-addr.arpa").unwrap()));
        assert!(arpa_is_local(&parse_arpa("d.f.ip6.arpa").unwrap()));
        assert!(arpa_is_local(&parse_arpa("8.e.f.ip6.arpa").unwrap()));
        // A block that is only partly local is not.
        assert!(!arpa_is_local(&parse_arpa("172.in-addr.arpa").unwrap()));
        assert!(!arpa_is_local(&parse_arpa("100.in-addr.arpa").unwrap()));
        assert!(!arpa_is_local(&parse_arpa("f.ip6.arpa").unwrap()));
        assert!(!arpa_is_local(&parse_arpa("8.8.8.8.in-addr.arpa").unwrap()));
    }
}
