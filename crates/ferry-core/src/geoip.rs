use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;

/// Country lookups from a MaxMind-format `Country.mmdb`.
pub struct GeoIp {
    reader: maxminddb::Reader<Vec<u8>>,
}

#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow, default)]
    country: Option<CountryField<'a>>,
}

#[derive(Deserialize)]
struct CountryField<'a> {
    #[serde(default)]
    iso_code: Option<&'a str>,
}

impl GeoIp {
    pub fn open(path: &Path) -> anyhow::Result<GeoIp> {
        let reader = maxminddb::Reader::open_readfile(path)?;
        Ok(GeoIp { reader })
    }

    /// Databases in the wild come in two shapes: the MaxMind layout
    /// (`country.iso_code`) and a compact one whose record is just the code,
    /// or a list of codes. All three are accepted.
    pub fn country_is(&self, ip: IpAddr, code: &str) -> bool {
        let Ok(result) = self.reader.lookup(ip.to_canonical()) else { return false };
        if let Ok(Some(Record { country: Some(CountryField { iso_code: Some(found) }) })) =
            result.decode::<Record<'_>>()
        {
            return found.eq_ignore_ascii_case(code);
        }
        if let Ok(Some(found)) = result.decode::<String>() {
            return found.eq_ignore_ascii_case(code);
        }
        if let Ok(Some(found)) = result.decode::<Vec<String>>() {
            return found.iter().any(|f| f.eq_ignore_ascii_case(code));
        }
        false
    }

    /// The country code the database gives for `ip` (the first, for records
    /// that list several), or `None` when it does not know the address.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let result = self.reader.lookup(ip.to_canonical()).ok()?;
        if let Ok(Some(Record { country: Some(CountryField { iso_code: Some(found) }) })) =
            result.decode::<Record<'_>>()
        {
            return Some(found.to_string());
        }
        if let Ok(Some(found)) = result.decode::<String>() {
            return (!found.is_empty()).then_some(found);
        }
        if let Ok(Some(found)) = result.decode::<Vec<String>>() {
            return found.into_iter().find(|f| !f.is_empty());
        }
        None
    }
}

impl fmt::Debug for GeoIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeoIp")
    }
}

/// Private, loopback, link-local and other non-routable destinations.
pub fn is_lan(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_unspecified()
                || a.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 carrier-grade NAT
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00 // unique local
                || (s[0] & 0xFFC0) == 0xFE80 // link local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_ranges() {
        for ip in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "fe80::1", "fd00::1", "::1"] {
            assert!(is_lan(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "2001:4860:4860::8888", "198.18.0.5"] {
            assert!(!is_lan(ip.parse().unwrap()), "{ip}");
        }
    }
}
