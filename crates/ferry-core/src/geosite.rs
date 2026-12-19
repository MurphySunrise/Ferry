//! GEOSITE data: the `geosite.dat` file of v2fly / MetaCubeX, a protobuf
//! `GeoSiteList`:
//!
//! ```text
//! message Domain {
//!   enum Type { Plain = 0; Regex = 1; Domain = 2; Full = 3; }
//!   Type type = 1;
//!   string value = 2;
//!   message Attribute { string key = 1; oneof typed_value { bool bool_value = 2; int64 int_value = 3; } }
//!   repeated Attribute attribute = 3;
//! }
//! message GeoSite { string country_code = 1; repeated Domain domain = 2; }
//! message GeoSiteList { repeated GeoSite entry = 1; }
//! ```
//!
//! `Plain` is a keyword (substring), `Regex` a regular expression, `Domain`
//! the name and all its subdomains, `Full` the name only. A rule names a
//! category case-insensitively and may narrow it to the entries carrying an
//! attribute: `GEOSITE,google@cn`, or to those without it: `google@!cn`.
//!
//! The file holds every category (several megabytes); only the categories
//! a profile uses are decoded. The parser is written from the message
//! definitions above and checked against files built by the encoder in the
//! tests; an ignored test checks it against the real published file.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::SystemTime;

use aho_corasick::AhoCorasick;
use parking_lot::Mutex;
use regex::RegexSet;

use crate::rules::DomainSet;

/// The file name in the data directory.
pub const FILE: &str = "geosite.dat";

pub const URLS: &[&str] = &[
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
];

/// The entries of one category (after the attribute filter).
#[derive(Default)]
pub struct GeoSiteSet {
    domains: DomainSet,
    keywords: Option<AhoCorasick>,
    regexes: Option<RegexSet>,
    pub len: usize,
}

impl std::fmt::Debug for GeoSiteSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoSiteSet({} entries)", self.len)
    }
}

impl GeoSiteSet {
    /// `domain` must be lower case.
    pub fn contains(&self, domain: &str) -> bool {
        self.domains.contains(domain)
            || self.keywords.as_ref().is_some_and(|k| k.is_match(domain))
            || self.regexes.as_ref().is_some_and(|r| r.is_match(domain))
    }
}

// ---------------------------------------------------------------- protobuf

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.buf.get(self.pos).ok_or("数据在变长整数中间截断")?;
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("变长整数太长".into())
    }

    /// The next field, or `None` at the end.
    fn field(&mut self) -> Result<Option<(u64, Value<'a>)>, String> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.skip(8)?;
                Value::Fixed
            }
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| "长度无效")?;
                let start = self.pos;
                self.skip(len)?;
                Value::Bytes(&self.buf[start..start + len])
            }
            5 => {
                self.skip(4)?;
                Value::Fixed
            }
            other => return Err(format!("不认识的字段类型 {other}")),
        };
        Ok(Some((key >> 3, value)))
    }

    fn skip(&mut self, n: usize) -> Result<(), String> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len()).ok_or("数据截断")?;
        self.pos = end;
        Ok(())
    }
}

/// One rule's request: a category and an optional attribute filter.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Wanted {
    code: String,
    attr: Option<(String, bool)>,
}

fn wanted(request: &str) -> Wanted {
    let request = request.trim().to_ascii_lowercase();
    match request.split_once('@') {
        Some((code, attr)) => {
            let (attr, negate) = match attr.strip_prefix('!') {
                Some(a) => (a.to_string(), true),
                None => (attr.to_string(), false),
            };
            Wanted { code: code.to_string(), attr: Some((attr, negate)) }
        }
        None => Wanted { code: request, attr: None },
    }
}

struct Entry {
    kind: u64,
    value: String,
    attrs: Vec<String>,
}

fn decode_domain(bytes: &[u8]) -> Result<Entry, String> {
    let mut r = Reader::new(bytes);
    let mut entry = Entry { kind: 0, value: String::new(), attrs: Vec::new() };
    while let Some((field, value)) = r.field()? {
        match (field, value) {
            (1, Value::Varint(v)) => entry.kind = v,
            (2, Value::Bytes(b)) => entry.value = String::from_utf8_lossy(b).into_owned(),
            (3, Value::Bytes(b)) => {
                let mut a = Reader::new(b);
                while let Some((f, v)) = a.field()? {
                    if let (1, Value::Bytes(k)) = (f, v) {
                        entry.attrs.push(String::from_utf8_lossy(k).to_ascii_lowercase());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(entry)
}

/// Decodes the requested categories (`google`, `cn`, `google@cn`) from a
/// whole `geosite.dat`. A request whose category is not in the file is
/// missing from the result.
pub fn load(bytes: &[u8], requests: &[String]) -> Result<HashMap<String, Arc<GeoSiteSet>>, String> {
    let wants: Vec<(String, Wanted)> = requests.iter().map(|r| (r.trim().to_ascii_lowercase(), wanted(r))).collect();
    let mut entries: HashMap<String, Vec<Entry>> = HashMap::new();
    let mut r = Reader::new(bytes);
    let mut seen_any = false;
    while let Some((field, value)) = r.field()? {
        let (1, Value::Bytes(site)) = (field, value) else { continue };
        seen_any = true;
        // The category's name first; its domains only if it is wanted.
        let mut s = Reader::new(site);
        let mut code = None;
        while let Some((f, v)) = s.field()? {
            if let (1, Value::Bytes(c)) = (f, v) {
                code = Some(String::from_utf8_lossy(c).to_ascii_lowercase());
                break;
            }
        }
        let Some(code) = code else { continue };
        if !wants.iter().any(|(_, w)| w.code == code) {
            continue;
        }
        let mut s = Reader::new(site);
        let list = entries.entry(code).or_default();
        while let Some((f, v)) = s.field()? {
            if let (2, Value::Bytes(d)) = (f, v) {
                list.push(decode_domain(d)?);
            }
        }
    }
    if !seen_any && !bytes.is_empty() {
        return Err("不是 geosite.dat 格式".into());
    }
    let mut out = HashMap::new();
    for (request, want) in wants {
        let Some(list) = entries.get(&want.code) else { continue };
        let mut set = GeoSiteSet::default();
        let mut keywords = Vec::new();
        let mut regexes = Vec::new();
        for e in list {
            if let Some((attr, negate)) = &want.attr {
                if e.attrs.contains(attr) == *negate {
                    continue;
                }
            }
            set.len += 1;
            let value = e.value.to_ascii_lowercase();
            match e.kind {
                0 => keywords.push(value),
                1 => regexes.push(e.value.clone()),
                2 => set.domains.insert_suffix(&value),
                3 => set.domains.insert_exact(&value),
                _ => set.len -= 1,
            }
        }
        if !keywords.is_empty() {
            set.keywords = AhoCorasick::new(&keywords).ok();
        }
        if !regexes.is_empty() {
            // One bad expression must not take the category down with it.
            let good: Vec<String> = regexes.into_iter().filter(|r| regex::Regex::new(r).is_ok()).collect();
            set.regexes = RegexSet::new(&good).ok();
        }
        out.insert(request, Arc::new(set));
    }
    Ok(out)
}

/// What a profile's GEOSITE rules find in the data directory.
pub enum Data {
    /// No usable file yet: the rules wait for it (see `rules`).
    Missing,
    Loaded(HashMap<String, Arc<GeoSiteSet>>),
}

type CacheKey = (std::path::PathBuf, Option<SystemTime>, u64, Vec<String>);

/// The categories decoded at the last load, kept so that a reload that
/// changes nothing about GEOSITE does not decode the file again.
static CACHE: LazyLock<Mutex<Option<(CacheKey, HashMap<String, Arc<GeoSiteSet>>)>>> = LazyLock::new(Default::default);

/// Loads the requested categories from `dir/geosite.dat`. An unreadable or
/// corrupt file counts as missing (it will be downloaded again), with the
/// reason.
pub fn open(dir: &Path, requests: &[String]) -> (Data, Option<String>) {
    let path = dir.join(FILE);
    let Ok(meta) = std::fs::metadata(&path) else { return (Data::Missing, None) };
    let mut sorted: Vec<String> = requests.iter().map(|r| r.trim().to_ascii_lowercase()).collect();
    sorted.sort();
    sorted.dedup();
    let key: CacheKey = (path.clone(), meta.modified().ok(), meta.len(), sorted.clone());
    if let Some((k, map)) = CACHE.lock().as_ref() {
        if *k == key {
            return (Data::Loaded(map.clone()), None);
        }
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return (Data::Missing, Some(format!("{FILE} 读不到：{e}"))),
    };
    match load(&bytes, &sorted) {
        Ok(map) => {
            *CACHE.lock() = Some((key, map.clone()));
            (Data::Loaded(map), None)
        }
        Err(e) => (Data::Missing, Some(format!("{FILE} 无法解析：{e}"))),
    }
}

/// Whether `bytes` look like a usable geosite file (for a download).
pub fn check(bytes: &[u8]) -> Result<(), String> {
    let mut r = Reader::new(bytes);
    let mut entries = 0;
    while let Some((field, value)) = r.field()? {
        if let (1, Value::Bytes(_)) = (field, value) {
            entries += 1;
        }
    }
    if entries == 0 {
        return Err("文件里没有任何分类".into());
    }
    Ok(())
}

/// Builds `geosite.dat` content, for tests.
#[cfg(test)]
pub mod encode {
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn bytes_field(out: &mut Vec<u8>, field: u64, data: &[u8]) {
        varint(out, field << 3 | 2);
        varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    /// `sites`: (code, [(type, value, attributes)]).
    pub fn file(sites: &[(&str, &[(u64, &str, &[&str])])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (code, domains) in sites {
            let mut site = Vec::new();
            bytes_field(&mut site, 1, code.as_bytes());
            for (kind, value, attrs) in domains.iter() {
                let mut d = Vec::new();
                if *kind != 0 {
                    varint(&mut d, 1 << 3);
                    varint(&mut d, *kind);
                }
                bytes_field(&mut d, 2, value.as_bytes());
                for attr in attrs.iter() {
                    let mut a = Vec::new();
                    bytes_field(&mut a, 1, attr.as_bytes());
                    varint(&mut a, 2 << 3);
                    varint(&mut a, 1);
                    bytes_field(&mut d, 3, &a);
                }
                bytes_field(&mut site, 2, &d);
            }
            // An unknown field the reader must skip.
            varint(&mut site, 9 << 3);
            varint(&mut site, 300);
            bytes_field(&mut out, 1, &site);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        encode::file(&[
            (
                "GOOGLE",
                &[
                    (2, "google.com", &[]),
                    (3, "www.google.cn", &["cn"]),
                    (0, "googleapis", &[]),
                    (1, r"^ggpht\d+\.com$", &["cn"]),
                    (1, "(unclosed", &[]),
                ],
            ),
            ("CN", &[(2, "cn", &[]), (3, "Baidu.com", &[])]),
            ("UNUSED", &[(2, "unused.test", &[])]),
        ])
    }

    #[test]
    fn decodes_the_categories_that_are_asked_for() {
        let bytes = sample();
        let map = load(&bytes, &["google".into(), "Cn".into(), "google@cn".into(), "google@!cn".into(), "nope".into()])
            .unwrap();
        assert!(!map.contains_key("nope") && !map.contains_key("unused"));
        let google = &map["google"];
        assert_eq!(google.len, 5, "the bad regex counts but matches nothing");
        for d in ["google.com", "mail.google.com", "www.google.cn", "x.googleapis.net", "ggpht12.com"] {
            assert!(google.contains(d), "{d}");
        }
        for d in ["google.cn", "notgoogle.com.evil", "ggpht.com", "x.ggpht1.com"] {
            assert!(!google.contains(d), "{d}");
        }
        assert!(map["cn"].contains("a.b.cn") && map["cn"].contains("baidu.com") && !map["cn"].contains("x.baidu.com"));
        let only_cn = &map["google@cn"];
        assert!(only_cn.contains("www.google.cn") && only_cn.contains("ggpht3.com") && !only_cn.contains("google.com"));
        assert_eq!(only_cn.len, 2);
        let not_cn = &map["google@!cn"];
        assert!(not_cn.contains("google.com") && !not_cn.contains("www.google.cn"));
    }

    #[test]
    fn rejects_what_is_not_a_geosite_file() {
        assert!(load(b"\xff\xff\xff", &["cn".into()]).is_err());
        assert!(check(b"").is_err());
        assert!(check(&sample()).is_ok());
        let mut cut = sample();
        cut.truncate(cut.len() - 3);
        assert!(load(&cut, &["unused".into()]).is_err());
    }

    #[test]
    fn opens_from_the_data_directory_and_reuses_what_it_decoded() {
        let dir = std::env::temp_dir().join(format!("ferry-geosite-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(matches!(open(&dir, &["cn".into()]), (Data::Missing, None)));
        std::fs::write(dir.join(FILE), sample()).unwrap();
        let (Data::Loaded(map), None) = open(&dir, &["cn".into()]) else { panic!() };
        let (Data::Loaded(again), None) = open(&dir, &["CN".into()]) else { panic!() };
        assert!(Arc::ptr_eq(&map["cn"], &again["cn"]), "decoded once");
        std::fs::write(dir.join(FILE), b"\xff\xff").unwrap();
        assert!(matches!(open(&dir, &["cn".into(), "x".into()]), (Data::Missing, Some(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Checks the parser against the real published file. Downloads about
    /// 10 MB from the internet, so it only runs when asked for:
    /// `cargo test -p ferry-core geosite -- --ignored`.
    #[tokio::test]
    #[ignore = "downloads the real geosite.dat from the internet"]
    async fn reads_the_real_published_file() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let bytes = crate::profiles::download_any(URLS[0], None, std::time::Duration::from_secs(120)).await.unwrap();
        check(&bytes).unwrap();
        let map = load(&bytes, &["google".into(), "cn".into(), "category-ads-all".into()]).unwrap();
        assert!(map["google"].contains("www.google.com") && map["google"].len > 100);
        assert!(map["cn"].contains("baidu.com") && map["cn"].contains("www.qq.com"));
        assert!(!map["cn"].contains("google.com"));
        println!("google {} entries, cn {} entries, ads {} entries", map["google"].len, map["cn"].len, map["category-ads-all"].len);
    }
}
