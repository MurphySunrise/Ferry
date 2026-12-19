//! MRS rule sets: mihomo's binary rule-provider format (`format: mrs`).
//!
//! The whole file is a zstd stream. Decompressed, all integers big-endian:
//!
//! ```text
//! "MRS" 0x01          magic, format version 1
//! behavior: u8        0 domain, 1 ipcidr (2 classical exists but mihomo
//!                     never writes it)
//! count: i64          number of rules the set was made from
//! extra_len: i64      reserved bytes that follow, skipped
//! payload
//! ```
//!
//! Domain payload, a succinct trie of the reversed domain keys:
//!
//! ```text
//! version: u8 = 1
//! leaves_len: i64,  leaves: [u64; leaves_len]        bit n set: node n ends a key
//! bitmap_len: i64,  label_bitmap: [u64; bitmap_len]  per node, in breadth-first
//!                                                    order: a 0 per child edge,
//!                                                    then a 1
//! labels_len: i64,  labels: [u8; labels_len]         the edge bytes, same order
//! ```
//!
//! Bit `i` of a bitmap is bit `i % 64` (least significant first) of word
//! `i / 64`. Nodes are numbered in breadth-first order, so the child reached
//! through edge number `k` is node `k + 1`. Keys are the patterns reversed:
//! `example.com` (the name only), `+.example.com` (subdomains, any depth;
//! mihomo writes a rule-provider's `+.example.com` as this key plus the
//! plain name), `*.example.com` (exactly one more label).
//!
//! IP-CIDR payload:
//!
//! ```text
//! version: u8 = 1
//! count: i64,  ranges: [(from: [u8; 16], to: [u8; 16]); count]   inclusive,
//!                                                    IPv4 as ::ffff:a.b.c.d
//! ```
//!
//! Source: mihomo `rules/provider/mrs_reader.go`, `component/trie/domain_set.go`
//! and `domain_set_bin.go`, `component/cidr/ipcidr_set_bin.go`, as of
//! December 2026. The tests build files with an encoder written from the same
//! description; an ignored test compares a published `.mrs` file with the
//! text list of the same set.

use std::io::Read;

use anyhow::{bail, ensure, Context, Result};

pub const MAGIC: [u8; 4] = *b"MRS\x01";

/// Decompressed size accepted. The largest published sets are a few MB.
const MAX_SIZE: u64 = 128 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    /// Keys in forward form: `example.com`, `+.example.com`, `*.example.com`.
    Domain(Vec<String>),
    /// Inclusive ranges of IPv6 numbers (IPv4 mapped into `::ffff:0:0/96`).
    IpCidr(Vec<(u128, u128)>),
}

pub fn behavior_byte(behavior: &str) -> Option<u8> {
    match behavior.to_ascii_lowercase().as_str() {
        "domain" => Some(0),
        "ipcidr" => Some(1),
        "classical" => Some(2),
        _ => None,
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        ensure!(n <= self.0.len(), "文件截断");
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    /// A length that must be at least 1 and fit `unit`-sized items in what is left.
    fn len(&mut self, unit: usize) -> Result<usize> {
        let n = self.i64()?;
        ensure!(n >= 1, "长度无效");
        let n = usize::try_from(n).context("长度无效")?;
        ensure!(n.checked_mul(unit).is_some_and(|b| b <= self.0.len()), "长度超出文件");
        Ok(n)
    }

    fn words(&mut self) -> Result<Vec<u64>> {
        let n = self.len(8)?;
        Ok(self.take(n * 8)?.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().expect("8 bytes"))).collect())
    }
}

fn bit(words: &[u64], i: usize) -> bool {
    words.get(i >> 6).is_some_and(|w| w & (1u64 << (i & 63)) != 0)
}

/// Decodes an MRS file. `behavior` is the rule provider's; a file of
/// another behavior is refused. Returns the content and the rule count
/// from the header.
pub fn parse(compressed: &[u8], behavior: &str) -> Result<(Content, usize)> {
    let expected = behavior_byte(behavior).context("规则集的 behavior 不认识")?;
    if expected == 2 {
        bail!("mrs 格式只支持 domain 和 ipcidr 两种 behavior");
    }
    let mut data = Vec::new();
    zstd::stream::read::Decoder::new(compressed)
        .context("不是 zstd 压缩的数据")?
        .take(MAX_SIZE + 1)
        .read_to_end(&mut data)
        .context("zstd 解压失败")?;
    ensure!(data.len() as u64 <= MAX_SIZE, "解压后超过 {} MB", MAX_SIZE >> 20);
    let mut c = Cursor(&data);
    ensure!(c.take(4)? == MAGIC, "文件头不是 MRS 第 1 版");
    let found = c.u8()?;
    ensure!(found == expected, "文件的 behavior（{found}）和规则集写的 {behavior} 不一致");
    let count = usize::try_from(c.i64()?).unwrap_or(0);
    let extra = c.i64()?;
    ensure!(extra >= 0, "保留区长度无效");
    c.take(usize::try_from(extra).context("保留区长度无效")?)?;
    ensure!(c.u8()? == 1, "数据部分的版本不是 1");
    let content = if expected == 0 { Content::Domain(domain_keys(&mut c)?) } else { Content::IpCidr(ranges(&mut c)?) };
    Ok((content, count))
}

fn domain_keys(c: &mut Cursor<'_>) -> Result<Vec<String>> {
    let leaves = c.words()?;
    let bitmap = c.words()?;
    let n = c.len(1)?;
    let labels = c.take(n)?.to_vec();
    // Node k + 1 hangs off edge k; walk the bitmap to find each edge's parent.
    let nodes = labels.len() + 1;
    let mut parent = vec![0u32; nodes];
    let (mut node, mut edge) = (0usize, 0usize);
    let mut i = 0usize;
    while node < nodes {
        ensure!(i < bitmap.len() * 64, "标签位图截断");
        if bit(&bitmap, i) {
            node += 1;
        } else {
            ensure!(edge < labels.len() && edge + 1 > node, "标签位图和标签数量对不上");
            parent[edge + 1] = node as u32;
            edge += 1;
        }
        i += 1;
    }
    ensure!(edge == labels.len(), "标签位图和标签数量对不上");
    let mut keys = Vec::new();
    for id in 0..nodes {
        if !bit(&leaves, id) {
            continue;
        }
        // Walking up gives the reversed key backwards: the domain forwards.
        let mut bytes = Vec::new();
        let mut at = id;
        while at != 0 {
            bytes.push(labels[at - 1]);
            at = parent[at] as usize;
        }
        keys.push(String::from_utf8_lossy(&bytes).to_ascii_lowercase());
    }
    Ok(keys)
}

fn ranges(c: &mut Cursor<'_>) -> Result<Vec<(u128, u128)>> {
    let n = c.len(32)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let from = u128::from_be_bytes(c.take(16)?.try_into().expect("16 bytes"));
        let to = u128::from_be_bytes(c.take(16)?.try_into().expect("16 bytes"));
        ensure!(from <= to, "地址范围颠倒");
        out.push((from, to));
    }
    Ok(out)
}

/// Writes MRS files the way mihomo does, for tests.
#[cfg(test)]
pub mod encode {
    use super::*;

    fn set(words: &mut Vec<u64>, i: usize) {
        while i >> 6 >= words.len() {
            words.push(0);
        }
        words[i >> 6] |= 1u64 << (i & 63);
    }

    fn words(out: &mut Vec<u8>, words: &[u64]) {
        out.extend_from_slice(&(words.len() as i64).to_be_bytes());
        for w in words {
            out.extend_from_slice(&w.to_be_bytes());
        }
    }

    fn file(behavior: u8, count: usize, payload: &[u8]) -> Vec<u8> {
        let mut raw = MAGIC.to_vec();
        raw.push(behavior);
        raw.extend_from_slice(&(count as i64).to_be_bytes());
        // Two reserved bytes, which a reader must skip.
        raw.extend_from_slice(&2i64.to_be_bytes());
        raw.extend_from_slice(b"xx");
        raw.extend_from_slice(payload);
        zstd::encode_all(&raw[..], 3).unwrap()
    }

    /// `keys` in forward form, as [`Content::Domain`] holds them.
    pub fn domain(keys: &[&str]) -> Vec<u8> {
        let mut reversed: Vec<Vec<u8>> = keys.iter().map(|k| k.bytes().rev().collect()).collect();
        reversed.sort();
        reversed.dedup();
        let (mut leaves, mut bitmap, mut labels) = (Vec::new(), Vec::new(), Vec::new());
        let mut queue = vec![(0usize, reversed.len())];
        let (mut col, mut node, mut lidx) = (0usize, 0usize, 0usize);
        while !queue.is_empty() {
            let mut next = Vec::new();
            for (mut s, e) in queue {
                if col == reversed[s].len() {
                    s += 1;
                    set(&mut leaves, node);
                }
                let mut j = s;
                while j < e {
                    let from = j;
                    while j < e && reversed[j][col] == reversed[from][col] {
                        j += 1;
                    }
                    next.push((from, j));
                    labels.push(reversed[from][col]);
                    lidx += 1; // a 0 bit
                }
                set(&mut bitmap, lidx);
                lidx += 1;
                node += 1;
            }
            queue = next;
            col += 1;
        }
        let mut payload = vec![1u8];
        words(&mut payload, &leaves);
        words(&mut payload, &bitmap);
        payload.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        payload.extend_from_slice(&labels);
        file(0, keys.len(), &payload)
    }

    pub fn ipcidr(ranges: &[(u128, u128)]) -> Vec<u8> {
        let mut payload = vec![1u8];
        payload.extend_from_slice(&(ranges.len() as i64).to_be_bytes());
        for (a, b) in ranges {
            payload.extend_from_slice(&a.to_be_bytes());
            payload.extend_from_slice(&b.to_be_bytes());
        }
        file(1, ranges.len(), &payload)
    }

    /// A raw decompressed file, compressed; for malformed-input tests.
    pub fn raw(bytes: &[u8]) -> Vec<u8> {
        zstd::encode_all(bytes, 1).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_sets_round_trip_through_the_trie() {
        let keys = ["example.com", "+.example.com", "*.wild.test", "a.b", "ab", "b", "xn--fiqs8s.cn", "+.cn"];
        let (content, count) = parse(&encode::domain(&keys), "domain").unwrap();
        assert_eq!(count, keys.len());
        let Content::Domain(mut got) = content else { panic!() };
        got.sort();
        let mut want: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        want.sort();
        assert_eq!(got, want);
        // One key only, and many sharing suffixes.
        let (Content::Domain(one), 1) = parse(&encode::domain(&["only.test"]), "Domain").unwrap() else { panic!() };
        assert_eq!(one, ["only.test"]);
        let many: Vec<String> = (0..2000).map(|i| format!("h{}.s{}.example", i, i % 37)).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let (Content::Domain(mut back), _) = parse(&encode::domain(&refs), "domain").unwrap() else { panic!() };
        back.sort();
        let mut sorted = many.clone();
        sorted.sort();
        assert_eq!(back, sorted);
    }

    #[test]
    fn ip_ranges_round_trip() {
        let v4 = |a: [u8; 4]| (0xffffu128 << 32) | u32::from_be_bytes(a) as u128;
        let ranges = [(v4([10, 0, 0, 0]), v4([10, 255, 255, 255])), (1u128 << 125, (1u128 << 125) + 255)];
        let (content, count) = parse(&encode::ipcidr(&ranges), "ipcidr").unwrap();
        assert_eq!((content, count), (Content::IpCidr(ranges.to_vec()), 2));
    }

    #[test]
    fn refuses_what_does_not_fit() {
        let domain = encode::domain(&["a.test"]);
        assert!(parse(&domain, "ipcidr").unwrap_err().to_string().contains("behavior"));
        assert!(parse(&domain, "classical").is_err());
        assert!(parse(b"MRS\x01 not compressed", "domain").is_err());
        assert!(parse(&encode::raw(b"MRS\x02\x00"), "domain").unwrap_err().to_string().contains("MRS"));
        // Lengths that run past the end, or are zero or negative.
        let mut raw = MAGIC.to_vec();
        raw.push(0);
        raw.extend_from_slice(&1i64.to_be_bytes());
        raw.extend_from_slice(&0i64.to_be_bytes());
        raw.push(1);
        for bad in [i64::MAX, 0, -5] {
            let mut file = raw.clone();
            file.extend_from_slice(&bad.to_be_bytes());
            assert!(parse(&encode::raw(&file), "domain").is_err(), "{bad}");
        }
        // A bitmap that ends before every node is closed.
        let mut file = raw.clone();
        for words in [[1u64], [0u64]] {
            file.extend_from_slice(&1i64.to_be_bytes());
            file.extend_from_slice(&words[0].to_be_bytes());
        }
        file.extend_from_slice(&3i64.to_be_bytes());
        file.extend_from_slice(b"abc");
        assert!(parse(&encode::raw(&file), "domain").is_err());
    }

    /// Compares a published `.mrs` file with the text list of the same set.
    /// Downloads two small files from the internet, so it only runs when
    /// asked for: `cargo test -p ferry-core mrs -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "downloads published rule sets from the internet"]
    async fn matches_the_published_text_lists() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let base = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
        let fetch = |url: String| async move {
            crate::profiles::download_any(&url, None, std::time::Duration::from_secs(60)).await.unwrap()
        };
        // Domains: the text list writes `+.x` for "x and its subdomains",
        // which the binary set holds as the two keys `x` and `+.x`.
        let mrs = fetch(format!("{base}/geosite/apple.mrs")).await;
        let list = String::from_utf8(fetch(format!("{base}/geosite/apple.list")).await).unwrap();
        let (Content::Domain(keys), count) = parse(&mrs, "domain").unwrap() else { panic!() };
        let keys: std::collections::HashSet<String> = keys.into_iter().collect();
        let mut checked = 0;
        for line in list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let line = line.to_ascii_lowercase();
            match line.strip_prefix("+.") {
                Some(rest) => assert!(keys.contains(rest) && keys.contains(&line), "{line}"),
                None => assert!(keys.contains(&line), "{line}"),
            }
            checked += 1;
        }
        // And the other way: every key comes from a line of the list.
        let lines: std::collections::HashSet<String> =
            list.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        for key in &keys {
            assert!(lines.contains(key) || lines.contains(&format!("+.{key}")), "{key}");
        }
        println!("apple: {checked} list lines found among {} keys (header count {count}), no key left over", keys.len());
        assert!(checked > 10);

        let mrs = fetch(format!("{base}/geoip/telegram.mrs")).await;
        let list = String::from_utf8(fetch(format!("{base}/geoip/telegram.list")).await).unwrap();
        let (Content::IpCidr(ranges), _) = parse(&mrs, "ipcidr").unwrap() else { panic!() };
        let mut checked = 0;
        for line in list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let net: ipnet::IpNet = line.parse().unwrap();
            let key = crate::rules::ip_key(net.network());
            let last = crate::rules::ip_key(net.broadcast());
            assert!(ranges.iter().any(|(a, b)| *a <= key && last <= *b), "{line}");
            checked += 1;
        }
        println!("telegram: {checked} networks inside {} ranges", ranges.len());
        assert!(checked > 3);
    }
}
