//! Kiểm toàn vẹn: SRI sha512, sha256, cksum, SHASUMS (T3).
use std::collections::HashMap;

use base64::Engine;
use sha2::{Digest, Sha256, Sha512};

pub enum Hasher {
    S256(Sha256),
    S512(Sha512),
}

impl Hasher {
    pub fn sha256() -> Self {
        Hasher::S256(Sha256::new())
    }
    pub fn sha512() -> Self {
        Hasher::S512(Sha512::new())
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::S256(h) => h.update(data),
            Hasher::S512(h) => h.update(data),
        }
    }
    pub fn finish(self) -> Vec<u8> {
        match self {
            Hasher::S256(h) => h.finalize().to_vec(),
            Hasher::S512(h) => h.finalize().to_vec(),
        }
    }
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Hasher::sha256();
    h.update(data);
    to_hex(&h.finish())
}

/// Kết quả so SRI: `NoSha512` = không có mục sha512 (gói cũ chỉ sha1/sha256) => lưu verified=false, không phải lỗi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sri {
    Match,
    Mismatch,
    NoSha512,
}

/// So SRI (`sha512-<b64>`, nhiều mục cách khoảng trắng) với `data`. Chỉ sha512 được tính.
pub fn sri_matches(sri: &str, data: &[u8]) -> Sri {
    let mut h = Hasher::sha512();
    h.update(data);
    sri_matches_digest(sri, &h.finish())
}

/// Như `sri_matches` với digest sha512 đã tính sẵn (khi stream).
pub fn sri_matches_digest(sri: &str, sha512: &[u8]) -> Sri {
    let mut any = false;
    for b64 in sri
        .split_whitespace()
        .filter_map(|t| t.strip_prefix("sha512-"))
    {
        any = true;
        let b64 = b64.split('?').next().unwrap_or("");
        if base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map(|d| d == sha512)
            .unwrap_or(false)
        {
            return Sri::Match;
        }
    }
    if any {
        Sri::Mismatch
    } else {
        Sri::NoSha512
    }
}

/// So sha256 hex (không phân biệt hoa thường).
pub fn sha256_matches(expected_hex: &str, data: &[u8]) -> bool {
    sha256_hex(data).eq_ignore_ascii_case(expected_hex.trim())
}

/// `cksum` của `(name, vers)` trong index crates (JSON lines); dòng hỏng bỏ qua.
pub fn crate_cksum(index: &str, name: &str, vers: &str) -> Option<String> {
    index.lines().find_map(|l| {
        let v: serde_json::Value = serde_json::from_str(l).ok()?;
        if v.get("name")?.as_str()? == name && v.get("vers")?.as_str()? == vers {
            Some(v.get("cksum")?.as_str()?.to_string())
        } else {
            None
        }
    })
}

/// `SHASUMS256.txt` / `SHA256SUMS`: `<hex>  <file>` hoặc `<hex> *<file>` -> map file -> hex.
pub fn parse_sums(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in text.lines() {
        let mut it = l.trim().splitn(2, char::is_whitespace);
        let (Some(h), Some(f)) = (it.next(), it.next()) else {
            continue;
        };
        let f = f.trim().trim_start_matches('*');
        if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) && !f.is_empty() {
            m.insert(f.to_string(), h.to_ascii_lowercase());
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sri512(d: &[u8]) -> String {
        let mut h = Sha512::new();
        h.update(d);
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(h.finalize())
        )
    }

    #[test]
    fn sri_match_and_mismatch() {
        let s = sri512(b"hello");
        assert_eq!(sri_matches(&s, b"hello"), Sri::Match);
        assert_eq!(sri_matches(&s, b"hellO"), Sri::Mismatch);
        assert_eq!(sri_matches("sha512-!!!notb64", b"hello"), Sri::Mismatch);
        assert_eq!(sri_matches("", b"hello"), Sri::NoSha512);
    }

    #[test]
    fn sri_multi_picks_sha512() {
        let s = format!("sha1-AAAA {} sha256-BBBB", sri512(b"x"));
        assert_eq!(sri_matches(&s, b"x"), Sri::Match);
        // chỉ có sha1/sha256 => NoSha512 (lưu verified=false), không phải Mismatch
        assert_eq!(sri_matches("sha1-AAAA sha256-BBBB", b"x"), Sri::NoSha512);
        // sha512 sai đứng trước không che sha512 đúng
        let s2 = format!("sha512-AAAA {}", sri512(b"x"));
        assert_eq!(sri_matches(&s2, b"x"), Sri::Match);
    }

    #[test]
    fn sha256_hex_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        let want: String = h.finalize().iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(sha256_hex(b"abc"), want);
        assert_eq!(want.len(), 64);
        assert!(sha256_matches(&want.to_uppercase(), b"abc"));
        assert!(!sha256_matches(&want, b"abd"));
    }

    #[test]
    fn crate_cksum_skips_bad_lines() {
        let idx = "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"cksum\":\"aa\"}\nGARBAGE{{\n\n{\"name\":\"serde\",\"vers\":\"1.0.1\",\"cksum\":\"bb\"}\n{\"name\":\"serde\"}\n";
        assert_eq!(crate_cksum(idx, "serde", "1.0.1").as_deref(), Some("bb"));
        assert_eq!(crate_cksum(idx, "serde", "1.0.0").as_deref(), Some("aa"));
        assert_eq!(crate_cksum(idx, "serde", "9.9.9"), None);
        assert_eq!(crate_cksum(idx, "other", "1.0.0"), None);
    }

    #[test]
    fn sums_parse() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let t = format!("{a}  node-v22.tar.gz\n{b} *node-v22.zip\nbad line\nzz  x\n\n{a}\n");
        let m = parse_sums(&t);
        assert_eq!(m.len(), 2);
        assert_eq!(m["node-v22.tar.gz"], a);
        assert_eq!(m["node-v22.zip"], "b".repeat(64));
    }

    #[test]
    fn hasher_incremental_equals_oneshot() {
        let mut h = Hasher::sha256();
        h.update(b"ab");
        h.update(b"c");
        assert_eq!(to_hex(&h.finish()), sha256_hex(b"abc"));
        let mut h = Hasher::sha512();
        h.update(b"he");
        h.update(b"llo");
        assert_eq!(
            sri_matches_digest(&sri512(b"hello"), &h.finish()),
            Sri::Match
        );
    }
}
