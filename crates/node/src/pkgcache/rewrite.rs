//! Viết lại URL tuyệt đối trong metadata (T3).
use std::collections::HashMap;

use super::{NPM_HOST, PYFILES_HOST};

fn up(host: &str) -> String {
    format!("https://{host}/")
}

/// `^[a-z0-9.-]+(:\d{1,5})?$`
pub fn valid_host(h: &str) -> bool {
    let (name, port) = match h.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Host dùng để dựng URL; không hợp lệ => `ctcache:<port>`.
pub fn effective_host(host: &str, port: u16) -> String {
    if valid_host(host) {
        host.to_string()
    } else {
        format!("ctcache:{port}")
    }
}

/// Thay mọi `<pat>` (ngay sau dấu `"`) bằng `to`, trên byte, không parse JSON. Trả None nếu không thay gì.
fn replace_quoted_prefix(body: &[u8], pats: &[&[u8]], to: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() + 64);
    let (mut i, mut n) = (0, 0);
    while i < body.len() {
        if body[i] == b'"' {
            if let Some(p) = pats.iter().find(|p| body[i + 1..].starts_with(p)) {
                out.extend_from_slice(b"\"");
                out.extend_from_slice(to);
                i += 1 + p.len();
                n += 1;
                continue;
            }
        }
        out.push(body[i]);
        i += 1;
    }
    (n > 0).then_some(out)
}

/// Packument có thể tới ~128 MiB: thay trên byte, không dựng cây JSON (RAM).
/// Mọi chuỗi bắt đầu đúng `https://registry.npmjs.org/` đều được viết lại (cả dạng `https:\/\/`).
pub fn npm_packument(body: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let to = format!("http://{}/npm/", effective_host(host, port));
    let (plain, esc) = (up(NPM_HOST), format!(r"https:\/\/{NPM_HOST}\/"));
    let r = replace_quoted_prefix(body, &[plain.as_bytes(), esc.as_bytes()], to.as_bytes());
    Some(r.unwrap_or_else(|| body.to_vec()))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Percent-decode đúng một lần (giống T1/JSON); `%` hỏng giữ nguyên.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(x), Some(y)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((x * 16 + y) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn pypi_html(html: &str, host: &str, port: u16) -> (String, HashMap<String, String>) {
    let h = effective_host(host, port);
    let pyf = up(PYFILES_HOST);
    let mut out = String::with_capacity(html.len());
    let mut map = HashMap::new();
    let mut rest = html;
    while let Some(i) = rest.find("href=") {
        let (head, tail) = rest.split_at(i + 5);
        out.push_str(head);
        let q = match tail.chars().next() {
            Some(c @ ('"' | '\'')) => c,
            _ => {
                rest = tail;
                continue;
            }
        };
        let Some(end) = tail[1..].find(q) else {
            rest = tail; // không đóng ngoặc: giữ nguyên phần còn lại
            break;
        };
        let val = &tail[1..1 + end];
        out.push(q);
        if let Some(r) = val.strip_prefix(pyf.as_str()) {
            let (path, frag) = r.split_once('#').unwrap_or((r, ""));
            if let Some(s) = frag.strip_prefix("sha256=").filter(|s| is_sha256_hex(s)) {
                map.insert(
                    pct_decode(path.rsplit('/').next().unwrap_or("")),
                    s.to_ascii_lowercase(),
                );
            }
            out.push_str(&format!("http://{h}/pypi/files/{r}"));
        } else {
            out.push_str(val);
        }
        out.push(q);
        rest = &tail[end + 2..];
    }
    out.push_str(rest);
    (out, map)
}

// shortcut: PyPI JSON simple vẫn parse toàn bộ thành Value (body nhỏ hơn packument npm; cần map hash).
pub fn pypi_json(body: &[u8], host: &str, port: u16) -> Option<(Vec<u8>, HashMap<String, String>)> {
    let h = effective_host(host, port);
    let pyf = up(PYFILES_HOST);
    let mut v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let mut map = HashMap::new();
    for f in v.get_mut("files")?.as_array_mut()? {
        let Some(rest) = f
            .get("url")
            .and_then(|u| u.as_str())
            .and_then(|s| s.strip_prefix(pyf.as_str()))
            .map(String::from)
        else {
            continue; // url ngoài allowlist: giữ nguyên, không tin hash
        };
        if let (Some(name), Some(s)) = (
            f.get("filename").and_then(|x| x.as_str()),
            f.get("hashes")
                .and_then(|x| x.get("sha256"))
                .and_then(|x| x.as_str()),
        ) {
            if is_sha256_hex(s) {
                map.insert(name.to_string(), s.to_ascii_lowercase());
            }
        }
        f["url"] = format!("http://{h}/pypi/files/{rest}").into();
    }
    Some((serde_json::to_vec(&v).ok()?, map))
}

pub fn crates_config(body: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
    let to = format!("http://{}/crates/dl", effective_host(host, port));
    replace_quoted_prefix(
        body,
        &[
            b"https://static.crates.io/crates",
            br"https:\/\/static.crates.io\/crates",
        ],
        to.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn host_validation() {
        assert!(valid_host("ctcache:3129"));
        assert!(valid_host("10.0.0.1:80"));
        assert!(valid_host("a-b.c"));
        for bad in [
            "",
            "A.com",
            "a b",
            "a/b",
            "a@b",
            "a:",
            "a:123456",
            "a:1x",
            "a\r\nX: y",
            "evil.com/x",
            "a:1:2",
            "[::1]:80",
        ] {
            assert!(!valid_host(bad), "{bad}");
        }
        assert_eq!(effective_host("ctcache:3129", 1), "ctcache:3129");
        assert_eq!(effective_host("a b", 4000), "ctcache:4000");
        assert_eq!(effective_host("", 4000), "ctcache:4000");
    }

    #[test]
    fn npm_rewrites_known_host_only() {
        let doc = json!({"name":"x","versions":{
            "1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","integrity":"sha512-q"}},
            "1.0.1":{"dist":{"tarball":"https://registry.npmjs.org/@s/p/-/p-1.0.1.tgz"}},
            "1.0.2":{"dist":{"tarball":"https://evil.com/x.tgz"}},
            "1.0.3":{"dist":{"tarball":"https://registry.npmjs.org.evil.com/x.tgz"}},
            "1.0.4":{"dist":{}},
            "1.0.5":"junk"}});
        let out = npm_packument(doc.to_string().as_bytes(), "ctcache:3129", 3129).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        let t = |k: &str| {
            v["versions"][k]["dist"]["tarball"]
                .as_str()
                .map(String::from)
        };
        assert_eq!(
            t("1.0.0").unwrap(),
            "http://ctcache:3129/npm/x/-/x-1.0.0.tgz"
        );
        assert_eq!(
            t("1.0.1").unwrap(),
            "http://ctcache:3129/npm/@s/p/-/p-1.0.1.tgz"
        );
        assert_eq!(t("1.0.2").unwrap(), "https://evil.com/x.tgz");
        assert_eq!(
            t("1.0.3").unwrap(),
            "https://registry.npmjs.org.evil.com/x.tgz"
        );
        assert_eq!(v["versions"]["1.0.0"]["dist"]["integrity"], "sha512-q");
        assert!(npm_packument(b"not json", "h", 1).is_none());
        // host xấu => ctcache:<port>
        let o2 = npm_packument(doc.to_string().as_bytes(), "a b\r\n", 4000).unwrap();
        assert!(String::from_utf8(o2)
            .unwrap()
            .contains("http://ctcache:4000/npm/x/-/x-1.0.0.tgz"));
    }

    #[test]
    fn npm_byte_level_escaped_and_lookalikes() {
        let body = br#"{"a":"https:\/\/registry.npmjs.org\/x\/-\/x-1.tgz","b":"https://registry.npmjs.org/y.tgz","c":"https://registry.npmjs.org.evil.com/z","d":"https://evil.com/https://registry.npmjs.org/q","e":"see https://registry.npmjs.org/w"}"#;
        let out = String::from_utf8(npm_packument(body, "h:1", 1).unwrap()).unwrap();
        assert!(
            out.contains(r#""a":"http://h:1/npm/x\/-\/x-1.tgz""#),
            "{out}"
        );
        assert!(out.contains(r#""b":"http://h:1/npm/y.tgz""#));
        assert!(out.contains(r#""c":"https://registry.npmjs.org.evil.com/z""#));
        assert!(out.contains(r#""d":"https://evil.com/https://registry.npmjs.org/q""#));
        assert!(out.contains(r#""e":"see https://registry.npmjs.org/w""#));
        assert!(serde_json::from_str::<Value>(&out).is_ok());
    }

    #[test]
    fn pypi_html_key_is_percent_decoded() {
        let h = "a".repeat(64);
        let html = format!("<a href=\"https://files.pythonhosted.org/packages/a/b/c/foo%2Bbar-1.0.tar.gz#sha256={h}\">x</a>");
        let (_, map) = pypi_html(&html, "ctcache:1", 1);
        assert_eq!(map.get("foo+bar-1.0.tar.gz"), Some(&h));
        assert!(!map.contains_key("foo%2Bbar-1.0.tar.gz"));
    }

    #[test]
    fn npm_abbreviated_same_shape() {
        let doc = json!({"name":"x","dist-tags":{"latest":"1.0.0"},"versions":{
            "1.0.0":{"name":"x","version":"1.0.0","dist":{"tarball":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","shasum":"ab"}}}});
        let out = npm_packument(doc.to_string().as_bytes(), "h.local:1", 1).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            v["versions"]["1.0.0"]["dist"]["tarball"],
            "http://h.local:1/npm/x/-/x-1.0.0.tgz"
        );
        assert_eq!(v["dist-tags"]["latest"], "1.0.0");
    }

    #[test]
    fn pypi_html_rewrites_and_extracts() {
        let h64 = "c".repeat(64);
        let html = format!(
            "<a href=\"https://files.pythonhosted.org/packages/ab/cd/ef/foo-1.0.tar.gz#sha256={h64}\" data-requires-python=\"&gt;=3\">foo-1.0.tar.gz</a>\n\
             <a href='https://evil.com/packages/x/bar-1.tar.gz#sha256={h64}'>bar</a>\n\
             <a href=\"https://files.pythonhosted.org/packages/ab/cd/ef/nohash-1.whl\">n</a>\n\
             <a href=\"https://files.pythonhosted.org.evil.com/x/y.whl#sha256={h64}\">e</a>\n\
             <a href=\"https://files.pythonhosted.org/packages/unterminated"
        );
        let (out, map) = pypi_html(&html, "ctcache:3129", 3129);
        assert!(out.contains(&format!(
            "href=\"http://ctcache:3129/pypi/files/packages/ab/cd/ef/foo-1.0.tar.gz#sha256={h64}\""
        )));
        assert!(out.contains("http://ctcache:3129/pypi/files/packages/ab/cd/ef/nohash-1.whl\""));
        assert!(out.contains("https://evil.com/packages/x/bar-1.tar.gz"));
        assert!(out.contains("https://files.pythonhosted.org.evil.com/x/y.whl"));
        assert_eq!(map.get("foo-1.0.tar.gz"), Some(&h64));
        assert!(!map.contains_key("nohash-1.whl"));
        assert!(!map.contains_key("bar-1.tar.gz"));
        assert!(!map.contains_key("y.whl"));
        let (o2, _) = pypi_html(
            "<a href=\"https://files.pythonhosted.org/packages/a/b.whl\">",
            "bad host",
            77,
        );
        assert!(o2.contains("http://ctcache:77/pypi/files/packages/a/b.whl"));
    }

    #[test]
    fn pypi_json_rewrites_and_extracts() {
        let h = "d".repeat(64);
        let doc = json!({"meta":{"api-version":"1.0"},"name":"foo","files":[
            {"filename":"foo-1.whl","url":"https://files.pythonhosted.org/packages/a/b/c/foo-1.whl","hashes":{"sha256":h}},
            {"filename":"foo-2.whl","url":"https://evil.com/foo-2.whl","hashes":{"sha256":"e".repeat(64)}},
            {"filename":"foo-3.whl","url":"https://files.pythonhosted.org/packages/a/b/c/foo-3.whl","hashes":{}},
            {"filename":"foo-4.whl"}, 7]});
        let (out, map) = pypi_json(doc.to_string().as_bytes(), "ctcache:3129", 3129).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            v["files"][0]["url"],
            "http://ctcache:3129/pypi/files/packages/a/b/c/foo-1.whl"
        );
        assert_eq!(v["files"][1]["url"], "https://evil.com/foo-2.whl");
        assert_eq!(
            v["files"][2]["url"],
            "http://ctcache:3129/pypi/files/packages/a/b/c/foo-3.whl"
        );
        assert_eq!(v["meta"]["api-version"], "1.0");
        assert_eq!(map.get("foo-1.whl"), Some(&h));
        assert!(!map.contains_key("foo-2.whl")); // url ngoài allowlist: không tin hash
        assert!(!map.contains_key("foo-3.whl"));
        assert!(pypi_json(b"{", "h", 1).is_none());
    }

    #[test]
    fn crates_config_rewrites_dl_keeps_api() {
        let doc = json!({"dl":"https://static.crates.io/crates","api":"https://crates.io"});
        let out = crates_config(doc.to_string().as_bytes(), "ctcache:3129", 3129).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["dl"], "http://ctcache:3129/crates/dl");
        assert_eq!(v["api"], "https://crates.io");
        let o2 = crates_config(doc.to_string().as_bytes(), "x y", 9).unwrap();
        assert!(String::from_utf8(o2)
            .unwrap()
            .contains("http://ctcache:9/crates/dl"));
        assert!(crates_config(b"[]", "h", 1).is_none());
        assert!(crates_config(b"zz", "h", 1).is_none());
    }
}
