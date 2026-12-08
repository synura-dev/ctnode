//! Grammar URL -> Route (thuần, T1). Spec §4/§5.2. Upstream chỉ dựng từ hằng số host.
use super::{
    Class, Registry, Route, RouteErr, VerifyHint, APT_HOST, APT_SEC_HOST, CRATES_DL_HOST,
    CRATES_INDEX_HOST, GOPROXY_HOST, NODE_HOST, NPM_HOST, PBS_HOST, PYFILES_HOST, PYPI_HOST,
};
use url::Url;

const NF: RouteErr = RouteErr::NotFound;

/// Giải mã % đúng một lần. Từ chối `%` hỏng, kết quả có byte điều khiển, `\`, `%` (double-encode), non-UTF8.
fn decode_once(seg: &str) -> Result<String, RouteErr> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3).ok_or(NF)?;
            let h = std::str::from_utf8(h).map_err(|_| NF)?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| NF)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| NF)?;
    if s.bytes()
        .any(|c| c < 0x20 || c == 0x7f || c == b'\\' || c == b'%')
    {
        return Err(NF);
    }
    Ok(s)
}

fn all(s: &str, f: impl Fn(char) -> bool) -> bool {
    !s.is_empty() && s.chars().all(f)
}
fn file_ch(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._+-".contains(c)
}
/// Segment/tên file an toàn: không rỗng, không `.`/`..`, charset file.
fn file_ok(s: &str) -> bool {
    all(s, file_ch) && s != "." && !s.contains("..")
}
fn npm_part(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_lowercase() || f.is_ascii_digit() || f == '-' || f == '~')
        && c.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._~".contains(c))
        && !s.contains("..")
}
fn digits(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit())
}

fn mk(host: &str, segs: &[&str]) -> Result<Url, RouteErr> {
    let mut u = Url::parse(&format!("https://{host}/")).map_err(|_| NF)?;
    u.path_segments_mut().map_err(|_| NF)?.extend(segs);
    Ok(u)
}

fn route_of(
    reg: Registry,
    upstream: Url,
    class: Class,
    verify: VerifyHint,
    variant: &'static str,
) -> Result<Route, RouteErr> {
    Ok(Route {
        reg,
        upstream,
        class,
        verify,
        variant,
    })
}

pub fn route(method: &str, target: &str, accept: Option<&str>) -> Result<Route, RouteErr> {
    if method != "GET" && method != "HEAD" {
        return Err(RouteErr::Method);
    }
    // Thô: ASCII in được, không `\`, không query/fragment.
    if target
        .bytes()
        .any(|c| !(0x21..0x7f).contains(&c) || c == b'\\' || c == b'?' || c == b'#')
    {
        return Err(NF);
    }
    let (abs_host, path) = if let Some(rest) = target.strip_prefix("http://") {
        let i = rest.find('/').ok_or(NF)?;
        let h = &rest[..i];
        if h != APT_HOST && h != APT_SEC_HOST {
            return Err(NF);
        }
        (Some(h), &rest[i..])
    } else {
        (None, target)
    };
    let path = path.strip_prefix('/').ok_or(NF)?;
    let mut segs = Vec::new();
    for raw in path.split('/') {
        segs.push(decode_once(raw)?);
    }
    // Chỉ npm (@scope%2fpkg) được phép có '/' sau giải mã; bỏ ở đó, nơi khác charset sẽ loại.
    let s: Vec<&str> = segs.iter().map(String::as_str).collect();
    if s.iter().any(|x| *x == "." || *x == "..") {
        return Err(NF);
    }
    if let Some(h) = abs_host {
        return apt(h, &s);
    }
    match s.as_slice() {
        ["npm", rest @ ..] => npm(rest, accept),
        ["pypi", rest @ ..] => pypi(rest, accept),
        ["crates", rest @ ..] => crates(rest),
        ["node", "dist", rest @ ..] => node(rest),
        ["pbs", tag, asset] if digits(tag, 8) && file_ok(asset) => route_of(
            Registry::Pbs,
            mk(
                PBS_HOST,
                &[
                    "astral-sh",
                    "python-build-standalone",
                    "releases",
                    "download",
                    tag,
                    asset,
                ],
            )?,
            Class::Blob,
            if *asset == "SHA256SUMS" {
                VerifyHint::None
            } else {
                VerifyHint::PbsSums {
                    tag: tag.to_string(),
                    asset: asset.to_string(),
                }
            },
            "",
        ),
        ["debian", ..] | ["debian-security", ..] => apt(APT_HOST, &s),
        ["go", rest @ ..] => go_proxy(rest),
        _ => Err(NF),
    }
}

fn npm(rest: &[&str], accept: Option<&str>) -> Result<Route, RouteErr> {
    let (first, tail) = rest.split_first().ok_or(NF)?;
    // Tên: `@scope/pkg` (gộp một hoặc hai segment) hoặc `pkg`.
    let (name, tail): (String, &[&str]) = if first.starts_with('@') {
        if first.contains('/') {
            (first.to_string(), tail)
        } else {
            let (p, t) = tail.split_first().ok_or(NF)?;
            (format!("{first}/{p}"), t)
        }
    } else {
        (first.to_string(), tail)
    };
    let ok = match name.strip_prefix('@') {
        Some(sp) => matches!(sp.split_once('/'), Some((a, b)) if npm_part(a) && npm_part(b)),
        None => npm_part(&name),
    };
    if !ok || name.len() > 214 {
        return Err(NF);
    }
    match tail {
        [] => {
            let v = if accept.is_some_and(|a| a.contains("application/vnd.npm.install-v1+json")) {
                "abbrev"
            } else {
                "full"
            };
            route_of(
                Registry::Npm,
                mk(NPM_HOST, &[&name])?,
                Class::Meta { ttl_secs: 300 },
                VerifyHint::None,
                v,
            )
        }
        ["-", file] if file_ok(file) && file.ends_with(".tgz") => route_of(
            Registry::Npm,
            mk(NPM_HOST, &[&name, "-", file])?,
            Class::Blob,
            VerifyHint::NpmIntegrity {
                pkg: name.clone(),
                file: file.to_string(),
            },
            "",
        ),
        _ => Err(NF),
    }
}

fn pypi_norm(s: &str) -> String {
    let mut o = String::new();
    let mut sep = false;
    for c in s.chars() {
        if "-_.".contains(c) {
            sep = true;
        } else {
            if sep && !o.is_empty() {
                o.push('-');
            }
            sep = false;
            o.push(c.to_ascii_lowercase());
        }
    }
    o
}

fn pypi(rest: &[&str], accept: Option<&str>) -> Result<Route, RouteErr> {
    match rest {
        ["simple", proj, ""] => {
            if !all(proj, |c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                return Err(NF);
            }
            let n = pypi_norm(proj);
            if n.is_empty() {
                return Err(NF);
            }
            if n != *proj {
                return Err(RouteErr::Redirect(format!("/pypi/simple/{n}/")));
            }
            let v = if accept.is_some_and(|a| a.contains("application/vnd.pypi.simple.v1+json")) {
                "json"
            } else {
                "html"
            };
            route_of(
                Registry::Pypi,
                mk(PYPI_HOST, &["simple", proj, ""])?,
                Class::Meta { ttl_secs: 300 },
                VerifyHint::None,
                v,
            )
        }
        ["files", "packages", a, b, c, fname]
            if [a, b, c]
                .iter()
                .all(|x| all(x, |ch| ch.is_ascii_alphanumeric() || "._-".contains(ch)))
                && file_ok(fname) =>
        {
            route_of(
                Registry::Pypi,
                mk(PYFILES_HOST, &["packages", a, b, c, fname])?,
                Class::Blob,
                VerifyHint::PypiFile {
                    filename: fname.to_string(),
                },
                "",
            )
        }
        _ => Err(NF),
    }
}

fn crates(rest: &[&str]) -> Result<Route, RouteErr> {
    match rest {
        ["index", "config.json"] => route_of(
            Registry::Crates,
            mk(CRATES_INDEX_HOST, &["config.json"])?,
            Class::Meta { ttl_secs: 3600 },
            VerifyHint::None,
            "",
        ),
        ["index", pre @ .., name] => {
            if !all(name, |c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'
            }) || name.len() > 64
            {
                return Err(NF);
            }
            let want: Vec<&str> = match name.len() {
                1 => vec!["1"],
                2 => vec!["2"],
                3 => vec!["3", &name[..1]],
                _ => vec![&name[..2], &name[2..4]],
            };
            if pre != want.as_slice() {
                return Err(NF);
            }
            let mut segs = want;
            segs.push(name);
            route_of(
                Registry::Crates,
                mk(CRATES_INDEX_HOST, &segs)?,
                Class::Meta { ttl_secs: 60 },
                VerifyHint::None,
                "",
            )
        }
        ["dl", name, vers, "download"]
            if all(name, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                && name.len() <= 64
                && file_ok(vers) =>
        {
            let f = format!("{name}-{vers}.crate");
            route_of(
                Registry::Crates,
                mk(CRATES_DL_HOST, &["crates", name, &f])?,
                Class::Blob,
                VerifyHint::CrateCksum {
                    name: name.to_string(),
                    vers: vers.to_string(),
                },
                "",
            )
        }
        _ => Err(NF),
    }
}

fn semver(v: &str) -> bool {
    let Some(r) = v.strip_prefix('v') else {
        return false;
    };
    let p: Vec<&str> = r.split('.').collect();
    p.len() == 3 && p.iter().all(|x| all(x, |c| c.is_ascii_digit()))
}

fn node(rest: &[&str]) -> Result<Route, RouteErr> {
    match rest {
        [f @ ("index.json" | "index.tab")] => route_of(
            Registry::Node,
            mk(NODE_HOST, &["dist", f])?,
            Class::Meta { ttl_secs: 1800 },
            VerifyHint::None,
            "",
        ),
        [ver, file] if semver(ver) && file_ok(file) => route_of(
            Registry::Node,
            mk(NODE_HOST, &["dist", ver, file])?,
            Class::Blob,
            if *file == "SHASUMS256.txt" {
                VerifyHint::None
            } else {
                VerifyHint::NodeShasums {
                    version: ver.to_string(),
                    file: file.to_string(),
                }
            },
            "",
        ),
        _ => Err(NF),
    }
}

fn apt(host: &str, s: &[&str]) -> Result<Route, RouteErr> {
    let (top, rest) = s.split_first().ok_or(NF)?;
    let up_host = match (host, *top) {
        (APT_HOST, "debian" | "debian-security") => APT_HOST,
        (APT_SEC_HOST, "debian-security") => APT_SEC_HOST,
        _ => return Err(NF),
    };
    if rest.is_empty()
        || !rest
            .iter()
            .all(|x| all(x, |c| file_ch(c) || c == '~' || c == ':'))
    {
        return Err(NF);
    }
    let class = match rest[0] {
        "pool" if rest.len() > 1 => Class::Blob,
        "dists" if rest.len() > 1 => {
            if rest.contains(&"by-hash") {
                Class::Blob
            } else {
                Class::Meta { ttl_secs: 300 }
            }
        }
        _ => return Err(NF),
    };
    let mut segs = vec![*top];
    segs.extend_from_slice(rest);
    route_of(
        Registry::Apt,
        mk(up_host, &segs)?,
        class,
        VerifyHint::None,
        "",
    )
}

/// Go module proxy (`GOPROXY`): `/go/<module>/@v/{list,<ver>.info,<ver>.mod,<ver>.zip}` and `/go/<module>/@latest`.
fn go_proxy(rest: &[&str]) -> Result<Route, RouteErr> {
    let seg_ok =
        |x: &str| all(x, |c| file_ch(c) || c == '!' || c == '~') && x != "." && !x.contains("..");
    let (mod_segs, class) = match rest {
        [head @ .., "@latest"] if !head.is_empty() => (head, Class::Meta { ttl_secs: 300 }),
        [head @ .., "@v", "list"] if !head.is_empty() => (head, Class::Meta { ttl_secs: 300 }),
        [head @ .., "@v", file]
            if !head.is_empty()
                && seg_ok(file)
                && [".info", ".mod", ".zip"]
                    .iter()
                    .any(|ext| file.strip_suffix(ext).is_some_and(|v| !v.is_empty())) =>
        {
            (head, Class::Blob)
        }
        _ => return Err(NF),
    };
    if !mod_segs.iter().all(|x| seg_ok(x) && !x.starts_with('@')) {
        return Err(NF);
    }
    route_of(
        Registry::Go,
        mk(GOPROXY_HOST, rest)?,
        class,
        VerifyHint::None,
        "",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPM_ABBREV: &str = "application/vnd.npm.install-v1+json";
    const PYJSON: &str = "application/vnd.pypi.simple.v1+json";

    fn ok(target: &str, accept: Option<&str>) -> Route {
        route("GET", target, accept).unwrap_or_else(|e| panic!("{target}: {e:?}"))
    }
    fn chk(target: &str, up: &str, class: Class, verify: VerifyHint, variant: &str) {
        let r = ok(target, None);
        assert_eq!(r.upstream.as_str(), up, "{target}");
        assert_eq!(r.class, class, "{target}");
        assert_eq!(r.verify, verify, "{target}");
        assert_eq!(r.variant, variant, "{target}");
    }
    fn m(ttl_secs: u64) -> Class {
        Class::Meta { ttl_secs }
    }

    #[test]
    fn valid_table() {
        use VerifyHint as V;
        chk(
            "/npm/left-pad",
            "https://registry.npmjs.org/left-pad",
            m(300),
            V::None,
            "full",
        );
        chk(
            "/npm/@s/p",
            "https://registry.npmjs.org/@s%2Fp",
            m(300),
            V::None,
            "full",
        );
        chk(
            "/npm/@s%2fp",
            "https://registry.npmjs.org/@s%2Fp",
            m(300),
            V::None,
            "full",
        );
        chk(
            "/npm/@s%2Fp",
            "https://registry.npmjs.org/@s%2Fp",
            m(300),
            V::None,
            "full",
        );
        chk(
            "/npm/left-pad/-/left-pad-1.3.0.tgz",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            Class::Blob,
            V::NpmIntegrity {
                pkg: "left-pad".into(),
                file: "left-pad-1.3.0.tgz".into(),
            },
            "",
        );
        chk(
            "/npm/@s/p/-/p-1.0.0.tgz",
            "https://registry.npmjs.org/@s%2Fp/-/p-1.0.0.tgz",
            Class::Blob,
            V::NpmIntegrity {
                pkg: "@s/p".into(),
                file: "p-1.0.0.tgz".into(),
            },
            "",
        );
        chk(
            "/pypi/simple/foo-bar/",
            "https://pypi.org/simple/foo-bar/",
            m(300),
            V::None,
            "html",
        );
        chk(
            "/pypi/files/packages/ab/cd/ef0123/foo-1.0-py3-none-any.whl",
            "https://files.pythonhosted.org/packages/ab/cd/ef0123/foo-1.0-py3-none-any.whl",
            Class::Blob,
            V::PypiFile {
                filename: "foo-1.0-py3-none-any.whl".into(),
            },
            "",
        );
        chk(
            "/crates/index/config.json",
            "https://index.crates.io/config.json",
            m(3600),
            V::None,
            "",
        );
        chk(
            "/crates/index/se/rd/serde",
            "https://index.crates.io/se/rd/serde",
            m(60),
            V::None,
            "",
        );
        chk(
            "/crates/index/1/a",
            "https://index.crates.io/1/a",
            m(60),
            V::None,
            "",
        );
        chk(
            "/crates/index/2/ab",
            "https://index.crates.io/2/ab",
            m(60),
            V::None,
            "",
        );
        chk(
            "/crates/index/3/c/cfg",
            "https://index.crates.io/3/c/cfg",
            m(60),
            V::None,
            "",
        );
        chk(
            "/crates/dl/serde/1.0.200/download",
            "https://static.crates.io/crates/serde/serde-1.0.200.crate",
            Class::Blob,
            V::CrateCksum {
                name: "serde".into(),
                vers: "1.0.200".into(),
            },
            "",
        );
        chk(
            "/node/dist/index.json",
            "https://nodejs.org/dist/index.json",
            m(1800),
            V::None,
            "",
        );
        chk(
            "/node/dist/index.tab",
            "https://nodejs.org/dist/index.tab",
            m(1800),
            V::None,
            "",
        );
        chk(
            "/node/dist/v22.11.0/node-v22.11.0-linux-x64.tar.xz",
            "https://nodejs.org/dist/v22.11.0/node-v22.11.0-linux-x64.tar.xz",
            Class::Blob,
            V::NodeShasums {
                version: "v22.11.0".into(),
                file: "node-v22.11.0-linux-x64.tar.xz".into(),
            },
            "",
        );
        chk(
            "/node/dist/v22.11.0/SHASUMS256.txt",
            "https://nodejs.org/dist/v22.11.0/SHASUMS256.txt",
            Class::Blob,
            V::None,
            "",
        );
        chk(
            "/pbs/20241016/SHA256SUMS",
            "https://github.com/astral-sh/python-build-standalone/releases/download/20241016/SHA256SUMS",
            Class::Blob,
            V::None,
            "",
        );
        chk(
            "/crates/dl/Inflector/0.11.4/download",
            "https://static.crates.io/crates/Inflector/Inflector-0.11.4.crate",
            Class::Blob,
            V::CrateCksum {
                name: "Inflector".into(),
                vers: "0.11.4".into(),
            },
            "",
        );
        // index vẫn bắt chữ thường
        assert_eq!(
            route("GET", "/crates/index/In/fl/Inflector", None),
            Err(RouteErr::NotFound)
        );
        assert_eq!(
            route(
                "GET",
                &format!("/crates/dl/{}/1.0.0/download", "a".repeat(65)),
                None
            ),
            Err(RouteErr::NotFound)
        );
        chk(
            "/pbs/20241016/cpython-3.12.7+20241016-x86_64-unknown-linux-gnu-install_only.tar.gz",
            "https://github.com/astral-sh/python-build-standalone/releases/download/20241016/cpython-3.12.7+20241016-x86_64-unknown-linux-gnu-install_only.tar.gz",
            Class::Blob,
            V::PbsSums { tag: "20241016".into(), asset: "cpython-3.12.7+20241016-x86_64-unknown-linux-gnu-install_only.tar.gz".into() },
            "",
        );
    }

    #[test]
    fn apt_cases() {
        use VerifyHint as V;
        chk(
            "http://deb.debian.org/debian/pool/main/c/curl/curl_8.0-1_amd64.deb",
            "https://deb.debian.org/debian/pool/main/c/curl/curl_8.0-1_amd64.deb",
            Class::Blob,
            V::None,
            "",
        );
        chk(
            "http://deb.debian.org/debian/dists/bookworm/InRelease",
            "https://deb.debian.org/debian/dists/bookworm/InRelease",
            m(300),
            V::None,
            "",
        );
        chk(
            "http://deb.debian.org/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/abcdef0123",
            "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/abcdef0123",
            Class::Blob,
            V::None,
            "",
        );
        chk(
            "http://deb.debian.org/debian-security/dists/bookworm-security/InRelease",
            "https://deb.debian.org/debian-security/dists/bookworm-security/InRelease",
            m(300),
            V::None,
            "",
        );
        chk(
            "http://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl3_3.0.11-1~deb12u2_amd64.deb",
            "https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl3_3.0.11-1~deb12u2_amd64.deb",
            Class::Blob,
            V::None,
            "",
        );
        chk(
            "/debian/dists/bookworm/InRelease",
            "https://deb.debian.org/debian/dists/bookworm/InRelease",
            m(300),
            V::None,
            "",
        );
        chk(
            "/debian-security/pool/main/a/a.deb",
            "https://deb.debian.org/debian-security/pool/main/a/a.deb",
            Class::Blob,
            V::None,
            "",
        );
        // %3a (epoch) giải mã đúng một lần
        assert!(route(
            "GET",
            "/debian/pool/main/v/vim/vim_2%3a9.0-1_amd64.deb",
            None
        )
        .is_ok());
        for t in [
            "http://evil.com/debian/pool/a.deb",
            "http://deb.debian.org.evil.com/debian/pool/a.deb",
            "http://deb.debian.org:80/debian/pool/a.deb",
            "http://deb.debian.org@evil.com/debian/pool/a.deb",
            "http://security.debian.org/debian/pool/a.deb",
            "http://deb.debian.org/npm/left-pad",
            "http://deb.debian.org",
            "http://deb.debian.org/debian/",
            "http://deb.debian.org/debian/other/x",
            "http://deb.debian.org/debian/pool/../x",
            "https://deb.debian.org/debian/pool/a.deb",
        ] {
            assert_eq!(route("GET", t, None), Err(RouteErr::NotFound), "{t}");
        }
    }

    #[test]
    fn variants() {
        assert_eq!(ok("/npm/x", Some(NPM_ABBREV)).variant, "abbrev");
        assert_eq!(ok("/npm/x", Some("application/json")).variant, "full");
        assert_eq!(ok("/npm/x", None).variant, "full");
        assert_eq!(ok("/pypi/simple/x/", Some(PYJSON)).variant, "json");
        assert_eq!(ok("/pypi/simple/x/", Some("text/html")).variant, "html");
        // blob không có biến thể dù Accept là gì
        assert_eq!(ok("/npm/x/-/x-1.tgz", Some(NPM_ABBREV)).variant, "");
    }

    #[test]
    fn methods() {
        assert_eq!(
            route("HEAD", "/npm/x", None).map(|r| r.reg),
            Ok(Registry::Npm)
        );
        for mth in ["CONNECT", "POST", "PUT", "DELETE", "get"] {
            assert_eq!(route(mth, "/npm/x", None), Err(RouteErr::Method), "{mth}");
        }
        assert_eq!(
            route("CONNECT", "deb.debian.org:443", None),
            Err(RouteErr::Method)
        );
    }

    #[test]
    fn pypi_normalize_and_root() {
        assert_eq!(
            route("GET", "/pypi/simple/Foo_Bar/", None),
            Err(RouteErr::Redirect("/pypi/simple/foo-bar/".into()))
        );
        assert_eq!(
            route("GET", "/pypi/simple/foo.bar/", None),
            Err(RouteErr::Redirect("/pypi/simple/foo-bar/".into()))
        );
        assert_eq!(
            route("GET", "/pypi/simple/a__b--c/", None),
            Err(RouteErr::Redirect("/pypi/simple/a-b-c/".into()))
        );
        for t in [
            "/pypi/simple/",
            "/pypi/simple",
            "/pypi/simple/foo",
            "/pypi/simple/-/",
            "/pypi/simple/%2e%2e/",
        ] {
            assert_eq!(route("GET", t, None), Err(RouteErr::NotFound), "{t}");
        }
    }

    #[test]
    fn negatives() {
        for t in [
            "/",
            "",
            "npm/left-pad",
            "/unknown/x",
            "/npm/",
            "/npm/UPPER",
            "/npm/.hidden",
            "/npm/_x",
            "/npm/@s",
            "/npm/@s/p/extra",
            "/npm/x/-/x-1.zip",
            "/npm/x/y",
            "/crates/index/ab/cd/serde",
            "/crates/index/se/rd/Serde",
            "/crates/index/1/ab",
            "/crates/index/2/a",
            "/crates/index/3/ce/cfg",
            "/crates/index/serde",
            "/crates/dl/serde/1.0.0/other",
            "/crates/dl/serde/../download",
            "/node/dist/v22/x",
            "/node/dist/v22.11/x",
            "/node/dist/22.11.0/x",
            "/node/dist/v22/../x",
            "/node/dist/v22.11.0/../x",
            "/node/dist/v22.11.0",
            "/pbs/2024101/x",
            "/pbs/202410160/x",
            "/pbs/2024101a/x",
            "/pbs/20241016/a/b",
            "/pbs/20241016/",
        ] {
            assert_eq!(route("GET", t, None), Err(RouteErr::NotFound), "{t}");
        }
    }

    #[test]
    fn traversal() {
        for t in [
            "/npm/..",
            "/npm/../x",
            "/npm/%2e%2e",
            "/npm/%2E%2E/x",
            "/npm/x/%2e%2e/y",
            "/npm/%252e%252e",
            "/npm/x%252fy",
            "/npm/x%2fy",
            "/npm/x%2Fy",
            "/npm/@s%2f..",
            "/npm/@s/..",
            "/npm/x/-/..%2f..%2fetc.tgz",
            "/npm/x\\y",
            "/npm/x%5cy",
            "/npm/x%00",
            "/npm/x\u{1}y",
            "/npm/x\ny",
            "/npm/x\ty",
            "/npm/x%0ay",
            "/npm/x%1fy",
            "/npm/x%7fy",
            "/npm/x%",
            "/npm/x%2",
            "/npm/x%zz",
            "/npm/x%ff",
            "/npm/x y",
            "/npm/x?a=1",
            "/npm/x#f",
            "/npm/x/-/x-1.tgz?a=1",
            "/npm//x",
            "/npm/x//-/x-1.tgz",
            "/pypi/files/packages/ab/cd/ef/..",
            "/pypi/files/packages/ab/cd/%2e%2e/f.whl",
            "/pypi/files/packages/ab/cd/ef/a%2fb.whl",
            "/pypi/files/packages/ab/cd/ef/a%252fb.whl",
            "/pypi/files/packages/ab/cd/ef/f.whl?x=1",
            "/pypi/files/packages/ab/cd/ef/a\\b.whl",
            "/pypi/files/packages/ab/cd/f.whl",
            "/crates/dl/serde/1.0.0%2f..%2fx/download",
            "/crates/dl/%2e%2e/1.0.0/download",
            "/crates/index/se/rd/serde?x",
            "/node/dist/v22.11.0/%2e%2e",
            "/node/dist/v22.11.0/a%2fb",
            "/node/dist/v22.11.0/a\\b",
            "/pbs/20241016/%2e%2e",
            "/pbs/20241016/a%252e",
            "/debian/pool/%2e%2e/x",
            "/debian/pool/a%2fb",
            "/debian/pool/a\\b",
            "/debian/pool/a\u{7}",
            "/debian/dists/x?y",
            "/go/@latest",
            "/go/github.com/pkg/errors/@v/v0.9.1.tar.gz",
            "/go/github.com/pkg/errors/@v/.info",
            "/go/github.com/pkg/errors/@v/.mod",
            "/go/github.com/pkg/errors/@v/.zip",
            "/go/github.com/../@v/list",
            "/go/github.com/pkg/errors/@v/list?x=1",
        ] {
            assert_eq!(route("GET", t, None), Err(RouteErr::NotFound), "{t:?}");
        }
    }

    #[test]
    fn go_routes() {
        chk(
            "/go/golang.org/x/text/@v/list",
            "https://proxy.golang.org/golang.org/x/text/@v/list",
            m(300),
            VerifyHint::None,
            "",
        );
        chk(
            "/go/golang.org/x/text/@latest",
            "https://proxy.golang.org/golang.org/x/text/@latest",
            m(300),
            VerifyHint::None,
            "",
        );
        chk("/go/github.com/!azure/go-ansiterm/@v/v0.0.0-20210617225240-d185dfc1b5a1.info", "https://proxy.golang.org/github.com/!azure/go-ansiterm/@v/v0.0.0-20210617225240-d185dfc1b5a1.info", Class::Blob, VerifyHint::None, "");
        chk(
            "/go/golang.org/x/text/@v/v0.14.0.mod",
            "https://proxy.golang.org/golang.org/x/text/@v/v0.14.0.mod",
            Class::Blob,
            VerifyHint::None,
            "",
        );
        chk(
            "/go/golang.org/x/text/@v/v0.14.0.zip",
            "https://proxy.golang.org/golang.org/x/text/@v/v0.14.0.zip",
            Class::Blob,
            VerifyHint::None,
            "",
        );
        assert_eq!(ok("/go/golang.org/x/text/@v/list", None).reg, Registry::Go);
    }
}
