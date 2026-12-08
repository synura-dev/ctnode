//! Domain allowlist: exact or subdomain match; IP literals never allowed.
use std::net::IpAddr;

#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    entries: Vec<String>,
}

fn norm(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// True for IP literals in any form: std-parsable, or inet_aton-style (decimal/octal/hex,
/// e.g. `2130706433`, `0177.0.0.1`, `0x7f.1`): last label purely numeric or `0x..`.
pub fn is_ip_literal(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    let last = h.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    !last.is_empty()
        && (last.bytes().all(|c| c.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|x| x.bytes().all(|c| c.is_ascii_hexdigit())))
}

impl Allowlist {
    pub fn new(domains: &[String]) -> Self {
        let entries = domains
            .iter()
            .map(|d| norm(d.trim().trim_start_matches("*.").trim_start_matches('.')))
            .filter(|d| !d.is_empty() && !is_ip_literal(d))
            .collect();
        Self { entries }
    }

    pub fn allows(&self, host: &str) -> bool {
        let h = norm(host);
        if h.is_empty() || is_ip_literal(&h) {
            return false;
        }
        self.entries.iter().any(|e| {
            h == *e
                || (h.len() > e.len()
                    && h.ends_with(e.as_str())
                    && h.as_bytes()[h.len() - e.len() - 1] == b'.')
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_suffix_not_substring() {
        let a = Allowlist::new(&["PyPI.org.".into(), "files.pythonhosted.org".into()]);
        assert!(a.allows("pypi.org"));
        assert!(a.allows("Pypi.Org."));
        assert!(a.allows("x.pypi.org"));
        assert!(a.allows("files.pythonhosted.org"));
        assert!(!a.allows("evilpypi.org"));
        assert!(!a.allows("pypi.org.evil.com"));
        assert!(!a.allows("org"));
        assert!(!a.allows(""));
    }

    #[test]
    fn ip_literal_never_allowed() {
        let a = Allowlist::new(&["1.2.3.4".into(), "::1".into(), "example.com".into()]);
        assert!(!a.allows("1.2.3.4"));
        assert!(!a.allows("::1"));
        assert!(!a.allows("[::1]"));
        assert!(!a.allows("127.0.0.1"));
        assert!(a.allows("example.com"));
    }
}
