use crate::recipe::NodeRecipe;
use ctcommon::EgressPolicy;
use serde_json::{json, Value};

/// Keys become container/network/volume names and a `du` path: `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`.
pub fn valid_key(k: &str) -> Result<(), String> {
    let ok = !k.is_empty()
        && k.len() <= 128
        && k.as_bytes()[0].is_ascii_alphanumeric()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !k.contains("..");
    if ok {
        Ok(())
    } else {
        Err(format!("invalid sandbox key {k:?}"))
    }
}

/// (network name, volume name) derived from the sandbox key.
pub fn names(key: &str) -> (String, String) {
    (format!("ctn-{key}"), format!("ctv-{key}"))
}

/// Labels shared by container, network and volume: managed + key + recipe extras + spec extras.
pub fn labels(
    key: &str,
    extra: &std::collections::BTreeMap<String, String>,
    r: &NodeRecipe,
) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in r.extra_labels.iter().chain(extra.iter()) {
        m.insert(k.clone(), json!(v));
    }
    m.insert(r.managed_label.clone(), json!("true"));
    m.insert("ct.key".into(), json!(key));
    Value::Object(m)
}

/// libpod Network body, one per sandbox. ProxyAllowlist = internal (no default route, no DNS: the
/// proxy is reached by IP, P0 R4); Direct = ordinary bridge. `isolate` always: no cross-sandbox traffic.
pub fn network_spec(
    key: &str,
    egress: EgressPolicy,
    extra: &std::collections::BTreeMap<String, String>,
    r: &NodeRecipe,
) -> Value {
    json!({
        "name": names(key).0,
        "driver": "bridge",
        "internal": egress == EgressPolicy::ProxyAllowlist,
        "dns_enabled": false,
        "options": {"isolate": "true"},
        "labels": labels(key, extra, r),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_free_is_internal() {
        let r = NodeRecipe::default();
        let n = network_spec(
            "u1-a",
            EgressPolicy::ProxyAllowlist,
            &Default::default(),
            &r,
        );
        assert_eq!(n["internal"], json!(true));
        assert_eq!(n["dns_enabled"], json!(false));
        assert_eq!(n["options"]["isolate"], json!("true"));
        assert_eq!(n["name"], json!("ctn-u1-a"));
        let n = network_spec("u1-a", EgressPolicy::Direct, &Default::default(), &r);
        assert_eq!(n["internal"], json!(false));
        assert_eq!(n["options"]["isolate"], json!("true"));
    }

    #[test]
    fn key_format_validated() {
        for ok in ["u1-a", "t4-x.y_z", "a"] {
            assert!(valid_key(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "../x",
            "a/b",
            "a..b",
            ".hidden",
            "-x",
            "a b",
            &"a".repeat(129),
        ] {
            assert!(valid_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_derived_from_key() {
        assert_eq!(
            names("u12-foo"),
            ("ctn-u12-foo".into(), "ctv-u12-foo".into())
        );
    }

    #[test]
    fn labels_carry_managed_key_extra() {
        let mut r = NodeRecipe::default();
        r.extra_labels.insert("ct.test.run".into(), "t4x".into());
        let l = labels("k", &[("a".to_string(), "b".to_string())].into(), &r);
        assert_eq!(l["ct.managed"], json!("true"));
        assert_eq!(l["ct.key"], json!("k"));
        assert_eq!(l["ct.test.run"], json!("t4x"));
        assert_eq!(l["a"], json!("b"));
    }
}
