//! Storage-tier contract shared by server and node: persistent `/data` volume mount.
use serde::{Deserialize, Serialize};

/// 32 lowercase hex; immutable, never reused. Node uses it as a directory name.
pub fn vol_id_ok(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataMount {
    pub vol_id: String,
    pub quota_bytes: u64,
}

pub const FEATURE_DATA: &str = "data1";

/// Request string a node HMACs (with its server_secret) to call /snap and /node/s3 (domain-separated from node_proof_msg).
/// The `ctmgr-v2-req|` prefix is a wire-protocol constant shared with deployed servers/nodes: do NOT rename it with the product.
pub fn node_req_msg(node_id: &str, method: &str, path: &str, ts: i64) -> String {
    format!("ctmgr-v2-req|{node_id}|{method}|{path}|{ts}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vol_id_rules() {
        assert!(vol_id_ok(&"a".repeat(32)));
        assert!(vol_id_ok("0123456789abcdef0123456789abcdef"));
        assert!(!vol_id_ok(&"a".repeat(31)));
        assert!(!vol_id_ok(&"a".repeat(33)));
        assert!(!vol_id_ok(&"A".repeat(32)));
        assert!(!vol_id_ok(&format!("{}/", "a".repeat(31))));
        assert!(!vol_id_ok(&"g".repeat(32)));
    }

    #[test]
    fn req_msg_format() {
        assert_eq!(
            node_req_msg("n1", "PUT", "/snap/x", 42),
            "ctmgr-v2-req|n1|PUT|/snap/x|42"
        );
    }

    #[test]
    fn data_mount_denies_unknown() {
        let m: DataMount = serde_json::from_str(r#"{"vol_id":"a","quota_bytes":1}"#).unwrap();
        assert_eq!(m.quota_bytes, 1);
        assert!(
            serde_json::from_str::<DataMount>(r#"{"vol_id":"a","quota_bytes":1,"x":1}"#).is_err()
        );
    }
}
