// Pure helpers shared by build.rs and tests/build_support.rs via include!. No network, no I/O.
use sha2::{Digest, Sha512};

pub struct Lock {
    pub version: String,
    pub sha512: String,
}

pub fn parse_lock(text: &str) -> Result<Lock, String> {
    let v: toml::Table = toml::from_str(text).map_err(|e| format!("gvisor.lock: {e}"))?;
    let get = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::to_owned)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("gvisor.lock: missing `{k}`"))
    };
    let sha512 = get("sha512")?.to_ascii_lowercase();
    if sha512.len() != 128 || !sha512.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("gvisor.lock: sha512 must be 128 hex chars".into());
    }
    Ok(Lock { version: get("version")?, sha512 })
}

pub fn verify_pin(bytes: &[u8], expected_hex: &str) -> bool {
    let got: String = Sha512::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    got.eq_ignore_ascii_case(expected_hex.trim())
}
