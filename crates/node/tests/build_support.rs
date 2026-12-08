#![allow(dead_code)]
include!("../build_support.rs");

const LOCK_OK: &str = include_str!("../gvisor.lock");

#[test]
fn parse_lock_reads_repo_lock() {
    let l = parse_lock(LOCK_OK).unwrap();
    assert!(!l.version.is_empty());
    assert_eq!(l.sha512.len(), 128);
}

#[test]
fn parse_lock_errors_without_sha512() {
    let e = parse_lock("version = \"1\"\n").err().unwrap();
    assert!(e.contains("sha512"), "{e}");
}

#[test]
fn parse_lock_errors_on_short_sha() {
    assert!(parse_lock("version = \"1\"\nsha512 = \"abcd\"\n").is_err());
}

#[test]
fn verify_pin_matches_fixture_only_with_right_hash() {
    let bytes = include_bytes!("fixtures/gvisor-mini.tar.zstd");
    let right: String = {
        use sha2::{Digest, Sha512};
        Sha512::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert!(verify_pin(bytes, &right));
    assert!(!verify_pin(bytes, &"0".repeat(128)));
    assert!(!verify_pin(b"other", &right));
}
