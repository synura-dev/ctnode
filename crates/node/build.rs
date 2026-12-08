// Embeds the pinned gVisor tarball when feature `embed-gvisor` is on. Never touches the network:
// the tarball is fetched beforehand by scripts/fetch-gvisor.sh.
include!("build_support.rs");

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=gvisor.lock");
    println!("cargo:rerun-if-env-changed=CT_GVISOR_TARBALL");
    if std::env::var_os("CARGO_FEATURE_EMBED_GVISOR").is_none() {
        println!("cargo:rustc-env=GVISOR_EMBEDDED=0");
        return;
    }
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let lock =
        parse_lock(&std::fs::read_to_string(dir.join("gvisor.lock")).expect("read gvisor.lock"))
            .unwrap_or_else(|e| panic!("{e}"));
    let path = match std::env::var_os("CT_GVISOR_TARBALL") {
        Some(p) => PathBuf::from(p),
        None => dir
            .join("../../vendor/gvisor")
            .join(&lock.version)
            .join("gvisor.tar.zstd"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let hint = "run scripts/fetch-gvisor.sh (or set CT_GVISOR_TARBALL)";
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("gvisor tarball {}: {e}; {hint}", path.display()));
    if !verify_pin(&bytes, &lock.sha512) {
        panic!(
            "gvisor tarball {} does not match sha512 pin in gvisor.lock; {hint}",
            path.display()
        );
    }
    println!("cargo:rustc-env=GVISOR_EMBEDDED=1");
    // copy the VERIFIED bytes into OUT_DIR and embed that copy (no TOCTOU between check and include_bytes!)
    let copy = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("gvisor.tar.zstd");
    std::fs::write(&copy, &bytes).expect("write OUT_DIR copy");
    println!("cargo:rustc-env=GVISOR_TARBALL={}", copy.display());
    println!("cargo:rustc-env=GVISOR_VERSION={}", lock.version);
    println!("cargo:rustc-env=GVISOR_SHA512={}", lock.sha512);
}
