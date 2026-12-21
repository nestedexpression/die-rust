use std::{env, path::PathBuf};
fn main() {
    // Public builds, including --all-features, never embed the private packs.
    // Opt in explicitly on a trusted local checkout; no downloads or discovery.
    println!("cargo:rustc-check-cfg=cfg(strata_local_yara)");
    println!("cargo:rerun-if-env-changed=STRATA_LOCAL_YARA");
    if env::var("STRATA_LOCAL_YARA").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=strata_local_yara");
    }
    println!("cargo:rerun-if-changed=resources/windows");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let folder =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("resources/windows");
    for (binary, res) in [
        ("binaryfacet-gui", "gui.res"),
        ("binaryfacet", "cli.res"),
        ("binaryfacet-update", "update.res"),
    ] {
        println!(
            "cargo:rustc-link-arg-bin={binary}={}",
            folder.join(res).display()
        );
    }
}
