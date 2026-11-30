//! Build script for `aliyun-dm-sys`.
//!
//! * `static` feature (default): compile the vendored C shim with `cc` and
//!   link OpenSSL (required by the shim's TLS transport).
//! * `dynamic` feature: link a prebuilt system `libaliyun_dm`; the search
//!   path can be overridden with the `ALIYUN_DM_LIB_DIR` environment variable.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=vendor/include/aliyun_dm.h");
    println!("cargo:rerun-if-changed=vendor/src/dm_client.c");
    println!("cargo:rerun-if-changed=vendor/src/dm_http.c");

    if cfg!(feature = "dynamic") {
        if let Ok(dir) = std::env::var("ALIYUN_DM_LIB_DIR") {
            println!("cargo:rustc-link-search=native={dir}");
        }
        println!("cargo:rustc-link-lib=dylib=aliyun_dm");
        return;
    }

    // Vendored sources depend on OpenSSL headers.
    if let Ok(true) = pkg_config_probe() {
        if let Some(dir) = probe_openssl_include() {
            println!("cargo:include={}", dir.display());
        }
    }

    let mut build = cc::Build::new();
    build
        .include("vendor/include")
        .file("vendor/src/dm_client.c")
        .file("vendor/src/dm_http.c")
        .flag_if_supported("-std=c11")
        .flag_if_supported("-Wall")
        // HMAC() is deprecated in OpenSSL 3.x in favour of EVP_MAC; the
        // one-shot HMAC() call is intentional here for OpenSSL 1.x compat.
        .flag_if_supported("-Wno-deprecated-declarations")
        .define("_POSIX_C_SOURCE", "200809L");
    if let Some(dir) = probe_openssl_include() {
        build.include(dir);
    }
    build.compile("aliyun_dm_shim");

    println!("cargo:rustc-link-lib=dylib=ssl");
    println!("cargo:rustc-link-lib=dylib=crypto");
}

/// Returns Ok(true) when `pkg-config openssl` succeeds, Ok(false) otherwise,
/// or Err if pkg-config is unavailable.
fn pkg_config_probe() -> Result<bool, ()> {
    let ok = std::process::Command::new("pkg-config")
        .args(["--exists", "openssl"])
        .output()
        .map(|o| o.status.success())
        .map_err(|_| ())?;
    Ok(ok)
}

/// Best-effort OpenSSL include dir probe used only when pkg-config is absent.
fn probe_openssl_include() -> Option<PathBuf> {
    for candidate in ["/usr/include/openssl", "/usr/local/include/openssl"] {
        if PathBuf::from(candidate).exists() {
            return Some(PathBuf::from(candidate).parent()?.to_path_buf());
        }
    }
    None
}
