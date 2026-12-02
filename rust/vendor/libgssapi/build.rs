// Not in the published crate (vendor/README.md): tells the sources which GSSAPI
// `libgssapi-sys` binds. On macOS that is GSS.framework (Apple's Heimdal) unless
// `LIBGSSAPI_IMPL` forces MIT or Heimdal, the variable `libgssapi-sys` itself reads.
use std::env;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(apple_gss)");
    println!("cargo:rerun-if-env-changed=LIBGSSAPI_IMPL");
    println!("cargo:rerun-if-changed=build.rs");
    let forced = env::var("LIBGSSAPI_IMPL")
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let macos = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    if macos && forced != "mit" && forced != "heimdal" {
        println!("cargo:rustc-cfg=apple_gss");
    }
}
