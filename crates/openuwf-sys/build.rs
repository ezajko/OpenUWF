//! WDK binary build configuration script for `openuwf.sys` (Spec 13).
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

fn main() -> Result<(), Box<dyn std::error::Error>> {
    std::env::set_var("CARGO_CFG_TARGET_FEATURE", "crt-static");
    println!("cargo:rustc-link-lib=fltMgr");
    wdk_build::configure_wdk_binary_build()?;
    Ok(())
}
