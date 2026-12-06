//! Shipped Deployment TOML, Admin Guide, PowerShell & INF Invariant Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::path::PathBuf;

use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode};
use openuwf_protocol::lockdown::LockdownProfile;

fn assert_no_unknown_toml_keys(raw: &toml::Value, canonical: &toml::Value, path: &str) {
    match (raw, canonical) {
        (toml::Value::Table(raw_tbl), toml::Value::Table(can_tbl)) => {
            for (k, raw_v) in raw_tbl {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let can_v = can_tbl.get(k).unwrap_or_else(|| {
                    panic!("unknown TOML key ignored during deserialization: {child_path}")
                });
                assert_no_unknown_toml_keys(raw_v, can_v, &child_path);
            }
        }
        (toml::Value::Array(raw_arr), toml::Value::Array(can_arr)) => {
            for (idx, (rv, cv)) in raw_arr.iter().zip(can_arr.iter()).enumerate() {
                assert_no_unknown_toml_keys(rv, cv, &format!("{path}[{idx}]"));
            }
        }
        _ => {}
    }
}

fn check_config_toml_strict(name: &str, raw_str: &str) -> OpenUwfConfig {
    let raw_val: toml::Value =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} invalid TOML syntax: {e}"));
    let cfg: OpenUwfConfig =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} must parse: {e}"));
    cfg.validate()
        .unwrap_or_else(|e| panic!("{name} must validate: {e}"));
    let canonical = toml::Value::try_from(&cfg).expect("serialize OpenUwfConfig to toml::Value");
    assert_no_unknown_toml_keys(&raw_val, &canonical, name);
    cfg
}

fn check_profile_toml_strict(name: &str, raw_str: &str) -> LockdownProfile {
    let raw_val: toml::Value =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} invalid TOML syntax: {e}"));
    let prof: LockdownProfile =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} must parse: {e}"));
    prof.validate()
        .unwrap_or_else(|e| panic!("{name} must validate: {e}"));
    let canonical = toml::Value::try_from(&prof).expect("serialize LockdownProfile to toml::Value");
    assert_no_unknown_toml_keys(&raw_val, &canonical, name);
    prof
}

#[test]
fn test_shipped_deploy_configs_and_profiles_validate_cleanly() {
    let cfg = check_config_toml_strict(
        "deploy/config.example.toml",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        )),
    );
    assert_eq!(cfg.protection_mode, ProtectionMode::Uwf);
    assert!(!cfg.auth.allow_elevated_admin_bypass);

    let df_cfg = check_config_toml_strict(
        "deploy/config.deepfreeze.example.toml",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.deepfreeze.example.toml"
        )),
    );
    assert_eq!(df_cfg.protection_mode, ProtectionMode::DeepFreeze);
    assert!(df_cfg.thaw_space.enabled);
    assert!(!df_cfg.auth.allow_elevated_admin_bypass);

    check_profile_toml_strict(
        "deploy/profiles/academic-exam.toml",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/profiles/academic-exam.toml"
        )),
    );
    check_profile_toml_strict(
        "deploy/profiles/public-kiosk.toml",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/profiles/public-kiosk.toml"
        )),
    );
    let lab = check_profile_toml_strict(
        "deploy/profiles/default-lab.toml",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/profiles/default-lab.toml"
        )),
    );
    assert!(lab.updates.block_windows_update);
    assert!(lab.network.block_doh_dot);
    assert!(!lab.network.blocked_hosts.is_empty());

    let admin_guide = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/admin-guide.md"
    ))
    .replace("\r\n", "\n");
    let toml_blocks: Vec<&str> = admin_guide
        .split("```toml\n")
        .skip(1)
        .map(|s| s.split("```").next().expect("closing fence"))
        .collect();
    assert_eq!(toml_blocks.len(), 2);
    check_config_toml_strict("docs/admin-guide.md#OpenUwfConfig", toml_blocks[0]);
    check_profile_toml_strict("docs/admin-guide.md#LockdownProfile", toml_blocks[1]);
}

#[test]
fn test_powershell_and_inf_deployment_invariants() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");

    let psm1 = std::fs::read_to_string(root.join("scripts/powershell/OpenUWF/OpenUWF.psm1"))
        .expect("read OpenUWF.psm1");
    assert!(
        !psm1.contains("$args =") && !psm1.contains("$args +="),
        "OpenUWF.psm1 must not shadow automatic $args variable"
    );
    assert!(psm1.contains("-join [Environment]::NewLine"));
    assert!(psm1.contains("PSObject.Properties"));

    let install_ps1 = std::fs::read_to_string(root.join("scripts/powershell/Install-OpenUwf.ps1"))
        .expect("read Install-OpenUwf.ps1");
    assert!(install_ps1.contains("$PSScriptRoot"));
    assert!(!install_ps1.contains(r".\deploy\"));
    assert!(!install_ps1.contains(r".\mof\"));
    assert!(install_ps1.contains("*S-1-5-18"));
    assert!(install_ps1.contains("*S-1-5-32-544"));
    assert!(install_ps1.contains("/inheritance:r"));

    let testlab_ps1 = std::fs::read_to_string(root.join("scripts/powershell/Enable-TestLab.ps1"))
        .expect("read Enable-TestLab.ps1");
    assert!(testlab_ps1.contains("$LASTEXITCODE"));

    let pester_ps1 =
        std::fs::read_to_string(root.join("scripts/powershell/Tests/OpenUWF.Acceptance.Tests.ps1"))
            .expect("read OpenUWF.Acceptance.Tests.ps1");
    assert!(pester_ps1.contains("Set-StrictMode -Version Latest"));
    assert!(pester_ps1.contains("--password-stdin"));
    assert!(pester_ps1.contains("openuwf.sys"));
    for cim_class in [
        "UWF_Filter",
        "UWF_Volume",
        "UWF_Overlay",
        "OpenUWF_Lockdown",
    ] {
        assert!(
            pester_ps1.contains(cim_class),
            "Pester acceptance suite missing CIM class {cim_class}"
        );
    }

    let inf = std::fs::read_to_string(root.join("deploy/openuwf.inf")).expect("read openuwf.inf");
    assert!(inf.contains("{71A27CDD-812A-11CF-BEC7-08002BE2092F}"));
    assert!(inf.contains("UpperFilters"));
    assert!(inf.contains("370050"));
}
