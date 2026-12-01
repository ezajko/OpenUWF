//! Unit and Contract Tests for Workstation Lockdown Framework
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::error::ConfigError;
use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
use openuwf_protocol::lockdown::*;

#[test]
fn test_default_lockdown_profile_validates_cleanly() {
    let profile = LockdownProfile::default();
    assert_eq!(profile.name, "default-strict");
    assert!(profile.validate().is_ok());
    assert!(!profile.workspace.enabled);
    assert_eq!(profile.session.duration_minutes, 0);
}

#[test]
fn test_network_policy_validation_boundary_conditions() {
    let mut net = NetworkPolicy::default();
    assert!(net.validate().is_ok());

    // When mode is BlockAllExceptWhitelist, at least one host or subnet is required
    net.mode = TrafficFilterMode::BlockAllExceptWhitelist;
    net.allowed_hosts.clear();
    net.allowed_subnets.clear();
    assert!(matches!(net.validate(), Err(ConfigError::InvalidValue(_))));

    net.allowed_hosts.push(String::from("lms.university.edu"));
    assert!(net.validate().is_ok());

    // Empty host in list fails validation
    net.allowed_hosts.push(String::new());
    assert!(matches!(net.validate(), Err(ConfigError::InvalidValue(_))));
}

#[test]
fn test_peripheral_policy_defaults_and_validation() {
    let mut periph = PeripheralPolicy::default();
    assert!(periph.block_usb_storage);
    assert!(periph.allow_hid_devices);
    assert_eq!(
        periph.display_policy,
        DisplayTopologyPolicy::EnforceSingleDisplay
    );
    assert!(periph.validate().is_ok());

    periph.pnp_check_interval_ms = 10; // below 50ms threshold
    assert!(matches!(
        periph.validate(),
        Err(ConfigError::InvalidValue(_))
    ));
}

#[test]
fn test_peripheral_policy_device_id_whitelisting_and_blacklisting() {
    let mut periph = PeripheralPolicy::default();
    periph
        .allowed_device_ids
        .push(String::from("USB\\VID_0781*"));
    periph
        .blocked_device_ids
        .push(String::from("USB\\VID_16C0*"));

    assert!(periph.is_device_permitted("USB\\VID_0781&PID_5583\\123", Some(USB_CLASS_MASS_STORAGE)));
    assert!(!periph.is_device_permitted("USB\\VID_16C0&PID_05DF\\456", Some(USB_CLASS_HID)));
    assert!(
        !periph.is_device_permitted("USB\\VID_9999&PID_1111\\789", Some(USB_CLASS_MASS_STORAGE))
    );
    assert!(periph.is_device_permitted("USB\\VID_9999&PID_1111\\789", Some(USB_CLASS_HID)));
}

#[test]
fn test_execution_policy_allowlist_requirement() {
    let mut exec = ExecutionPolicy::default();
    assert!(exec.validate().is_ok());

    exec.mode = ExecutionContainmentMode::AllowlistOnly;
    exec.binaries.clear();
    assert!(matches!(exec.validate(), Err(ConfigError::InvalidValue(_))));

    exec.binaries.push(MonitoredBinary {
        executable_name: String::from("msedge.exe"),
        path_pattern: None,
        expected_sha256: None,
        description: String::from("Allowed browser"),
    });
    assert!(exec.validate().is_ok());

    exec.auto_respawn_kiosk = true;
    exec.kiosk_primary_binary = None;
    assert!(matches!(
        exec.validate(),
        Err(ConfigError::MissingRequired(_))
    ));

    exec.kiosk_primary_binary = Some(String::from("msedge.exe"));
    assert!(exec.validate().is_ok());
}

#[test]
fn test_desktop_policy_watermark_opacity_and_template_validation() {
    let mut desktop = DesktopPolicy::default();
    assert!(desktop.validate().is_ok());

    desktop.watermark_opacity = 1.5;
    assert!(matches!(
        desktop.validate(),
        Err(ConfigError::InvalidValue(_))
    ));

    desktop.watermark_opacity = 0.2;
    desktop.enable_watermark = true;
    desktop.watermark_text_template.clear();
    assert!(matches!(
        desktop.validate(),
        Err(ConfigError::MissingRequired(_))
    ));

    desktop.watermark_text_template = String::from("{HOSTNAME}");
    assert!(desktop.validate().is_ok());
}

#[test]
fn test_environment_policy_volume_boundary() {
    let mut env = EnvironmentPolicy::default();
    assert!(env.validate().is_ok());

    env.max_audio_output_volume_pct = Some(150);
    assert!(matches!(env.validate(), Err(ConfigError::InvalidValue(_))));

    env.max_audio_output_volume_pct = Some(80);
    assert!(env.validate().is_ok());
}

#[test]
fn test_update_policy_defaults() {
    let updates = UpdatePolicy::default();
    assert!(updates.block_windows_update);
    assert!(updates.pause_bits_service);
    assert!(updates.block_delivery_optimization);
    assert!(updates.suppress_reboot_notifications);
    assert!(updates.validate().is_ok());
}

#[test]
fn test_workspace_policy_scratchpad_path_requirement() {
    let mut ws = WorkspacePolicy::default();
    assert!(ws.validate().is_ok());

    ws.enabled = true;
    ws.scratchpad_path_template.clear();
    assert!(matches!(
        ws.validate(),
        Err(ConfigError::MissingRequired(_))
    ));

    ws.scratchpad_path_template = String::from(r"%SystemDrive%\ExamWorkspace");
    assert!(ws.validate().is_ok());
}

#[test]
fn test_session_policy_warning_milestone_validation() {
    let mut session = SessionPolicy {
        duration_minutes: 60,
        warning_milestones_minutes: vec![15, 5, 1],
        ..Default::default()
    };
    assert!(session.validate().is_ok());

    // Milestone greater than or equal to duration fails
    session.warning_milestones_minutes.push(60);
    assert!(matches!(
        session.validate(),
        Err(ConfigError::InvalidValue(_))
    ));
}

#[test]
fn test_toml_deserialization_full_profile() {
    let toml_str = r#"
        name = "academic-exam"
        description = "Strict exam lockdown profile for university midterms"

        [network]
        mode = "BlockAllExceptWhitelist"
        allowed_hosts = ["lms.university.edu", "cdn.exam.org"]
        allowed_subnets = ["10.20.0.0/16"]
        block_doh_dot = true
        isolate_lan = true
        block_vpn = true
        internal_dns_servers = ["10.20.0.2"]
        wfp_sublayer_weight = 32768

        [[network.allowed_port_rules]]
        protocol = "Tcp"
        port = 443
        description = "HTTPS Web"

        [peripherals]
        block_usb_storage = true
        allow_hid_devices = true
        display_policy = "EnforceSingleDisplay"
        block_bluetooth_transfer = true
        block_wifi_direct = true
        block_print_spooler = true
        pnp_check_interval_ms = 500

        [execution]
        mode = "AllowlistOnly"
        block_virtualization = true
        enforce_bare_metal = false
        auto_respawn_kiosk = false
        respawn_delay_ms = 1000
        poll_interval_ms = 50
        max_kill_latency_ms = 25

        [[execution.binaries]]
        executable_name = "msedge.exe"
        description = "Microsoft Edge Kiosk Browser"

        [desktop]
        suppress_system_hotkeys = true
        disable_task_manager = true
        disable_lock_workstation = true
        disable_change_password = true
        hide_fast_user_switching = true
        clear_clipboard_on_focus_loss = true
        enable_display_affinity = true
        enable_watermark = true
        watermark_text_template = "{HOSTNAME} | {USERNAME}"
        watermark_opacity = 0.12

        [environment]
        mute_microphones = true
        lock_microphone_mute = true
        prevent_sleep_and_display_off = true

        [workspace]
        enabled = true
        scratchpad_path_template = "%SystemDrive%\\ExamWorkspace"
        purge_on_exit = true
        max_scratchpad_bytes = 5368709120

        [updates]
        block_windows_update = true
        pause_bits_service = true
        block_delivery_optimization = true
        suppress_reboot_notifications = true

        [session]
        duration_minutes = 90
        warning_milestones_minutes = [15, 5, 1]
        break_glass_auth = "ProctorPin"
        break_glass_secret = "987654"
        post_session_action = "RebootAndRestore"
        tick_interval_seconds = 1
    "#;

    let profile: LockdownProfile =
        toml::from_str(toml_str).expect("Failed to deserialize TOML profile");
    assert_eq!(profile.name, "academic-exam");
    assert_eq!(
        profile.network.mode,
        TrafficFilterMode::BlockAllExceptWhitelist
    );
    assert_eq!(profile.network.allowed_hosts.len(), 2);
    assert_eq!(
        profile.peripherals.display_policy,
        DisplayTopologyPolicy::EnforceSingleDisplay
    );
    assert_eq!(
        profile.execution.mode,
        ExecutionContainmentMode::AllowlistOnly
    );
    assert_eq!(profile.execution.binaries.len(), 1);
    assert_eq!(profile.execution.binaries[0].executable_name, "msedge.exe");
    assert!(profile.desktop.enable_watermark);
    assert!(profile.workspace.enabled);
    assert!(profile.updates.block_windows_update);
    assert_eq!(profile.session.duration_minutes, 90);
    assert_eq!(
        profile.session.break_glass_auth,
        BreakGlassAuthMethod::ProctorPin
    );
    assert!(profile.validate().is_ok());
}

#[test]
fn test_ipc_lockdown_roundtrip() {
    let profile = LockdownProfile::default();
    let req = IpcRequest::ApplyLockdownProfile {
        profile: profile.clone(),
    };

    // Serialize to JSON and deserialize back
    let json = serde_json::to_string(&req).expect("Failed to serialize IpcRequest");
    let deserialized: IpcRequest =
        serde_json::from_str(&json).expect("Failed to deserialize IpcRequest");
    assert_eq!(req, deserialized);

    // Test LockdownStatus response
    let resp = IpcResponse::LockdownStatus {
        state: LockdownState::Locked {
            profile_name: String::from("academic-exam"),
            started_at_utc: 1700000000,
            expires_at_utc: Some(1700005400),
        },
        active_profile: Some(profile),
        seconds_remaining: Some(5400),
    };
    let resp_json = serde_json::to_string(&resp).expect("Failed to serialize IpcResponse");
    let resp_deserialized: IpcResponse =
        serde_json::from_str(&resp_json).expect("Failed to deserialize IpcResponse");
    assert_eq!(resp, resp_deserialized);
}

#[test]
fn test_lockdown_state_helpers() {
    let state_unlocked = LockdownState::Unlocked;
    assert!(!state_unlocked.is_locked());
    assert_eq!(state_unlocked.active_profile_name(), None);

    let state_locked = LockdownState::Locked {
        profile_name: String::from("kiosk"),
        started_at_utc: 1000,
        expires_at_utc: None,
    };
    assert!(state_locked.is_locked());
    assert_eq!(state_locked.active_profile_name(), Some("kiosk"));
}

#[test]
fn test_pre_flight_report() {
    let report = PreFlightReport::new(
        String::from("test-profile"),
        vec![
            PreFlightCheckItem {
                name: String::from("WriteFilter"),
                passed: true,
                message: String::from("Write filter is FROZEN"),
            },
            PreFlightCheckItem {
                name: String::from("DisplayTopology"),
                passed: false,
                message: String::from("Multiple monitors detected"),
            },
        ],
        1700000000,
    );

    assert!(!report.is_ready);
    assert_eq!(report.failed_checks().len(), 1);
    assert_eq!(report.failed_checks()[0].name, "DisplayTopology");
}

#[test]
fn test_network_policy_block_blacklisted_validation() {
    let mut net = NetworkPolicy::default();
    net.mode = TrafficFilterMode::BlockBlacklisted;
    assert!(
        net.validate().is_err(),
        "BlockBlacklisted with empty block lists must fail validation"
    );

    net.blocked_hosts.push(String::from("chatgpt.com"));
    assert!(net.validate().is_ok());
}

#[test]
fn test_session_policy_rejects_placeholder_and_empty_break_glass_secret() {
    use openuwf_protocol::lockdown::SessionPolicy;

    for bad in [
        "",
        "   ",
        "replace_with_sha256_hex_digest",
        "REPLACE_WITH_SHA256_HEX_DIGEST",
        "changeme",
        "<sha256-hex>",
    ] {
        let mut sess = SessionPolicy::default();
        sess.break_glass_secret = Some(String::from(bad));
        assert!(
            sess.validate().is_err(),
            "placeholder secret '{bad}' must be rejected"
        );
    }

    for raw in [
        include_str!("../../../deploy/profiles/academic-exam.toml"),
        include_str!("../../../deploy/profiles/default-lab.toml"),
        include_str!("../../../deploy/profiles/public-kiosk.toml"),
    ] {
        let prof: LockdownProfile = toml::from_str(raw).unwrap();
        assert!(prof.session.break_glass_secret.is_none());
        prof.validate().unwrap();
    }
}
