#![no_main]

use std::collections::HashMap;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::{OpenUwfConfig, SignedCommandEnvelope};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::wmi::{OpenUwfWmiDispatcher, WmiValue};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(cfg) = toml::from_str::<OpenUwfConfig>(text) {
        let _ = cfg.validate();
    }
    if let Ok(profile) = toml::from_str::<LockdownProfile>(text) {
        let _ = profile.validate();
    }
    if let Ok(profile) = serde_json::from_str::<LockdownProfile>(text) {
        let _ = profile.validate();
    }
    let _ = serde_json::from_str::<SignedCommandEnvelope>(text);

    let backend = Arc::new(MockWriteFilterBackend::default());
    let dispatcher = OpenUwfWmiDispatcher::new(backend, OpenUwfConfig::default());

    for class_name in [
        "UWF_Filter",
        "UWF_Volume",
        "UWF_Overlay",
        "OpenUWF_Lockdown",
    ] {
        let _ = dispatcher.get_instance(class_name, text);
    }

    let mut payload_params = HashMap::new();
    payload_params.insert(
        String::from("ProfilePayload"),
        WmiValue::String(text.to_string()),
    );
    let _ = dispatcher.execute_method("OpenUWF_Lockdown", "CheckReadiness", &payload_params);

    let mut drive_params = HashMap::new();
    drive_params.insert(
        String::from("DriveLetter"),
        WmiValue::String(text.to_string()),
    );
    let _ = dispatcher.execute_method("UWF_Volume", "Protect", &drive_params);
});
