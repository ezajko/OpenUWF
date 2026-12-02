//! MOF Schema Parity Tests (`mof/openuwf.mof` vs `OpenUwfWmiDispatcher`)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use openuwf_protocol::{LockdownProfile, OpenUwfConfig};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::wmi::{
    OpenUwfWmiDispatcher, WmiInstance, WmiValue, WBEM_E_INVALID_PARAMETER, WBEM_S_NO_ERROR,
};

use crate::common::create_test_coordinator;

const MOF_SOURCE: &str = include_str!("../../../../mof/openuwf.mof");

#[derive(Debug, Clone, PartialEq, Eq)]
struct MofParam {
    direction: String, // "in" or "out"
    cim_type: String,
    name: String,
    is_array: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MofMethod {
    name: String,
    return_type: String,
    params: Vec<MofParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MofClass {
    name: String,
    properties: BTreeMap<String, String>,
    methods: Vec<MofMethod>,
}

fn strip_mof_comments(raw: &str) -> String {
    raw.lines()
        .map(|line| match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_leading_qualifiers(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if !trimmed.starts_with('[') {
            return trimmed;
        }
        let mut in_quotes = false;
        let mut depth = 0usize;
        let mut end_idx = None;
        for (i, ch) in trimmed.char_indices() {
            match ch {
                '"' => in_quotes = !in_quotes,
                '[' if !in_quotes => depth += 1,
                ']' if !in_quotes => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_idx = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        match end_idx {
            Some(end) => s = &trimmed[end..],
            None => return trimmed,
        }
    }
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut depth = 0usize;
    let mut start = 0usize;

    for (i, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => depth += 1,
            ']' if !in_quotes => depth = depth.saturating_sub(1),
            ',' if !in_quotes && depth == 0 => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn find_matching_bracket(s: &str, open_idx: usize) -> Option<usize> {
    let mut in_quotes = false;
    let mut depth = 0usize;
    for (rel, ch) in s[open_idx..].char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => depth += 1,
            ']' if !in_quotes => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open_idx + rel);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_mof_params(param_list: &str) -> Vec<MofParam> {
    let trimmed = param_list.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    split_top_level_commas(trimmed)
        .into_iter()
        .map(|raw_param| {
            let p = raw_param.trim();
            let qual_start = p.find('[').expect("parameter qualifier start");
            let qual_end = find_matching_bracket(p, qual_start).expect("parameter qualifier end");
            let qualifiers = &p[qual_start + 1..qual_end];
            let direction = if qualifiers.contains("out") {
                String::from("out")
            } else {
                String::from("in")
            };
            let rest = p[qual_end + 1..].trim();
            let mut parts = rest.split_whitespace();
            let cim_type = parts.next().expect("parameter type").to_string();
            let raw_name = parts.next().expect("parameter name");
            let is_array = raw_name.ends_with("[]");
            let name = raw_name.trim_end_matches("[]").to_string();
            MofParam {
                direction,
                cim_type,
                name,
                is_array,
            }
        })
        .collect()
}

fn parse_mof_classes(mof: &str) -> Vec<MofClass> {
    let cleaned = strip_mof_comments(mof);
    let mut classes = Vec::new();
    let mut pos = 0usize;

    while let Some(rel_idx) = cleaned[pos..].find("class ") {
        let class_kw = pos + rel_idx + "class ".len();
        let brace_open = class_kw + cleaned[class_kw..].find('{').expect("class '{'");
        let class_name = cleaned[class_kw..brace_open].trim().to_string();

        // Find matching closing "};"
        let body_start = brace_open + 1;
        let brace_close = body_start + cleaned[body_start..].find("};").expect("class '};'");
        let body = &cleaned[body_start..brace_close];

        let mut properties = BTreeMap::new();
        let mut methods = Vec::new();

        for stmt in body.split(';') {
            let member = strip_leading_qualifiers(stmt).trim();
            if member.is_empty() {
                continue;
            }
            if let Some(paren_open) = member.find('(') {
                let paren_close = member.rfind(')').expect("method ')'");
                let head = member[..paren_open].trim();
                let mut head_parts = head.split_whitespace();
                let return_type = head_parts.next().expect("method return type").to_string();
                let method_name = head_parts.next().expect("method name").to_string();
                let params = parse_mof_params(&member[paren_open + 1..paren_close]);
                methods.push(MofMethod {
                    name: method_name,
                    return_type,
                    params,
                });
            } else {
                let mut parts = member.split_whitespace();
                let prop_type = parts.next().expect("property type").to_string();
                let prop_name = parts.next().expect("property name").to_string();
                properties.insert(prop_name, prop_type);
            }
        }

        classes.push(MofClass {
            name: class_name,
            properties,
            methods,
        });
        pos = brace_close + 2;
    }

    classes
}

fn sample_value_for_param(class_name: &str, method_name: &str, p: &MofParam) -> WmiValue {
    match (
        class_name,
        method_name,
        p.name.as_str(),
        p.cim_type.as_str(),
    ) {
        (_, _, "RebootCount", "uint32") => WmiValue::Uint32(2),
        (_, "SetWarningThreshold", "Percentage", "uint32") => WmiValue::Uint32(75),
        (_, "SetCriticalThreshold", "Percentage", "uint32") => WmiValue::Uint32(90),
        (_, _, "ProfilePayload", "string") => {
            let mut profile = LockdownProfile::default();
            profile.session.break_glass_secret = Some(String::from("proctor-override"));
            let json = serde_json::to_string(&profile).unwrap();
            WmiValue::String(json)
        }
        (_, _, "Secret", "string") => WmiValue::String(String::from("proctor-override")),
        (_, _, "AuthToken", "string") => WmiValue::String(String::from("proctor-override")),
        (_, _, _, "string") => WmiValue::String(String::from(r"C:\Temp\sample.dat")),
        (_, _, _, "uint32") => WmiValue::Uint32(1),
        other => panic!("unmapped sample value for MOF parameter: {other:?}"),
    }
}

#[test]
fn test_mof_header_provider_registration_and_class_inventory() {
    assert!(MOF_SOURCE.contains(r#"#pragma namespace("\\\\.\\root\\openuwf")"#));
    assert!(MOF_SOURCE.contains(r#"Name = "OpenUwfWmiProvider";"#));
    assert!(MOF_SOURCE.contains(r#"Clsid = "{4F555746-574D-4950-524F-564944455231}";"#));
    assert!(MOF_SOURCE.contains(r#"HostingModel = "Decoupled:Com";"#));

    let classes = parse_mof_classes(MOF_SOURCE);
    let names: Vec<&str> = classes.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "UWF_Filter",
            "UWF_Volume",
            "UWF_Overlay",
            "OpenUWF_Lockdown"
        ]
    );

    // Verify instance properties match dispatcher DTO shapes cleanly
    let filter = &classes[0];
    assert!(filter.properties.contains_key("Id"));
    assert!(filter.properties.contains_key("CurrentEnabled"));
    assert!(filter.properties.contains_key("NextEnabled"));
    assert!(filter.properties.contains_key("ThawCountdown"));

    let volume = &classes[1];
    assert!(volume.properties.contains_key("CurrentSession"));
    assert!(volume.properties.contains_key("DriveLetter"));
    assert!(volume.properties.contains_key("VolumeName"));
    assert!(volume.properties.contains_key("Protected"));

    let overlay = &classes[2];
    assert!(overlay.properties.contains_key("Tier1RamUsedBytes"));
    assert!(overlay.properties.contains_key("Tier2DiskMaxBytes"));
    assert!(overlay.properties.contains_key("WarningThresholdPercent"));
    assert!(overlay
        .properties
        .contains_key("CriticalRebootThresholdPercent"));

    let lockdown = &classes[3];
    assert!(lockdown.properties.contains_key("State"));
    assert!(lockdown.properties.contains_key("ActiveProfile"));
    assert!(lockdown.properties.contains_key("SecondsRemaining"));
}

#[test]
fn test_mof_classes_and_methods_match_wmi_dispatcher() {
    let classes = parse_mof_classes(MOF_SOURCE);
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let dispatcher =
        OpenUwfWmiDispatcher::new(backend, OpenUwfConfig::default()).with_lockdown(coord);

    for cls in &classes {
        // 1. Enumerate every MOF class
        let instances = dispatcher
            .enumerate_instances(&cls.name)
            .unwrap_or_else(|e| panic!("class {} failed enumeration: {e:#X}", cls.name));
        assert!(!instances.is_empty());

        match cls.name.as_str() {
            "UWF_Filter" => assert!(matches!(instances[0], WmiInstance::Filter(_))),
            "UWF_Volume" => assert!(matches!(instances[0], WmiInstance::Volume(_))),
            "UWF_Overlay" => assert!(matches!(instances[0], WmiInstance::Overlay(_))),
            "OpenUWF_Lockdown" => assert!(matches!(instances[0], WmiInstance::Lockdown(_))),
            other => panic!("unexpected MOF class {other}"),
        }

        // 2. Execute every MOF method in declaration order (with ApplyProfile before Release/BreakGlass)
        let mut method_order: Vec<&MofMethod> = cls.methods.iter().collect();
        if cls.name == "OpenUWF_Lockdown" {
            // Execute CheckReadiness -> ApplyProfile -> ReleaseLockdown, and test BreakGlass after re-applying.
            method_order.sort_by_key(|m| match m.name.as_str() {
                "CheckReadiness" => 0,
                "ApplyProfile" => 1,
                "ReleaseLockdown" => 2,
                "BreakGlass" => 3,
                _ => 4,
            });
        }

        for m in method_order {
            assert_eq!(
                m.return_type, "uint32",
                "{}::{} should return uint32 HRESULT/status",
                cls.name, m.name
            );

            // Re-lock with proctor secret before testing BreakGlass after ReleaseLockdown unlocked it
            if cls.name == "OpenUWF_Lockdown" && m.name == "BreakGlass" {
                let mut prof = LockdownProfile::default();
                prof.session.break_glass_secret = Some(String::from("proctor-override"));
                let mut apply_params = HashMap::new();
                apply_params.insert(
                    String::from("ProfilePayload"),
                    WmiValue::String(serde_json::to_string(&prof).unwrap()),
                );
                dispatcher
                    .execute_method("OpenUWF_Lockdown", "ApplyProfile", &apply_params)
                    .unwrap();
            }

            let mut params = HashMap::new();
            if cls.name == "UWF_Volume" && matches!(m.name.as_str(), "Protect" | "Unprotect") {
                // Instance-scoped methods receive the key DriveLetter from WMI object path.
                params.insert(
                    String::from("DriveLetter"),
                    WmiValue::String(String::from("C:")),
                );
            }
            for p in m.params.iter().filter(|p| p.direction == "in") {
                params.insert(
                    p.name.clone(),
                    sample_value_for_param(&cls.name, &m.name, p),
                );
            }

            let res = dispatcher
                .execute_method(&cls.name, &m.name, &params)
                .unwrap_or_else(|e| panic!("{}::{} failed: {e:#X}", cls.name, m.name));
            assert_eq!(res.return_value, WBEM_S_NO_ERROR);

            for out_p in m.params.iter().filter(|p| p.direction == "out") {
                let out_val = res.out_params.get(&out_p.name).unwrap_or_else(|| {
                    panic!(
                        "{}::{} missing declared [out] parameter '{}'",
                        cls.name, m.name, out_p.name
                    )
                });
                match (out_p.cim_type.as_str(), out_p.is_array, out_val) {
                    ("string", true, WmiValue::StringArray(_)) => {}
                    ("string", false, WmiValue::String(_)) => {}
                    other => panic!(
                        "{}::{} out param '{}' type mismatch: {other:?}",
                        cls.name, m.name, out_p.name
                    ),
                }
            }

            // Missing mandatory [in] parameters (except optional ReleaseLockdown::AuthToken) must fail cleanly
            let has_required_in = m
                .params
                .iter()
                .any(|p| p.direction == "in" && p.name != "AuthToken");
            if has_required_in {
                assert_eq!(
                    dispatcher
                        .execute_method(&cls.name, &m.name, &HashMap::new())
                        .unwrap_err(),
                    WBEM_E_INVALID_PARAMETER,
                    "{}::{} must reject missing required [in] parameters",
                    cls.name,
                    m.name
                );
            }
        }
    }
}

#[test]
fn test_wmi_and_config_parsers_adversarial_corpus_no_panic() {
    use openuwf_protocol::SignedCommandEnvelope;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let dispatcher = OpenUwfWmiDispatcher::new(backend, OpenUwfConfig::default());

    for hostile in [
        "",
        "\0\0\0",
        "CurrentSession=maybe,DriveLetter=\"C:\"",
        "DriveLetter=\"",
        "[[[[[[",
        "{ \"name\": 123 }",
        &"A=".repeat(256),
        "C:\\\u{FFFF}\"",
    ] {
        let _ = toml::from_str::<OpenUwfConfig>(hostile).map(|c| c.validate());
        let _ = toml::from_str::<LockdownProfile>(hostile).map(|p| p.validate());
        let _ = serde_json::from_str::<LockdownProfile>(hostile).map(|p| p.validate());
        let _ = serde_json::from_str::<SignedCommandEnvelope>(hostile);
        let _ = dispatcher.get_instance("UWF_Volume", hostile);

        let mut p = HashMap::new();
        p.insert(
            String::from("ProfilePayload"),
            WmiValue::String(hostile.to_string()),
        );
        let _ = dispatcher.execute_method("OpenUWF_Lockdown", "CheckReadiness", &p);
    }
}
