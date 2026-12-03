//! Host & Windows-Native Contract Tests for `openuwf-win32` COM/WMI Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use std::sync::Arc;

use openuwf_protocol::{ConfigError, OuwfError, ProtocolError, ServiceConfig};
#[cfg(not(windows))]
use openuwf_win32::STATUS_NOT_SUPPORTED;
use openuwf_win32::{
    parse_wmi_object_path, Win32WmiRegistrar, WmiInvokeResult, WmiObjectPayload, WmiProviderConfig,
    WmiProviderHandler, WmiVariantValue, DEFAULT_WMI_MAX_ARRAY_ITEMS, DEFAULT_WMI_NAMESPACE,
    DEFAULT_WMI_PROVIDER_NAME,
};

struct NoopWmiHandler;

impl WmiProviderHandler for NoopWmiHandler {
    fn enumerate_instances(&self, _class_name: &str) -> Result<Vec<WmiObjectPayload>, u32> {
        Ok(Vec::new())
    }

    fn get_instance(&self, _class_name: &str, _object_key: &str) -> Result<WmiObjectPayload, u32> {
        Err(0x8004_1002)
    }

    fn execute_method(
        &self,
        _class_name: &str,
        _method_name: &str,
        _params: &[(String, WmiVariantValue)],
    ) -> Result<WmiInvokeResult, u32> {
        Ok(WmiInvokeResult {
            return_value: 0,
            out_params: Vec::new(),
        })
    }
}

#[test]
fn test_win32_wmi_registrar_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Win32WmiRegistrar>();
}

#[test]
fn test_wmi_provider_config_defaults_and_validation() {
    let cfg = WmiProviderConfig::default();
    assert_eq!(cfg.namespace, DEFAULT_WMI_NAMESPACE);
    assert_eq!(cfg.provider_name, DEFAULT_WMI_PROVIDER_NAME);
    assert_eq!(cfg.max_array_items, DEFAULT_WMI_MAX_ARRAY_ITEMS);
    assert!(cfg.validate().is_ok());

    let svc = ServiceConfig {
        wmi_namespace: String::from(r"root\custom_uwf"),
        ..ServiceConfig::default()
    };
    let from_svc = WmiProviderConfig::from_service_config(&svc).unwrap();
    assert_eq!(from_svc.namespace, r"root\custom_uwf");
    assert_eq!(from_svc.provider_name, DEFAULT_WMI_PROVIDER_NAME);

    let empty_ns = WmiProviderConfig {
        namespace: String::from("   "),
        ..WmiProviderConfig::default()
    };
    assert!(empty_ns.validate().is_err());

    let nul_prov = WmiProviderConfig {
        provider_name: String::from("OpenUWF\0Provider"),
        ..WmiProviderConfig::default()
    };
    assert!(nul_prov.validate().is_err());

    let zero_max = WmiProviderConfig {
        max_array_items: 0,
        ..WmiProviderConfig::default()
    };
    assert!(zero_max.validate().is_err());
}

#[test]
fn test_parse_wmi_object_path_handles_classes_singletons_keys_and_errors() {
    assert_eq!(
        parse_wmi_object_path("UWF_Filter").unwrap(),
        (String::from("UWF_Filter"), String::new())
    );
    assert_eq!(
        parse_wmi_object_path("UWF_Filter=@").unwrap(),
        (String::from("UWF_Filter"), String::new())
    );
    assert_eq!(
        parse_wmi_object_path(r#"UWF_Filter.Id="UWF_Filter""#).unwrap(),
        (String::from("UWF_Filter"), String::from("UWF_Filter"))
    );
    assert_eq!(
        parse_wmi_object_path(r#"UWF_Volume.CurrentSession=true,DriveLetter="C:""#).unwrap(),
        (
            String::from("UWF_Volume"),
            String::from(r#"CurrentSession=true,DriveLetter="C:""#)
        )
    );
    assert_eq!(
        parse_wmi_object_path(r#"\\.\root\openuwf:UWF_Volume.DriveLetter="D:""#).unwrap(),
        (
            String::from("UWF_Volume"),
            String::from(r#"DriveLetter="D:""#)
        )
    );

    for bad in [
        "",
        "   ",
        ".Id=\"UWF_Filter\"",
        "UWF_Filter.",
        r#"\\.\root\openuwf:"#,
    ] {
        assert!(matches!(
            parse_wmi_object_path(bad),
            Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
        ));
    }
}

#[test]
fn test_win32_wmi_registrar_rejects_invalid_config_before_com() {
    let invalid = WmiProviderConfig {
        namespace: String::new(),
        ..WmiProviderConfig::default()
    };
    let err = Win32WmiRegistrar::register(&invalid, Arc::new(NoopWmiHandler)).unwrap_err();
    assert!(matches!(
        err,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_win32_wmi_registrar_non_windows_returns_not_supported() {
    let err = Win32WmiRegistrar::register(&WmiProviderConfig::default(), Arc::new(NoopWmiHandler))
        .unwrap_err();
    assert_eq!(
        err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}
