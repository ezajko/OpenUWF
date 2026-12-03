//! Win32 Decoupled WMI COM Provider Bridge (`IWbemDecoupledRegistrar` + `IWbemServices`)
//!
//! Initializes MTA COM, registers `OpenUwfWmiProvider` into `root\openuwf` via
//! `WbemDecoupledRegistrar`, impersonates callers via `CoImpersonateClient` on
//! privileged operations, and forwards CIM enumeration/get/method calls into safe
//! `WmiProviderHandler` implementations.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::{ConfigError, OuwfError, ProtocolError, ServiceConfig};

use crate::encode_utf16_null_terminated;
#[cfg(not(windows))]
use crate::STATUS_NOT_SUPPORTED;

/// Default WMI namespace for OpenUWF CIM classes.
pub const DEFAULT_WMI_NAMESPACE: &str = r"root\openuwf";
/// Default decoupled provider registration name matching `mof/openuwf.mof`.
pub const DEFAULT_WMI_PROVIDER_NAME: &str = "OpenUwfWmiProvider";
/// Upper bound on string elements decoded from CIM `SAFEARRAY` parameters.
pub const DEFAULT_WMI_MAX_ARRAY_ITEMS: usize = 4096;

/// Validated configuration governing `IWbemDecoupledRegistrar` COM registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiProviderConfig {
    pub namespace: String,
    pub provider_name: String,
    pub max_array_items: usize,
}

impl Default for WmiProviderConfig {
    fn default() -> Self {
        Self {
            namespace: String::from(DEFAULT_WMI_NAMESPACE),
            provider_name: String::from(DEFAULT_WMI_PROVIDER_NAME),
            max_array_items: DEFAULT_WMI_MAX_ARRAY_ITEMS,
        }
    }
}

impl WmiProviderConfig {
    /// Derives a validated provider configuration from `ServiceConfig`.
    pub fn from_service_config(service: &ServiceConfig) -> Result<Self, OuwfError> {
        let cfg = Self {
            namespace: service.wmi_namespace.clone(),
            ..Self::default()
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates non-empty NUL-free namespace, provider name, and array limits.
    pub fn validate(&self) -> Result<(), OuwfError> {
        if self.namespace.trim().is_empty() || self.namespace.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WmiProviderConfig namespace must be non-empty without interior NULs",
            )));
        }
        if self.provider_name.trim().is_empty() || self.provider_name.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WmiProviderConfig provider_name must be non-empty without interior NULs",
            )));
        }
        if self.max_array_items == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WmiProviderConfig max_array_items must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Typed CIM/OLE property or method parameter value exchanged across `openuwf-win32`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmiVariantValue {
    String(String),
    Bool(bool),
    U32(u32),
    U64(u64),
    StringArray(Vec<String>),
}

/// Serialized CIM class instance properties ready for `IWbemClassObject` population.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiObjectPayload {
    pub class_name: String,
    pub properties: Vec<(String, WmiVariantValue)>,
}

/// Method execution return code and output property set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiInvokeResult {
    pub return_value: u32,
    pub out_params: Vec<(String, WmiVariantValue)>,
}

/// Safe Rust callback boundary invoked by the Win32 COM provider object.
pub trait WmiProviderHandler: Send + Sync {
    fn enumerate_instances(&self, class_name: &str) -> Result<Vec<WmiObjectPayload>, u32>;
    fn get_instance(&self, class_name: &str, object_key: &str) -> Result<WmiObjectPayload, u32>;
    fn execute_method(
        &self,
        class_name: &str,
        method_name: &str,
        params: &[(String, WmiVariantValue)],
    ) -> Result<WmiInvokeResult, u32>;
}

/// Parses a CIM/WMI object path into `(class_name, object_key)`.
///
/// Handles plain class names (`"UWF_Filter"`), singletons (`"UWF_Filter=@"`,
/// `"UWF_Filter.Id=\"UWF_Filter\""`), composite keys (`"UWF_Volume.CurrentSession=true,DriveLetter=\"C:\""`),
/// and optional `\\host\namespace:` prefixes.
pub fn parse_wmi_object_path(object_path: &str) -> Result<(String, String), OuwfError> {
    let trimmed = object_path.trim();
    if trimmed.is_empty() {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            String::from("Empty WMI object path"),
        )));
    }

    // Strip optional `\\host\root\namespace:` prefix when ':' precedes any quoted key value.
    let rel_path = match trimmed.find(':') {
        Some(colon_idx) => {
            let quote_idx = trimmed.find('"').unwrap_or(usize::MAX);
            if colon_idx < quote_idx {
                &trimmed[colon_idx + 1..]
            } else {
                trimmed
            }
        }
        None => trimmed,
    };

    if rel_path.trim().is_empty() {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            format!("Missing class name in WMI object path '{object_path}'"),
        )));
    }

    if let Some((class_part, key_part)) = rel_path.split_once('.') {
        let class_name = class_part.trim();
        let raw_key = key_part.trim();
        if class_name.is_empty() || raw_key.is_empty() {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                format!("Malformed WMI object path '{object_path}'"),
            )));
        }
        let normalized_key = if !raw_key.contains(',') {
            if let Some(id_val) = raw_key.strip_prefix("Id=") {
                id_val.trim().trim_matches('"').to_owned()
            } else {
                raw_key.to_owned()
            }
        } else {
            raw_key.to_owned()
        };
        return Ok((class_name.to_owned(), normalized_key));
    }

    if let Some((class_part, singleton_mark)) = rel_path.split_once('=') {
        let class_name = class_part.trim();
        if class_name.is_empty() || singleton_mark.trim() != "@" {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                format!("Malformed singleton WMI path '{object_path}'"),
            )));
        }
        return Ok((class_name.to_owned(), String::new()));
    }

    Ok((rel_path.trim().to_owned(), String::new()))
}

/// Active decoupled WMI COM registration handle.
///
/// Unregisters `IWbemDecoupledRegistrar`, releases COM interfaces, and tears down the
/// MTA apartment (when acquired by this instance) on `Drop`.
#[derive(Debug)]
pub struct Win32WmiRegistrar {
    config: WmiProviderConfig,
    #[cfg(windows)]
    inner: std::sync::Mutex<win32_impl::ComRegistrationState>,
}

impl Win32WmiRegistrar {
    /// Registers `handler` with WMI under `cfg.namespace` as a decoupled COM provider.
    pub fn register(
        cfg: &WmiProviderConfig,
        handler: Arc<dyn WmiProviderHandler>,
    ) -> Result<Self, OuwfError> {
        cfg.validate()?;
        let ns_wide = encode_utf16_null_terminated(cfg.namespace.trim())?;
        let prov_wide = encode_utf16_null_terminated(cfg.provider_name.trim())?;

        #[cfg(windows)]
        {
            let state = win32_impl::register_decoupled_provider_win32(
                &ns_wide,
                &prov_wide,
                cfg.max_array_items,
                handler,
            )?;
            Ok(Self {
                config: cfg.clone(),
                inner: std::sync::Mutex::new(state),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (ns_wide, prov_wide, handler);
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Returns the validated configuration for this registration.
    pub fn config(&self) -> &WmiProviderConfig {
        &self.config
    }

    /// Returns whether this registration currently remains active in WMI.
    pub fn is_registered(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner
                .lock()
                .map(|guard| guard.is_registered())
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Explicitly unregisters the decoupled COM provider prior to drop.
    pub fn unregister(&self) -> Result<(), OuwfError> {
        #[cfg(windows)]
        {
            let mut guard = self.inner.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("Win32WmiRegistrar lock poisoned"))
            })?;
            guard.unregister_now()
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
mod win32_impl {
    use core::ffi::c_void;
    use core::mem::offset_of;
    use core::ptr::{null, null_mut};
    use core::sync::atomic::{fence, AtomicU32, Ordering};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::{Arc, Mutex};

    use openuwf_protocol::OuwfError;
    use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, PWSTR};
    use windows_sys::Win32::Foundation::{
        SysAllocString, SysFreeString, SysStringLen, E_NOINTERFACE, E_POINTER, RPC_E_CHANGED_MODE,
        S_FALSE, S_OK, VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE,
    };
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoImpersonateClient, CoInitializeEx, CoRevertToSelf, CoUninitialize,
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, SAFEARRAY,
    };
    use windows_sys::Win32::System::Ole::{
        SafeArrayCreateVector, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
        SafeArrayPutElement,
    };
    use windows_sys::Win32::System::Variant::{
        VariantClear, VariantInit, VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I4, VT_NULL,
        VT_UI4, VT_UI8,
    };
    use windows_sys::Win32::System::Wmi::{
        WbemDecoupledRegistrar, WBEM_E_ACCESS_DENIED, WBEM_E_FAILED, WBEM_E_INVALID_PARAMETER,
        WBEM_E_NOT_SUPPORTED, WBEM_STATUS_COMPLETE, WBEM_S_INITIALIZED, WBEM_S_NO_ERROR,
    };

    use super::{parse_wmi_object_path, WmiObjectPayload, WmiProviderHandler, WmiVariantValue};
    use crate::encode_utf16_null_terminated;
    use crate::handle::is_current_thread_token_admin;

    const IID_IUNKNOWN: GUID = GUID::from_u128(0x0000_0000_0000_0000_c000_0000_0000_0046);
    const IID_IWBEM_DECOUPLED_REGISTRAR: GUID =
        GUID::from_u128(0x1005_cbcf_e64f_4646_bcd3_3a08_9d8a_84b4);
    const IID_IWBEM_PROVIDER_INIT: GUID =
        GUID::from_u128(0x1be4_1572_91dd_11d1_aeb2_00c0_4fb6_8820);
    const IID_IWBEM_SERVICES: GUID = GUID::from_u128(0x9556_dc99_828c_11cf_a37e_00aa_0032_40c7);

    #[repr(C)]
    struct IWbemDecoupledRegistrarVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        register: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *mut c_void,
            PCWSTR,
            PCWSTR,
            PCWSTR,
            PCWSTR,
            *mut c_void,
        ) -> HRESULT,
        unregister: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IWbemProviderInitVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        initialize: unsafe extern "system" fn(
            *mut c_void,
            PWSTR,
            i32,
            PWSTR,
            PWSTR,
            *mut c_void,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IWbemProviderInitSinkVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        set_status: unsafe extern "system" fn(*mut c_void, i32, i32) -> HRESULT,
    }

    #[repr(C)]
    struct IWbemObjectSinkVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        indicate: unsafe extern "system" fn(*mut c_void, i32, *const *mut c_void) -> HRESULT,
        set_status:
            unsafe extern "system" fn(*mut c_void, i32, HRESULT, BSTR, *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IWbemServicesVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        open_namespace: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        cancel_async_call: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        query_object_sink: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT,
        get_object: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        get_object_async:
            unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut c_void) -> HRESULT,
        put_class: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        put_class_async: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            i32,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
        delete_class: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        delete_class_async:
            unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut c_void) -> HRESULT,
        create_class_enum: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        create_class_enum_async:
            unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut c_void) -> HRESULT,
        put_instance: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        put_instance_async: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            i32,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
        delete_instance: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        delete_instance_async:
            unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut c_void) -> HRESULT,
        create_instance_enum: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        create_instance_enum_async:
            unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut c_void) -> HRESULT,
        exec_query: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        exec_query_async: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
        exec_notification_query: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        exec_notification_query_async: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
        exec_method: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        exec_method_async: unsafe extern "system" fn(
            *mut c_void,
            BSTR,
            BSTR,
            i32,
            *mut c_void,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IWbemClassObjectVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_qualifier_set: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get: unsafe extern "system" fn(
            *mut c_void,
            PCWSTR,
            i32,
            *mut VARIANT,
            *mut i32,
            *mut i32,
        ) -> HRESULT,
        put: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *mut VARIANT, i32) -> HRESULT,
        delete: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
        get_names: unsafe extern "system" fn(
            *mut c_void,
            PCWSTR,
            i32,
            *mut VARIANT,
            *mut *mut SAFEARRAY,
        ) -> HRESULT,
        begin_enumeration: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
        next: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *mut BSTR,
            *mut VARIANT,
            *mut i32,
            *mut i32,
        ) -> HRESULT,
        end_enumeration: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        get_property_qualifier_set:
            unsafe extern "system" fn(*mut c_void, PCWSTR, *mut *mut c_void) -> HRESULT,
        clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_object_text: unsafe extern "system" fn(*mut c_void, i32, *mut BSTR) -> HRESULT,
        spawn_derived_class:
            unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT,
        spawn_instance: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT,
        compare_to: unsafe extern "system" fn(*mut c_void, i32, *mut c_void) -> HRESULT,
        get_property_origin: unsafe extern "system" fn(*mut c_void, PCWSTR, *mut BSTR) -> HRESULT,
        inherits_from: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
        get_method: unsafe extern "system" fn(
            *mut c_void,
            PCWSTR,
            i32,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        put_method: unsafe extern "system" fn(
            *mut c_void,
            PCWSTR,
            i32,
            *mut c_void,
            *mut c_void,
        ) -> HRESULT,
        delete_method: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
        begin_method_enumeration: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
        next_method: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *mut BSTR,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT,
        end_method_enumeration: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        get_method_qualifier_set:
            unsafe extern "system" fn(*mut c_void, PCWSTR, *mut *mut c_void) -> HRESULT,
        get_method_origin: unsafe extern "system" fn(*mut c_void, PCWSTR, *mut BSTR) -> HRESULT,
    }

    #[derive(Debug)]
    pub(super) struct ComRegistrationState {
        registrar_ptr: usize,
        provider_ptr: usize,
        apartment_owned: bool,
        registered: bool,
    }

    impl ComRegistrationState {
        pub(super) fn is_registered(&self) -> bool {
            self.registered
        }

        #[allow(unsafe_code)]
        pub(super) fn unregister_now(&mut self) -> Result<(), OuwfError> {
            if !self.registered || self.registrar_ptr == 0 {
                return Ok(());
            }
            let reg = self.registrar_ptr as *mut *const IWbemDecoupledRegistrarVtbl;
            // SAFETY:
            // 1. Invariants: `reg` is a live COM `IWbemDecoupledRegistrar` interface pointer created in `register`.
            // 2. Thread/Token Cleanup: Marks `self.registered = false` so `UnRegister` executes at most once.
            // 3. Bounds: `UnRegister` accepts only `This` pointer.
            // 4. Error Propagation: Non-zero HRESULT maps immediately into `OuwfError::WmiError`.
            let hr = unsafe { ((*(*reg)).unregister)(reg.cast()) };
            self.registered = false;
            if hr < 0 {
                return Err(OuwfError::WmiError {
                    hresult: hr,
                    message: String::from("IWbemDecoupledRegistrar::UnRegister failed"),
                });
            }
            Ok(())
        }
    }

    impl Drop for ComRegistrationState {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let _ = self.unregister_now();
            if self.registrar_ptr != 0 {
                let reg = self.registrar_ptr as *mut *const IWbemDecoupledRegistrarVtbl;
                self.registrar_ptr = 0;
                // SAFETY:
                // 1. Invariants: `reg` holds an owned COM reference from `CoCreateInstance`.
                // 2. Thread/Token Cleanup: Releases interface pointer after `UnRegister`.
                // 3. Bounds: `Release` accepts only `This`.
                // 4. Error Propagation: Drop reclamation returns refcount scalar cleanly.
                let _ = unsafe { ((*(*reg)).release)(reg.cast()) };
            }
            if self.provider_ptr != 0 {
                let prov = self.provider_ptr as *mut *const IWbemProviderInitVtbl;
                self.provider_ptr = 0;
                // SAFETY:
                // 1. Invariants: `prov` holds an owned COM reference from `WmiComProvider::new_raw`.
                // 2. Thread/Token Cleanup: Releases our initial refcount after registrar releases its hold.
                // 3. Bounds: `Release` accepts only `This`.
                // 4. Error Propagation: Drop cannot fail; memory frees cleanly when refcount hits zero.
                let _ = unsafe { ((*(*prov)).release)(prov.cast()) };
            }
            if self.apartment_owned {
                self.apartment_owned = false;
                // SAFETY:
                // 1. Invariants: Matched strictly with prior `CoInitializeEx` returning `S_OK` or `S_FALSE`.
                // 2. Thread/Token Cleanup: Tears down COM apartment after all owned COM pointers are released.
                // 3. Bounds: Zero arguments.
                // 4. Error Propagation: Drop cleanup cannot propagate errors.
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComOwnedPtr(*mut c_void);

    impl Drop for ComOwnedPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                let ptr = self.0 as *mut *const windows_sys::core::IUnknown_Vtbl;
                self.0 = null_mut();
                // SAFETY:
                // 1. Invariants: `ptr` implements standard COM `IUnknown_Vtbl` at slot 0.
                // 2. Thread/Token Cleanup: Decrements COM refcount deterministically on scope exit.
                // 3. Bounds: `Release` takes only `This`.
                // 4. Error Propagation: Drop cleanup.
                let _ = unsafe { ((*(*ptr)).Release)(ptr.cast()) };
            }
        }
    }

    struct CoRevertGuard;

    impl Drop for CoRevertGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY:
            // 1. Invariants: Armed strictly after `CoImpersonateClient()` succeeded (`hr >= 0`).
            // 2. Thread/Token Cleanup: Unconditionally restores server security context on exit.
            // 3. Bounds: Zero arguments.
            // 4. Error Propagation: Drop cleanup cannot propagate errors.
            let _ = unsafe { CoRevertToSelf() };
        }
    }

    struct OwnedBstr(BSTR);

    impl OwnedBstr {
        #[allow(unsafe_code)]
        fn from_wide(wide: &[u16]) -> Result<Self, HRESULT> {
            // SAFETY:
            // 1. Invariants: `wide` is NUL-terminated UTF-16 from `encode_utf16_null_terminated`.
            // 2. Thread/Token Cleanup: Allocated `BSTR` is owned by `OwnedBstr` (`SysFreeString` on Drop).
            // 3. Bounds: String terminates at trailing `0u16`.
            // 4. Error Propagation: Null allocation returns `WBEM_E_FAILED`.
            let bstr = unsafe { SysAllocString(wide.as_ptr()) };
            if bstr.is_null() {
                Err(WBEM_E_FAILED)
            } else {
                Ok(Self(bstr))
            }
        }
    }

    impl Drop for OwnedBstr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                let bstr = self.0;
                self.0 = null();
                // SAFETY:
                // 1. Invariants: `bstr` was allocated by `SysAllocString`.
                // 2. Thread/Token Cleanup: Clears pointer and releases OLE string buffer cleanly.
                // 3. Bounds: Single BSTR pointer.
                // 4. Error Propagation: Void return.
                unsafe { SysFreeString(bstr) };
            }
        }
    }

    struct OwnedVariant(VARIANT);

    impl OwnedVariant {
        #[allow(unsafe_code)]
        fn new() -> Self {
            let mut v = VARIANT::default();
            // SAFETY:
            // 1. Invariants: `v` is stack-allocated aligned `VARIANT`.
            // 2. Thread/Token Cleanup: Freed unconditionally via `VariantClear` on `Drop`.
            // 3. Bounds: Single `VARIANT` pointer.
            // 4. Error Propagation: Void return.
            unsafe { VariantInit(&mut v) };
            Self(v)
        }
    }

    impl Drop for OwnedVariant {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY:
            // 1. Invariants: `self.0` was initialized via `VariantInit`.
            // 2. Thread/Token Cleanup: Releases any owned BSTR/SAFEARRAY inside `VARIANT`.
            // 3. Bounds: Single `VARIANT` pointer.
            // 4. Error Propagation: Drop cleanup.
            let _ = unsafe { VariantClear(&mut self.0) };
        }
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    #[allow(unsafe_code)]
    unsafe fn bstr_to_string(bstr: BSTR) -> Result<String, HRESULT> {
        if bstr.is_null() {
            return Ok(String::new());
        }
        // SAFETY: Caller guarantees `bstr` is a valid OLE BSTR or NULL (checked above).
        let len = unsafe { SysStringLen(bstr) } as usize;
        // SAFETY: Valid BSTR has `len` contiguous `u16` code units readable up to `len`.
        let slice = unsafe { core::slice::from_raw_parts(bstr, len) };
        String::from_utf16(slice).map_err(|_| WBEM_E_INVALID_PARAMETER)
    }

    #[allow(unsafe_code)]
    fn value_to_owned_variant(val: &WmiVariantValue) -> Result<OwnedVariant, HRESULT> {
        let mut ov = OwnedVariant::new();
        // SAFETY:
        // 1. Invariants: `ov.0` was initialized via `VariantInit`; assigned BSTR/SAFEARRAY transfer ownership cleanly to `OwnedVariant`.
        // 2. Thread/Token Cleanup: `VariantClear` in `OwnedVariant::drop` frees assigned BSTR/SAFEARRAY automatically.
        // 3. Bounds: Exact typed union arm initialization matching `vt`.
        // 4. Error Propagation: Allocation failure cleans up cleanly and returns `WBEM_E_FAILED`.
        unsafe {
            match val {
                WmiVariantValue::String(s) => {
                    let wide =
                        encode_utf16_null_terminated(s).map_err(|_| WBEM_E_INVALID_PARAMETER)?;
                    let bstr = SysAllocString(wide.as_ptr());
                    if bstr.is_null() {
                        return Err(WBEM_E_FAILED);
                    }
                    ov.0.Anonymous.Anonymous.vt = VT_BSTR;
                    ov.0.Anonymous.Anonymous.Anonymous.bstrVal = bstr;
                }
                WmiVariantValue::Bool(b) => {
                    ov.0.Anonymous.Anonymous.vt = VT_BOOL;
                    ov.0.Anonymous.Anonymous.Anonymous.boolVal =
                        if *b { VARIANT_TRUE } else { VARIANT_FALSE };
                }
                WmiVariantValue::U32(n) => {
                    ov.0.Anonymous.Anonymous.vt = VT_I4;
                    ov.0.Anonymous.Anonymous.Anonymous.lVal = *n as i32;
                }
                WmiVariantValue::U64(n) => {
                    let wide = encode_utf16_null_terminated(&n.to_string())
                        .map_err(|_| WBEM_E_INVALID_PARAMETER)?;
                    let bstr = SysAllocString(wide.as_ptr());
                    if bstr.is_null() {
                        return Err(WBEM_E_FAILED);
                    }
                    ov.0.Anonymous.Anonymous.vt = VT_BSTR;
                    ov.0.Anonymous.Anonymous.Anonymous.bstrVal = bstr;
                }
                WmiVariantValue::StringArray(items) => {
                    let count = u32::try_from(items.len()).map_err(|_| WBEM_E_INVALID_PARAMETER)?;
                    let psa = SafeArrayCreateVector(VT_BSTR, 0, count);
                    if psa.is_null() {
                        return Err(WBEM_E_FAILED);
                    }
                    ov.0.Anonymous.Anonymous.vt = VT_ARRAY | VT_BSTR;
                    ov.0.Anonymous.Anonymous.Anonymous.parray = psa;
                    for (idx, item) in items.iter().enumerate() {
                        let wide = encode_utf16_null_terminated(item)
                            .map_err(|_| WBEM_E_INVALID_PARAMETER)?;
                        let bstr = SysAllocString(wide.as_ptr());
                        if bstr.is_null() {
                            return Err(WBEM_E_FAILED);
                        }
                        let mut index = idx as i32;
                        let hr = SafeArrayPutElement(psa, &mut index, bstr.cast());
                        SysFreeString(bstr);
                        if hr < 0 {
                            return Err(hr);
                        }
                    }
                }
            }
        }
        Ok(ov)
    }

    #[allow(unsafe_code)]
    unsafe fn variant_to_value(
        var: &VARIANT,
        max_array_items: usize,
    ) -> Result<Option<WmiVariantValue>, HRESULT> {
        // SAFETY: Reads discriminated `vt` tag initialized by COM caller or `IWbemClassObject::Get`.
        unsafe {
            let vt = var.Anonymous.Anonymous.vt;
            if vt == VT_EMPTY || vt == VT_NULL {
                return Ok(None);
            }
            if vt == VT_BSTR {
                let s = bstr_to_string(var.Anonymous.Anonymous.Anonymous.bstrVal)?;
                return Ok(Some(WmiVariantValue::String(s)));
            }
            if vt == VT_BOOL {
                let b = var.Anonymous.Anonymous.Anonymous.boolVal != 0 as VARIANT_BOOL;
                return Ok(Some(WmiVariantValue::Bool(b)));
            }
            if vt == VT_I4 {
                return Ok(Some(WmiVariantValue::U32(
                    var.Anonymous.Anonymous.Anonymous.lVal as u32,
                )));
            }
            if vt == VT_UI4 {
                return Ok(Some(WmiVariantValue::U32(
                    var.Anonymous.Anonymous.Anonymous.ulVal,
                )));
            }
            if vt == VT_UI8 {
                return Ok(Some(WmiVariantValue::U64(
                    var.Anonymous.Anonymous.Anonymous.ullVal,
                )));
            }
            if vt == (VT_ARRAY | VT_BSTR) {
                let psa = var.Anonymous.Anonymous.Anonymous.parray;
                if psa.is_null() {
                    return Ok(Some(WmiVariantValue::StringArray(Vec::new())));
                }
                let mut lb: i32 = 0;
                let mut ub: i32 = -1;
                if SafeArrayGetLBound(psa, 1, &mut lb) < 0
                    || SafeArrayGetUBound(psa, 1, &mut ub) < 0
                {
                    return Err(WBEM_E_INVALID_PARAMETER);
                }
                let mut out = Vec::new();
                if ub >= lb {
                    let count = (ub - lb + 1) as usize;
                    if count > max_array_items {
                        return Err(WBEM_E_INVALID_PARAMETER);
                    }
                    for idx in lb..=ub {
                        let mut bstr: BSTR = null();
                        if SafeArrayGetElement(psa, &idx, (&mut bstr as *mut BSTR).cast()) >= 0 {
                            let s = bstr_to_string(bstr);
                            SysFreeString(bstr);
                            out.push(s?);
                        }
                    }
                }
                return Ok(Some(WmiVariantValue::StringArray(out)));
            }
            Err(WBEM_E_INVALID_PARAMETER)
        }
    }

    #[repr(C)]
    struct WmiComProvider {
        init_vtbl: *const IWbemProviderInitVtbl,
        services_vtbl: *const IWbemServicesVtbl,
        ref_count: AtomicU32,
        handler: Arc<dyn WmiProviderHandler>,
        max_array_items: usize,
        namespace_services: Mutex<usize>,
    }

    impl Drop for WmiComProvider {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if let Ok(mut guard) = self.namespace_services.lock() {
                if *guard != 0 {
                    let ns = *guard as *mut *const IWbemServicesVtbl;
                    *guard = 0;
                    // SAFETY: `ns` holds an `AddRef`'d `IWbemServices` pointer from `Initialize`.
                    let _ = unsafe { ((*(*ns)).release)(ns.cast()) };
                }
            }
        }
    }

    static INIT_VTBL: IWbemProviderInitVtbl = IWbemProviderInitVtbl {
        query_interface: init_query_interface,
        add_ref: init_add_ref,
        release: init_release,
        initialize: init_initialize,
    };

    static SERVICES_VTBL: IWbemServicesVtbl = IWbemServicesVtbl {
        query_interface: svc_query_interface,
        add_ref: svc_add_ref,
        release: svc_release,
        open_namespace: svc_open_namespace,
        cancel_async_call: svc_cancel_async_call,
        query_object_sink: svc_query_object_sink,
        get_object: svc_get_object,
        get_object_async: svc_get_object_async,
        put_class: svc_put_class,
        put_class_async: svc_put_class_async,
        delete_class: svc_delete_class,
        delete_class_async: svc_delete_class_async,
        create_class_enum: svc_create_class_enum,
        create_class_enum_async: svc_create_class_enum_async,
        put_instance: svc_put_instance,
        put_instance_async: svc_put_instance_async,
        delete_instance: svc_delete_instance,
        delete_instance_async: svc_delete_instance_async,
        create_instance_enum: svc_create_instance_enum,
        create_instance_enum_async: svc_create_instance_enum_async,
        exec_query: svc_exec_query,
        exec_query_async: svc_exec_query_async,
        exec_notification_query: svc_exec_notification_query,
        exec_notification_query_async: svc_exec_notification_query_async,
        exec_method: svc_exec_method,
        exec_method_async: svc_exec_method_async,
    };

    impl WmiComProvider {
        fn new_raw(handler: Arc<dyn WmiProviderHandler>, max_array_items: usize) -> *mut Self {
            Box::into_raw(Box::new(Self {
                init_vtbl: &INIT_VTBL,
                services_vtbl: &SERVICES_VTBL,
                ref_count: AtomicU32::new(1),
                handler,
                max_array_items,
                namespace_services: Mutex::new(0),
            }))
        }

        #[allow(unsafe_code)]
        unsafe fn from_init(this: *mut c_void) -> *mut Self {
            this.cast()
        }

        #[allow(unsafe_code)]
        unsafe fn from_services(this: *mut c_void) -> *mut Self {
            // SAFETY: `this` points to `WmiComProvider::services_vtbl` inside `WmiComProvider`.
            unsafe {
                (this as *mut u8)
                    .sub(offset_of!(Self, services_vtbl))
                    .cast()
            }
        }

        #[allow(unsafe_code)]
        unsafe fn add_ref_raw(this: *mut Self) -> u32 {
            // SAFETY: Caller supplies live `WmiComProvider` allocation.
            let prev = unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed) };
            prev + 1
        }

        #[allow(unsafe_code)]
        unsafe fn release_raw(this: *mut Self) -> u32 {
            // SAFETY: Standard COM atomic refcount decrement paired with Acquire fence prior to drop.
            let prev = unsafe { (*this).ref_count.fetch_sub(1, Ordering::Release) };
            if prev == 1 {
                fence(Ordering::Acquire);
                // SAFETY: Last COM reference released; uniquely reclaims heap `Box<WmiComProvider>`.
                unsafe { drop(Box::from_raw(this)) };
            }
            prev - 1
        }

        #[allow(unsafe_code)]
        unsafe fn qi_raw(this: *mut Self, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
            if ppv.is_null() || riid.is_null() {
                return E_POINTER;
            }
            // SAFETY: Non-null checks above validate `riid` and `ppv`.
            unsafe {
                *ppv = null_mut();
                let iid = &*riid;
                if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IWBEM_PROVIDER_INIT) {
                    *ppv = &mut (*this).init_vtbl as *mut *const _ as *mut c_void;
                } else if guid_eq(iid, &IID_IWBEM_SERVICES) {
                    *ppv = &mut (*this).services_vtbl as *mut *const _ as *mut c_void;
                } else {
                    return E_NOINTERFACE;
                }
                let _ = Self::add_ref_raw(this);
            }
            S_OK
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn init_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        // SAFETY: COM passes valid `this` pointing at `init_vtbl`.
        unsafe { WmiComProvider::qi_raw(WmiComProvider::from_init(this), riid, ppv) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn init_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: COM passes valid `this` pointing at `init_vtbl`.
        unsafe { WmiComProvider::add_ref_raw(WmiComProvider::from_init(this)) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn init_release(this: *mut c_void) -> u32 {
        // SAFETY: COM passes valid `this` pointing at `init_vtbl`.
        unsafe { WmiComProvider::release_raw(WmiComProvider::from_init(this)) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        // SAFETY: COM passes valid `this` pointing at `services_vtbl`.
        unsafe { WmiComProvider::qi_raw(WmiComProvider::from_services(this), riid, ppv) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: COM passes valid `this` pointing at `services_vtbl`.
        unsafe { WmiComProvider::add_ref_raw(WmiComProvider::from_services(this)) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_release(this: *mut c_void) -> u32 {
        // SAFETY: COM passes valid `this` pointing at `services_vtbl`.
        unsafe { WmiComProvider::release_raw(WmiComProvider::from_services(this)) }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn init_initialize(
        this: *mut c_void,
        _user: PWSTR,
        _flags: i32,
        _namespace: PWSTR,
        _locale: PWSTR,
        p_namespace: *mut c_void,
        _p_ctx: *mut c_void,
        p_init_sink: *mut c_void,
    ) -> HRESULT {
        // SAFETY: Wraps COM boundary in `catch_unwind` to prevent unwinding across ABI.
        let res = catch_unwind(AssertUnwindSafe(|| unsafe {
            let prov = WmiComProvider::from_init(this);
            if !p_namespace.is_null() {
                let svc = p_namespace as *mut *const IWbemServicesVtbl;
                let _ = ((*(*svc)).add_ref)(svc.cast());
                if let Ok(mut guard) = (*prov).namespace_services.lock() {
                    if *guard != 0 {
                        let old = *guard as *mut *const IWbemServicesVtbl;
                        let _ = ((*(*old)).release)(old.cast());
                    }
                    *guard = p_namespace as usize;
                }
            }
            if !p_init_sink.is_null() {
                let sink = p_init_sink as *mut *const IWbemProviderInitSinkVtbl;
                let _ = ((*(*sink)).set_status)(sink.cast(), WBEM_S_INITIALIZED, 0);
            }
            WBEM_S_NO_ERROR
        }));
        res.unwrap_or(WBEM_E_FAILED)
    }

    #[allow(unsafe_code)]
    unsafe fn send_sink_status(sink: *mut c_void, hr: HRESULT) {
        if !sink.is_null() {
            let s = sink as *mut *const IWbemObjectSinkVtbl;
            // SAFETY: Caller supplies live `IWbemObjectSink`.
            let _ = unsafe {
                ((*(*s)).set_status)(s.cast(), WBEM_STATUS_COMPLETE, hr, null(), null_mut())
            };
        }
    }

    #[allow(unsafe_code)]
    unsafe fn build_wbem_instance(
        services: *mut c_void,
        ctx: *mut c_void,
        payload: &WmiObjectPayload,
    ) -> Result<ComOwnedPtr, HRESULT> {
        if services.is_null() {
            return Err(WBEM_E_FAILED);
        }
        let wide_cls = encode_utf16_null_terminated(&payload.class_name)
            .map_err(|_| WBEM_E_INVALID_PARAMETER)?;
        let cls_bstr = OwnedBstr::from_wide(&wide_cls)?;
        let svc = services as *mut *const IWbemServicesVtbl;
        let mut raw_class: *mut c_void = null_mut();
        // SAFETY: Obtains CIM class template from WMI namespace via `GetObject`.
        let hr = unsafe {
            ((*(*svc)).get_object)(svc.cast(), cls_bstr.0, 0, ctx, &mut raw_class, null_mut())
        };
        if hr < 0 || raw_class.is_null() {
            return Err(if hr < 0 { hr } else { WBEM_E_FAILED });
        }
        let _class_guard = ComOwnedPtr(raw_class);
        let cls_obj = raw_class as *mut *const IWbemClassObjectVtbl;

        let mut raw_inst: *mut c_void = null_mut();
        // SAFETY: Spawns fresh instance from CIM class object template.
        let spawn_hr = unsafe { ((*(*cls_obj)).spawn_instance)(cls_obj.cast(), 0, &mut raw_inst) };
        if spawn_hr < 0 || raw_inst.is_null() {
            return Err(if spawn_hr < 0 {
                spawn_hr
            } else {
                WBEM_E_FAILED
            });
        }
        let inst_guard = ComOwnedPtr(raw_inst);
        let inst_obj = raw_inst as *mut *const IWbemClassObjectVtbl;

        for (name, val) in &payload.properties {
            let name_wide =
                encode_utf16_null_terminated(name).map_err(|_| WBEM_E_INVALID_PARAMETER)?;
            let mut ov = value_to_owned_variant(val)?;
            // SAFETY: Writes typed property into spawned `IWbemClassObject` instance.
            let put_hr = unsafe {
                ((*(*inst_obj)).put)(inst_obj.cast(), name_wide.as_ptr(), 0, &mut ov.0, 0)
            };
            if put_hr < 0 {
                return Err(put_hr);
            }
        }
        Ok(inst_guard)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_create_instance_enum_async(
        this: *mut c_void,
        str_filter: BSTR,
        _flags: i32,
        p_ctx: *mut c_void,
        p_response_handler: *mut c_void,
    ) -> HRESULT {
        // SAFETY: Isolates FFI callback inside `catch_unwind` to avoid UB across COM.
        let res = catch_unwind(AssertUnwindSafe(|| unsafe {
            if p_response_handler.is_null() {
                return WBEM_E_INVALID_PARAMETER;
            }
            let prov = WmiComProvider::from_services(this);
            let class_name = match bstr_to_string(str_filter) {
                Ok(c) if !c.trim().is_empty() => c,
                _ => {
                    send_sink_status(p_response_handler, WBEM_E_INVALID_PARAMETER);
                    return WBEM_E_INVALID_PARAMETER;
                }
            };
            let svc_ptr = (*prov)
                .namespace_services
                .lock()
                .map(|g| *g as *mut c_void)
                .unwrap_or(null_mut());
            let instances = match (*prov).handler.enumerate_instances(&class_name) {
                Ok(list) => list,
                Err(code) => {
                    let hr = code as HRESULT;
                    send_sink_status(p_response_handler, hr);
                    return hr;
                }
            };

            let mut owned = Vec::with_capacity(instances.len());
            let mut raw_ptrs = Vec::with_capacity(instances.len());
            for payload in &instances {
                match build_wbem_instance(svc_ptr, p_ctx, payload) {
                    Ok(obj) => {
                        raw_ptrs.push(obj.0);
                        owned.push(obj);
                    }
                    Err(hr) => {
                        send_sink_status(p_response_handler, hr);
                        return hr;
                    }
                }
            }
            if !raw_ptrs.is_empty() {
                let sink = p_response_handler as *mut *const IWbemObjectSinkVtbl;
                let hr =
                    ((*(*sink)).indicate)(sink.cast(), raw_ptrs.len() as i32, raw_ptrs.as_ptr());
                if hr < 0 {
                    send_sink_status(p_response_handler, hr);
                    return hr;
                }
            }
            send_sink_status(p_response_handler, WBEM_S_NO_ERROR);
            WBEM_S_NO_ERROR
        }));
        res.unwrap_or(WBEM_E_FAILED)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_get_object_async(
        this: *mut c_void,
        str_object_path: BSTR,
        _flags: i32,
        p_ctx: *mut c_void,
        p_response_handler: *mut c_void,
    ) -> HRESULT {
        // SAFETY: Isolates FFI callback inside `catch_unwind`.
        let res = catch_unwind(AssertUnwindSafe(|| unsafe {
            if p_response_handler.is_null() {
                return WBEM_E_INVALID_PARAMETER;
            }
            let prov = WmiComProvider::from_services(this);
            let raw_path = match bstr_to_string(str_object_path) {
                Ok(p) => p,
                Err(hr) => {
                    send_sink_status(p_response_handler, hr);
                    return hr;
                }
            };
            let (class_name, key) = match parse_wmi_object_path(&raw_path) {
                Ok(parsed) => parsed,
                Err(_) => {
                    send_sink_status(p_response_handler, WBEM_E_INVALID_PARAMETER);
                    return WBEM_E_INVALID_PARAMETER;
                }
            };
            let svc_ptr = (*prov)
                .namespace_services
                .lock()
                .map(|g| *g as *mut c_void)
                .unwrap_or(null_mut());
            let payload = match (*prov).handler.get_instance(&class_name, &key) {
                Ok(inst) => inst,
                Err(code) => {
                    let hr = code as HRESULT;
                    send_sink_status(p_response_handler, hr);
                    return hr;
                }
            };
            match build_wbem_instance(svc_ptr, p_ctx, &payload) {
                Ok(obj) => {
                    let sink = p_response_handler as *mut *const IWbemObjectSinkVtbl;
                    let ptr = obj.0;
                    let hr = ((*(*sink)).indicate)(sink.cast(), 1, &ptr);
                    send_sink_status(
                        p_response_handler,
                        if hr < 0 { hr } else { WBEM_S_NO_ERROR },
                    );
                    if hr < 0 {
                        hr
                    } else {
                        WBEM_S_NO_ERROR
                    }
                }
                Err(hr) => {
                    send_sink_status(p_response_handler, hr);
                    hr
                }
            }
        }));
        res.unwrap_or(WBEM_E_FAILED)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_method_async(
        this: *mut c_void,
        str_object_path: BSTR,
        str_method_name: BSTR,
        _flags: i32,
        p_ctx: *mut c_void,
        p_in_params: *mut c_void,
        p_response_handler: *mut c_void,
    ) -> HRESULT {
        // SAFETY: Isolates FFI callback inside `catch_unwind`; pairs `CoImpersonateClient` with RAII `CoRevertGuard`.
        let res = catch_unwind(AssertUnwindSafe(|| unsafe {
            if p_response_handler.is_null() {
                return WBEM_E_INVALID_PARAMETER;
            }
            if CoImpersonateClient() < 0 {
                send_sink_status(p_response_handler, WBEM_E_ACCESS_DENIED);
                return WBEM_E_ACCESS_DENIED;
            }
            let admin_res = {
                let _revert_guard = CoRevertGuard;
                is_current_thread_token_admin().unwrap_or(false)
            };
            if !admin_res {
                send_sink_status(p_response_handler, WBEM_E_ACCESS_DENIED);
                return WBEM_E_ACCESS_DENIED;
            }

            let prov = WmiComProvider::from_services(this);
            let raw_path = match bstr_to_string(str_object_path) {
                Ok(p) => p,
                Err(hr) => {
                    send_sink_status(p_response_handler, hr);
                    return hr;
                }
            };
            let method_name = match bstr_to_string(str_method_name) {
                Ok(m) if !m.trim().is_empty() => m,
                _ => {
                    send_sink_status(p_response_handler, WBEM_E_INVALID_PARAMETER);
                    return WBEM_E_INVALID_PARAMETER;
                }
            };
            let (class_name, _key) = match parse_wmi_object_path(&raw_path) {
                Ok(parsed) => parsed,
                Err(_) => {
                    send_sink_status(p_response_handler, WBEM_E_INVALID_PARAMETER);
                    return WBEM_E_INVALID_PARAMETER;
                }
            };

            let mut params = Vec::new();
            if !p_in_params.is_null() {
                let in_obj = p_in_params as *mut *const IWbemClassObjectVtbl;
                if ((*(*in_obj)).begin_enumeration)(in_obj.cast(), 0) >= 0 {
                    loop {
                        let mut name_bstr: BSTR = null();
                        let mut val = OwnedVariant::new();
                        let hr = ((*(*in_obj)).next)(
                            in_obj.cast(),
                            0,
                            &mut name_bstr,
                            &mut val.0,
                            null_mut(),
                            null_mut(),
                        );
                        if hr != S_OK {
                            if !name_bstr.is_null() {
                                SysFreeString(name_bstr);
                            }
                            break;
                        }
                        let prop_name = bstr_to_string(name_bstr);
                        SysFreeString(name_bstr);
                        let name = match prop_name {
                            Ok(n) => n,
                            Err(e_hr) => {
                                let _ = ((*(*in_obj)).end_enumeration)(in_obj.cast());
                                send_sink_status(p_response_handler, e_hr);
                                return e_hr;
                            }
                        };
                        if !name.starts_with("__") {
                            if let Ok(Some(v)) = variant_to_value(&val.0, (*prov).max_array_items) {
                                params.push((name, v));
                            }
                        }
                    }
                    let _ = ((*(*in_obj)).end_enumeration)(in_obj.cast());
                }
            }

            let invoke_res =
                match (*prov)
                    .handler
                    .execute_method(&class_name, &method_name, &params)
                {
                    Ok(r) => r,
                    Err(code) => {
                        let hr = code as HRESULT;
                        send_sink_status(p_response_handler, hr);
                        return hr;
                    }
                };

            let svc_ptr = (*prov)
                .namespace_services
                .lock()
                .map(|g| *g as *mut c_void)
                .unwrap_or(null_mut());
            if !svc_ptr.is_null() {
                if let (Ok(cls_wide), Ok(meth_wide)) = (
                    encode_utf16_null_terminated(&class_name),
                    encode_utf16_null_terminated(&method_name),
                ) {
                    if let Ok(cls_bstr) = OwnedBstr::from_wide(&cls_wide) {
                        let svc = svc_ptr as *mut *const IWbemServicesVtbl;
                        let mut raw_cls: *mut c_void = null_mut();
                        if ((*(*svc)).get_object)(
                            svc.cast(),
                            cls_bstr.0,
                            0,
                            p_ctx,
                            &mut raw_cls,
                            null_mut(),
                        ) >= 0
                            && !raw_cls.is_null()
                        {
                            let _cls_guard = ComOwnedPtr(raw_cls);
                            let cls_obj = raw_cls as *mut *const IWbemClassObjectVtbl;
                            let mut raw_out_sig: *mut c_void = null_mut();
                            if ((*(*cls_obj)).get_method)(
                                cls_obj.cast(),
                                meth_wide.as_ptr(),
                                0,
                                null_mut(),
                                &mut raw_out_sig,
                            ) >= 0
                                && !raw_out_sig.is_null()
                            {
                                let _sig_guard = ComOwnedPtr(raw_out_sig);
                                let sig_obj = raw_out_sig as *mut *const IWbemClassObjectVtbl;
                                let mut raw_out: *mut c_void = null_mut();
                                if ((*(*sig_obj)).spawn_instance)(sig_obj.cast(), 0, &mut raw_out)
                                    >= 0
                                    && !raw_out.is_null()
                                {
                                    let out_guard = ComOwnedPtr(raw_out);
                                    let out_obj = raw_out as *mut *const IWbemClassObjectVtbl;
                                    if let (Ok(ret_key), Ok(mut ret_var)) = (
                                        encode_utf16_null_terminated("ReturnValue"),
                                        value_to_owned_variant(&WmiVariantValue::U32(
                                            invoke_res.return_value,
                                        )),
                                    ) {
                                        let _ = ((*(*out_obj)).put)(
                                            out_obj.cast(),
                                            ret_key.as_ptr(),
                                            0,
                                            &mut ret_var.0,
                                            0,
                                        );
                                    }
                                    for (k, v) in &invoke_res.out_params {
                                        if let (Ok(kw), Ok(mut kv)) = (
                                            encode_utf16_null_terminated(k),
                                            value_to_owned_variant(v),
                                        ) {
                                            let _ = ((*(*out_obj)).put)(
                                                out_obj.cast(),
                                                kw.as_ptr(),
                                                0,
                                                &mut kv.0,
                                                0,
                                            );
                                        }
                                    }
                                    let sink =
                                        p_response_handler as *mut *const IWbemObjectSinkVtbl;
                                    let ptr = out_guard.0;
                                    let _ = ((*(*sink)).indicate)(sink.cast(), 1, &ptr);
                                }
                            }
                        }
                    }
                }
            }
            send_sink_status(p_response_handler, WBEM_S_NO_ERROR);
            WBEM_S_NO_ERROR
        }));
        res.unwrap_or(WBEM_E_FAILED)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_open_namespace(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_cancel_async_call(_: *mut c_void, _: *mut c_void) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_query_object_sink(
        _: *mut c_void,
        _: i32,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_get_object(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_put_class(
        _: *mut c_void,
        _: *mut c_void,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_put_class_async(
        _: *mut c_void,
        _: *mut c_void,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_delete_class(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_delete_class_async(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_create_class_enum(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_create_class_enum_async(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_put_instance(
        _: *mut c_void,
        _: *mut c_void,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_put_instance_async(
        _: *mut c_void,
        _: *mut c_void,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_delete_instance(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_delete_instance_async(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_create_instance_enum(
        _: *mut c_void,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_query(
        _: *mut c_void,
        _: BSTR,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_query_async(
        _: *mut c_void,
        _: BSTR,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_notification_query(
        _: *mut c_void,
        _: BSTR,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_notification_query_async(
        _: *mut c_void,
        _: BSTR,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }
    #[allow(unsafe_code)]
    unsafe extern "system" fn svc_exec_method(
        _: *mut c_void,
        _: BSTR,
        _: BSTR,
        _: i32,
        _: *mut c_void,
        _: *mut c_void,
        _: *mut *mut c_void,
        _: *mut *mut c_void,
    ) -> HRESULT {
        WBEM_E_NOT_SUPPORTED
    }

    #[allow(unsafe_code)]
    pub(super) fn register_decoupled_provider_win32(
        ns_wide: &[u16],
        prov_wide: &[u16],
        max_array_items: usize,
        handler: Arc<dyn WmiProviderHandler>,
    ) -> Result<ComRegistrationState, OuwfError> {
        // SAFETY:
        // 1. Invariants: Initializes MTA COM (`COINIT_MULTITHREADED`), creates `WbemDecoupledRegistrar`, and passes NUL-terminated UTF-16 strings.
        // 2. Thread/Token Cleanup: Partial-init errors immediately roll back through RAII `ComRegistrationState` (`UnRegister`, `Release`, `CoUninitialize`).
        // 3. Bounds: Output COM pointers receive single pointer-sized values; string inputs are NUL-terminated.
        // 4. Error Propagation: Negative HRESULT returns immediately inspect and propagate `OuwfError::WmiError`.
        unsafe {
            let co_hr = CoInitializeEx(null(), COINIT_MULTITHREADED as u32);
            let apartment_owned = match co_hr {
                S_OK | S_FALSE => true,
                RPC_E_CHANGED_MODE => false,
                err if err < 0 => {
                    return Err(OuwfError::WmiError {
                        hresult: err,
                        message: String::from("CoInitializeEx failed"),
                    });
                }
                _ => false,
            };

            let mut reg_ptr: *mut c_void = null_mut();
            let create_hr = CoCreateInstance(
                &WbemDecoupledRegistrar,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IWBEM_DECOUPLED_REGISTRAR,
                &mut reg_ptr,
            );
            if create_hr < 0 || reg_ptr.is_null() {
                if apartment_owned {
                    CoUninitialize();
                }
                return Err(OuwfError::WmiError {
                    hresult: if create_hr < 0 {
                        create_hr
                    } else {
                        WBEM_E_FAILED
                    },
                    message: String::from("CoCreateInstance(WbemDecoupledRegistrar) failed"),
                });
            }

            let provider_raw = WmiComProvider::new_raw(handler, max_array_items);
            let mut state = ComRegistrationState {
                registrar_ptr: reg_ptr as usize,
                provider_ptr: provider_raw as usize,
                apartment_owned,
                registered: false,
            };

            let reg = reg_ptr as *mut *const IWbemDecoupledRegistrarVtbl;
            let reg_hr = ((*(*reg)).register)(
                reg.cast(),
                0,
                null_mut(),
                null(),
                null(),
                ns_wide.as_ptr(),
                prov_wide.as_ptr(),
                provider_raw.cast(),
            );
            if reg_hr < 0 {
                return Err(OuwfError::WmiError {
                    hresult: reg_hr,
                    message: String::from("IWbemDecoupledRegistrar::Register failed"),
                });
            }
            state.registered = true;
            Ok(state)
        }
    }
}
