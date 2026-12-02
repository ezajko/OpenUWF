# OpenUWF Technical Specification: 08 — Decoupled WMI Provider (`root\openuwf`) & Enterprise CIM Compatibility

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-service`  
**Target:** Session 0 Windows System Service (`OpenUWFService.exe`) for Windows 10/11 (Pro, Home, Enterprise)  

---

## 1. Executive Summary & Problem Statement

OpenUWF eliminates Microsoft's operating system edition lock, providing workstation state immutability on Windows Pro and Home editions. However, enterprise systems management frameworks—such as Microsoft Endpoint Manager (Intune), Configuration Manager (SCCM), Group Policy startup scripts, and administrative PowerShell tooling—rely extensively on Windows Management Instrumentation (WMI) and Common Information Model (CIM) interfaces to query status and enforce configuration.

### 1.1 The Missing Namespace Barrier
On native Windows Enterprise, Education, and IoT LTSC editions, Microsoft supplies `uwfflt.sys` alongside the native WMI provider registered under `root\standardcimv2\embedded`. On Windows Pro and Home editions:
1. The `root\standardcimv2\embedded` namespace does not exist or contains no UWF classes.
2. Standard management scripts invoking `Get-CimInstance -Namespace root\standardcimv2\embedded -ClassName UWF_Filter` fail immediately with `HRESULT 0x8004100E` (`WBEM_E_INVALID_NAMESPACE`).
3. Administrative consoles cannot monitor overlay saturation or schedule multi-reboot thaw maintenance windows through standard WMI/CIM cmdlets.

### 1.2 The Decoupled Provider Solution
To establish native management parity without reverse-engineering or hacking Microsoft proprietary binaries, OpenUWF implements a **Decoupled WMI Provider** registered under the dedicated namespace:
$$\mathbf{root\backslash openuwf}$$

Hosted directly inside the Session 0 system service (`OpenUWFService.exe`), the decoupled provider publishes identical class structures (`UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, `UWF_OverlayConfig`). Enterprise management scripts can transition from native UWF to OpenUWF simply by retargeting the namespace parameter, retaining identical class names, properties, and method semantics.

---

## 2. Decoupled Provider Architecture & COM Lifecycle

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Windows Management Instrumentation Service (winmgmt / Wmiprvse.exe)         │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                      Cross-Process COM│ RPC (WMI Queries & Method Calls)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ OpenUWF Session 0 Service (OpenUWFService.exe - NT AUTHORITY\SYSTEM)        │
│                                                                             │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ IWbemDecoupledRegistrar (CLSID_WbemDecoupledRegistrar)              │   │
│   │ Register(0, NULL, NULL, NULL, "root\\openuwf", "OpenUwfWmiProvider")│   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      │                                      │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ Pure-Rust COM Object (OpenUwfWmiProvider)                           │   │
│   │ Implements: IWbemProviderInit + IWbemServices                       │   │
│   │ ─────────────────────────────────────────────                       │   │
│   │ • CreateInstanceEnumAsync() -> UWF_Filter, UWF_Volume, UWF_Overlay  │   │
│   │ • GetObjectAsync()          -> By-Key Direct Lookup                 │   │
│   │ • ExecMethodAsync()         -> Enable, Disable, SetThawReboots, etc.│   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      │                                      │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ WriteFilterBackend Trait (Dual Backend Abstraction)                 │   │
│   │ ───────────────────────────────────────────────────                 │   │
│   │ • NativeMsUwfBackend      (Windows Enterprise / IoT LTSC)           │   │
│   │ • OpenUwfDriverBackend    (Windows Pro / Home via openuwf.sys)      │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
└──────────────────────────────────────┼──────────────────────────────────────┘
                                       │ Kernel IOCTLs
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ OpenUWF Ring 0 Upper Filter Driver (openuwf.sys / \Device\OpenUWFControl)   │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 The Decoupled Provider Hosting Model (`Decoupled:Com`)
Traditional WMI providers are dynamic link libraries (DLLs) hosted out-of-process inside WMI worker host processes (`Wmiprvse.exe`). This model presents critical disadvantages for workstation write filters:
1. **Unpredictable Lifecycle:** `Wmiprvse.exe` is aggressively terminated by Windows when idle, causing latency spikes and reconnect overhead when queries arrive.
2. **Privilege Gaps:** `Wmiprvse.exe` typically executes under unprivileged accounts (`NETWORK SERVICE` or `LOCAL SERVICE`), restricting its ability to dispatch direct IOCTLs to kernel drivers without complex impersonation.
3. **Circular Dependencies:** During volume freeze/thaw cycles, hosting inside a filesystem-backed DLL risks deadlocks.

In contrast, a **Decoupled WMI Provider** runs entirely inside `OpenUWFService.exe`:
- **Full Process Control:** The provider initializes when `OpenUWFService` starts and unregisters cleanly when it stops.
- **Immediate In-Memory Routing:** Incoming WMI queries directly invoke Rust methods that dispatch to `openuwf.sys` without inter-process hops.
- **Maximum Privilege:** Runs natively under `NT AUTHORITY\SYSTEM`.

### 2.2 COM Registration Flow
During service startup:
1. Initialize the COM library in the Multi-Threaded Apartment (MTA):
   ```rust
   CoInitializeEx(None, COINIT_MULTITHREADED)?;
   ```
2. CoCreate an instance of `WbemDecoupledRegistrar` (`CLSID_WbemDecoupledRegistrar`):
   ```rust
   let registrar: IWbemDecoupledRegistrar = CoCreateInstance(
       &WbemDecoupledRegistrar,
       None,
       CLSCTX_LOCAL_SERVER,
   )?;
   ```
3. Instantiate the pure-Rust COM provider `OpenUwfWmiProvider` (implementing `IWbemProviderInit` and `IWbemServices`).
4. Register the provider with WMI:
   ```rust
   let scope = BSTR::from(config.service.wmi_namespace.as_str()); // default: "root\\openuwf"
   let registration = w!("OpenUwfWmiProvider");
   let unknown: IUnknown = provider.cast()?;

   registrar.Register(
       0,              // lFlags: Reserved (0)
       None,           // pContext
       PCWSTR::null(), // strUser
       PCWSTR::null(), // strLocal
       &scope,         // strScope: "root\\openuwf"
       registration,   // strRegistration: "OpenUwfWmiProvider"
       &unknown,       // pUnknown: Our Rust COM object
   )?;
   ```
5. On service termination, call:
   ```rust
   registrar.UnRegister()?;
   CoUninitialize();
   ```

---

## 3. CIM Schema Specification (`mof/openuwf.mof`)

The Managed Object Format (MOF) file defines the namespace, security descriptors, provider bindings, and class schemas.

### 3.1 Namespace & Decoupled Provider Declaration
```mof
#pragma autorecover
#pragma namespace("\\\\.\\root")

// 1. Create root\openuwf Namespace
instance of __Namespace
{
    Name = "openuwf";
};

#pragma namespace("\\\\.\\root\\openuwf")

// 2. Register Decoupled Provider Instance
instance of __Win32Provider as $OpenUwfProvider
{
    Name = "OpenUwfWmiProvider";
    Clsid = "{4F555746-574D-4950-524F-564944455231}";
    HostingModel = "Decoupled:Com";
};

// 3. Register Instance Provider Capabilities
instance of __InstanceProviderRegistration
{
    Provider = $OpenUwfProvider;
    SupportsGet = TRUE;
    SupportsEnumeration = TRUE;
};

// 4. Register Method Provider Capabilities
instance of __MethodProviderRegistration
{
    Provider = $OpenUwfProvider;
};
```

### 3.2 Management Class Definitions

#### 3.2.1 `UWF_Filter` Class
Controls the global state of the write filter and schedules reboot actions.
```mof
[dynamic, provider("OpenUwfWmiProvider"), Description("Controls OpenUWF protection state and maintenance schedules")]
class UWF_Filter
{
    [key, read, Description("Unique identifier for filter singleton")]
    string Id;

    [read, Description("Indicates whether write protection is currently active in the running session")]
    boolean CurrentEnabled;

    [read, Description("Indicates whether write protection will be enabled after the next reboot")]
    boolean NextEnabled;

    [read, Description("Number of remaining reboots in thawed maintenance mode (0 = Frozen)")]
    uint32 ThawCountdown;

    [Description("Enables write filtering on the next system restart")]
    uint32 Enable();

    [Description("Disables write filtering on the next system restart")]
    uint32 Disable();

    [Description("Thaws the system for N consecutive reboots for maintenance, then automatically re-freezes")]
    uint32 SetThawReboots([in] uint32 RebootCount);

    [Description("Resets all OpenUWF configuration back to factory defaults")]
    uint32 ResetSettings();

    [Description("Gracefully restarts the operating system immediately")]
    uint32 RestartSystem();

    [Description("Gracefully shuts down the operating system immediately")]
    uint32 ShutdownSystem();
};
```

#### 3.2.2 `UWF_Volume` Class
Represents protected storage volumes and handles file-level exclusions and live commits.
```mof
[dynamic, provider("OpenUwfWmiProvider"), Description("Represents a disk volume protected by OpenUWF")]
class UWF_Volume
{
    [key, read, Description("True if this instance represents the running session volume state")]
    boolean CurrentSession;

    [key, read, Description("Volume drive letter (e.g., 'C:')")]
    string DriveLetter;

    [read, Description("Volume GUID / Device path")]
    string VolumeName;

    [read, write, Description("True if the volume is currently protected by write redirection")]
    boolean Protected;

    [Description("Enables write protection on this volume")]
    uint32 Protect();

    [Description("Disables write protection on this volume")]
    uint32 Unprotect();

    [Description("Commits changes from overlay back to physical disk for the specified file")]
    uint32 CommitFile([in] string FileFullPath);

    [Description("Commits a pending file deletion to physical storage")]
    uint32 CommitFileDeletion([in] string FileName);

    [Description("Adds a file or directory path to the write filter exclusion list")]
    uint32 AddExclusion([in] string FileName);

    [Description("Removes a file or directory path from the exclusion list")]
    uint32 RemoveExclusion([in] string FileName);

    [Description("Retrieves the full list of excluded file paths")]
    uint32 GetExclusions([out] string ExcludedFiles[]);
};
```

#### 3.2.3 `UWF_Overlay` Class
Exposes memory lookaside telemetry, swap file utilization, and threshold settings.
```mof
[dynamic, provider("OpenUwfWmiProvider"), Description("Telemetry and configuration for the OpenUWF Two-Tier Overlay")]
class UWF_Overlay
{
    [key, read, Description("Unique overlay identifier")]
    string Id;

    [read, Description("Bytes currently consumed in Tier 1 RAM lookaside cache")]
    uint64 Tier1RamUsedBytes;

    [read, Description("Maximum allocated capacity for Tier 1 RAM cache")]
    uint64 Tier1RamMaxBytes;

    [read, Description("Bytes currently consumed in Tier 2 Disk Swap overlay")]
    uint64 Tier2DiskUsedBytes;

    [read, Description("Maximum capacity of Tier 2 Disk Swap file")]
    uint64 Tier2DiskMaxBytes;

    [read, Description("Warning threshold percentage (triggers toast / event log)")]
    uint32 WarningThresholdPercent;

    [read, Description("Critical threshold percentage (schedules emergency reboot)")]
    uint32 CriticalRebootThresholdPercent;

    [Description("Sets the warning threshold percentage")]
    uint32 SetWarningThreshold([in] uint32 Percentage);

    [Description("Sets the critical reboot threshold percentage")]
    uint32 SetCriticalThreshold([in] uint32 Percentage);
};
```

---

## 4. Security, SDDL & Privilege Verification

WMI providers are vulnerable to unauthorized local and remote tampering if security descriptors are improperly configured. OpenUWF enforces strict role-based access at both the WMI namespace boundary and inside method execution handlers.

### 4.1 Namespace Security Descriptor (SDDL)
The `root\openuwf` namespace is protected by a declarative Security Descriptor Definition Language (SDDL) string:

```
D:(A;OICI;0x10000000;;;AU)(A;OICI;0x10000000;;;LS)(A;OICI;0x10000000;;;NS)(A;OICI;0x10000003;;;BA)(A;OICI;0x10000003;;;SY)
```

| Security Principal | Rights Granted | Permitted Operations |
| :--- | :--- | :--- |
| **`AU` (Authenticated Users)** | `WBEM_ENABLE` (`0x1`) | Read-only querying of status, volume list, and overlay metrics (`Get-CimInstance`). |
| **`LS` / `NS` (Local/Network Service)** | `WBEM_ENABLE` (`0x1`) | Telemetry querying by local monitoring agents. |
| **`BA` (Builtin Administrators)** | `WBEM_FULL_WRITE` \| `WBEM_METHOD_EXECUTE` (`0x3`) | Full administrative control: Thaw, Freeze, Protect, Commit, Threshold changes. |
| **`SY` (Local System)** | `WBEM_FULL_WRITE` \| `WBEM_METHOD_EXECUTE` (`0x3`) | Full administrative access for Session 0 background services. |

### 4.2 Runtime Client Privilege Verification
When a WMI method is called via `ExecMethodAsync`:
1. The provider executes `CoImpersonateClient()`.
2. It inspects the caller's impersonation token via `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, ...)`.
3. It validates administrative group membership using `CheckTokenMembership(NULL, AdministratorsGroupSid, ...)`.
4. If the caller is not elevated, the method aborts with `WBEM_E_ACCESS_DENIED` ($0\text{x80041003}$), preventing standard users from thawing the system or committing files.
5. The provider executes `CoRevertToSelf()` before executing internal driver operations under `SYSTEM`.

---

## 5. Pure-Rust Provider Implementation Architecture

The decoupled provider is implemented inside `crates/openuwf-service/src/wmi/` using the official `windows` crate with `#![forbid(unsafe_code)]` exempted only at the FFI COM boundary with explicit `// SAFETY:` justifications.

### 5.1 Trait Implementation Overview
```rust
use windows::core::{implement, BSTR, HRESULT, PCWSTR, Result};
use windows::Win32::System::Wmi::{
    IWbemContext, IWbemObjectSink, IWbemProviderInit, IWbemProviderInit_Impl,
    IWbemProviderInitSink, IWbemServices, IWbemServices_Impl,
};

#[implement(IWbemProviderInit, IWbemServices)]
pub struct OpenUwfWmiProvider {
    backend: alloc::sync::Arc<dyn crate::backend::WriteFilterBackend + Send + Sync>,
    config: alloc::sync::Arc<openuwf_protocol::OpenUwfConfig>,
}
```

### 5.2 Instance Enumeration (`CreateInstanceEnumAsync`)
When PowerShell runs `Get-CimInstance -Namespace root\openuwf -ClassName UWF_Filter`:
1. WMI invokes `CreateInstanceEnumAsync(strClass, lFlags, pCtx, pResponseHandler)`.
2. The provider matches `strClass`:
   - If `"UWF_Filter"`: queries `backend.get_status()`, constructs a `UWF_Filter` WMI instance, sets properties (`Id = "UWF_Filter"`, `CurrentEnabled`, `NextEnabled`, `ThawCountdown`), and indicates the instance to `pResponseHandler.Indicate()`.
   - If `"UWF_Volume"`: queries `backend.get_volumes()`, creates an instance for each volume (`DriveLetter`, `Protected`), and passes them to `pResponseHandler`.
   - If `"UWF_Overlay"`: queries `backend.get_overlay_consumption()`, constructs metrics instance, and indicates.
   - If unknown class: returns `WBEM_E_INVALID_CLASS` ($0\text{x80041010}$).
3. Calls `pResponseHandler.SetStatus(WBEM_STATUS_COMPLETE, S_OK, None, None)` to conclude the stream.

### 5.3 Method Execution (`ExecMethodAsync`)
When PowerShell runs `Invoke-CimMethod -Namespace root\openuwf -ClassName UWF_Filter -MethodName Enable`:
1. WMI invokes `ExecMethodAsync(strObjectPath, strMethodName, lFlags, pCtx, pInParams, pResponseHandler)`.
2. Verify caller elevation via client impersonation.
3. Match `strMethodName`:
   - `"Enable"`: invokes `backend.set_protection(true)`, returns `ReturnValue = 0` (`UWF_STATUS_SUCCESS`).
   - `"Disable"`: invokes `backend.set_protection(false)`, returns `ReturnValue = 0`.
   - `"SetThawReboots"`: extracts `RebootCount` uint32 parameter from `pInParams`, calls `backend.set_thaw_reboots(count)`, returns `ReturnValue = 0`.
   - `"CommitFile"`: extracts `FileFullPath` string parameter, calls `backend.commit_file(path)`, returns status.
4. Set return value on output parameters object and complete call result.

---

## 6. Verification & PowerShell CIM Interoperability Matrix

The implementation is verified across three distinct operational layers:

### 6.1 PowerShell Test Commands (Acceptance Test Suite)
```powershell
# 1. Query Overall Filter Status
$Filter = Get-CimInstance -Namespace root\openuwf -ClassName UWF_Filter
Write-Host "OpenUWF Protected:" $Filter.CurrentEnabled
Write-Host "Next Boot Protected:" $Filter.NextEnabled
Write-Host "Thaw Countdown:" $Filter.ThawCountdown

# 2. Schedule Maintenance (Thaw for 2 Reboots)
Invoke-CimMethod -Namespace root\openuwf -ClassName UWF_Filter `
    -MethodName SetThawReboots -Arguments @{ RebootCount = [uint32]2 }

# 3. Query Protected Volumes
Get-CimInstance -Namespace root\openuwf -ClassName UWF_Volume | Format-Table DriveLetter, Protected

# 4. Commit a Specific File to Physical Disk
Invoke-CimMethod -Namespace root\openuwf `
    -ClassName UWF_Volume -Arguments @{ FileFullPath = "C:\Config\settings.json" } `
    -MethodName CommitFile

# 5. Query Overlay Telemetry
$Overlay = Get-CimInstance -Namespace root\openuwf -ClassName UWF_Overlay
Write-Host "RAM Used (MB):" ($Overlay.Tier1RamUsedBytes / 1MB)
Write-Host "Disk Swap Used (MB):" ($Overlay.Tier2DiskUsedBytes / 1MB)
```

### 6.2 Error Status Code Mappings

| Return Code | Symbolic Constant | Description |
| :--- | :--- | :--- |
| `0` | `UWF_STATUS_SUCCESS` / `WBEM_S_NO_ERROR` | Command completed successfully. |
| `0x80041001` | `WBEM_E_FAILED` | Internal driver error or IOCTL dispatch failure. |
| `0x80041002` | `WBEM_E_NOT_FOUND` | Volume or file path not found. |
| `0x80041003` | `WBEM_E_ACCESS_DENIED` | Caller lacks administrative elevation. |
| `0x80041008` | `WBEM_E_INVALID_PARAMETER` | Malformed drive letter or out-of-range reboot count. |
| `0x80041010` | `WBEM_E_INVALID_CLASS` | Requested class does not exist in `root\openuwf`. |
| `0x8004102E` | `WBEM_E_INVALID_METHOD` | Requested method is not defined for the target class. |
| `0x80041055` | `WBEM_E_METHOD_NOT_IMPLEMENTED` | Known method is not implemented on the provider target. |

---

## 7. Citations & Authoritative References

1. **Microsoft Corporation.**  
   *IWbemDecoupledRegistrar Interface & Incorporating a Provider in an Application.*  
   [Microsoft Learn: IWbemDecoupledRegistrar](https://learn.microsoft.com/en-us/windows/win32/api/wbemprov/nn-wbemprov-iwbemdecoupledregistrar) | [Incorporating a Provider in an Application](https://learn.microsoft.com/en-us/windows/win32/wmisdk/incorporating-a-provider-in-an-application)
2. **Microsoft Corporation.**  
   *Provider Hosting and Security (`HostingModel = "Decoupled:Com"`).*  
   [Microsoft Learn: Provider Hosting and Security](https://learn.microsoft.com/en-us/windows/win32/wmisdk/provider-hosting-and-security)
3. **Microsoft Corporation.**  
   *Unified Write Filter (UWF) WMI Provider Class Reference.*  
   [Microsoft Learn: UWF WMI Provider Reference](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/mt592150(v=win.10))
4. **Microsoft Corporation.**  
   *UWF_Filter Class Reference & Methods.*  
   [Microsoft Learn: UWF_Filter Class](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/mt592143(v=win.10))
5. **Microsoft Corporation.**  
   *UWF_Volume Class Reference & Exclusion Methods.*  
   [Microsoft Learn: UWF_Volume Class](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/mt592149(v=win.10))
6. **Microsoft Corporation.**  
   *UWF_Overlay Class Reference & Threshold Metrics.*  
   [Microsoft Learn: UWF_Overlay Class](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/mt592147(v=win.10))
7. **Microsoft `windows-rs` Project.**  
   *Implementing COM Interfaces in Rust via `windows::core::implement`.*  
   [GitHub: microsoft/windows-rs](https://github.com/microsoft/windows-rs)

---

## 8. Architectural Revisions & Current Implementation Status (2026-12-01 Audit — ADR-013 / ADR-014 / A-13)

1. **Implemented Pure-Rust Dispatcher (`OpenUwfWmiDispatcher` in `crates/openuwf-service/src/wmi/mod.rs`):**
   - Exposes `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, and `OpenUWF_Lockdown` (`Id = "OpenUWF_Lockdown"`); `UWF_OverlayConfig` is deferred and omitted from `mof/openuwf.mof`.
   - Consumes `WriteFilterBackend::{get_status, get_overlay_telemetry, thaw_for_reboots, set_protection(bool, bool), protect_volume, unprotect_volume, commit_file, add_exclusion, remove_exclusion, get_exclusions, set_overlay_thresholds}` and `Option<Arc<Mutex<dyn LockdownCoordinator>>>` (superseding early draft names `get_volumes`, `get_overlay_consumption`, `set_thaw_reboots` in §5.2–§5.3).
   - Validates `UWF_Volume` keys via `(CurrentSession, DriveLetter)` (rejecting malformed `CurrentSession=` values or invalid drive letters with `WBEM_E_INVALID_PARAMETER`).
   - `UWF_Filter.ResetSettings` disables protection, resets thaw countdown to `0`, clears active exclusions, clears protected volume flags, and resets overlay thresholds (`80`/`92`).
   - `UWF_Filter.RestartSystem` and `ShutdownSystem` currently return `WmiMethodResult::success()` as host stubs (Win32 `InitiateSystemShutdownExW` callout is `[Deferred: Batch 5 / R-03]`); `UWF_Volume.CommitFileDeletion` routes to `WriteFilterBackend::commit_file_deletion(path)` (Minifilter IRP plumbing is `[Deferred: Batch 5 / R-04]`).
   - `OpenUWF_Lockdown` `ApplyProfile`/`CheckReadiness` support raw TOML, raw JSON, `ProfileRepository` profile names (`profiles_dir`), and direct non-empty profile identifiers (rejecting malformed TOML/JSON with `WBEM_E_INVALID_PARAMETER`), and fail closed with `WBEM_E_FAILED` if no `LockdownCoordinator` is attached.
2. **Deferred Windows COM Activation & Security (`[Deferred: Batch 5 / R-03]`):**
   - `OpenUwfWmiProvider` COM object (`IWbemProviderInit`, `IWbemServices`), `CLSID_WbemDecoupledRegistrar` activation with **`CLSCTX_INPROC_SERVER`**, `CoInitializeSecurity`, `CoImpersonateClient()` + `CheckTokenMembership` (`openuwf-win32`), `OpenUwfDriverBackend`, and `__SystemSecurity` namespace SDDL enforcement in `mof/openuwf.mof`.
   - Note: `openuwf-service` enforces `#![forbid(unsafe_code)]`, keeping all COM/FFI isolated in `crates/openuwf-win32`.
3. **Drop-In Compatibility Scope:**
   - `root\openuwf` is an OpenUWF-native CIM namespace (with `SetThawReboots`, byte-granular `UWF_Overlay`, and `OpenUWF_Lockdown`); enterprise scripts targeting Microsoft's `root\standardcimv2\embedded` must be adapted to `root\openuwf`.
