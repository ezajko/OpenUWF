# **OpenUWF: Open-Source Edition-Independent Write Filter & Lab Management Suite**

# **System Architecture & Technical Design Specification (v1.0)**

## **1\. Executive Summary & Project Vision**

### **1.1 Nomenclature & Vision**

The **OpenUWF** (Open-Source Unified Write Filter & Workstation Lifecycle Suite) project delivers a high-performance, resilient, and complete workstation state immutability framework. The name directly reflects its alignment with the architecture and WMI management semantics of Microsoft's native Unified Write Filter (UWF), while completely eliminating the artificial OS edition gates (Enterprise, Education, and IoT LTSC) enforced by `uwfflt.sys`. OpenUWF extends standard write filtering into an end-to-end workstation management suite tailored for academic computing laboratories, public access kiosks, high-security financial terminals, and enterprise fleet deployments.

### **1.2 Core Problem Statement**

Stateless "reboot-to-restore" functionality on modern Windows 10 and Windows 11 operating systems remains locked behind high-tier licensing agreements. Standard installations of Windows 10/11 Pro and Home are restricted from utilizing `uwfflt.sys`. This restriction forces organizations into three problematic compromises:

* Dependence on expensive, proprietary legacy utilities (e.g., Faronics Deep Freeze, Reboot Restore Rx) featuring closed-source kernel drivers with poor transparency.  
* Fragile registry and filesystem hackarounds that break during biannual Windows cumulative updates (LCU).  
* Operation of un-isolated workstation environments, exposing shared infrastructure to persistent malware infection, user profile bloat, configuration drift, and ransomware execution.

Furthermore, native Microsoft UWF lacks critical operational lifecycle features:

* No integrated software update orchestration during thaws (leading to unpatched software or broken thaws).  
* No native "Thaw-for-N-Reboots" counter for multi-reboot maintenance scripts.  
* No dynamic, multi-tier emergency overlay overflow handling (causing kernel bugchecks when memory fills).  
* No unified user-mode GUI console or scriptable JSON CLI natively included across all SKUs.

### **1.3 Design Philosophy**

OpenUWF addresses these gaps by adhering to five strict architectural principles:

1. **100% Pure Rust Architecture:** The entire technology stack—spanning the Kernel-Mode filter driver (`.sys`), System Service (`SYSTEM` / Session 0), User-Mode GUI (`egui`), and CLI management engine (`ouwfctl`)—is engineered in Rust. This guarantees memory safety, eliminates broad classes of C/C++ driver vulnerabilities (e.g., buffer overflows, use-after-free, double-free), and eliminates runtime dependencies.  
2. **Dual-Backend Abstraction:** OpenUWF transparently detects its environment. On Windows Enterprise, Education, or IoT LTSC SKUs, it can bind to the native Microsoft UWF WMI namespace (`root\standardcimv2\embedded`). On Windows Pro or Home SKUs, it smoothly activates the high-performance OpenUWF Kernel Filter (`openuwf.sys`) and custom WMI Provider (`root\uwfopen`).  
3. **Zero External Runtime Dependencies:** Distributed as static, zero-dependency native binaries (`.exe` and `.sys`). No requirement for Microsoft .NET Desktop Runtimes, WebView2, Python, or Visual C++ Redistributables.  
4. **Integrated Package Lifecycle Orchestration:** Native automation engine integrating Chocolatey meta-packages (`lab-base`, `lab-base-dev`, `lab-base-office`, `lab-base-media`) backed by a local read-through BaGet cache mirror (`Mirror__Enabled="true"`). This decouples package management from public rate limits and ensures reliable maintenance windows.  
5. **Fail-Safe Kernel Stability:** Built-in multi-tier overlay management, non-paged pool memory guards, and automated crash suppression prevent system instability under high write-volume scenarios.

---

## **2\. High-Level System Architecture**

### **2.1 Four-Layer System Component Diagram**

The system spans four strict privilege and operational layers within the Windows execution environment:

```
+---------------------------------------------------------------------------------------------------+

|                        PRESENTATION & CONTROL LAYER (User Mode - Session 1+)                       |
|                                                                                                   |
|  +-----------------------------------+             +-------------------------------------------+  |
|  |       OpenUWF-UI.exe (GUI)        |             |              ouwfctl.exe (CLI)            |  |
|  |  * Pure Rust / egui + eframe      |             |  * Scriptable management CLI              |  |
|  |  * Global Hotkey (Ctrl+Alt+Shift+U)|             |  * Structured JSON & Formatted Tables     |  |
|  +-----------------+-----------------+             +---------------------+---------------------+  |
+--------------------|-----------------------------------------------------|------------------------+
                     | IPC (Named Pipe: \\.\pipe\OpenUWF_IPC)              |
                     | SHA-256 Auth / ACL Secured / JSON-RPC               |
+--------------------v-----------------------------------------------------v------------------------+
|                      MANAGEMENT & AUTOMATION LAYER (Session 0 / WMI Subsystem)                    |
|                                                                                                   |
|  +---------------------------------------------------------------------------------------------+  |
|  |                            WMI Namespace Subsystem & Provider Router                        |  |
|  |  * root\uwfopen (OpenUWF Custom Namespace via IWbemDecoupledRegistrar)                     |  |
|  |  * root\standardcimv2\embedded (Native MS UWF Passthrough Engine)                            |  |
|  +----------------------------------------------+----------------------------------------------+  |
+-------------------------------------------------|-------------------------------------------------+
                                                  | Internal Crate Bindings
+-------------------------------------------------v-------------------------------------------------+
|                        CORE ORCHESTRATION LAYER (User Mode - Session 0 SYSTEM)                    |
|                                                                                                   |
|  +---------------------------------------------------------------------------------------------+  |
|  | OpenUWFService.exe (Windows Service Engine)                                                 |  |
|  |  * Dynamic Backend Trait Dispatcher (WriteFilterBackend)                                    |  |
|  |  * State Machine Engine (Thaw-for-N-Reboots, Maintenance Window Manager)                   |  |
|  |  * Emergency Overlay Watchdog (80% Warning Toast, 92% Graceful Reboot Trigger)              |  |
|  |  * Package Lifecycle Engine (Local BaGet Mirror + Hierarchical Chocolatey Runner)            |  |
|  |  * Classroom / Kiosk Exam Lockdown Controller (Process Allowlist, USB Block, WFP Firewall) |  |
|  |  * Fleet Management Engine (UDP Multicast Heartbeat + Authenticated Remote Control)         |  |
|  +----------------------------------------------+----------------------------------------------+  |
+-------------------------------------------------|-------------------------------------------------+
                                                  | Win32 Control IOCTLs (\\.\OpenUWFControl)
+-------------------------------------------------v-------------------------------------------------+
|                          KERNEL ENFORCEMENT LAYER (Ring 0 - Kernel Mode)                          |
|                                                                                                   |
|  +---------------------------------------------------------------------------------------------+  |
|  | openuwf.sys (Boot-Start Volume Upper Filter Driver - SERVICE_BOOT_START)                    |  |
|  |  * Attached above partmgr.sys / volmgr in Storage Stack                                      |  |
|  |  * Hybrid CoW Engine: Tier 1 (RAM Lookaside) + Tier 2 (Pre-Allocated Disk Swap File)         |  |
|  |  * Ephemeral In-Memory Radix Translation Table (OriginalLBA -> CacheSlot)                    |  |
|  |  * Self-Exclusion Logic (FSCTL_GET_RETRIEVAL_POINTERS Bypass for openuwf_swap.bin)           |  |
|  |  * Anti-Tamper Filter (Intercepts & Rejects Direct Deletions/Writes to Service & Config)      |  |
|  |  * Power/Boot Interceptor (Suppresses Fast Startup HiberbootEnabled & Handles Hiberfil)      |  |
|  +---------------------------------------------------------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### **2.2 Cargo Workspace Architecture**

The project repository is structured as a unified, modular Rust workspace:

```
openuwf/
├── Cargo.toml                       # Workspace manifest specifying crates and profile flags
├── crates/
│   ├── openuwf-protocol/            # #[no_std] crate defining shared IOCTL structs, IPC messages
│   ├── openuwf-driver/              # #[no_std] Ring 0 Kernel Driver built via windows-drivers-rs
│   ├── openuwf-service/             # Session 0 SYSTEM Windows Service, WMI Provider, Orchestrator
│   ├── openuwf-ui/                  # Native egui/eframe GUI administration console
│   └── ouwfctl/                     # Command-line utility powered by clap
└── mof/
    └── openuwf.mof                  # WMI Schema compilation file (mofcomp.exe source)
```

---

## **3\. Kernel-Mode Write Filter Driver (`openuwf.sys`) Design**

### **3.1 Architectural Selection: Volume/Block Upper Filter vs. Filesystem Minifilter**

| Architectural Dimension | Volume / Block Upper Filter (openuwf.sys) | Filesystem Minifilter (fltmgr.sys) |
| :---- | :---- | :---- |
| **Storage Stack Placement** | Above `partmgr.sys` / `volmgr`, directly below `ntfs.sys` / `ReFS`. | Top of `fltmgr.sys` minifilter stack above filesystem drivers. |
| **Data Granularity** | Fixed 4,096-byte (4 KB) LBA Block Extents. | Variable File Handles, Named Streams, Directory Trees. |
| **Deadlock Vulnerability** | **Zero Risk.** Bypasses NTFS `FastIo`, `Paging I/O`, and memory-mapped flushes. | **High Risk.** Prone to NTFS re-entrancy deadlocks during paging write operations. |
| **Complex Metadata Edge Cases** | **Handled naturally.** NTFS Journal (\$LogFile), MFT updates, allocations redirect cleanly at block level. | **Extremely Complex.** Requires manually tracking sparse files, hardlinks, ADS, and MFT attributes. |
| **Performance Overhead** | **Low.** Single-cycle radix lookup table mapping LBAs directly to memory/swap offsets. | **Moderate-High.** Complex string path matching, security descriptor evaluation, context tracking. |
| **Kernel Attack Surface** | **Minimal.** Operates strictly on raw block read/write IRPs (`IRP_MJ_READ`, `IRP_MJ_WRITE`). | **Substantial.** Intercepts dozens of IRP major functions, directory queries, and EA calls. |

### **3.2 Boot-Start Lifecycle & Device Attachment**

To enforce stateless protection prior to any user-space or filesystem modifications, `openuwf.sys` is registered with:

* `StartType = SERVICE_BOOT_START (0x00000000)`  
* `LoadOrderGroup = "Filter"`

During OS initialization, the kernel I/O manager invokes `DriverEntry`. `openuwf.sys` creates a Filter Device Object (FDO) and attaches it directly to the volume target device stack via `IoAttachDeviceToDeviceStack`. This guarantees that `openuwf.sys` intercepts every read and write IRP targeted at protected volumes (such as `\Device\HarddiskVolumeX`) *before* `ntfs.sys` performs its mount sequence.

### **3.3 Hybrid Copy-on-Write (CoW) Overlay Engine**

```
                                  Incoming Write IRP
                                          │
                                          ▼
                         ┌─────────────────────────────────┐
                         │   openuwf.sys (Volume Filter)   │
                         └────────────────┬────────────────┘
                                          │
                                   Translate LBA
                                          │
                                          ▼
                         ┌─────────────────────────────────┐
                         │   Translation Table (Radix)     │
                         └────────────────┬────────────────┘
                                          │
                        ┌─────────────────┴─────────────────┐
                        │                                   │
              Tier 1: High-Speed                    Tier 2: High-Capacity
              RAM Lookaside Cache                   Disk Swap Overlay
            ┌─────────────────────┐               ┌─────────────────────┐
            │   ExAllocatePool2   │               │ C:\openuwf_swap.bin │
            │  (512 MB - 2 GB)    │               │  (FSCTL_GET_RET-    │
            │ Ephemeral Write Buff│               │   RIEVAL_POINTERS)  │
            └─────────────────────┘               └─────────────────────┘
```

The driver operates on a uniform block size of 4,096 bytes (4 KB), aligned to physical sector boundaries.

* **Tier 1 (RAM Cache Layer):** Utilizes `ExAllocatePool2` with `POOL_FLAG_NON_PAGED` to maintain a zero-latency memory pool (configurable from 512 MB to 2 GB). Transient writes, temporary internet caches, and active OS logs are absorbed in Tier 1\.  
* **Tier 2 (Pre-Allocated Disk Swap Overlay):** If Tier 1 utilization reaches its configured allocation ceiling, blocks dynamically spill over into a contiguous physical swap file located at `C:\openuwf_swap.bin` (e.g., 20 GB).

#### **Swap Allocation Mechanism (`FSCTL_GET_RETRIEVAL_POINTERS`)**

During system preparation while unprotected, `OpenUWFService.exe` prepares Tier 2 storage:

1. Creates `C:\openuwf_swap.bin` with target allocation size (e.g., 20 GB).  
2. Invokes `SetFileValidData` to bypass zero-fill initialization latency while maintaining file integrity.  
3. Issues `FSCTL_MARK_HANDLE` with `MARK_HANDLE_PROTECT_CLUSTERS` to prevent defragmentation tools from relocating physical clusters.  
4. Queries physical allocation mapping using `FSCTL_GET_RETRIEVAL_POINTERS` (detailed in [Microsoft Data Access and Storage APIs](https://learn.microsoft.com/en-us/windows/win32/api/_fs/)).  
5. Serializes the resulting Logical Cluster Number (LCN) to physical LBA translation array, sending it down to `openuwf.sys` via `IOCTL_OUWF_SET_OVERLAY_CONFIG`.

#### **Self-Exclusion & Loop Prevention**

To prevent recursive write loops when the driver writes redirected blocks to `C:\openuwf_swap.bin`, the driver stores all physical LBA ranges mapping to `openuwf_swap.bin` in a lookup table.

* Any standard I/O request arriving from `ntfs.sys` directed at those LBAs is rejected with `STATUS_ACCESS_DENIED`.  
* Driver-initiated writes (redirecting dirty overlay blocks to Tier 2\) bypass `ntfs.sys` entirely. The driver constructs an independent `IRP_MJ_WRITE` with the `SL_OVERRIDE_VERIFY_VOLUME` flag set and passes it directly to the lower device object (`disk.sys`).

#### **In-Memory Translation Table**

The mapping of `OriginalLBA -> OverlayStorageSlot` is maintained via an ephemeral two-level Radix tree in Non-Paged Pool memory. For a 20 GB overlay split into 4 KB blocks (\$5,242,880\$ total entries), the translation table consumes less than 40 MB of RAM.

On system reboot, zero disk-zeroing is required: the driver simply discards the in-memory Radix tree. The underlying disk sectors remain unmodified, reverting the OS state instantly.

### **3.4 Edge Case Management**

#### **Fast Startup & Hibernation (`hiberfil.sys`)**

Windows Fast Startup relies on writing kernel state to `hiberfil.sys` during shutdown (`PowerSystemHibernate`). Resuming from a hibernation file against an overlay that has been wiped on boot leads to fatal filesystem corruption and Immediate Bugchecks (CRITICAL\_PROCESS\_DIED).

* `openuwf.sys` intercepts `IRP_MJ_POWER` requests for `PowerSystemHibernate`.  
* The system service actively overrides registry key `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled`, forcing it to `0`.  
* If hibernation is detected, `openuwf.sys` invalidates the hibernation header on disk, forcing Windows to perform a full cold boot cycle.

#### **Pagefile (`pagefile.sys`) Handling**

Pagefile writes represent transient virtual memory paging. The driver isolates `pagefile.sys` writes using one of two strategies:

1. **RAM/Disk Overlay Redirection:** Intercepting pagefile LBA extents and handling them in Tier 1 RAM cache.  
2. **Dedicated Unprotected Swap Partition:** Recommending a secondary un-monitored partition (e.g., `D:\pagefile.sys`) mapped as pass-through in `openuwf.sys`.

#### **Live File Commits & Persistent Exclusions**

Exclusions and live file commit operations are processed by converting file paths to physical LBAs:

1. `OpenUWFService.exe` opens the targeted file handle (e.g., `C:\Users\Public\Desktop\ExamRules.pdf`).  
2. Issues `FSCTL_GET_RETRIEVAL_POINTERS` to extract the file's current LBA cluster extents.  
3. Issues `IOCTL_OUWF_COMMIT_EXTENTS` to `openuwf.sys`.  
4. The driver locates the targeted LBA blocks in Tier 1/Tier 2 overlay storage and issues synchronous `IRP_MJ_WRITE` calls to pass the modified data down to physical disk LBAs, then removes the dirty entries from the Radix tree.

### **3.5 Control IOCTL Interface Specification (`\\.\OpenUWFControl`)**

```
// Shared IOCTL definitions from openuwf-protocol crate
pub const FILE_DEVICE_OPENUWF: u32 = 0x8000;

macro_rules! CTL_CODE {
    ($DeviceType:expr, $Function:expr, $Method:expr, $Access:expr) => {
        (($DeviceType) << 16) | (($Access) << 14) | (($Function) << 2) | ($Method)
    };
}

pub const METHOD_BUFFERED: u32 = 0;
pub const FILE_ANY_ACCESS: u32 = 0;

pub const IOCTL_OUWF_GET_STATUS: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_GET_OVERLAY_STATS: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_SET_NEXT_STATE: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_SET_OVERLAY_CONFIG: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_ADD_PASSTHROUGH_EXTENTS: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_COMMIT_EXTENTS: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const IOCTL_OUWF_SET_ANTITAMPER: u32 = 
    CTL_CODE!(FILE_DEVICE_OPENUWF, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS);
```

| IOCTL Code | Input Buffer Struct | Output Buffer Struct | Description |
| :---- | :---- | :---- | :---- |
| `IOCTL_OUWF_GET_STATUS` | None | `OUWF_STATUS_REPLY` | Queries current operational filter state, boot mode, and active protected volumes. |
| `IOCTL_OUWF_GET_OVERLAY_STATS` | None | `OUWF_OVERLAY_STATS_REPLY` | Returns byte-accurate statistics for Tier 1 RAM usage and Tier 2 Swap usage. |
| `IOCTL_OUWF_SET_NEXT_STATE` | `OUWF_SET_STATE_REQ` | `OUWF_BASIC_REPLY` | Configures target protection state (`Enabled`/`Disabled`) for subsequent boot cycle. |
| `IOCTL_OUWF_SET_OVERLAY_CONFIG` | `OUWF_OVERLAY_CONFIG_REQ` | `OUWF_BASIC_REPLY` | Sets Tier 1 maximum size and passes Tier 2 LCN extents array to the driver. |
| `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENTS` | `OUWF_EXTENT_LIST_REQ` | `OUWF_BASIC_REPLY` | Registers dynamic persistent LBA extents that bypass overlay redirection. |
| `IOCTL_OUWF_COMMIT_EXTENTS` | `OUWF_EXTENT_LIST_REQ` | `OUWF_BASIC_REPLY` | Forces specified LBA extents to flush dirty blocks from overlay to physical storage. |
| `IOCTL_OUWF_SET_ANTITAMPER` | `OUWF_ANTITAMPER_REQ` | `OUWF_BASIC_REPLY` | Enables or disables driver-level self-defense protections for OpenUWF files/keys. |

---

## **4\. WMI Namespace & Decoupled Provider (`root\uwfopen`)**

### **4.1 Namespace Isolation Strategy**

To maintain absolute stability and ensure zero interference from Windows Update, OpenUWF does not overwrite or tamper with the standard `root\standardcimv2\embedded` namespace on non-Enterprise systems. Modifying system MOF files in `standardcimv2` triggers Component-Based Servicing (CBS) repair routines, which revert changes during monthly updates.

OpenUWF compiles a dedicated custom namespace (`root\uwfopen`). This schema replicates the exact class definitions, method names, and property structures specified in the [Microsoft UWF WMI Provider Reference](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-wmi-provider-reference). Enterprise deployment scripts written for standard Microsoft UWF can target OpenUWF with zero code modification by altering the namespace string.

### **4.2 Complete MOF Schema Compilation File (`openuwf.mof`)**

```
#pragma autorecover
#pragma namespace("\\\\.\\root")

instance of __Namespace
{
    Name = "uwfopen";
};

#pragma namespace("\\\\.\\root\\uwfopen")

// Base Filter Management Class
[Provider("OpenUWFProvider"), Dynamic]
class UWF_Filter
{
    [read] boolean CurrentEnabled;
    [read] boolean NextEnabled;
    [read] boolean ServicingEnabled;
    [read] uint32  ThawRebootsRemaining;

    uint32 Enable();
    uint32 Disable();
    uint32 EnableServicingMode();
    uint32 ThawForReboots([in] uint32 Count);
    uint32 ResetSettings();
};

// Volume Protection Configuration Class
[Provider("OpenUWFProvider"), Dynamic]
class UWF_Volume
{
    [key, read] string DriveLetter;
    [read]      boolean CurrentProtected;
    [read]      boolean NextProtected;

    uint32 Protect();
    uint32 Unprotect();
    uint32 AddExclusion([in] string Path);
    uint32 RemoveExclusion([in] string Path);
    uint32 CommitFile([in] string Path);
};

// Overlay Storage Configuration Class
[Provider("OpenUWFProvider"), Dynamic]
class UWF_OverlayConfig
{
    [read] uint32 Type; // 0 = RAM Only, 1 = Disk Swap Only, 2 = Hybrid RAM+Disk
    [read] uint32 RamCacheSizeMB;
    [read] uint32 MaximumSizeMB;

    uint32 SetType([in] uint32 Type);
    uint32 SetRamCacheSize([in] uint32 SizeMB);
    uint32 SetMaximumSize([in] uint32 SizeMB);
};

// Live Overlay Consumption Class
[Provider("OpenUWFProvider"), Dynamic]
class UWF_Overlay
{
    [read] uint32 OverlayConsumptionMB;
    [read] uint32 AvailableSpaceMB;
    [read] uint32 RamUsageMB;
    [read] uint32 DiskUsageMB;
    [read] uint32 WarningThresholdPct;
    [read] uint32 CriticalRebootThresholdPct;
};

// Extended Package Maintenance Class
[Provider("OpenUWFProvider"), Dynamic]
class OpenUWF_Maintenance
{
    [read] string ActiveProfile;
    [read] string BagetMirrorServer;
    [read] string ScheduledWindowCron;

    uint32 TriggerMaintenanceNow([in] string ProfileName);
    uint32 SetBagetServer([in] string ServerUrl);
};

// Extended Exam Lockdown Class
[Provider("OpenUWFProvider"), Dynamic]
class OpenUWF_ExamMode
{
    [read] boolean ExamActive;
    [read] string AllowedLmsUrl;
    [read] boolean UsbMassStorageBlocked;

    uint32 StartExam([in] string LmsUrl, [in] boolean BlockUsb);
    uint32 StopExam();
};
```

### **4.3 Rust Decoupled WMI Provider Implementation (`IWbemDecoupledRegistrar`)**

Rather than compiling a C++ DLL COM server requiring complex `regsvr32` registration, `OpenUWFService.exe` implements a Decoupled WMI Provider directly in Rust.

Using the COM interfaces detailed in the [Rust windows crate WMI Documentation](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Wmi/struct.IWbemLocator.html) and [Microsoft COM API for WMI](https://learn.microsoft.com/en-us/windows/win32/wmisdk/incorporating-a-provider-in-an-application), `OpenUWFService.exe` instantiates `CLSID_WbemDecoupledRegistrar`. It registers as the provider for `root\uwfopen` at service start. Incoming WMI queries (`ExecQuery`, `GetObjectAsync`) and method executions (`ExecMethodAsync`) trigger immediate callbacks into pure Rust handling functions.

### **4.4 Unified `WriteFilterBackend` Trait Architecture**

To support both native enterprise systems and non-enterprise environments running OpenUWF natively, `OpenUWFService.exe` routes all operational calls through a unified abstraction trait:t  
pub trait WriteFilterBackend: Send \+ Sync {  
fn get\_filter\_status(\&self) \-\> Result\<FilterStatus, OuwfError\>;  
fn set\_filter\_enabled(\&self, enable: bool) \-\> Result\<(), OuwfError\>;  
fn thaw\_for\_reboots(\&self, count: u32) \-\> Result\<(), OuwfError\>;  
fn get\_overlay\_consumption(\&self) \-\> Result\<OverlayUsage, OuwfError\>;  
fn protect\_volume(\&self, drive\_letter: char) \-\> Result\<(), OuwfError\>;  
fn unprotect\_volume(\&self, drive\_letter: char) \-\> Result\<(), OuwfError\>;  
fn commit\_file(\&self, path: \&std::path::Path) \-\> Result\<(), OuwfError\>;  
fn add\_exclusion(\&self, path: \&std::path::Path) \-\> Result\<(), OuwfError\>;  
}

// Enterprise / LTSC Native Passthrough Provider  
pub struct NativeMsUwfBackend {  
wmi\_connection: WmiConnection,  
}

// Pro / Home OpenUWF Custom Driver Backend  
pub struct OpenUwfDriverBackend {  
driver\_handle: DriverHandle,  
}

```

---

### 5. System Service (`OpenUWFService.exe`) & Extended Classroom Suite

#### 5.1 Session 0 System Architecture & IPC Security
`OpenUWFService.exe` runs under the high-privilege `NT AUTHORITY\SYSTEM` account inside Session 0.
```

```
                          System Service Authorization Pipeline
```

┌──────────────────────────┐               ┌─────────────────────────────────────┐  
│  User-Mode Client        │               │ OpenUWFService.exe (Session 0\)      │  
│  (ouwfctl / OpenUWF-UI)  │               │                                     │  
└────────────┬─────────────┘               │ ┌─────────────────────────────────┐ │  
│                             │ │  Named Pipe: \\.\\pipe\\OpenUWF\_IPC│ │  
│ Connect Pipe                │ └────────────────┬────────────────┘ │  
└────────────────────────────►│                  │                  │  
│                  ▼                  │  
│ ┌─────────────────────────────────┐ │  
│ │ DACL Check: SYSTEM & Local Admin │ │  
│ └────────────────┬────────────────┘ │  
│                  │                  │  
│                  ▼                  │  
│ ┌─────────────────────────────────┐ │  
│ │ Session Auth Token Verification │ │  
│ └────────────────┬────────────────┘ │  
│                  │                  │  
│                  ▼                  │  
│ ┌─────────────────────────────────┐ │  
│ │ Dispatch to WriteFilterBackend  │ │  
│ └─────────────────────────────────┘ │  
└─────────────────────────────────────┘

```

##### Inter-Process Communication (IPC)
Communication with user-mode utilities (`ouwfctl.exe`, `OpenUWF-UI.exe`) occurs over a local Named Pipe (`\\.\pipe\OpenUWF_IPC`).
*   **Access Control Lists (ACLs):** The pipe security descriptor is bound to explicit Discretionary Access Control Lists (DACLs) permitting connections *only* from `NT AUTHORITY\SYSTEM` and members of `BUILTIN\Administrators`.
*   **Authentication & Session Management:** Sensitive operations (e.g., manual thaw, live file commits, changing maintenance windows) require a challenge-response handshake using a salted SHA-256 administrative passphrase. Valid connections receive an ephemeral Session Token with a 15-minute Time-To-Live (TTL).

##### Anti-Tamper Self-Defense Mechanism
When anti-tamper mode is active, `openuwf.sys` registers process and filesystem callbacks (`ObRegisterCallbacks` and file system filter hooks):
*   Blocks attempts by non-authorized processes to terminate `OpenUWFService.exe`.
*   Denies write, modify, or delete access to `C:\Program Files\OpenUWF\*`, `C:\openuwf_swap.bin`, and registry key `HKLM\SYSTEM\CurrentControlSet\Services\OpenUWFService`.

#### 5.2 State Machine & Overlay Watchdog Loop

##### Operating State Transition Matrix

| Current State | Event / Trigger | Target State | Boot Configuration Action |
| :--- | :--- | :--- | :--- |
| **Frozen** (Protected) | `ouwfctl thaw --reboots 1` | **ThawForNReboots(1)** | Driver set to disable write redirection on next boot. |
| **ThawForNReboots(N)** | System Reboot | **ThawForNReboots(N-1)** | Decrement counter in registry; keep driver disabled. |
| **ThawForNReboots(1)** | System Reboot | **Frozen** | Decrement counter to 0; re-enable driver write filter. |
| **Frozen** (Protected) | Schedule Trigger / `TriggerMaintenance` | **MaintenanceMode** | Set thaw state, display Session 1 Lock Screen overlay. |
| **MaintenanceMode** | Software Update Completed | **Frozen** | Issue immediate reboot; re-enable protection. |
| **Frozen** (Protected) | Overlay Usage > 92% | **Emergency Reboot** | Broadcast warning toast, trigger 60-second forced reboot. |

##### Emergency Overlay Watchdog Loop
`OpenUWFService.exe` runs a continuous background monitoring loop polling `IOCTL_OUWF_GET_OVERLAY_STATS` every 2,000 milliseconds:
*   **80% Capacity (`WarningThreshold`):** Fires a Windows Toast notification to all logged-in interactive user sessions (Session 1+): *"Warning: Workstation overlay buffer is 80% full. Save your work."*
*   **92% Capacity (`CriticalThreshold`):** Triggers an automated emergency graceful reboot sequence with a 60-second countdown window (`InitiateSystemShutdownExW`). This prevents non-paged pool exhaustion crashes, kernel memory lockups, and unrecoverable BSO D faults.

#### 5.3 Integrated Package Lifecycle Engine (Chocolatey + BaGet Mirror)

To resolve the problem of software updates breaking frozen systems, OpenUWF incorporates an automated package lifecycle runner.
```

```
                      Package Lifecycle Maintenance Flow
```

┌────────────────┐      ┌─────────────────────────┐      ┌─────────────────────────┐  
│ Maintenance    │      │ OpenUWFService.exe      │      │ Local BaGet LAN Mirror  │  
│ Cron Scheduled │─────►│ (Thaw & Reboot System)  │      │ (10.10.0.5:5555)        │  
└────────────────┘      └────────────┬────────────┘      └────────────┬────────────┘  
│                                │  
▼                                │  
┌─────────────────────────┐                   │  
│ Boot into Maintenance   │                   │  
│ Mode (Filter Disabled)  │                   │  
└────────────┬────────────┘                   │  
│                                │  
▼                                │  
┌─────────────────────────┐                   │  
│ Execute Choco Runner    │◄──────────────────┘  
│ (lab-base-dev meta-pkg) │   Fetch Cached Packages  
└────────────┬────────────┘   (No External Web Dependency)  
│  
▼  
┌─────────────────────────┐  
│ Choco-Cleaner Utility   │  
│ Purge Temp Downloads    │  
└────────────┬────────────┘  
│  
▼  
┌─────────────────────────┐  
│ Re-Enable Filter &      │  
│ Reboot Workstation      │  
└─────────────────────────┘

````

##### Local BaGet Cache Mirror Integration
To avoid public rate-limiting from the community Chocolatey repository, OpenUWF links to a local intranet BaGet server (`loicsharma/baget`) configured in Read-Through Mirror mode:

```xml
<!-- BaGet appsettings.json Configuration snippet -->
{
  "Mirror": {
    "Enabled": true,
    "PackageSource": "https://community.chocolatey.org/api/v2/"
  }
}
````

Workstations pull packages exclusively from `http://<local-baget-ip>:5555/v3/index.json`, ensuring high-speed local deployment and zero external internet dependency during maintenance.

#### **Hierarchical Meta-Package Strategy**

Deployments are structured into hierarchical Chocolatey meta-packages:

* `lab-base`: Core software required on every machine (7-Zip, Google Chrome, VLC, Notepad++, OpenUWF Agent).  
* `lab-base-dev`: Inherits `lab-base` \+ VS Code, Git, Rust toolchain, Python, Docker Desktop.  
* `lab-base-office`: Inherits `lab-base` \+ Microsoft Office 365, Adobe Acrobat Reader, Zoom.  
* `lab-base-media`: Inherits `lab-base` \+ Blender, Audacity, GIMP, DaVinci Resolve.

Packages use persistent install parameters (`--params` / `--ia`) retained across upgrades via Chocolatey's `useRememberedArgumentsForUpgrades` configuration. Following package execution, OpenUWF triggers `choco-cleaner` to purge installer caches before freezing the system.

#### **Staggered Maintenance Windows & Jitter**

To prevent network saturation when hundreds of lab PCs update simultaneously, maintenance runs are configured with an automated randomized jitter:

\$\$\\text{Execution Delay} \= \\text{Base Scheduled Time} \+ \\text{Random}(0, 15 \\text{ minutes})\$\$

During this window, OpenUWF activates the Session 1 Maintenance Lock Overlay (Section 7.6), preventing user interaction while updates take place.

### **5.4 Classroom & Kiosk Exam Lockdown Mode (`OpenUWF_ExamMode`)**

When Exam Mode is activated manually by an instructor or triggered via WMI/Fleet telemetry, `OpenUWFService.exe` activates three defensive layers:

```
                            Exam Lockdown Layer Architecture
                            
 ┌──────────────────────────────────────────────────────────────────────────────────┐
 │                          OpenUWF Exam Lockdown Engine                            │
 └──────┬───────────────────────────────────┬───────────────────────────────────┬───┘
        │                                   │                                   │
        ▼                                   ▼                                   ▼
 ┌─────────────────────────────┐ ┌─────────────────────────────┐ ┌─────────────────────────────┐
 │ Process Allowlist Filter    │ │ Hardware USB Storage Block  │ │ WFP Layer 3/4 Firewall Rules│
 │                             │ │                             │ │                             │
 │ * Terminates un-listed      │ │ * Registers PnP Notification│ │ * Drops all outbound traffic│
 │   binaries (Discord, Chrome)│ │ * Rejects USB Mass Storage  │ │ * Whitelists LMS IP address │
 │ * Permits exam browser      │ │ * Allows HID (Keyboards)    │ │ * Permits local DNS/NTP     │
 └─────────────────────────────┘ └─────────────────────────────┘ └─────────────────────────────┘
```

1. **USB Mass Storage Blocking:** Queries PnP device interface changes. Disables USB Mass Storage Class (`USBSTOR`) device instantiation while preserving Human Interface Devices (HID keyboards, mice, accessibility hardware).  
2. **Process Allowlist Enforcement:** Monitors process creation events via `Win32_ProcessTrace` or Kernel Process Notifications (`PsSetCreateProcessNotifyRoutineEx`). Terminates unauthorized executables (chat clients, secondary browsers, remote access tools) within 50 milliseconds of launch.  
3. **Windows Filtering Platform (WFP) Firewall Rules:** Inserts temporary high-priority WFP filters at Layer 3/4. Outbound network communication is blocked except for explicit rules permitting:  
   * Target Learning Management System (LMS) IP/Domain (e.g., `lms.university.edu`).  
   * Local Subnet DNS (Port 53\) and NTP (Port 123\) for system clock sync.

### **5.5 Persistent System State Exclusions**

To prevent domain-joined lab workstations from losing Active Directory domain trust or network credentials after prolonged frozen operation, `OpenUWFService.exe` automatically manages persistent block pass-through exclusions for critical system files:

* **Active Directory Machine Trust:** Auto-excludes `C:\Windows\System32\config\SECURITY` and LSA secrets extents to ensure machine account password rotation (`MACHINE.ACC`) persists across reboots.  
* **Time Synchronization:** Excludes NTP state files and registry entries under `HKLM\SYSTEM\CurrentControlSet\Services\W32Time`.  
* **Wireless Profiles:** Excludes `C:\ProgramData\Microsoft\WlanSvc\Profiles` to preserve updated IEEE 802.1X EAP-TLS Wi-Fi certificates.

### **5.6 Lightweight Fleet Management & Telemetry**

Each OpenUWF instance includes a lightweight fleet management client:

* **UDP Telemetry Heartbeat:** Emits a compact JSON status packet over UDP Multicast (or targeted Unicast to a central console) every 30 seconds:

```
{
  "hostname": "LAB-PC-04",
  "ip_address": "10.10.20.104",
  "mac_address": "00:15:5D:01:2A:8C",
  "filter_state": "FROZEN",
  "thaw_reboots_remaining": 0,
  "ram_overlay_pct": 34.2,
  "disk_overlay_pct": 8.1,
  "active_profile": "lab-base-dev",
  "last_choco_update": "2024-10-24T02:14:00Z",
  "exam_mode_active": false
}
```

* **Remote Management Execution:** Listens for cryptographically signed command packets (Ed25519 signature verification) to perform remote operations: Wake-on-LAN (WoL) relay, fleet-wide thaws, instant reboots, exam mode initiation, and profile switching.

---

## **6\. CLI Tool (`ouwfctl.exe`) Specification & Mockups**

### **6.1 Command Hierarchy & Flag Matrix**

```
ouwfctl [GLOBAL FLAGS] <COMMAND> [SUBCOMMAND] [OPTIONS]
```

#### **Global Flags**

* `--json`: Standardizes output into machine-readable JSON for PowerShell/Ansible automation.  
* `--quiet`: Suppresses interactive output and progress indicators.  
* `--password-stdin`: Reads administrative IPC authentication password from standard input.  
* `--remote <HOST>`: Targets remote OpenUWF instance via authenticated network IPC.  
* `--timeout <SECS>`: Sets execution timeout (default: 15s).

#### **Command Matrix**

| Command | Subcommand | Key Flags / Arguments | Functional Description |
| :---- | :---- | :---- | :---- |
| `status` | N/A | `--json, --verbose` | Displays detailed status, backend type, overlay usage, and volume state. |
| `enable` | N/A | `--now` | Configures write filter to enable on next boot (or immediately with `--now`). |
| `disable` | N/A | `--now` | Configures write filter to disable on next boot (or immediately with `--now`). |
| `thaw` | N/A | `--reboots <N>` | Sets system to remain thawed for `N` consecutive boot cycles. |
| `overlay` | `set-size` | `--ram <MB>, --disk <MB>` | Configures Tier 1 RAM and Tier 2 Disk Swap allocation limits. |
| `volume` | `protect` | `<DRIVE_LETTER>` | Adds specified drive letter to write filter protection list. |
| `volume` | `unprotect` | `<DRIVE_LETTER>` | Removes drive letter from protection list. |
| `commit` | N/A | `<FILE_OR_DIR_PATH>` | Immediately flushes dirty overlay blocks for file/folder to physical disk. |
| `exclude` | `add / remove` | `<PATH>` | Adds or removes persistent pass-through path exclusions. |
| `maintenance` | `run` | `--profile <NAME>, --baget <URL>` | Triggers immediate package update cycle using Chocolatey/BaGet. |
| `exam` | `start / stop` | `--allow-url <URL>, --block-usb` | Activates or deactivates classroom exam lockdown mode. |
| `fleet` | `status` | `--subnet <CIDR>` | Scans local subnet and reports table of active OpenUWF nodes. |

### **6.2 Monospace ASCII Terminal Outputs**

#### **Output 1: Standard System Status (`ouwfctl status`)**

```
================================================================================
  OpenUWF Management CLI v1.0.0 (x86_64-pc-windows-msvc)
================================================================================
  Active Backend  : OpenUWF Custom Kernel Driver (openuwf.sys v1.0)
  WMI Namespace   : root\uwfopen
  System State    : FROZEN (Protection Active)
  Next Boot State : FROZEN
  Thaw Counter    : 0 reboots remaining

[OVERLAY TELEMETRY]
  Tier 1 (RAM Cache)    : [##################........]  640 MB / 1024 MB (62.5%)
  Tier 2 (Disk Swap)    : [####......................]  2.10 GB / 20.00 GB (10.5%)
  Warning Threshold     : 80.0%
  Critical Reboot Limit : 92.0%

[PROTECTED VOLUMES]
  Mount Point   Device Path               Status      Exclusions Active
  -----------   -----------------------   ---------   -----------------
  C:            \Device\HarddiskVolume2   PROTECTED   3 paths active
  D:            \Device\HarddiskVolume3   UNPROTECTED 0 paths active

[LAST MAINTENANCE RUN]
  Timestamp     : 2024-10-24 02:14:02 UTC
  Profile       : lab-base-dev
  Result        : SUCCESS (12 packages updated, 0 errors)
================================================================================
```

#### **Output 2: Thaw Scheduling & Live File Commit (`ouwfctl thaw`, `ouwfctl commit`)**

```
C:\> ouwfctl thaw --reboots 3
[+] Authenticaticating with OpenUWF SYSTEM Service... Authenticated.
[+] Requesting Thaw state for next 3 boot cycles...
[SUCCESS] System configured to THAW for 3 reboots.
          Current Boot : FROZEN
          Reboot 1     : THAWED (Maintenance Mode Active)
          Reboot 2     : THAWED
          Reboot 3     : THAWED
          Reboot 4     : FROZEN (Protection Automatically Re-engaged)

C:\> ouwfctl commit C:\Users\Public\Desktop\ExamRules.pdf
[+] Locating physical LBA extents for target file...
    Path : C:\Users\Public\Desktop\ExamRules.pdf
    LCNs : Extent 0 (LCN 0x4A120, Clusters 16)
[+] Sending IOCTL_OUWF_COMMIT_EXTENTS to openuwf.sys...
[SUCCESS] 65,536 bytes successfully committed from RAM Tier 1 overlay to physical disk.
```

#### **Output 3: Package Maintenance Run (`ouwfctl maintenance run`)**

```
C:\> ouwfctl maintenance run --profile lab-base-dev --baget http://10.10.0.5:5555/v3/index.json
[+] Initializing automated software lifecycle run...
[+] Connected to local BaGet server at http://10.10.0.5:5555/v3/index.json (Latency: 1.2ms)
[+] Package Profile Selected: lab-base-dev
    - Package Tree: lab-base -> lab-base-dev
[+] Setting Thaw state for 1 reboot and initiating maintenance sequence...
[+] System will reboot into Session 1 Maintenance Lock overlay in 5 seconds.
[SUCCESS] Maintenance cycle queued successfully.
```

#### **Output 4: Exam Mode Activation (`ouwfctl exam start`)**

```
C:\> ouwfctl exam start --allow-url https://lms.university.edu --block-usb
[+] Activating Classroom Exam Lockdown Engine...
[+] Step 1: USB Mass Storage Class (USBSTOR) -> BLOCKED.
[+] Step 2: Injecting WFP Layer 3/4 Isolation Rules...
    - Permitted Outbound : 10.10.0.5 (DNS), 10.10.0.1 (Gateway), 192.168.50.12 (LMS)
    - Default Action     : DROP ALL OTHER OUTBOUND TRAFFIC.
[+] Step 3: Process Monitoring Sentinel Active.
    - Allowed Executables: msedge.exe, lockDownBrowser.exe, openuwf-ui.exe
    - Action             : Terminate non-listed processes immediately.
[SUCCESS] Exam Lockdown Mode is ACTIVE. System locked to https://lms.university.edu.
```

#### **Output 5: Fleet Status Telemetry (`ouwfctl fleet status`) & JSON Output (`ouwfctl status --json`)**

```
C:\> ouwfctl fleet status --subnet 10.10.20.0/24
Scanning subnet 10.10.20.0/24 for OpenUWF agents... Found 4 active nodes.

HOSTNAME    IP ADDRESS    STATE    RAM OVERLAY   DISK OVERLAY  PROFILE       EXAM MODE
--------    -----------   ------   -----------   ------------  ------------  ---------
LAB-PC-01   10.10.20.101  FROZEN   240MB (23%)   0.4GB (2%)    lab-base-dev  OFF
LAB-PC-02   10.10.20.102  FROZEN   812MB (79%)   3.2GB (16%)   lab-base-dev  OFF
LAB-PC-03   10.10.20.103  THAWED   0MB (0%)      0.0GB (0%)    lab-base-office OFF
LAB-PC-04   10.10.20.104  FROZEN   512MB (50%)   1.1GB (5%)    lab-base-dev  ACTIVE

C:\> ouwfctl status --json
{
  "version": "1.0.0",
  "backend": "OpenUwfDriver",
  "wmi_namespace": "root\\uwfopen",
  "system_state": "FROZEN",
  "next_boot_state": "FROZEN",
  "thaw_reboots_remaining": 0,
  "telemetry": {
    "ram_used_bytes": 671088640,
    "ram_max_bytes": 1073741824,
    "disk_used_bytes": 2254857830,
    "disk_max_bytes": 21474836480
  },
  "protected_volumes": [
    {
      "mount_point": "C:",
      "device_path": "\\Device\\HarddiskVolume2",
      "protected": true,
      "exclusions_count": 3
    }
  ]
}
```

---

## **7\. User-Mode GUI (`OpenUWF-UI.exe`) Design & ASCII Mockups**

### **7.1 Architecture & Stealth Activation**

`OpenUWF-UI.exe` is implemented in pure Rust using `egui` and `eframe`. The binary compiles to \~2 MB with zero external DLL requirements. It runs in the user's desktop session (Session 1+).

* **Stealth Hotkey Trigger:** Registers Win32 API `RegisterHotKey` listening for `Ctrl + Alt + Shift + U`. The GUI runs silently in the background without creating a visible Taskbar window or Desktop icon unless explicitly invoked by an administrator.  
* **Authentication Modal:** Invoking the hotkey displays a password authentication dialog. Valid credentials grant access to administrative controls.

### **7.2 ASCII Mockup: Authentication Modal (Screen 1\)**

```
+-------------------------------------------------------------------------+
| OpenUWF Administrative Console v1.0                          [ - ][ X ] |
+-------------------------------------------------------------------------+
|                                                                         |
|   +-----------------------------------------------------------------+   |
|   |                       AUTHENTICATION REQUIRED                   |   |
|   |                                                                 |   |
|   |   System Backend: OpenUWF Kernel Driver v1.0 (root\uwfopen)      |   |
|   |                                                                 |   |
|   |   Enter Administrator Passphrase:                               |   |
|   |   [ ************************************ ]                      |   |
|   |                                                                 |   |
|   |   [  Cancel  ]                                 [  Unlock  ]     |   |
|   |                                                                 |   |
|   +-----------------------------------------------------------------+   |
|                                                                         |
+-------------------------------------------------------------------------+
```

### **7.3 ASCII Mockup: Dashboard & Protection Control Tab (Screen 2\)**

```
+-------------------------------------------------------------------------+
| OpenUWF Administrative Console v1.0                          [ - ][ X ] |
+-------------------------------------------------------------------------+
| [ Dashboard ] [ Exclusions & Commit ] [ Maintenance ] [ Classroom/Exam ]|
+-------------------------------------------------------------------------+
|                                                                         |
|  SYSTEM STATUS: [ FROZEN ]  (Protection Active on Volume C:)            |
|                                                                         |
|  Next Boot Configuration:                                               |
|    (o) Keep System Frozen                                               |
|    ( ) Thaw Permanently                                                 |
|    ( ) Thaw for [ 2 ] Boot Cycles                                       |
|                                                                         |
|  +-- HYBRID OVERLAY TELEMETRY ---------------------------------------+  |
|  |                                                                   |  |
|  |  Tier 1 RAM Cache Usage (Max 1024 MB):                            |  |
|  |  [==========================------------------] 640 MB (62%)       |  |
|  |                                                                   |  |
|  |  Tier 2 Disk Swap Overlay (Max 20.0 GB):                          |  |
|  |  [====----------------------------------------] 2.10 GB (10.5%)    |  |
|  |                                                                   |  |
|  +-------------------------------------------------------------------+  |
|                                                                         |
|  +-- PROTECTED VOLUMES ----------------------------------------------+  |
|  |  [X] C: (System Partition - \Device\HarddiskVolume2)              |  |
|  |  [ ] D: (Data Partition   - \Device\HarddiskVolume3)              |  |
|  +-------------------------------------------------------------------+  |
|                                                                         |
|  [ Apply Changes for Next Boot ]                     [ Reboot System Now ]|
|                                                                         |
+-------------------------------------------------------------------------+
```

### **7.4 ASCII Mockup: Exclusions & Live Commit Tab (Screen 3\)**

```
+-------------------------------------------------------------------------+
| OpenUWF Administrative Console v1.0                          [ - ][ X ] |
+-------------------------------------------------------------------------+
| [ Dashboard ] [ Exclusions & Commit ] [ Maintenance ] [ Classroom/Exam ]|
+-------------------------------------------------------------------------+
|                                                                         |
|  PERSISTENT FILE & REGISTRY EXCLUSIONS                                  |
|  +-------------------------------------------------------------------+  |
|  | Type  | Target Path / Registry Key                                |  |
|  +-------------------------------------------------------------------+  |
|  | Path  | C:\Windows\System32\config\SECURITY (AD Machine Trust)    |  |
|  | Path  | C:\ProgramData\Chocolatey\config                          |  |
|  | Key   | HKLM\SYSTEM\CurrentControlSet\Services\W32Time            |  |
|  +-------------------------------------------------------------------+  |
|  [ Add Directory Exclusion... ]               [ Remove Selected ]       |
|                                                                         |
|  LIVE FILE COMMIT (PERSIST MODIFICATIONS IMMEDIATELY)                   |
|  Selected File Path:                                                    |
|  [ C:\Users\Public\Desktop\LabSyllabus.pdf                         ]    |
|                                                                         |
|  [ Browse... ]                                [ Commit File to Disk Now ]|
|                                                                         |
+-------------------------------------------------------------------------+
```

### **7.5 ASCII Mockup: Software & Maintenance Tab (Screen 4\)**

```
+-------------------------------------------------------------------------+
| OpenUWF Administrative Console v1.0                          [ - ][ X ] |
+-------------------------------------------------------------------------+
| [ Dashboard ] [ Exclusions & Commit ] [ Maintenance ] [ Classroom/Exam ]|
+-------------------------------------------------------------------------+
|                                                                         |
|  LOCAL BAGET PACKAGE MIRROR CONFIGURATION                               |
|  Server URL: [ http://10.10.0.5:5555/v3/index.json                   ]  |
|  Status    : [ CONNECTED ] (Latency: 1.2ms)                             |
|                                                                         |
|  PACKAGE PROFILE SELECTION                                              |
|  Active Meta-Package: [ lab-base-dev  v ]                               |
|  Includes             : lab-base + VSCode, Git, Rust, Python, Docker   |
|                                                                         |
|  AUTOMATED MAINTENANCE SCHEDULE                                         |
|  [X] Enable Scheduled Maintenance                                       |
|  Schedule  : Every [ Wednesday  v ] at [ 02:00 v ] AM                   |
|  Randomize : [ 15 ] Minutes Jitter (Prevents Network Spikes)            |
|                                                                         |
|  [ Save Configuration ]             [ Run Maintenance Cycle Now ]      |
|                                                                         |
+-------------------------------------------------------------------------+
```

### **7.6 ASCII Mockup: Classroom & Kiosk Exam Mode Tab (Screen 5\)**

```
+-------------------------------------------------------------------------+
| OpenUWF Administrative Console v1.0                          [ - ][ X ] |
+-------------------------------------------------------------------------+
| [ Dashboard ] [ Exclusions & Commit ] [ Maintenance ] [ Classroom/Exam ]|
+-------------------------------------------------------------------------+
|                                                                         |
|  EXAM LOCKDOWN CONFIGURATION                                            |
|  Status: [ INACTIVE / NORMAL OPERATION ]                                |
|                                                                         |
|  [X] Block USB Mass Storage Devices (Keyboards/Mice Permitted)          |
|  [X] Enable WFP Network Isolation                                       |
|      Permitted LMS URL: [ https://lms.university.edu                 ]  |
|  [X] Enforce Application Allowlist (Terminate non-listed processes)     |
|                                                                         |
|  [ START EXAM LOCKDOWN MODE NOW ]                                       |
|                                                                         |
|  CLASSROOM FLEET STATUS (Subnet: 10.10.20.0/24)                         |
|  +-------------------------------------------------------------------+  |
|  | Hostname   | IP Address   | Status | Overlay % | Exam Mode        |  |
|  +-------------------------------------------------------------------+  |
|  | LAB-PC-01  | 10.10.20.101 | FROZEN |  23.0%    | OFF              |  |
|  | LAB-PC-02  | 10.10.20.102 | FROZEN |  79.0%    | OFF              |  |
|  | LAB-PC-03  | 10.10.20.103 | THAWED |   0.0%    | OFF              |  |
|  | LAB-PC-04  | 10.10.20.104 | FROZEN |  50.0%    | OFF              |  |
|  +-------------------------------------------------------------------+  |
|  [ Wake All (WoL) ]   [ Reboot Fleet ]   [ Enable Fleet Exam Mode ]     |  |
|                                                                         |
+-------------------------------------------------------------------------+
```

### **7.7 ASCII Mockup: Full-Screen Session 1 Maintenance Lock Overlay (Screen 6\)**

```
+-------------------------------------------------------------------------+
|                                                                         |
|                                                                         |
|                    =================================                    |
|                         SYSTEM MAINTENANCE IN PROGRESS                  |
|                    =================================                    |
|                                                                         |
|               This workstation is currently undergoing automated        |
|               scheduled package maintenance and software updates.       |
|                                                                         |
|               Current Task : Updating Package [ VSCode 1.85.1 ]          |
|               Source       : http://10.10.0.5:5555 (Local BaGet Mirror) |
|               Profile      : lab-base-dev                               |
|                                                                         |
|               Progress     : [=======================------] 78%        |
|                                                                         |
|               PLEASE DO NOT TURN OFF OR REBOOT THE COMPUTER             |
|               The system will automatically restore write protection    |
|               and reboot upon completion.                               |
|                                                                         |
|                                                                         |
+-------------------------------------------------------------------------+
```

---

## **8\. Build Pipeline, Kernel Driver Signing & Deployment Roadmap**

### **8.1 Toolchain & Kernel Development Environment**

Building OpenUWF requires a Rust kernel cross-compilation environment:

* **Rust Toolchain:** `nightly-x86_64-pc-windows-msvc` targeting `#[no_std]` core kernel libraries.  
* **WDK Integration:** Windows Driver Kit (WDK) 10 / EWDK integrated via `cargo-wdk` and `windows-drivers-rs` (refer to the [Microsoft Windows Drivers in Rust](https://techcommunity.microsoft.com/category/windows/blog/windowsdriverdev) documentation).  
* **Automated Debug Harness:** Hyper-V and QEMU Windows 11 target virtual machines connected via Network Kernel Debugging (`KDNET`). Developers attach WinDbg over UDP:

```
bcdedit /debug on
bcdedit /dbgsettings net hostip:10.0.0.1 port:50000 key:1.2.3.4
```

### **8.2 Driver Signing & Distribution Strategy**

Kernel-mode drivers on 64-bit Windows 10/11 demand strict code signing signatures under Secure Boot policies:

* **User-Mode Binaries (`OpenUWFService.exe`, `OpenUWF-UI.exe`, `ouwfctl.exe`):** Code-signed using Authenticode certificates supplied via **SignPath Foundation** or **Certum Open Source Code Signing** (documented in [Open-Source Code Signing Certificates Overview](https://my-ssl.com/learn/open-source-code-signing-certificate)).  
* **Kernel Filter Driver (`openuwf.sys`):** Built reproducibly inside GitHub Actions CI runner pipelines. The resulting `.sys` driver package is submitted to the **Microsoft Hardware Dev Center** via SignPath Foundation's attestation signing pipeline. This yields an official Microsoft-signed EV signature, allowing `openuwf.sys` to load seamlessly across all Windows 10/11 Pro and Home machines with **Secure Boot enabled**.

```
                           Reproducible CI/CD Signing Pipeline
                           
 ┌──────────────────────┐      ┌──────────────────────┐      ┌──────────────────────┐
 │ GitHub Actions CI    │      │ SignPath Foundation  │      │ MS Hardware Dev      │
 │ (Reproducible Build) │─────►│ (EV Certificate)     │─────►│ Center Attestation   │
 └──────────────────────┘      └──────────────────────┘      └──────────┬───────────┘
                                                                        │
                                                                        ▼
                                                             ┌──────────────────────┐
                                                             │ Signed openuwf.sys   │
                                                             │ Secure Boot Approved │
                                                             └──────────────────────┘
```

### **8.3 Phased Implementation Roadmap**

```
+-----------------------------------------------------------------------------------+
|  M1: Core IPC, UI & Native MS UWF Backend (Weeks 1-2)                             |
|  * Setup Cargo workspace, openuwf-protocol, ouwfctl, and egui user interface      |
|  * Implement NativeMsUwfBackend binding to root\standardcimv2\embedded            |
|  * Basic Chocolatey package runner integration                                    |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|  M2: openuwf.sys RAM-Only Proof-of-Concept Driver (Weeks 3-5)                     |
|  * Implement WDM/KMDF Volume Upper Filter attached above partmgr.sys               |
|  * Ephemeral Non-Paged Pool Lookaside RAM Overlay for non-system volume (D:)      |
|  * Debug and stabilize via KDNET on Hyper-V test harness                          |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|  M3: Hybrid RAM+Disk Overlay & Boot Protection (Weeks 6-9)                         |
|  * Implement Tier 2 swap allocation via FSCTL_GET_RETRIEVAL_POINTERS              |
|  * Protect system volume C: with SERVICE_BOOT_START attachment                    |
|  * Intercept IRP_MJ_POWER to suppress Fast Startup (HiberbootEnabled = 0)         |
|  * Dynamic file commit (IOCTL_OUWF_COMMIT_EXTENTS) and pass-through exclusions    |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|  M4: WMI Provider, Anti-Tamper & Exam Mode (Weeks 10-11)                          |
|  * Register IWbemDecoupledRegistrar WMI Provider for root\uwfopen namespace       |
|  * Driver self-defense against service termination and file deletion              |
|  * Implement Classroom Exam Mode (WFP layer 3/4 filtering & USBSTOR block)        |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|  M5: Fleet Management, Signing & Release (Weeks 12-14)                            |
|  * Fleet management UDP telemetry agent and Wake-on-LAN remote execution           |
|  * SignPath Foundation integration for Microsoft Attestation Kernel Signing       |
|  * WiX MSI Installer package build and v1.0 General Availability release          |
+-----------------------------------------------------------------------------------+
```

---

## **9\. References & Prior Art**

1. [Microsoft Unified Write Filter (UWF) WMI Provider Reference](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-wmi-provider-reference) — Official documentation for native UWF classes, structures, and method signatures.  
2. [Microsoft UWF\_OverlayConfig Class Documentation](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-overlayconfig) — Technical specifications for managing overlay types and threshold properties.  
3. [Microsoft Windows Drivers in Rust (windows-drivers-rs & cargo-wdk)](https://techcommunity.microsoft.com/category/windows/blog/windowsdriverdev) — Official Microsoft blog and toolchain guides for developing kernel-mode drivers in Rust.  
4. [Microsoft Data Access and Storage APIs (FSCTL\_GET\_RETRIEVAL\_POINTERS & SetFileValidData)](https://learn.microsoft.com/en-us/windows/win32/api/_fs/) — Detailed API specification for querying cluster allocations and bypassing zero-fill routines.  
5. [Microsoft COM API for WMI & IWbemDecoupledRegistrar](https://learn.microsoft.com/en-us/windows/win32/wmisdk/incorporating-a-provider-in-an-application) — Guide for building decoupled, in-process WMI providers without registering external DLLs.  
6. [Rust windows crate WMI Documentation](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Wmi/struct.IWbemLocator.html) — Rust API bindings for Win32 WMI COM management interfaces.  
7. [Open-Source Code Signing Options (SignPath Foundation & Certum)](https://my-ssl.com/learn/open-source-code-signing-certificate) — Guide to obtaining free code-signing certificates and EV hardware attestation for open-source projects.  
8. **Related Prior Art & Open-Source Projects:**  
   * *ImDisk Toolkit / Arsenal Image Mounter:* Open-source Copy-on-Write virtualization drivers operating at the disk block level.  
   * *WinFsp (Windows File System Proxy):* User-mode filesystem abstraction framework for Windows.  
   * *Sandboxie-Plus:* Open-source GPLv3 kernel-mode isolation and sandboxing driver architecture for Windows.  
   * *BaGet:* Lightweight, open-source server implementation of the NuGet/Chocolatey package distribution protocol.

