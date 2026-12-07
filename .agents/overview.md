# OpenUWF Architectural Decision Records (ADR) & Component Catalog

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved & Living Document  

---

## 1. Architectural Decision Records (ADR)

### ADR-001: Volume Upper Filter Driver vs. Filesystem Minifilter
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  OpenUWF requires a mechanism to intercept and redirect disk modifications to achieve state immutability (reboot-to-restore) across all Windows editions. We evaluated two primary driver models:
  1. *Filesystem Minifilter (`fltmgr.sys` callback driver)*.
  2. *Volume Upper Filter Driver* (attached above `partmgr.sys` / `volmgr` and below `ntfs.sys` / `ReFS`).
- **Decision:** Implement `openuwf.sys` as a **Volume Upper Filter Driver**.
- **Rationale & Analysis:**
  - Filesystem minifilters operate on file objects and paths. They must contend with complex NTFS features: Alternate Data Streams (ADS), hard links, soft links, reparse points, transactional NTFS, opportunistic locks (oplocks), and complex paging I/O synchronization.
  - Minifilters are highly susceptible to deadlocks during paging write operations and recursive I/O when redirecting writes to an overlay file on the same filesystem.
  - A Volume Upper Filter operates strictly on 4,096-byte (4 KB) Logical Block Addressing (LBA) sector ranges. It is entirely agnostic to filesystem structures, directory structures, and metadata complexity.
  - Block redirection provides deterministic, single-cycle radix lookup (`OriginalLBA -> CacheSlot`), zero deadlock exposure from filesystem caches, and instantaneous rollback upon reboot simply by discarding the in-memory radix tree.
- **Citations & References:**
  - [Microsoft Storage Filter Drivers Architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)
  - [Microsoft Volume Filter Drivers (MSDN)](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/volume-filter-drivers)
  - [Writing Storage Upper Filter Drivers (OSR Online)](https://www.osr.com/)

---

### ADR-002: Dual-Backend Abstraction Layer
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Microsoft native UWF (`uwfflt.sys`) is pre-installed on Windows Enterprise, Education, and IoT LTSC editions, but absent from Pro and Home editions. OpenUWF must seamlessly operate across all editions without penalizing systems that already possess native vendor support.
- **Decision:** Define a unified abstraction trait `WriteFilterBackend` in `OpenUWFService.exe`, dynamically selecting:
  1. `NativeMsUwfBackend`: Interfacing directly with `root\standardcimv2\embedded` via WMI on supported SKUs.
  2. `OpenUwfDriverBackend`: Interfacing with `openuwf.sys` (via Win32 IOCTLs) and publishing `root\openuwf` on Pro/Home SKUs.
- **Rationale & Analysis:**
  - Provides instant compatibility for existing enterprise deployments and management scripts.
  - Allows progressive rollout: users on Enterprise can use the OpenUWF management suite immediately while the custom kernel driver is being stabilized.
- **Citations & References:**
  - [Microsoft Unified Write Filter (UWF) WMI Provider Reference](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-wmi-provider-reference)

---

### ADR-003: UI Framework Selection — `winsafe` (Native Win32) vs. `egui`
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  The administration console (`OpenUWF-UI.exe`) must run as a stealth background utility that presents an authentication modal upon global hotkey press (`Ctrl + Alt + Shift + U`) and displays telemetry and configuration dashboards.
- **Decision:** Select **`winsafe`** (idiomatic safe Rust wrapper for Win32 API and common controls) instead of `egui` / `eframe`.
- **Rationale & Analysis:**
  - `egui` relies on immediate-mode rendering via DirectX, OpenGL, or software WARP pipelines. In administrative contexts—such as Hyper-V Basic Sessions (VGA), Remote Desktop (RDP) sessions, or low-power kiosk hardware—immediate-mode rendering creates unnecessary GPU initialization overhead, frame redraw CPU usage, and high memory footprint.
  - `winsafe` binds directly to native Windows controls (`user32.dll`, `gdi32.dll`, `comctl32.dll` v6).
  - Native Win32 provides:
    1. **0% CPU in idle state:** Message loop (`GetMessage`) blocks cleanly until Win32 events arrive.
    2. **Sub-1MB standalone binary footprint** with zero external rendering dependencies.
    3. **Native Windows aesthetic:** Perfectly aligns with standard Windows administrative tooling (MMC, Task Manager).
    4. Seamless integration with native Win32 system APIs: `RegisterHotKey`, `Shell_NotifyIcon`, `WTSRegisterSessionNotification`.
- **Citations & References:**
  - [winsafe crate documentation (docs.rs)](https://docs.rs/winsafe/latest/winsafe/)
  - [Microsoft Win32 Controls and Common Controls Overview](https://learn.microsoft.com/en-us/windows/win32/controls/window-controls)

---

### ADR-004: Abstracted Package Lifecycle Management (Decoupling from Chocolatey)
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Earlier brainstorm designs tightly integrated Chocolatey CLI commands and BaGet LAN mirrors into the core Session 0 service.
- **Decision:** Fully abstract package and update orchestration behind a generic `MaintenanceRunner` hook interface.
- **Rationale & Analysis:**
  - Hardcoding Chocolatey and BaGet into the core Rust service introduces tight coupling, rigid CLI dependencies, and bloat into an otherwise unopinionated workstation immutability suite.
  - OpenUWF's core responsibility is workstation state immutability, reboot counters (*Thaw-for-N-Reboots*), and scheduling maintenance windows.
  - A generic `MaintenanceRunner` executes configurable script tasks (e.g., PowerShell scripts, Winget, Chocolatey, Scoop, or enterprise endpoint management agents) during a thawed window, followed by automatic re-freezing and rebooting.
- **Citations & References:**
  - [Windows Package Manager (Winget) CLI Documentation](https://learn.microsoft.com/en-us/windows/package-manager/winget/)
  - [Chocolatey CLI Reference](https://docs.chocolatey.org/en-us/choco/commands/)

---

### ADR-005: Hybrid Copy-on-Write (CoW) Overlay Architecture
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Write filters must absorb disk writes into an ephemeral overlay. Native UWF primarily relies on RAM overlays, which cause kernel bugchecks (BSOD) when write volume saturates available RAM.
- **Decision:** Implement a two-tier hybrid CoW overlay:
  - **Tier 1 (RAM Lookaside):** Non-paged pool memory allocated via `ExAllocatePool2` with `POOL_FLAG_NON_PAGED` (512 MB – 2 GB).
  - **Tier 2 (Disk Swap Overlay):** Pre-allocated contiguous file (`C:\openuwf_swap.bin`, 10–50 GB) queried via `FSCTL_GET_RETRIEVAL_POINTERS` to resolve physical LBA cluster mappings.
  - **Fail-Safe Mechanism:** D driver returns `STATUS_DISK_FULL` when Tier 2 saturates, preventing kernel memory corruption.
- **Citations & References:**
  - [Microsoft FSCTL_GET_RETRIEVAL_POINTERS Control Code](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_retrieval_pointers)
  - [ExAllocatePool2 API Reference (MSDN)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2)

---

### ADR-006: Engineering Governance, Strict TDD & Configuration-First Principle
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  High-assurance systems software spanning Ring 0 kernel space and Session 0 administrative services requires rigorous engineering discipline to prevent memory corruption, security escalation, and instability.
- **Decision:** Enforce a strict 6-stage lifecycle for all tasks:
  1. *Online Research & Citations*.
  2. *Formal Written Specification (`docs/specs/*.md`)*.
  3. *TDD (Tests written before or alongside code)*.
  4. *Implementation (Idiomatic & Safe Rust)*.
  5. *Exhaustive Verification (fmt, clippy, tests)*.
  6. *Atomic Git Commit & ADR logging*.
  - **Zero hardcoding:** Every operational parameter must be configurable.
  - **Specification Invariant:** Implementation issues are classified as defects in the specification and must be resolved at the specification layer first.

---

### ADR-007: Mutual TLS (mTLS 1.3) for Fleet Management & Remote Administration
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Earlier brainstorm sketches envisioned remote fleet commands delivered via signed UDP packets (Ed25519) and plain UDP multicast heartbeats. While signature verification validates authenticity, it fails to provide confidentiality (telemetry is broadcast in cleartext), lacks integrated session freshness and anti-replay guarantees, and struggles across routed VLAN boundaries in campus networks.
- **Decision:** Adopt **mTLS (Mutual TLS 1.3)** as the mandatory secure transport for all network fleet management and remote administrative control:
  - **Mutual Authentication:** The central fleet management console and workstation `OpenUWFService` instances authenticate mutually via X.509 certificates.
  - **Zero Trust & Confidentiality:** All telemetry, exam status, and remote control commands (thaw, freeze, commit, exam lockdown) are encrypted via AES-256-GCM or ChaCha20-Poly1305.
  - **Enterprise PKI Compatibility:** Integrates with Active Directory Certificate Services (AD CS) machine certificate auto-enrollment, with a fallback to standalone local Root CAs.
  - **Pure Rust Stack:** Built using `rustls` to preserve OpenUWF's zero-external-C-dependency mandate with `#![forbid(unsafe_code)]`.
  - **Local IPC Boundary:** Local Session 1 to Session 0 IPC remains strictly on Win32 Named Pipes with kernel-enforced DACLs (`SYSTEM` + `Administrators`) to prevent local socket exposure and bootstrap deadlocks.
- **Citations & References:**
  - [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
  - [rustls crate documentation (docs.rs)](https://docs.rs/rustls/latest/rustls/)
  - [Microsoft Active Directory Certificate Services (AD CS) Overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview)

---

### ADR-008: Ephemeral Two-Level Radix Tree & Non-Paged Pool Lookaside Engine (`openuwf-driver`)
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  A Volume Upper Filter driver must translate incoming 4 KB sector writes to an in-memory lookaside cache with deterministic $O(1)$ latency, minimal overhead, and zero deadlock risk. We evaluated hash maps vs. flat block arrays vs. hierarchical radix trees.
- **Decision:** Implement a **Two-Level Radix Tree** (`L1: 1,024 entries`, `L2: 1,024 entries` indexing $1,048,576$ blocks $= 4\text{ GiB}$) coupled with Non-Paged Pool allocations (`ExAllocatePool2` with tag `'FWUO'`).
- **Rationale & Analysis:**
  - Standard hash maps (`HashMap`, `BTreeMap`) introduce dynamic rehashing, memory fragmentation, unpredictable lookup latency, and lock contention at high I/O queue depths.
  - A flat pre-allocated array of 1,048,576 pointers would consume 8 MB of non-paged kernel pool immediately on startup, even on idle or freshly booted systems.
  - The Two-Level Radix Tree divides the 64-bit `BlockIndex` into `L1_IDX = (BlockIndex >> 10) & 0x3FF` and `L2_IDX = BlockIndex & 0x3FF`. Level 2 tables are allocated on-demand upon the first write to a block in that range.
  - Total metadata overhead is under 8 MB for 4 GB of overlay capacity.
  - Rollback is instantaneous ($O(1)$) by simply dropping the Level 1 root pointers and freeing allocated tables, leaving physical disk blocks 100% pristine with zero disk-zeroing I/O penalty.
  - If overlay capacity is reached, incoming write IRPs fail gracefully with `STATUS_DISK_FULL`, strictly preventing kernel pool exhaustion or bugchecks.
- **Citations & References:**
  - [docs/specs/05-driver-ram-overlay-poc.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/05-driver-ram-overlay-poc.md)
  - [Microsoft Storage Filter Drivers Architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)
  - [Microsoft ExAllocatePool2 Reference](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2)

---

### ADR-009: Sharded `EX_SPIN_LOCK` + `LOOKASIDE_LIST_EX` Overlay Index (Superseding Custom SMR/SIMD ART)
- **Date:** 2026-11-24 (Revised: 2026-11-25)
- **Status:** Accepted (Revised)
- **Context:**
  Modern NVMe workloads exceed 1M IOPS across 16–64 cores, causing single-spinlock contention at `DISPATCH_LEVEL`. An initial design (Arctic Lock-Free ART) proposed wait-free pointer traversal with background `SLIST_HEADER` reclamation and SSE4.2/AVX2 `_mm_cmpeq_epi8` in `Node16`. Architectural audit revealed three kernel soundness hazards: (1) flushing `SLIST_HEADER` without an epoch/RCU grace period causes Use-After-Free BSODs when a `PASSIVE_LEVEL` `IRP_MJ_READ` is preempted mid-traversal; (2) SSE/AVX instructions in Windows x64 kernel mode corrupt FPU/SIMD state unless wrapped in `KeSaveExtendedProcessorState` per hop; (3) per-block `ExAllocatePool2` calls serialize on `ntoskrnl` global pool locks.
- **Decision:** Replace the custom SMR/SIMD ART with a **Sharded Radix/Hash Table** guarded by Windows **`EX_SPIN_LOCK`** (`ExAcquireSpinLockShared` / `ExAcquireSpinLockExclusive`, valid at `DISPATCH_LEVEL`) and backed by **`LOOKASIDE_LIST_EX`** for pre-allocated 4 KB non-paged blocks:
  - **Multi-Core Read Scaling:** `ExAcquireSpinLockShared` permits concurrent reader access across shards without mutual exclusion between readers, and sharding (e.g., 64 or 256 shards keyed by LBA) minimizes writer contention.
  - **Zero SMR UAF & Zero Illegal SIMD:** Standard lifetime rules under `EX_SPIN_LOCK` guarantee memory safety without deferred reclamation races or FPU state corruption.
  - **O(1) Slab Allocation:** `LOOKASIDE_LIST_EX` provides per-CPU lockless allocation/freeing for fixed 4 KB `Tier1` blocks and index nodes.
- **Citations & References:**
  - [docs/specs/07-lockfree-adaptive-radix-overlay.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/07-lockfree-adaptive-radix-overlay.md)
  - [Microsoft Learn: ExAcquireSpinLockShared](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockshared)
  - [Microsoft Learn: ExInitializeLookasideListEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializelookasidelistex)

---

### ADR-010: Hybrid Storage Overlay, Direct-to-Disk Spillover & Boot Superblock Persistence
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Restricting write filter overlays purely to RAM limits protection duration and causes out-of-memory panics on write-heavy workloads. Furthermore, supporting multi-reboot maintenance windows (*Thaw-for-N-Reboots*) requires persistent state that survives system restarts even while the filesystem is frozen.
- **Decision:** Implement a **Two-Tier Hybrid Storage Overlay** coupled with a **Persistent Boot Superblock** in Sector 0 of the Tier 2 swap file:
  - **Tier 1 (RAM Lookaside):** Ephemeral 4 KB block cache in Non-Paged Pool memory.
  - **Tier 2 (Disk Swap Extents):** Contiguous physical sector extents allocated via `FSCTL_GET_RETRIEVAL_POINTERS` ($0\text{x00090073}$) from `%SystemDrive%\openuwf_swap.bin`.
  - **Filesystem Bypass via `SL_OVERRIDE_VERIFY_VOLUME`:** Spilled dirty blocks are written directly to underlying physical storage sectors below `ntfs.sys`, eliminating recursion and filesystem deadlocks.
  - **Persistent Boot Superblock:** 512-byte header at physical Sector 0 of the swap file storing `magic` (`0x4F555746_53544154`), generation counter, active state, thaw countdown, and CRC32 checksum.
  - **Fast Startup & Hibernation Suppression:** Windows Fast Startup (`HiberbootEnabled = 0`) is suppressed and `IRP_MJ_POWER` hibernation requests are failed with `STATUS_NOT_SUPPORTED` ($0\text{xC00000BB}$) on frozen systems to ensure true clean-slate reboots.
- **Citations & References:**
  - [docs/specs/06-hybrid-overlay-and-boot-immutability.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/06-hybrid-overlay-and-boot-immutability.md)
  - [Microsoft FSCTL_GET_RETRIEVAL_POINTERS Documentation](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_retrieval_pointers)
  - [Microsoft Storage Volumes Class GUID](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/system-defined-device-setup-classes-available-to-vendors)

---

### ADR-011: Decoupled WMI Provider Architecture (`root\openuwf`) for Enterprise CIM Compatibility
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Enterprise workstation lifecycle management systems (Intune, SCCM, Group Policy, and PowerShell automation) depend on WMI/CIM providers. On Windows Pro and Home editions, Microsoft does not install the native UWF WMI provider (`root\standardcimv2\embedded`). We evaluated registering a standard in-process COM DLL provider under WMI worker host (`Wmiprvse.exe`) versus embedding a **Decoupled WMI Provider** directly within the Session 0 system service (`OpenUWFService.exe`).
- **Decision:** Implement a **Decoupled WMI Provider** (`HostingModel = "Decoupled:Com"`) registered in namespace **`root\openuwf`** using `IWbemDecoupledRegistrar`:
  - **Process Lifetime Control:** The provider is instantiated and unregistered dynamically by `OpenUWFService.exe`, eliminating `Wmiprvse.exe` idle termination and startup latency.
  - **In-Memory Driver Dispatch:** Eliminates cross-process COM hops between worker hosts and services; queries are resolved directly via in-memory backend traits and kernel IOCTLs.
  - **1:1 Native Class Parity:** Compiles `mof/openuwf.mof` publishing identical class schemas (`UWF_Filter`, `UWF_Volume`, `UWF_Overlay`), allowing existing administrative scripts to transition seamlessly by retargeting `-Namespace root\openuwf`.
  - **Role-Based Security:** Enforces namespace SDDL (read-only for Authenticated Users, full execution restricted to Administrators and SYSTEM) and performs runtime client token elevation checks in `ExecMethodAsync`.
- **Citations & References:**
  - [docs/specs/08-decoupled-wmi-provider.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/08-decoupled-wmi-provider.md)
  - [Microsoft Learn: IWbemDecoupledRegistrar Interface](https://learn.microsoft.com/en-us/windows/win32/api/wbemprov/nn-wbemprov-iwbemdecoupledregistrar)
  - [Microsoft Learn: Provider Hosting and Security](https://learn.microsoft.com/en-us/windows/win32/wmisdk/provider-hosting-and-security)
  - [Microsoft Learn: UWF WMI Provider Reference](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/mt592150(v=win.10))

---

### ADR-012: Generalized Workstation Lockdown Framework & Profile-Driven Containment
- **Date:** 2026-11-24
- **Status:** Accepted
- **Context:**
  Restricting runtime environments (e.g. academic exams, public library kiosks, secure dev sandboxes, banking terminals) has traditionally been implemented as monolithic, hardcoded utilities (e.g. "Exam Mode"). Such tools suffer from domain inflexibility, hardcoded parameters, and bypasses via unmonitored subsystems (WSL2, Hyper-V, secondary displays, DoH/DoT).
- **Decision:** Architect a **Generalized Workstation Lockdown Framework** decomposed into **eight orthogonal enforcement subdomains**:
  1. **Network Containment Engine:** WFP Layer 3/4 firewall, destination whitelisting, DoH/DoT drop, LAN peer-to-peer isolation (LLMNR, NetBIOS, mDNS drop), VPN/proxy drop.
  2. **Peripheral & Hardware Policy Engine:** PnP `USBSTOR` blocking, single display enforcement (secondary monitor/capture card blanking), Bluetooth OBEX/PAN block, print spooler suppression.
  3. **Process Sentinel & Containment Engine:** Allowlist/denylist modes, anti-virtualization (WSL/Hyper-V/Sandboxie suppression), kiosk process auto-respawn watchdog.
  4. **Desktop Shell & User Input Engine:** Low-level keyboard hook (`WH_KEYBOARD_LL`) suppressing system shortcuts, policy registry enforcements (`DisableTaskMgr`, `HideFastUserSwitching`), `SetWindowDisplayAffinity(WDA_MONITOR)` anti-capture, clipboard clearing on focus loss.
  5. **Environmental & Hardware Privacy Guard:** Core Audio microphone muting, power/sleep suppression (`SetThreadExecutionState`), pre-flight compliance check engine (`ouwfctl lock check`).
  6. **Ephemeral Workspace Ingress/Egress Engine:** Dynamic scratchpad directory, starter asset seeding, post-session encrypted packaging and submission before reboot wipe.
  7. **System Update Containment Engine:** Service Control Manager interception (`wuauserv`, `UsoSvc`, `BITS`, `DoSvc` suppression), AU registry policies (`NoAutoUpdate`, `NoAutoRebootWithLoggedOnUsers`) preventing overlay bloat, bandwidth starvation, and mid-session reboots.
  8. **Session State Machine & Security Telemetry:** Transition lifecycle (`Unlocked`, `Validating`, `Locked`, `BreakGlass`, `Terminating`), countdown timers, break-glass authentication (proctor PIN/TOTP), tamper-evident audit ledger.
  All configurations are declaratively specified via typed `LockdownProfile` models conforming to the **Zero Hardcoding Mandate**.
- **Citations & References:**
  - [docs/specs/09-workstation-lockdown-framework.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/09-workstation-lockdown-framework.md)
  - [Microsoft Learn: Windows Filtering Platform (WFP)](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)
  - [Microsoft Learn: SetWindowDisplayAffinity](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity)
  - [Microsoft Learn: SetThreadExecutionState](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate)
  - [Microsoft Learn: Configure Automatic Updates using Registry](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings#configure-automatic-updates-by-editing-the-registry)

---

### ADR-013: Hybrid Filesystem Minifilter (`FltMgr`) + Volume Overlay Architecture
- **Date:** 2026-11-25
- **Status:** Accepted (Amends ADR-001 & ADR-010)
- **Context:**
  A pure Volume Upper Filter operating below `ntfs.sys` only observes block-level `(StartingOffset, Length)` I/O and has no visibility into file paths, directories, `$MFT`, `$Bitmap`, `$LogFile`, or `$I30` indexes. Attempting to implement `AddExclusion` or `CommitFile` / `CommitFileDeletion` via user-mode `FSCTL_GET_RETRIEVAL_POINTERS` and raw LBA passthrough causes NTFS metadata split-brain on reboot, fails on directory exclusions, and breaks when files grow or are replaced. Additionally, overwriting `StorageVolume\UpperFilters` deletes `volsnap` (VSS) and `fvevol` (BitLocker), and 512-byte unaligned superblock I/O fails on 4Kn drives.
- **Decision:** Adopt the **Hybrid Minifilter + Volume Overlay** architecture (matching Microsoft `uwfflt.sys` / `uwfs.sys`):
  1. **Filesystem Minifilter Layer (`FltRegisterFilter`):** Handles path-based file/directory exclusions (`AddExclusion`) and synchronous live file/deletion commits (`CommitFile`, `CommitFileDeletion`) cleanly above `ntfs.sys`, ensuring NTFS metadata and data remain consistent.
  2. **Volume Overlay Layer:** Preserves existing `StorageVolume\UpperFilters` (`volsnap`, `fvevol`) by appending/prepending `openuwf`, matches `LowerDeviceObject->DeviceType`, handles `IRP_MN_REMOVE_DEVICE` / `IRP_MN_SURPRISE_REMOVAL`, and restricts `IRP_MJ_POWER` suppression strictly to `IRP_MN_SET_POWER` + `PowerSystemHibernate`.
  3. **Boot-Phase State & 4K Alignment:** Boot-critical parameters (`next_enabled`, `thaw_reboots_remaining`, swap extent configuration) are stored in `HKLM\SYSTEM\CurrentControlSet\Services\openuwf\Parameters` (readable at `SERVICE_BOOT_START` before NTFS mounts) paired with 4K-aligned A/B dual-slot CRC32 superblocks.
- **Citations & References:**
  - [Microsoft Learn: File System Minifilter Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/file-system-minifilter-drivers)
  - [Microsoft Learn: Unified Write Filter (UWF) Architecture](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/)

---

### ADR-014: Isolated Win32 FFI (`openuwf-win32`), Token Impersonation, Session 0/1 Split & `ConfigStore`
- **Date:** 2026-11-25
- **Status:** Accepted
- **Context:**
  Audit of Specs 01–04 and 08–09 revealed: (1) `#![forbid(unsafe_code)]` cannot coexist with direct `windows` crate FFI calls in `openuwf-service`/`openuwf-ui`; (2) `OpenUWFService.exe` runs in Session 0 (`SYSTEM`) and therefore cannot install `WH_KEYBOARD_LL` hooks, clear Session 1 clipboards, write `HKCU` for interactive users, or call `SetWindowDisplayAffinity` on foreign windows; (3) Named Pipe SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)` blocks non-admin UI clients while making static `--password` hashes redundant for elevated `ouwfctl`; (4) `OpenUwfService` lacked persistent TOML configuration loading/saving (`ConfigStore`).
- **Decision:**
  1. **FFI Isolation:** Move all user-mode Win32/COM/WFP/SetupAPI/SCM/IOCTL FFI into `crates/openuwf-win32` (`#![deny(unsafe_code)]` + 4-point `// SAFETY:` comments), allowing `protocol`, `service`, `ctl`, and `ui` to enforce `#![forbid(unsafe_code)]`.
  2. **Authentication:** Use Windows token impersonation (`ImpersonateNamedPipeClient` + `CheckTokenMembership`) for elevated admin RPCs, separate a read-only telemetry pipe for non-admin `openuwf-ui` status display, and replace unsalted SHA-256 passphrases with Argon2id/PBKDF2 challenge-response when passphrase auth is enabled.
  3. **Session 0 / Session 1 Split:** Session 0 (`openuwf-service`) enforces WFP, PnP/USB, Process Sentinel, `HKLM`/`HKEY_USERS\<SID>` policies, Power Policy (lid-close), and `WaaSMedicSvc`/UpdateOrchestrator suppression; Session 1 (`openuwf-ui`) enforces `WH_KEYBOARD_LL`, clipboard clearing, and `WDA_MONITOR` on OpenUWF UI/watermark surfaces.
  4. **`ConfigStore` Persistence:** Resolve `config.toml` via `--config` -> `OUWF_CONFIG_PATH` -> `%ProgramData%\OpenUWF\config.toml`, store `profiles_dir` in `ServiceConfig`, and perform atomic writes + overlay exclusion/commit so configuration changes survive Frozen reboots.

---

### ADR-015: Pluggable mTLS 1.3 Fleet Management, Replay-Guarded Command Envelope & UDP Beacon
- **Date:** 2026-11-25
- **Status:** Accepted (Milestone 6 — Task 6.1)
- **Context:**
  Lab and enterprise deployments require low-overhead fleet discovery and authenticated remote orchestration (fleet-wide thaws, lockdown profile push, telemetry queries) without heavyweight agents or OpenSSL C dependencies.
- **Decision:**
  - Implement a `std::net::UdpSocket` heartbeat beacon (`UdpTelemetryBeacon`) emitting `FleetHeartbeatPacket` JSON datagrams to configurable multicast/unicast targets.
  - Wrap all remote commands in `SignedCommandEnvelope` validated by a bounded-skew `ReplayGuard` (monotonic nonce + `max_replay_skew_seconds`) and a trait-abstracted `SignatureVerifier` + `ClientCertIdentity` allowlist (`MtlsConfig.allowed_client_common_names`).
  - Keep TLS/crypto providers trait-abstracted so `rustls` + `ed25519-dalek` plug in cleanly while maintaining `#![forbid(unsafe_code)]` and deterministic offline testability.
- **Citations & References:**
  - [docs/specs/10-fleet-telemetry-and-remote-management.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/10-fleet-telemetry-and-remote-management.md)

---

### ADR-016: Unified Kernel Data Plane with Policy-Layer `ProtectionMode` (`Uwf` / `DeepFreeze`) & Driver Read/TRIM Optimizations
- **Date:** 2026-11-26
- **Status:** Accepted
- **Context:**
  Workstation deployments span two operational workflows: **UWF** (granular file/folder exclusions, WMI parity, strict RAM overlay caps) and **Deep Freeze** (zero file-exclusion path overhead, persistent **ThawSpace** volume/VHDX for user data, and `ThawForNReboots` maintenance windows). Splitting `openuwf-driver` into two separate Ring-0 CoW engines would double `Driver Verifier` and BSOD risk. Additionally, `IRP_MJ_READ` on `Frozen` volumes currently acquires `EX_SPIN_LOCK` guards even for unmodified regions, and `TRIM`/`UNMAP` handling was unspecified.
- **Decision:**
  1. Keep a **single mode-agnostic Ring-0 CoW volume filter** (`openuwf-driver`) and model `ProtectionMode` (`Uwf` | `DeepFreeze`) + `ThawSpaceConfig` as a policy layer in `openuwf-protocol` / `openuwf-service`.
  2. Add a lockless **`DirtyRegionBitmap`** fast-path in `ShardedOverlayMap` / `OverlayCache` so `IRP_MJ_READ` on untouched regions returns `PassThrough` with a single atomic load.
  3. Add **`TRIM` / `UNMAP` (`dispatch_volume_trim` + `reclaim_block_range`)** to free trimmed overlay blocks while preventing `TRIM` from corrupting the frozen base disk.
- **Citations & References:**
  - [docs/specs/11-protection-modes-and-driver-optimizations.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/11-protection-modes-and-driver-optimizations.md)
  - [Microsoft Learn: DeviceDsmAction_Trim / Storage Data Set Management](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_storage_manage_data_set_attributes)

---

### ADR-017: Two-Tier Config Security, `SYSTEM`-Only ACLs, and Deep Freeze Operator Auth Model
- **Date:** 2026-11-26
- **Status:** Accepted
- **Context:**
  Shared lab/kiosk workstations often grant local Windows accounts Administrator privileges for legacy application compatibility while reserving reboot-to-restore control for IT staff. Storing `config.toml` in MBR/VBR boot sectors is incompatible with UEFI/GPT, BitLocker, and 4Kn drives, whereas allowing passwordless local Admin bypass (`ImpersonateNamedPipeClient`) would let local Admin users unfreeze workstations without knowing the OpenUWF passphrase.
- **Decision:**
  1. **No Boot-Sector Config Storage:** Keep boot-critical driver state (~512 B) strictly in `HKLM\SYSTEM\CurrentControlSet\Services\openuwf\Parameters` + the 4K-aligned A/B `OuwfBootSuperblock` inside Block 0 of `openuwf_swap.bin`.
  2. **`SYSTEM`-Only Config Directory + `FltMgr` Self-Defense:** Lock `%ProgramData%\OpenUWF\` to `D:P(A;OICI;GA;;;SY)` (`SYSTEM`-only), encrypt secrets (`fleet.key`) with DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`), and block non-service disk writes via `openuwf-driver` `FltMgr` self-defense while `Frozen`.
  3. **Passphrase/Key Required by Default (`auth.allow_elevated_admin_bypass = false`):** In the `Shortcut → UI → Service` flow, all operators (including local Windows Administrators) must authenticate with the OpenUWF passphrase/key unless `allow_elevated_admin_bypass` is explicitly enabled.
- **Citations & References:**
  - [docs/specs/06-hybrid-overlay-and-boot-immutability.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/06-hybrid-overlay-and-boot-immutability.md)
  - [docs/specs/11-protection-modes-and-driver-optimizations.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/11-protection-modes-and-driver-optimizations.md)

---

### ADR-016: Salted PBKDF2-HMAC-SHA256 IPC Challenge-Response & Fail-Closed Auth (A-09)
- **Date:** 2026-12-01 | **Status:** Accepted
- **Decision:** Implement pure-Rust RFC 8018 PBKDF2-HMAC-SHA256 (`pbkdf2-sha256$<iters>$<salt_hex>$<dk_hex>`, default `600_000`, floor `10_000`) and domain-separated HMAC-SHA256 (`OPENUWF-IPC-AUTH-V1`) inside `openuwf_protocol::auth` (gated on `std` so `openuwf-driver` keeps zero crypto bloat). Replace unsalted `IpcRequest::Authenticate` with `RequestAuthChallenge` -> `IpcResponse::AuthChallenge` -> `IpcRequest::AuthResponse` -> `IpcResponse::Authenticated` using CSPRNG `getrandom` nonces/tokens, enforce fail-closed authentication when `configured_verifier == None`, and gate OS admin auto-bypass explicitly behind `AuthConfig.allow_elevated_admin_bypass && is_elevated_admin` via `IpcDispatcher::dispatch_with_elevation`.
- **Trade-off vs `argon2` crate:** Avoids adding external/native crate dependencies outside the offline `Cargo.lock` while maintaining OWASP-recommended 600,000-iteration salted key derivation and FIPS/NIST SP 800-132 compatibility; `PassphraseVerifier` scheme prefix permits adding `argon2id$` later without breaking config migration.
- **Citations:** RFC 8018 §5.2 (`PBKDF2`), RFC 7914 §11 test vectors, NIST SP 800-132, OWASP Password Storage Cheat Sheet.

---

### ADR-017: Bounded Extent Splits (`MAX_EXTENT_SECTORS`) & CI Clippy/Fuzz Parity (A-10)
- **Date:** 2026-12-01 | **Status:** Accepted
- **Decision:** Bound single `calculate_block_extents` splits in `openuwf_driver::radix` to `MAX_EXTENT_SECTORS = 131_072` (64 MiB / 16,384 4 KB blocks max, matching safe kernel Non-Paged Pool bounds well above typical Windows storage SRB `MaximumTransferLength`), returning an empty `Vec` for non-overflowing huge counts instead of attempting multi-GB `Vec::with_capacity` allocations; update `fuzz_ipc_framing.rs` to use `decode_header`/`decode_payload` and wire `cargo clippy -- -D warnings` into `.github/workflows/ci.yml`.
- **Rationale:** Prevents libFuzzer OOM aborts in `fuzz_block_extents.rs` and Ring 0 Non-Paged Pool exhaustion from oversized sector counts while aligning `fuzz_ipc_framing.rs` with the actual `openuwf-protocol` API.

---

### ADR-018: WinSafe 0.0.29 Safe API Parity & `ActiveTab::WorkstationLockdown` (A-11)
- **Date:** 2026-12-01 | **Status:** Accepted
- **Decision:** Align `openuwf-ui/src/window.rs` with `winsafe 0.0.29` while preserving crate-wide `#![forbid(unsafe_code)]`: construct `co::MOD` and `co::VK` via safe bitflag/constant lookup tables instead of `unsafe from_raw()`, handle `WM_HOTKEY` via `GuiEventsWindow::wm(co::WM::HOTKEY, ...)`, return `AnyResult<()>` from `wm_destroy`, call `winsafe::PostQuitMessage(0)`, respect `UiConfig.stealth_mode` (`co::WS::VISIBLE` + `co::SW::HIDE`/`SHOW`), validate `UiConfig` before window startup, and rename `ActiveTab::ClassroomExam` to `ActiveTab::WorkstationLockdown`.
- **Verification Scope:** Every Windows API symbol/signature was verified against cached `winsafe-0.0.29` crate sources on Linux; full MSVC target compilation executes in CI `windows-build` (`x86_64-pc-windows-msvc`).

---

### ADR-019: PowerShell 5.1 StrictMode, Restricted Deployment ACLs & `StorageVolume` INF Policy (A-12)
- **Date:** 2026-12-01 | **Status:** Accepted
- **Decision:** Join native CLI output arrays (`@($raw) -join [Environment]::NewLine`) and inspect `PSObject.Properties` in `OpenUWF.psm1` for Windows PowerShell 5.1 + `StrictMode` compatibility, eliminate `$args` automatic variable shadowing (`$cmdArgs`), pipe optional `[SecureString]` passphrases strictly via `--password-stdin`, anchor `Install-OpenUwf.ps1` paths via `$PSScriptRoot`, apply SID-based `icacls.exe /inheritance:r` ACLs (`*S-1-5-18`, `*S-1-5-32-544`) to `$DataDir`/`$InstallDir`, enforce `$LASTEXITCODE` checks in `Enable-TestLab.ps1`, and document non-destructive `StorageVolume\UpperFilters` (`{71A27CDD-812A-11CF-BEC7-08002BE2092F}`) append and pre-uninstall removal rules inside `deploy/openuwf.inf`.

---

### ADR-020: Specification Synchronization & Explicit Batch 5 Boundary Tagging (A-13)
- **Date:** 2026-12-01 | **Status:** Accepted
- **Decision:** Reconcile Specs 01, 02, 04, 06, 08, 09, and 10 with the verified host/mock Rust codebase (exact struct fields, defaults, discriminants, IOCTL layouts, IPC/WMI/lockdown/fleet contracts) and label unimplemented Windows/WDK FFI integrations explicitly as `[Deferred: Batch 5 / R-03]` or `[Deferred: Batch 5 / R-04]` (with remaining WMI cleanups tracked under `A-15`).
- **Rationale:** Satisfies Specification Invariant #4 ("Ground Truth Principle") by eliminating stale design drafts (`ExamConfig`, `SetExamMode`, `IpcResponse::LockdownApplied`, 4K A/B superblock claims) from normative specs.

---

### ADR-021: Zero User-Mode Panic Unwraps & WMI Dispatcher Parity Cleanup (A-15)
- **Date:** 2026-12-02 | **Status:** Accepted
- **Decision:** Eliminate all 99 production `.unwrap()` calls across `openuwf-service` (`dispatcher.rs`, `backend/mod.rs`, `lockdown/*.rs`) and `openuwf-ui` (`state.rs`) using typed mutex/RwLock error mappers (`lock_state`, `read_guard`/`write_guard`, `lock_checked`) for `Result`-returning security paths and `lock_unpoisoned` for non-fallible status/telemetry accessors, confirming zero `.unwrap()` / `.expect()` across all 4 user-mode crates (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, `openuwf-ui`). Simultaneously close remaining `OpenUwfWmiDispatcher` contract gaps in `docs/specs/08-decoupled-wmi-provider.md`, `backend/mod.rs`, and `wmi/mod.rs`: unprotect all volumes in `UWF_Filter.ResetSettings`, dispatch `UWF_Volume.CommitFileDeletion` via `WriteFilterBackend::commit_file_deletion`, fail closed with `WBEM_E_FAILED` when `OpenUWF_Lockdown` methods lack an attached coordinator, parse JSON/TOML/`ProfileRepository`/named profile payloads cleanly while rejecting malformed JSON/TOML, and enforce strict boolean `CurrentSession=` and `"X"` / `"X:"` `DriveLetter` parsing.
- **Rationale:** Eliminates lock-poisoning crash vectors in privileged Session 0 service and Session 1 UI controllers and brings `OpenUwfWmiDispatcher` into full parity with `mof/openuwf.mof` and Spec 08 prior to Batch 5 Windows/WDK integration.

---

### ADR-022: Portable `OpenUwfDriverBackend` & Dual-Pipe IPC Adapter Seams (`A-16a`)
- **Date:** 2026-12-02 | **Status:** Accepted
- **Decision:** Partition `A-16` (`R-03`) into host-verified portable seams (`A-16a`) and Windows-toolchain `#[cfg(windows)]` FFI (`A-16b`). Author `docs/specs/12-win32-ffi-and-service-adapters.md` citing MSDN APIs and 4-point `// SAFETY:` contracts, then implement `#![forbid(unsafe_code)]` portable adapters: `OpenUwfDriverBackend` over `DriverIoctlTransport` (explicit little-endian `IOCTL_OUWF_*` wire codecs with fail-closed magic/version/NTSTATUS validation), `IpcPipeServer` enforcing `IpcEndpointRole::Telemetry` non-privileged isolation and pre-allocation `max_frame_size_bytes` caps, `transact_over_stream` client framing extraction in `openuwf-ctl`, `ServiceBackendKind::Driver` wiring in `OpenUwfService::new_with_backend`, and `WindowsUpdateController::with_home_sku_hardening()` (`WaaSMedicSvc` + `UpdateOrchestrator`/`WaaSMedic` tasks).
- **Rationale:** Enables deterministic compilation and integration testing of IOCTL marshaling and dual-pipe security boundaries on Linux without introducing unverified `#[cfg(windows)]` `unsafe` FFI code until an MSVC/Windows target toolchain is attached (`A-16b`).

---

### ADR-023: Audited `windows-sys 0.61.2` Power & IOCTL/FSCTL Shims (`A-16b.1`)
- **Date:** 2026-12-03 | **Status:** Accepted
- **Decision:** Implement the first Batch 5 native Windows FFI slice (`A-16b.1`) inside `crates/openuwf-win32` (`#![deny(unsafe_code)]`) using `[target.'cfg(windows)'.dependencies] windows-sys = "0.61.2"` (already pinned in `Cargo.lock` alongside `windows-service`), backing all `#[cfg(windows)]` `unsafe` calls with explicit 4-point `// SAFETY:` comments, RAII `OwnedHandle` (`CloseHandle` on `Drop`), zero `unsafe impl Send/Sync` (via `Mutex<OwnedHandle>` integer handle slot), and safe `#![forbid(unsafe_code)]` service adapters:
  - `power.rs`: `SetThreadExecutionState`, `ShutdownConfig`, `initiate_system_shutdown` (`OpenProcessToken` + `LookupPrivilegeValueW(SE_SHUTDOWN_NAME)` + `AdjustTokenPrivileges` checked via `GetLastError() == 0`, followed by `InitiateSystemShutdownExW`).
  - `ioctl.rs`: `Win32DeviceHandle` (`CreateFileW` + `DeviceIoControl` with explicit capacity bounds and clamped `bytes_returned`) and `FsctlRetrievalPointers` (`FSCTL_GET_RETRIEVAL_POINTERS` + `GetDiskFreeSpaceW`) built atop pure cross-platform C-ABI `parse_retrieval_pointers_buffer` and checked `cluster_extents_to_lba_extents`.
  - `openuwf-service` safe adapters (`#![forbid(unsafe_code)]`): `Win32DriverIoctlTransport` + `OpenUwfService::new_win32_driver`, `OverlayWatchdog::trigger_critical_reboot`, and `Win32ThawSpaceManager::query_file_lba_extents`.
- **Verification Scope:** All pure validation, UTF-16 encoding guards, NTSTATUS mappings, C-ABI `RETRIEVAL_POINTERS_BUFFER` parsers, non-Windows `STATUS_NOT_SUPPORTED` parity, and safe service adapters pass on Linux (`347` tests total: `280` user-mode + `67` driver); `#[cfg(windows)]` FFI compilation and execution await the Windows CI workflow (`windows-build`).
- **Citations:** Microsoft Docs (`SetThreadExecutionState`, `InitiateSystemShutdownExW`, `AdjustTokenPrivileges`, `CreateFileW`, `DeviceIoControl`, `FSCTL_GET_RETRIEVAL_POINTERS`, `RETRIEVAL_POINTERS_BUFFER`, `GetDiskFreeSpaceW`); `docs/specs/12-win32-ffi-and-service-adapters.md` §6.1.

---

### ADR-024: Audited SDDL Named Pipes, `RevertToSelf` Impersonation & `WaitNamedPipeW` Client (`A-16b.2`)
- **Date:** 2026-12-03 | **Status:** Accepted
- **Decision:** Implement `crates/openuwf-win32/src/pipe.rs` (`windows-sys 0.61.2` with `Win32_Security_Authorization` and `Win32_System_Pipes`) providing:
  - `Win32NamedPipeListener` / `Win32NamedPipeServerInstance` / `Win32NamedPipeConnection` wrapping `ConvertStringSecurityDescriptorToSecurityDescriptorW(SDDL_REVISION_1)` (freed via RAII `LocalFree`), `CreateNamedPipeW` (`PIPE_ACCESS_DUPLEX | PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS`), `ConnectNamedPipe`, `DisconnectNamedPipe` on `Drop`, and `std::io::Read + Write` (mapping `ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA` to clean `Ok(0)` EOF).
  - `Win32NamedPipeConnection::is_client_elevated_admin` wrapping `ImpersonateNamedPipeClient` in an unconditional RAII `RevertToSelf` guard and verifying `OpenThreadToken` (`openasself = 1`) + `CheckTokenMembership(WinBuiltinAdministratorsSid)`.
  - `Win32NamedPipeClient` implementing `WaitNamedPipeW` + `CreateFileW` timeout-bounded retry and `std::io::Read + Write`.
  - Wire safe adapters cleanly while keeping `openuwf-service` and `openuwf-ctl` on `#![forbid(unsafe_code)]`: `IpcPipeServer::new_win32_listener` / `serve_win32_connection` (forcing `is_admin = false` on `IpcEndpointRole::Telemetry`), and `NamedPipeTransport::transact` (`#[cfg(windows)]`) via `[target.'cfg(windows)'.dependencies] openuwf-win32` + shared `timeout_secs_to_ms` validation.
- **Verification Scope:** All config validation, timeout conversion, listener config parity, non-Windows `STATUS_NOT_SUPPORTED` contracts, and cross-crate IPC framing pass on Linux (`352` tests total: `285` user-mode + `67` driver); `#[cfg(windows)]` loopback pipe + SDDL + impersonation test (`test_win32_named_pipe_windows_loopback_echo_and_impersonation`) awaits `windows-build` CI.
- **Citations:** Microsoft Docs (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateNamedPipeW`, `ConnectNamedPipe`, `ImpersonateNamedPipeClient`, `RevertToSelf`, `OpenThreadToken`, `CheckTokenMembership`, `WaitNamedPipeW`, `PIPE_REJECT_REMOTE_CLIENTS`); `docs/specs/12-win32-ffi-and-service-adapters.md` §6.2.

---

### ADR-025: Audited `VirtDisk.dll` Fixed-VHDX Shims & `Win32ThawSpaceManager` (`A-16b.3`)
- **Date:** 2026-12-03 | **Status:** Accepted
- **Decision:** Implement `crates/openuwf-win32/src/vhd.rs` (`windows-sys 0.61.2` `Win32_Storage_Vhd`) providing `VirtualDiskConfig`, pure UTF-16 `parse_utf16_path_buffer`, and RAII `VirtualDiskHandle` (`Send + Sync` via `Mutex<OwnedHandle>`, `CloseHandle` on `Drop`) wrapping `CreateVirtualDisk` (`VIRTUAL_STORAGE_TYPE_DEVICE_VHDX` + `CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION` Fixed VHDX), `OpenVirtualDisk`, `AttachVirtualDisk` (`ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`), `DetachVirtualDisk`, and `GetVirtualDiskPhysicalPath`; add `ERROR_FILE_EXISTS` (`80 -> 0xC000_0035`) to `map_win32_error_to_ntstatus`; and wire `Win32ThawSpaceManager` (`crates/openuwf-service/src/thaw_space.rs`, `#![forbid(unsafe_code)]`) for idempotent `provision`, `attach` + `FSCTL_GET_RETRIEVAL_POINTERS` LBA resolution, `detach`, and `status`.
- **Verification Scope:** `openuwf-win32` passes `cargo clippy --no-deps --all-targets -- -D warnings` with zero warnings, and all `358` host tests (`291` user-mode + `67` driver) pass on Linux; `#[cfg(windows)]` `VirtDisk.dll` calls await `windows-build` CI / Windows VM verification.
- **Citations:** Microsoft Docs (`CreateVirtualDisk`, `OpenVirtualDisk`, `AttachVirtualDisk`, `DetachVirtualDisk`, `GetVirtualDiskPhysicalPath`, `CREATE_VIRTUAL_DISK_PARAMETERS`); `docs/specs/11-protection-modes-and-driver-optimizations.md` §2.3; `docs/specs/12-win32-ffi-and-service-adapters.md` §6.3.

---

### ADR-026: Audited `IWbemDecoupledRegistrar` COM Provider Bridge (`A-16b.4`)
- **Date:** 2026-12-03 | **Status:** Accepted
- **Decision:** Implement `crates/openuwf-win32/src/wmi.rs` (`windows-sys 0.61.2` `Win32_System_Com`, `Win32_System_Ole`, `Win32_System_Variant`, `Win32_System_Wmi`) using SDK-verified `#[repr(C)]` COM vtables (`wbemcli.h` / `wbemprov.h`) and verified IIDs (`IWbemDecoupledRegistrar`, `IWbemProviderInit`, `IWbemProviderInitSink`, `IWbemServices`, `IWbemObjectSink`, `IWbemClassObject`):
  - `Win32WmiRegistrar::register` initializes MTA COM (`COINIT_MULTITHREADED` with RAII `CoUninitialize` ownership guard), activates `WbemDecoupledRegistrar` (`CLSCTX_INPROC_SERVER`), registers `OpenUwfWmiProvider` under `cfg.namespace`, isolates `Initialize` / `CreateInstanceEnumAsync` / `GetObjectAsync` / `ExecMethodAsync` inside `std::panic::catch_unwind` boundaries, and enforces `CoImpersonateClient` + RAII `CoRevertToSelf` + shared `handle::is_current_thread_token_admin` (`WinBuiltinAdministratorsSid`) on `ExecMethodAsync`.
  - Wire `impl WmiProviderHandler for OpenUwfWmiDispatcher` + `register_win32_provider` in `crates/openuwf-service/src/wmi/mod.rs` (`#![forbid(unsafe_code)]`) matching exact `mof/openuwf.mof` property names (`WarningThresholdPercent`, `CriticalRebootThresholdPercent`, `Protected`), and deduplicate `is_current_thread_token_admin` across `pipe.rs` and `wmi.rs`.
- **Verification Scope:** `openuwf-win32` passes `cargo clippy --no-deps --all-targets -- -D warnings` with zero warnings, and all `364` host tests (`297` user-mode + `67` driver) pass on Linux; `#[cfg(windows)]` COM activation awaits `windows-build` CI / Windows VM testing.
- **Citations:** Microsoft Docs (`IWbemDecoupledRegistrar`, `IWbemProviderInit`, `IWbemServices`, `CoInitializeEx`, `CoImpersonateClient`); `docs/specs/08-decoupled-wmi-provider.md`; `docs/specs/12-win32-ffi-and-service-adapters.md` §6.4.

---

### ADR-027: Audited Workstation Lockdown FFI Shims (`A-16b.5`)
- **Date:** 2026-12-03 | **Status:** Accepted
- **Decision:** Implement `crates/openuwf-win32/src/lockdown.rs` (`windows-sys 0.61.2` across WFP, cfgmgr32, Display, Process/CPUID, SCM/Registry, User32 clipboard/affinity/`WH_KEYBOARD_LL`) and wire safe explicit enforcement adapters in `crates/openuwf-service/src/lockdown/*.rs` and `crates/openuwf-ui/src/window.rs` while keeping `#![forbid(unsafe_code)]` across both crates:
  - Dynamic WFP session (`WfpSessionHandle` / `FWPM_SESSION_FLAG_DYNAMIC`) + `FwpmFilterAdd0`/`FwpmFilterDeleteById0` (`WfpNetworkContainmentEngine::install_live_wfp_rules`).
  - PnP device enable/disable (`CM_Locate_DevNodeW` + `CM_Disable_DevNode`/`CM_Enable_DevNode`) + `SetDisplayConfig(SDC_APPLY | SDC_TOPOLOGY_INTERNAL)` (`PnpPeripheralControlEngine`).
  - PID-guarded `TerminateProcess` (rejecting PIDs `0` and `4` upfront) + safe x86_64 `core::arch::x86_64::__cpuid` hypervisor detection (`ProcessSentinel`).
  - RAII `OpenSCManagerW` / `ChangeServiceConfigW` + `HKEY_LOCAL_MACHINE` `REG_DWORD` / `RegDeleteValueW` guards (`WindowsUpdateController`).
  - RAII `OpenClipboard`/`EmptyClipboard`/`CloseClipboard`, `SetWindowDisplayAffinity` (wired into `ApplicationWindow::wm_create`), and `LowLevelKeyboardHookGuard` (`WH_KEYBOARD_LL` / `UnhookWindowsHookEx`).
- **Verification Scope:** `openuwf-win32` passes `cargo clippy --no-deps --all-targets -- -D warnings` with zero warnings, and all `371` host tests (`304` user-mode + `67` driver) pass on Linux; `#[cfg(windows)]` OS calls await `windows-build` CI / Windows VM verification.
- **Citations:** Microsoft Docs (`FwpmEngineOpen0`, `CM_Disable_DevNode`, `SetDisplayConfig`, `TerminateProcess`, `ChangeServiceConfigW`, `RegSetValueExW`, `SetWindowsHookExW`, `SetWindowDisplayAffinity`); `docs/specs/09-workstation-lockdown-framework.md`; `docs/specs/12-win32-ffi-and-service-adapters.md` §6.5.

---

## ADR-028: Isolated Win32 SCM Dispatcher & Console Control Bridge (`A-16b.6`)

- **Date:** 2026-12-03
- **Status:** Accepted
- **Context:** `crates/openuwf-service/src/main.rs` enforces `#![forbid(unsafe_code)]`, whereas `windows-service::define_windows_service!` expands internally to `unsafe` FFI wrapper parsing (`parse_service_arguments`), and console shutdown (`--console`) requires Win32 `SetConsoleCtrlHandler` on Windows.
- **Decision:** Move the `windows-service` Windows dependency into `crates/openuwf-win32` (`#![deny(unsafe_code)]`), implement `scm.rs` (`ScmServiceConfig`, `run_windows_service`, `ConsoleCtrlHookGuard`, `wait_for_stop_signal`, `is_stop_console_ctrl_event`), and wire `openuwf-service/src/main.rs` exclusively to safe `openuwf_win32::scm` primitives.
- **Consequences:**
  - `openuwf-service` preserves `#![forbid(unsafe_code)]` with zero `unsafe` macro leakage.
  - Console `--console` mode installs an RAII `ConsoleCtrlHookGuard` (supporting `CTRL_C_EVENT`, `CTRL_BREAK_EVENT`, `CTRL_CLOSE_EVENT`, `CTRL_SHUTDOWN_EVENT`) while Windows SCM mode dispatches `StartPending` -> `Running` -> `StopPending` -> `Stopped` transitions deterministically with explicit `ServiceExitCode` reporting.
- **Citations:** `windows-service 0.8` (`define_windows_service!`, `service_dispatcher`, `service_control_handler`, `ServiceStatus`); Microsoft Docs (`SetConsoleCtrlHandler`, `HandlerRoutine`); `docs/specs/12-win32-ffi-and-service-adapters.md` §6.6.

---

## ADR-029: Workspace-Wide Clippy `1.100.0` Remediation Preserving Spec 09/10 DTO Contracts

- **Date:** 2026-12-03
- **Status:** Accepted
- **Context:** Rust `1.100.0` `cargo clippy --workspace --all-targets -- -D warnings` flagged pre-existing lints across `openuwf-protocol`, `openuwf-ctl`, `openuwf-service`, `openuwf-ui`, and `openuwf-driver` (`derivable_impls`, `manual_strip`, `collapsible_if`, `chunks_exact_to_as_chunks`, `manual_div_ceil`, `unnecessary_map_or`, `manual_is_multiple_of`, `declare_interior_mutable_const`, `needless_range_loop`, `op_ref`, `missing_safety_doc`, `field_reassign_with_default`, `too_many_arguments`, `type_complexity`, and `large_enum_variant`).
- **Decision:** Remediate every lint idiomatically without altering spec-defined public APIs: derive `Default` where applicable, use safe iterators/`strip_prefix`/`strip_suffix`/`as_chunks`/`div_ceil`/`is_none_or`/`is_multiple_of`/`core::array::from_fn`, document kernel `# Safety` invariants on `driver_entry`/`driver_unload`/`add_device`/`driver_dispatch`, refactor `field_reassign_with_default` to struct-update `..Default::default()` initializers, and retain unboxed `LockdownProfile` variants on `IpcResponse::LockdownStatus` and `RemoteFleetCommand::ApplyLockdown` via targeted `#[allow(clippy::large_enum_variant)]` rather than changing Spec 09/10 public DTO field types.
- **Consequences:**
  - Full CI-equivalent `cargo clippy --workspace --exclude openuwf-driver --all-targets -- -D warnings` and `cargo clippy -p openuwf-driver --all-targets -- -D warnings` pass with `0` warnings.
  - All `376` workspace tests (`309` user-mode + `67` driver) continue to pass without downstream API breakage.
- **Citations:** `docs/specs/09-workstation-lockdown-framework.md`; `docs/specs/10-fleet-telemetry-and-remote-management.md`; `crates/openuwf-driver/src/entry.rs`; `.github/workflows/ci.yml`.

---

## ADR-030: Post-Read Named Pipe Impersonation Ordering for Windows `ImpersonateNamedPipeClient`

- **Date:** 2026-12-06
- **Status:** Accepted
- **Context:** Live `windows-latest` CI Run #10 (`47640447264`) exposed a Win32 kernel prerequisite in `crates/openuwf-win32/tests/pipe.rs`: calling `ImpersonateNamedPipeClient` immediately after `ConnectNamedPipe` and before any `ReadFile` on that connection fails with Win32 error `1368` (`ERROR_CANNOT_IMPERSONATE` / `NTSTATUS 0xC0070558`). Previously, `IpcPipeServer::serve_win32_connection` evaluated `conn.is_client_elevated_admin()` before reading the first IPC frame.
- **Decision:** Enforce strict post-read impersonation ordering across Spec 12, `openuwf-win32`, and `openuwf-service`:
  - Document the Win32 `ReadFile` prerequisite directly on `Win32NamedPipeConnection::is_client_elevated_admin` and move the test call in `crates/openuwf-win32/tests/pipe.rs` after `conn.read_exact(...)`.
  - Split `IpcPipeServer` framing helpers (`read_and_decode_request`, `dispatch_and_reply`, `serve_connection_with_elevation`) so `serve_win32_connection` reads the first IPC request frame completely first, lazily resolves `conn.is_client_elevated_admin()` only if an initial frame arrived, and reuses the resulting elevation flag for `dispatch_and_reply` and subsequent keep-alive frames on that connection.
- **Consequences:**
  - `Win32NamedPipeConnection::is_client_elevated_admin` executes strictly in the Win32-supported post-read pipe state while preserving fail-closed authorization (an unread or immediately-closed connection triggers zero impersonation and returns EOF cleanly).
  - Portable stream unit tests (`test_ipc_pipe_server_resolves_elevation_strictly_after_first_frame_read`) deterministically lock in the read-before-elevation invariant on Linux without touching Windows handles.
- **Citations:** Microsoft Docs (`ImpersonateNamedPipeClient`, `ERROR_CANNOT_IMPERSONATE` / `1368`); `docs/specs/12-win32-ffi-and-service-adapters.md` §6.2.3 & §6.2.5; `crates/openuwf-service/src/ipc_server.rs`; `crates/openuwf-win32/src/pipe.rs`.

---

## ADR-031: Service Dual-Pipe Accept Loops, Deterministic Stop Wakeup & Decoupled WMI Runtime Wiring

- **Date:** 2026-12-06
- **Status:** Accepted
- **Context:** `crates/openuwf-service/src/main.rs` previously spawned only UDP/mTLS telemetry loops (`spawn_telemetry_loops()`), leaving `IpcPipeServer` and `register_win32_provider` uninvoked when `openuwf-service.exe` started in console or SCM mode, and synchronous `ConnectNamedPipe` listeners required a clean wakeup mechanism on `OpenUwfService::stop()`.
- **Decision:** Add `IpcPipeServer::run_win32_loop`, `OpenUwfService::spawn_ipc_loops()`, and `OpenUwfService::register_win32_wmi()`, pre-binding both SDDL-secured Win32 pipe instances before returning from `spawn_ipc_loops()`, keeping `Win32WmiRegistrar` alive across service lifetime in `main.rs`, and poking configured pipe paths via short-timeout `Win32NamedPipeClient::connect` in `stop()` only when `ipc_active` is armed (with `run_win32_loop` checking `stop` immediately on wakeup before touching `ImpersonateNamedPipeClient`).
- **Consequences:**
  - Running `openuwf-service.exe --console --mock` (or under Windows SCM) exposes real `\\.\pipe\OpenUWF_IPC`, `\\.\pipe\OpenUWF_Telemetry`, and `root\openuwf` WMI endpoints ready for `ouwfctl.exe` and PowerShell `Get-CimInstance`.
  - Shutdown via Ctrl+C or Windows SCM stops and joins IPC threads deterministically without hanging on `ConnectNamedPipe`.
- **Citations:** `docs/specs/12-win32-ffi-and-service-adapters.md` §6.6; `crates/openuwf-service/src/service.rs`; `crates/openuwf-service/src/ipc_server.rs`; `crates/openuwf-service/src/main.rs`.

---

## ADR-032: Standalone `crates/openuwf-sys` WDK Crate Isolating `cargo-wdk` and `panic = "abort"`

- **Date:** 2026-12-06
- **Status:** Accepted
- **Context:** Enabling `windows-drivers-rs` (`wdk-sys`, `wdk-alloc`, `wdk-panic`, `wdk-build`) and `cargo-wdk` `.sys` packaging requires workspace-root `[profile.*] panic = "abort"` and a host WDK + `libclang` installation, which conflicts with the root workspace's user-mode `cargo test` unwinding and Linux simulation/TSan workflows.
- **Decision:** Isolate WDK bindings, `DriverEntry`, `DriverUnload`, CDO `\Device\OpenUWFControl`, `METHOD_BUFFERED` `IRP_MJ_DEVICE_CONTROL` routing into `openuwf_driver::dispatch_control_device`, `openuwf.inx`, and standalone `[workspace]` profiles into `crates/openuwf-sys` (`[lib] name = "openuwf"`, `crate-type = ["cdylib"]`), and compile/package/sign `openuwf.sys` in a dedicated `windows-wdk` CI job (`windows-2022`).
- **Consequences:**
  - All 378+ host tests (`openuwf-protocol`, `openuwf-driver`, user-mode suites), TSan, Miri, and Linux checks remain fast and WDK-free.
  - Real `openuwf.sys` binaries, stamped `.inf`, `.cat` catalogs, and test `.cer` bundles are continuously built, InfVerif-checked, and published by CI for VM deployment (`A-17`).
- **Citations:** `docs/specs/13-wdk-driver-plumbing-and-sys-packaging.md`; `crates/openuwf-sys/Cargo.toml`; `crates/openuwf-sys/src/lib.rs`; `.github/workflows/ci.yml`.

---

## ADR-033: `KMUTEX`-Synchronized `PASSIVE_LEVEL` IRP Workers, `IO_REMOVE_LOCK` & `fltMgr.lib` Minifilter Bridge

- **Date:** 2026-12-07
- **Status:** Accepted
- **Context:** WDM Storage Volume Upper Filter `IRP_MJ_READ`/`WRITE` dispatch can enter at `DISPATCH_LEVEL`, whereas `openuwf_driver` overlay callbacks (`base_fetcher`, `disk_reader`, `disk_writer`) issue synchronous `IoBuildSynchronousFsdRequest` + `KeWaitForSingleObject` lower-stack I/O with `SL_OVERRIDE_VERIFY_VOLUME` (which strictly requires `PASSIVE_LEVEL`). Acquiring a `KSPIN_LOCK` across those closures would raise IRQL to `DISPATCH_LEVEL` and bugcheck on `KeWaitForSingleObject`. Meanwhile `wdk-sys` omits `fltkernel.h`, requiring direct FFI against `fltMgr.lib`.
- **Decision:**
  1. Prefix both CDO (`\Device\OpenUWFControl`) and FiDO device extensions with `DeviceExtensionHeader { role: DeviceRoleTag }` so `MajorFunction[Create..Pnp]` discriminates device ownership cleanly.
  2. Offload frozen `IRP_MJ_READ`/`IRP_MJ_WRITE` IRPs via `IoMarkIrpPending` + `IoAllocateWorkItem` + `IoQueueWorkItem` to `PASSIVE_LEVEL` workers, map MDL system VA non-executably (`MdlMappingNoExecute`), synchronize `VolumeFilterExtension` under `KMUTEX` (preserving `PASSIVE_LEVEL`), protect teardown via `IO_REMOVE_LOCK` (`IoAcquireRemoveLockEx` / `IoReleaseRemoveLockAndWaitEx` + `drop_in_place` before `IoDeleteDevice`), and pass `Thawed`/`Flush` IRPs straight down lock-free.
  3. Link `fltMgr.lib` in `crates/openuwf-sys/build.rs` and bind `FLT_REGISTRATION` (`0x0202`), `FltRegisterFilter`, `FltStartFiltering`, `FltUnregisterFilter`, and `FltGetFileNameInformation` cleanly in `crates/openuwf-sys/src/fltmgr.rs`.
  4. Add dual 4 KB A/B ping-pong boot superblocks (`AB_SUPERBLOCK_RESERVED_BLOCKS = 2`, CRC32-verified generation arbitration) in `openuwf-driver`.
- **Consequences:**
  - `openuwf.sys` compiles, InfVerif-validates, and test-signs cleanly in `windows-wdk` CI (`Run #22`, `47744980310`) with zero `-D warnings`.
  - Live Windows VM boot-path soak testing under `Driver Verifier` + KDNET (`A-17b.2`) remains required before production release.
- **Citations:** `docs/specs/06-hybrid-overlay-and-boot-immutability.md`; `docs/specs/13-wdk-driver-plumbing-and-sys-packaging.md`; `crates/openuwf-sys/src/{device_role.rs,volume_filter.rs,fltmgr.rs,lib.rs}`; `crates/openuwf-driver/src/{cache.rs,device.rs}`.

---

## ADR-034: WiX v5 Pre-Alpha Experimental MSI & Portable Release Pipeline

- **Date:** 2026-12-07
- **Status:** Accepted
- **Context:** Users requested automated GitHub Actions builds producing downloadable `.msi` installers and releases while accurately framing current builds as pre-alpha experimental (`openuwf.sys` is WDK test-signed and untested in a live VM under Driver Verifier).
- **Decision:** Add `deploy/installer/OpenUWF.wxs` (WiX v5 / `WixToolset.Util.wixext`, `OpenUWFService` SCM install/control, deferred `mofcomp`, restricted `SYSTEM`/`Administrators` `%ProgramData%\OpenUWF` ACLs, staged driver files under `%ProgramFiles%\OpenUWF\driver` without altering Secure Boot/BCD/PnP automatically) and `.github/workflows/release.yml` (`v*` tag push + `workflow_dispatch` dry-run mode) publishing `.msi`, `-portable.zip`, and `SHA256SUMS.txt` as GitHub `--prerelease` artifacts.
- **Consequences:** Reproducible experimental builds and Windows Installer COM table validation run automatically in Actions without local host tooling.
- **Citations:** `docs/specs/14-windows-msi-installer-and-prealpha-release.md`; `deploy/installer/OpenUWF.wxs`; `deploy/installer/PRE-ALPHA-WARNING.txt`; `.github/workflows/release.yml`.







