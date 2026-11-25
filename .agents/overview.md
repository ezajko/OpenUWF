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

### ADR-009: Lock-Free Adaptive Radix Tree (Arctic Architecture) for High-IOPS NVMe Scaling
- **Date:** 2026-11-24
- **Status:** Accepted (Roadmap: Milestone 3 & Production Driver Layer)
- **Context:**
  Modern enterprise workstations and hypervisor VMs utilize PCIe 4.0/5.0 NVMe storage subsystems capable of exceeding 1,000,000 IOPS with 16–64 concurrent CPU cores. Under these workloads, traditional kernel synchronization (single `KSPIN_LOCK` or `ERESOURCE`) causes core serialization at `DISPATCH_LEVEL`, latency spikes, and read starvation. Furthermore, indexing a sparse 64-bit LBA space across multi-terabyte drives with a fixed multi-level radix table either imposes rigid capacity boundaries (such as the 4 GB PoC limit) or wastes non-paged kernel pool memory on unallocated intermediate levels.
- **Decision:** Adopt the **Arctic Lock-Free Adaptive Radix Tree (ART)** architecture (published in USENIX OSDI '26 by Newton Ni et al.) as the production scaling model for `openuwf.sys`:
  - **Dynamic Node Adaptation:** Nodes adapt dynamically between `Node4`, `Node16` (SIMD-accelerated), `Node48`, and `Node256` based on key density, minimizing non-paged pool footprint across sparse 64-bit disk LBA ranges.
  - **Freezing-Based Coordination Protocol:** Writers coordinate structural adaptations (node growth and splitting) without mutexes or spinlocks by marking target nodes as *frozen* (immutable) and cooperatively completing node migrations via atomic Compare-And-Swap (CAS).
  - **Wait-Free Linearizable Reads:** Storage read requests (`IRP_MJ_READ`) traverse atomic pointers without acquiring locks, retrying, or waiting on concurrent writes.
  - **Kernel-Mode SMR Pipeline:** Adapts user-mode Safe Memory Reclamation to Windows Non-Paged Pool (`ExAllocatePool2` with tag `'FWUO'`) using Windows interlocked S-Lists (`SLIST_HEADER`) synchronized with DPC quiescent intervals.
  - **Phased Deployment:** Milestone 2 maintains the deterministic Two-Level Radix Table (ADR-008) for rapid baseline verification on partition `D:`. Milestone 3 upgrades the core translation engine to the Arctic Lock-Free ART architecture for full multi-terabyte system drive (`C:`) deployment.
- **Citations & References:**
  - [docs/specs/07-lockfree-adaptive-radix-overlay.md](file:///home/ezajko/Projects/Domains/root.ba/ezajko/OpenUWF/docs/specs/07-lockfree-adaptive-radix-overlay.md)
  - [Newton Ni et al., "Arctic: A Practical Lock-Free Adaptive Radix Tree", USENIX OSDI '26](https://www.usenix.org/system/files/osdi26-ni.pdf)
  - [Arctic Open-Source Reference Implementation (Rust)](https://github.com/nwtnni/arctic)
  - [Viktor Leis et al., "The Adaptive Radix Tree: ARTful Indexing for Main-Memory Databases", IEEE ICDE 2013](https://ieeexplore.ieee.org/document/6544830)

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





