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
  2. `OpenUwfDriverBackend`: Interfacing with `openuwf.sys` (via Win32 IOCTLs) and publishing `root\uwfopen` on Pro/Home SKUs.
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
