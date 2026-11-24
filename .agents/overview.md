# OpenUWF Architecture & Technical Decisions

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Specification  

---

## 1. Architectural Decisions Log (ADR)

### ADR-001: Volume Upper Filter Driver vs. Filesystem Minifilter
- **Decision:** Implement `openuwf.sys` as a **Volume Upper Filter Driver** placed directly above `partmgr.sys`/`volmgr` and below `ntfs.sys`.
- **Rationale:**
  - Reboot-to-restore requires block-level immutability, not path-level file isolation.
  - Eliminates NTFS paging deadlocks, `FastIo` race conditions, and edge cases with Alternate Data Streams (ADS), hardlinks, reparse points, and transactional journals (\$LogFile).
  - Simple, robust radix tree mapping: `PhysicalLBA -> CacheSlot`.

### ADR-002: Dual-Backend Architecture
- **Decision:** Provide an abstract trait `WriteFilterBackend` implemented by:
  1. `NativeMsUwfBackend`: Communicates with Microsoft's native WMI provider (`root\standardcimv2\embedded`) on Windows Enterprise, Education, and IoT LTSC editions.
  2. `OpenUwfDriverBackend`: Controls `openuwf.sys` via IOCTLs and registers a decoupled WMI provider (`root\uwfopen`) on Windows Pro and Home editions.
- **Rationale:** Immediate functionality on enterprise systems without custom drivers; seamless fallback to OpenUWF's custom driver on Pro/Home.

### ADR-003: UI Framework Selection — `winsafe` (Native Win32) vs. `egui`
- **Decision:** Adopt **`winsafe`** for `OpenUWF-UI.exe` instead of `egui` / `eframe`.
- **Rationale:**
  - `egui` requires DirectX/OpenGL graphics contexts and continuous frame rendering, which is suboptimal for a stealth background administrative console.
  - In minimal environments (Hyper-V Basic Session, RDP sessions, Windows Safe Mode, or low-end kiosks), `egui` causes high CPU usage or software rendering fallbacks.
  - `winsafe` provides safe, idiomatic Rust bindings to native Win32 controls (`user32`, `gdi32`, `comctl32` v6).
  - Results in a tiny binary (<1 MB), 0% idle CPU usage, native Windows styling, and direct access to Win32 APIs (hotkeys, tray icons, session notifications).

### ADR-004: Abstracted Lifecycle & Maintenance Engine (Decoupling from Choco)
- **Decision:** Decouple package management from Chocolatey / BaGet into a generic `MaintenanceRunner` hook interface.
- **Rationale:**
  - The core responsibility of OpenUWF is write filtering, state management (Thaw-for-N-Reboots), and scheduled maintenance windows.
  - Hardcoding Chocolatey and BaGet in the Session 0 service creates unnecessary coupling.
  - An abstract maintenance runner allows administrators to execute any script or tool (Winget, Chocolatey, PowerShell scripts, Ansible, Intune hooks) during a thawed maintenance window.

### ADR-005: Hybrid Copy-on-Write (CoW) Overlay
- **Decision:** Two-tier overlay structure:
  - **Tier 1 (RAM Lookaside):** Non-paged pool memory (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`), configurable from 512 MB to 2 GB.
  - **Tier 2 (Disk Swap Overlay):** Pre-allocated contiguous swap file (`C:\openuwf_swap.bin`) indexed via `FSCTL_GET_RETRIEVAL_POINTERS`.
- **Rationale:** Prevents system crashes (BSOD) when write volume exceeds physical RAM.

---

## 2. Component Communication Matrix

| Source | Destination | Protocol / Transport | Purpose |
| :--- | :--- | :--- | :--- |
| `ouwfctl.exe` | `OpenUWFService.exe` | Named Pipe (`\\.\pipe\OpenUWF_IPC`) | CLI administrative commands |
| `OpenUWF-UI.exe` | `OpenUWFService.exe` | Named Pipe (`\\.\pipe\OpenUWF_IPC`) | GUI administrative commands & telemetry |
| `OpenUWFService.exe` | `openuwf.sys` | Win32 IOCTL (`\\.\OpenUWFControl`) | Kernel filter configuration & statistics |
| PowerShell / WMI | `OpenUWFService.exe` | WMI (`root\uwfopen`) | Standardized WMI script management |
| `OpenUWFService.exe` | Fleet Console | UDP Broadcast / Unicast JSON | Heartbeat status & remote execution |
