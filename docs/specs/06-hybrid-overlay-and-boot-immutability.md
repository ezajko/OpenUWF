# OpenUWF Technical Specification: 06 — Hybrid Overlay & Boot Immutability

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-protocol`, `crates/openuwf-driver`, `crates/openuwf-service`  
**Target:** Ring 0 Kernel Volume Upper Filter Driver & Session 0 Service  

---

## 1. Executive Summary & Objectives

Milestone 3 extends the OpenUWF state immutability framework from ephemeral RAM-only testing to full **Hybrid Storage Immutability** and **System Boot Protection** for `%SystemDrive%`.

### Key Capabilities
1. **Tier 2 Disk Swap File Allocation:** User-mode service pre-allocates a contiguous or clustered swap file (`%SystemDrive%\openuwf_swap.bin`) and resolves physical disk LCN extents via `FSCTL_GET_RETRIEVAL_POINTERS`.
2. **Recursive Bypass via Direct LBA Spillover:** Driver spills dirty 4 KB blocks from Tier 1 (RAM) into Tier 2 (Disk Swap) by writing directly to underlying physical storage, bypassing `ntfs.sys` entirely with `SL_OVERRIDE_VERIFY_VOLUME`.
3. **`SERVICE_BOOT_START` System Volume Protection:** Configures boot-time filter driver loading above the Storage Volume class (`{71A27CDD-812A-11D0-BEC7-08002BE2092F}`), intercepting filesystem initialization before Windows login.
4. **Fast Startup Suppression:** Guarantees absolute reboot-to-restore clean slate by disabling Windows Fast Startup (`HiberbootEnabled = 0`) and intercepting `IRP_MJ_POWER` hibernation requests.
5. **Persistent Boot Superblock & Thaw-for-N-Reboots Counter:** Maintains a crash-resilient, CRC32-validated state sector at the head of the swap file, decrementing thaw counters across hardware reboots.

---

## 2. Storage Architecture: Two-Tier Hybrid CoW Overlay

```
Incoming Write (IRP_MJ_WRITE)
               │
               ▼
   ┌───────────────────────┐
   │ Volume Filter Driver  │
   │ (openuwf.sys)         │
   └───────────┬───────────┘
               │
      Is Volume Frozen?
      ├── NO  ──► Forward to LowerDeviceObject (Physical Disk)
      └── YES ──► Check Tier 1 RAM Capacity
                    │
                    ├── RAM Available (Below spill threshold):
                    │     Store in Tier 1 Radix RAM Cache (Non-Paged Pool)
                    │
                    └── RAM Saturating (Above spill threshold):
                          Spill to Tier 2 Swap File (LCN Extents)
                          Update Radix Table: Slot -> Tier 2 Disk LBA
                          Issue direct write to LowerDeviceObject (SL_OVERRIDE_VERIFY_VOLUME)
```

### 2.1 Virtual-to-Physical Extent Mapping (`FSCTL_GET_RETRIEVAL_POINTERS`)
The Session 0 service creates the swap file, expands it to `tier2_max_bytes` without zero-fill overhead using `SetFileValidData` (guarded by `SE_MANAGE_VOLUME_NAME`), and queries cluster extents using `FSCTL_GET_RETRIEVAL_POINTERS` ($0\text{x00090073}$):

```c
typedef struct {
    LARGE_INTEGER StartingVcn;
} STARTING_VCN_INPUT_BUFFER;

typedef struct {
    DWORD ExtentCount;
    LARGE_INTEGER StartingVcn;
    struct {
        LARGE_INTEGER NextVcn;
        LARGE_INTEGER Lcn;
    } Extents[1];
} RETRIEVAL_POINTERS_BUFFER;
```

#### Translation Formula
For each extent $i$ with $\text{CurrentVcn}$, $\text{NextVcn}_i$, and $\text{Lcn}_i$:
$$\text{ClusterCount}_i = \text{NextVcn}_i - \text{CurrentVcn}$$
$$\text{PhysicalSector}_i = \text{Lcn}_i \times \frac{\text{BytesPerCluster}}{\text{BytesPerSector}}$$
$$\text{PhysicalLba}_i = \text{PhysicalSector}_i$$
$$\text{BlockCount}_i = \text{ClusterCount}_i \times \frac{\text{BytesPerCluster}}{4096}$$

These extents are passed to `openuwf.sys` via `IOCTL_OUWF_ADD_SWAP_EXTENTS` or `OuwfSwapConfigReq`.

---

## 3. Persistent Boot Superblock Specification

To support **Thaw-for-N-Reboots** without relying on a writable filesystem during frozen sessions, OpenUWF persists boot state inside the first 4,096-byte block of the swap file extent (Block 0 of Tier 2):

### 3.1 Superblock Binary Layout (`#[repr(C)]`, 512 bytes)

```rust
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfBootSuperblock {
    pub magic: u64,                 // 0x4F555746_53544154 ("OUWFSTAT")
    pub version: u32,               // Protocol & Superblock version (1)
    pub generation: u32,            // Monotonically increasing sequence number
    pub is_active: u32,             // 1 = Protection Armed, 0 = Thawed
    pub thaw_reboots_remaining: u32,// Countdown counter
    pub protected_volume_mask: u32, // Bitmask of protected drive indices
    pub reserved_flags: u32,        // Reserved feature flags
    pub swap_extent_count: u32,     // Number of contiguous swap extents
    pub _padding: u32,              // Explicit alignment padding
    pub tier1_max_bytes: u64,       // Configured Tier 1 limit
    pub tier2_max_bytes: u64,       // Configured Tier 2 limit
    pub last_shutdown_timestamp: u64, // Windows Epoch timestamp
    pub _reserved: [u8; 444],       // Reserved tail padding to 512 bytes
    pub checksum_crc32: u32,        // CRC32 of preceding 508 bytes
}
```

```
 0x0000 ┌───────────────────────────────────────────────┐
        │ Magic (0x4F555746_53544154 "OUWFSTAT")         │ 8 bytes
 0x0008 ├───────────────────────┬───────────────────────┤
        │ Version (u32)         │ Generation (u32)      │ 8 bytes
 0x0010 ├───────────────────────┼───────────────────────┤
        │ Is Active (u32)       │ Thaw Reboots Rem (u32)│ 8 bytes
 0x0018 ├───────────────────────┼───────────────────────┤
        │ Volume Mask (u32)     │ Reserved Flags (u32)  │ 8 bytes
 0x0020 ├───────────────────────┼───────────────────────┤
        │ Swap Extent Count     │ Padding (u32)         │ 8 bytes
 0x0028 ├───────────────────────┴───────────────────────┤
        │ Tier 1 Max Bytes (u64)                        │ 8 bytes
 0x0030 ├───────────────────────────────────────────────┤
        │ Tier 2 Max Bytes (u64)                        │ 8 bytes
 0x0038 ├───────────────────────────────────────────────┤
        │ Last Shutdown Timestamp (u64)                 │ 8 bytes
 0x0040 ├───────────────────────────────────────────────┤
        │ Reserved (444 bytes)                          │ 444 bytes
 0x01FC ├───────────────────────────────────────────────┤
        │ Checksum CRC32 (u32)                          │ 4 bytes
 0x0200 └───────────────────────────────────────────────┘ (Total: 512 bytes)
```

### 3.2 Boot State Machine & Countdown Logic
During `DriverEntry` / `AddDevice` on `%SystemDrive%`:
1. Read Superblock from physical sector offset of swap file head.
2. Validate `magic == 0x4F555746_53544154` and verify `checksum_crc32`.
3. If valid:
   - If `thaw_reboots_remaining > 0`:
     - Decrement: `thaw_reboots_remaining -= 1`.
     - Generation increment: `generation += 1`.
     - If `thaw_reboots_remaining == 0`:
       - `is_active = 1` (Re-arm protection automatically!).
     - Else:
       - `is_active = 0` (Remain thawed for this session).
     - Recompute CRC32.
     - Write updated Superblock directly to physical disk with `SL_OVERRIDE_VERIFY_VOLUME`.
4. If invalid or corrupted:
   - `OuwfBootSuperblock::transition_reboot()` returns `false` without mutating fields; `VolumeFilterExtension::load_superblock()` ignores corrupt superblocks while keeping default boot protection (`Frozen`) unless explicitly configured otherwise (see §8.2).

---

## 4. Boot-Start Driver Registration & System Volume Attachment

To guarantee immutability on `%SystemDrive%`, the driver must register as a boot-critical storage upper filter:

### 4.1 Registry Service Configuration
```ini
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\openuwf]
"Type"=dword:00000001           ; SERVICE_KERNEL_DRIVER
"Start"=dword:00000000          ; SERVICE_BOOT_START (Loaded by winload.efi)
"ErrorControl"=dword:00000003   ; SERVICE_ERROR_CRITICAL
"Group"="PnP Filter"
"Tag"=dword:00000008
"ImagePath"=hex(2):73,00,79,00,73,00,74,00,65,00,6d,00,33,00,32,00,5c,00,64,\
  00,72,00,69,00,76,00,65,00,72,00,73,00,5c,00,6f,00,70,00,65,00,6e,00,75,\
  00,77,00,66,00,2e,00,73,00,79,00,73,00,00,00 ; System32\drivers\openuwf.sys
```

### 4.2 Storage Volume Class Hook
The driver adds itself to the `UpperFilters` multi-string value of the Storage Volume device class:
```ini
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11CF-BEC7-08002BE2092F}]
"UpperFilters"=hex(7):6f,00,70,00,65,00,6e,00,75,00,77,00,66,00,00,00,00,00 ; REG_MULTI_SZ "openuwf"
```

---

## 5. Fast Startup & Hibernation Suppression

### 5.1 The Fast Startup Threat
Windows 10/11 "Fast Startup" logs off user sessions and writes the kernel state directly to `hiberfil.sys`. Upon subsequent boot, `winload.efi` bypasses driver reinitialization and restores RAM from `hiberfil.sys`. This prevents clean-slate rollback and creates filesystem corruptions if the disk was modified.

### 5.2 Mandatory Registry Setting
OpenUWF enforces Fast Startup suppression:
```ini
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Power]
"HiberbootEnabled"=dword:00000000
```

### 5.3 Driver-Level Power IRP Interception
In `openuwf.sys`, any incoming `IRP_MJ_POWER` with minor function `IRP_MN_SET_POWER` specifying `PowerSystemHibernate` on a protected system is converted or failed with `STATUS_NOT_SUPPORTED` unless explicitly authorized in maintenance mode.

---

## 6. IOCTL ABI Extensions for Hybrid Storage

Additions to `openuwf-protocol`:

```rust
pub const IOCTL_OUWF_SET_SWAP_EXTENTS: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x807, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

pub const IOCTL_OUWF_READ_SUPERBLOCK: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x808, METHOD_BUFFERED, FILE_READ_DATA);

pub const IOCTL_OUWF_WRITE_SUPERBLOCK: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x809, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

/// Descriptor for a contiguous physical sector extent allocated to the swap file.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfSwapExtentDescriptor {
    pub virtual_block_start: u64,
    pub physical_lba: u64,
    pub block_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfSwapConfigReq {
    pub magic: u32,
    pub extent_count: u32,
    pub total_swap_bytes: u64,
    pub extents: [OuwfSwapExtentDescriptor; 16],
}
```

---

## 7. Verification & Test Plan

1. **Host-Side TDD Tests:**
   - Swap extent translation tests (`VCN/LCN -> PhysicalLba -> 4 KB BlockIndex`).
   - Superblock serialization, byte layout, CRC32 verification, and countdown simulation.
   - Hybrid Tier 1 -> Tier 2 spillover logic unit tests.
   - Fast Startup registry validator and `IRP_MJ_POWER` dispatch tests.
2. **End-to-End Simulation Tests:**
   - Multi-boot countdown test: configure `thaw_reboots_remaining = 2`, simulate 3 reboots, verify thaw on reboots 1 and 2, and automatic re-freeze on reboot 3.
   - Spillover stress test: write past Tier 1 RAM threshold, verify dirty blocks migrate to Tier 2 disk extents with correct physical LBAs, and verify instant rollback restores pristine state.

---

## 8. Architectural Revisions (2026-11-25 Audit — ADR-013)

1. **Preserve `StorageVolume\UpperFilters`:**
   - Installation must **prepend/append** `"openuwf"` to `HKLM\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11CF-BEC7-08002BE2092F}\UpperFilters` rather than overwriting, preserving `volsnap` (VSS) and `fvevol` (BitLocker).
   - `deploy/openuwf.inf` installs the `FltMgr` minifilter service (`SERVICE_BOOT_START`, altitude `370050`) and explicitly documents safe append (`0x00010008` / scripted append after isolated `D:` validation) and mandatory pre-uninstall removal of `"openuwf"` from `StorageVolume\UpperFilters` to prevent `INACCESSIBLE_BOOT_DEVICE` BSODs.
2. **Boot-Phase Discovery & Superblock Layout (`OuwfBootSuperblock`):**
   - Current v0.1 protocol/driver models use a single-slot **512-byte** `OuwfBootSuperblock` (`SwapExtentTable` reserves virtual Block 0 via `next_free_virtual_block = 1`), and `VolumeFilterExtension` tracks a single `boot_superblock: Option<OuwfBootSuperblock>`. `OuwfBootSuperblock::transition_reboot` increments `generation` only when `thaw_reboots_remaining > 0`, and returns `false` on checksum failure without mutating state.
   - `ControlDeviceExtension::update_superblock` and `VolumeFilterExtension::load_superblock` compute `next_boot_active = (sb.is_active != 0) || (sb.thaw_reboots_remaining == 1)` so permanently thawed superblocks (`is_active == 0 && thaw_reboots_remaining == 0`) do not erroneously report `next_boot_active == true`.
   - `SwapExtentTable::configure_with_reserved_blocks` supports configurable reserved head blocks (`DEFAULT_SUPERBLOCK_RESERVED_BLOCKS = 1`, `AB_SUPERBLOCK_RESERVED_BLOCKS = 2` for dual-slot 4K A/B ping-pong boot superblocks mapped via `ab_superblock_physical_lbas()` across `SwapExtentTable` Slot A virtual block 0 and Slot B virtual block 1).
   - Pure 4K A/B ping-pong helpers in `openuwf_driver::device`:
     - `SuperblockSlot::SlotA | SlotB` (`4,096`-byte block each: `OuwfBootSuperblock` at bytes `0..512`, zero-padded to `BLOCK_SIZE`).
     - `select_active_ab_superblock(slot_a_block: &[u8], slot_b_block: &[u8]) -> Option<AbSuperblockSelection>`: validates CRC32 + magic/version independently on Slot A and Slot B, picks highest valid `generation` (breaking equal-generation ties to Slot A), recovers seamlessly if either slot suffered a torn write, and fails closed (`None`) if both are corrupt.
     - `encode_next_ab_superblock(current_slot: Option<SuperblockSlot>, next_sb: &OuwfBootSuperblock) -> Result<(SuperblockSlot, [u8; 4096]), OuwfError>`: validates `next_sb`, alternates target slot (`SlotA -> SlotB`, `SlotB | None -> SlotA`), and serializes a zero-padded `4,096`-byte sector block ready for lower-device flush before touching the active slot.
   - `VolumeFilterExtension::load_ab_superblocks` and `prepare_next_ab_superblock` wire dual-slot state cleanly into `VolumeFilterExtension` and `ControlDeviceExtension`.
   - `[Deferred: VM Runtime / R-04]`: Registry reading from `HKLM\SYSTEM\CurrentControlSet\Services\openuwf\Parameters` in `DriverEntry` and live Windows boot-disk superblock I/O testing in QEMU/KVM under `Driver Verifier`.
3. **Tier 2 Swap Extents & `IOCTL_OUWF_SET_SWAP_EXTENTS`:**
   - Canonical IOCTL name is `IOCTL_OUWF_SET_SWAP_EXTENTS` (`0x807`) (superseding `ADD_SWAP_EXTENTS` typo in §2.1).
   - Current v0.1 `OuwfSwapConfigReq` stores `[OuwfSwapExtentDescriptor; 16]` with sector-based `physical_lba: u64` (`SwapExtentTable` maps blocks via `ext.physical_lba + (offset_blocks * SECTORS_PER_BLOCK)`).
   - `OverlayCache::write_block` routes new blocks to Tier 2 when `needed_ram > self.tier1_max_bytes`, and `OverlayCache::evict_tier1_block_to_tier2` exposes active Tier 1-to-Tier 2 spillover via `ShardedOverlayMap::evict_one_tier1_to_tier2` (rotating shard scan).
   - `[Deferred: Batch 5 / R-04]`: Converting volume-relative `FSCTL_GET_RETRIEVAL_POINTERS` LCNs to dynamic variable-length byte-offset `StartingOffset` buffers for `LowerDeviceObject`, plus wiring active LRU eviction directly inside `write_block` and Minifilter TRIM/defrag protection.
4. **Scoped `IRP_MJ_POWER` Hibernation Suppression:**
   - `dispatch_volume_power(&VolumeFilterExtension, minor_function, system_power_state)` rejects **only** `IRP_MN_SET_POWER` when `SystemState == PowerSystemHibernate` while `Frozen` (`STATUS_NOT_SUPPORTED`). All other Power IRPs (`PowerSystemSleeping3`, `PowerSystemShutdown`, `IRP_MN_QUERY_POWER`, etc.) and any `Power` IRP forwarded through parameterless generic dispatchers return `PassThrough` normally without hardcoding `IRP_MN_SET_POWER` / `POWER_SYSTEM_HIBERNATE`.
