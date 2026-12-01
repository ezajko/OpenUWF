# Spec 11: Protection Modes (`Uwf` / `DeepFreeze`) & Driver I/O Optimizations

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved  
**Crates Affected:** `openuwf-protocol`, `openuwf-driver`, `openuwf-service`

---

## 1. Purpose & Scope

This specification defines:
1. **Unified Mode Policy (`ProtectionMode`):** Supporting both **UWF** (`ProtectionMode::Uwf`, default) and **Deep Freeze** (`ProtectionMode::DeepFreeze` + `ThawSpaceConfig`) operational models above a single, shared Ring-0 CoW volume filter data plane (`openuwf-driver`).
2. **Coarse Atomic Dirty-Region Bitmap (`DirtyRegionBitmap`):** A lockless fast-path in `openuwf-driver` that bypasses `ShardedOverlayMap` spinlock acquisition on `IRP_MJ_READ` when a region has never been dirtied.
3. **`TRIM` / `UNMAP` Reclamation (`DeviceDsmAction_Trim`):** Intercepting dataset management trim requests on `Frozen` volumes so deleted overlay blocks are reclaimed from `OverlayCache` without forwarding `TRIM` to the underlying physical disk.

---

## 2. Mode Policy Contracts (`openuwf-protocol`)

### 2.1 `ProtectionMode`
```rust
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ProtectionMode {
    /// Microsoft UWF-compatible mode: FltMgr file/folder exclusions, WMI parity,
    /// and strict Tier 1 RAM ceiling + watchdog thresholds.
    #[default]
    Uwf,
    /// Deep Freeze-style mode: FltMgr file exclusions disabled on hot I/O,
    /// persistent ThawSpace volume/VHDX for user data, and Tier 2 disk-backed
    /// spillover prioritized with ThawForNReboots maintenance windows.
    DeepFreeze,
}
```

### 2.2 `ThawSpaceConfig`
```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThawSpaceConfig {
    pub enabled: bool,
    pub drive_letter: char,     // Default: 'T'
    pub vhdx_path: String,      // Default: r"%ProgramData%\OpenUWF\thawspace.vhdx"
    pub size_mb: u64,           // Default: 10240 (min: 64 when enabled)
    pub auto_mount: bool,       // Default: true
}
```
Validation invariants (`ThawSpaceConfig::validate()`):
- When `enabled == true`:
  - `drive_letter` must be an ASCII uppercase letter `'A'..='Z'` and must not be `'C'` (cannot shadow the protected OS volume).
  - `vhdx_path.trim()` must be non-empty.
  - `size_mb >= 64`.
- `OpenUwfConfig` embeds:
  - `#[serde(default)] pub protection_mode: ProtectionMode`
  - `#[serde(default)] pub thaw_space: ThawSpaceConfig`
  - `OpenUwfConfig::validate()` calls `self.thaw_space.validate()?`.

### 2.3 `ThawSpaceManager` & Fixed-VHDX Orchestration (`openuwf-service`, `openuwf-ctl`)
- `ThawSpaceExtent { starting_lba: u64, sector_count: u64 }`
- `ThawSpaceState` (`Disabled` | `Unprovisioned` | `Detached { vhdx_path, size_mb }` | `Attached { drive_letter, vhdx_path, size_mb, extents }`)
- `ThawSpaceManager` trait:
  - `provision(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError>` (creates a **Fixed** `.vhdx` — never Dynamic, so `C:` NTFS cluster allocation never mutates while Frozen)
  - `attach(&self, cfg: &ThawSpaceConfig) -> Result<Vec<ThawSpaceExtent>, OuwfError>` (attaches VHDX, assigns `drive_letter`, and resolves backing physical extents via `FSCTL_GET_RETRIEVAL_POINTERS`)
  - `detach(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError>`
  - `status(&self, cfg: &ThawSpaceConfig) -> Result<ThawSpaceState, OuwfError>`
- `OpenUwfService::prepare_thaw_space(&self)`:
  1. Validates `thaw_space` when `ProtectionMode::DeepFreeze` and `thaw_space.enabled`.
  2. Provisions the Fixed `.vhdx` via `ThawSpaceManager::provision`. If `cfg.auto_mount == false`, stops after provisioning and returns `status(&cfg)` (`ThawSpaceState::Detached`); only when `cfg.auto_mount == true` proceeds to attach and register passthrough extents:
  3. Attaches the Fixed `.vhdx` on `cfg.drive_letter`. If the `.vhdx` backing file resides on a protected volume (e.g. `C:`), registers every returned `ThawSpaceExtent` via `WriteFilterBackend::add_passthrough_extent(host_drive, ext.starting_lba, ext.sector_count)` (`IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT`) so `T:` writes survive reboots without saturating `C:`'s CoW overlay.
  4. Ensures `cfg.drive_letter` (`T:`) itself remains unprotected (`unprotect_volume`).
- CLI (`ouwfctl thawspace <status|init|attach|detach>`): displays `ThawSpaceConfig` and validates readiness in both text and `--json` modes.

---

## 3. Driver I/O Optimizations (`openuwf-driver`)

### 3.1 `DirtyRegionBitmap` (`crates/openuwf-driver/src/sharded_map.rs`)
- Configurable `blocks_per_region: u64` (default `DEFAULT_DIRTY_REGION_BLOCKS = 256`, i.e. 1 MiB per bit at 4 KiB blocks) and `word_count: usize` (default `DEFAULT_DIRTY_BITMAP_WORDS = 4096`, covering up to `256 * 64 * 4096` blocks = 256 GiB via modular folding with zero false negatives).
- Operations:
  - `mark_block_dirty(&self, block_index: u64)`: computes `region = block_index / blocks_per_region`, sets `words[(region / 64) % word_count]` bit `region % 64` with `Ordering::Release`.
  - `is_block_region_dirty(&self, block_index: u64) -> bool`: reads the bit with `Ordering::Acquire`.
  - `is_range_clean(&self, start_block: u64, end_block_inclusive: u64) -> bool`: checks all regions spanned by `start_block..=end_block_inclusive` (bounded by `word_count * 64` regions; if span exceeds bitmap capacity, returns `false` conservatively).
  - `clear(&self)`: zeroes all `AtomicU64` words with `Ordering::Release` on `rollback()`.
- **Fast-path in `dispatch_volume_filter` (`IrpMajorFunction::Read`):**
  - After computing `extents`, if `vol.overlay_cache.is_block_range_clean(first_block, last_block)` is `true`, immediately return `DispatchAction::PassThrough` without acquiring any `ShardedOverlayMap` spinlock.
  - Because `mark_block_dirty` executes inside `ShardedOverlayMap::insert`'s exclusive shard lock and `ShardedOverlayMap::clear()` acquires all shard exclusive locks in canonical ascending index order across both shard clearing and `dirty_bitmap.clear()`, false positives (modular aliasing) safely fall through to `ShardedOverlayMap::lookup_copy`, while lost dirty bits / false negatives under concurrent `clear()` + `insert()` are impossible.

### 3.2 `TRIM` / `UNMAP` Reclamation & Tier 2 Swap Recycling (`crates/openuwf-driver/src/cache.rs`, `dispatch.rs`)
- `SwapExtentTable` maintains a `free_blocks: Vec<u64>` LIFO pool alongside `next_free_virtual_block`:
  - `allocate_block_tracked() -> Result<SwapAlloc, CacheError>` pops from `free_blocks` (`from_free_list = true`) before advancing `next_free_virtual_block` (`from_free_list = false`).
  - `rollback_alloc(alloc: SwapAlloc)` rolls back a failed `disk_writer` safely: pushes `alloc.physical_lba` back into `free_blocks` when `alloc.from_free_list` is `true`, or decrements `next_free_virtual_block` when `false` (never corrupting live virtual blocks).
  - `free_block(physical_lba)` pushes reclaimed Tier 2 physical LBAs back into `free_blocks` (cleared on `reset()`).
- `OverlayCache::reclaim_block_range(&mut self, start_block: u64, end_block: u64) -> usize`:
  - Removes all cached entries in `[start_block, end_block)` from `ShardedOverlayMap` without flushing to base disk (`commit_range(...)`), decrementing `tier1_used_bytes` and `tier2_used_bytes` and returning freed Tier 2 LBAs to `SwapExtentTable::free_block`.
- `OverlayCache::commit_block_range(...)` likewise returns freed Tier 2 LBAs to `SwapExtentTable::free_block`.
- `dispatch_volume_device_control(vol, ioctl_code, input_buffer)` and `dispatch_volume_filter_with_ioctl(...)` route `IrpMajorFunction::DeviceControl` with `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` (`0x002D_5140`):
  - Parses `DeviceManageDataSetAttributes` (`28` bytes, `#[repr(C)]`) and `DeviceDataSetRange` (`16` bytes, `#[repr(C)]`) using `read_unaligned`.
  - Non-`DEVICE_DSM_ACTION_TRIM` actions and `Thawed` volume requests return `DispatchAction::PassThrough`.
  - Malformed or out-of-bounds range descriptors return `STATUS_INVALID_PARAMETER`.
- `dispatch_volume_trim(vol: &mut VolumeFilterExtension, starting_lba: SectorLba, sector_count: u64) -> DispatchAction`:
  - If `vol.state == ProtectionState::Thawed || vol.is_passthrough_range(starting_lba.0, sector_count)`: returns `DispatchAction::PassThrough`.
  - If `sector_count == 0` or `starting_lba.0.checked_add(sector_count).is_none()`: returns `DispatchAction::Complete { status: STATUS_INVALID_PARAMETER, information: 0 }`.
  - Uses **inward 4 KB block rounding** (`start_block = starting_lba.0.div_ceil(SECTORS_PER_BLOCK)`, `end_block = end_lba / SECTORS_PER_BLOCK`) so sub-4KB or partially-aligned TRIM requests never discard untrimmed dirty sectors in boundary 4 KB blocks; calls `vol.overlay_cache.reclaim_block_range(start_block, end_block)` when `start_block < end_block`, and returns `DispatchAction::Complete { status: STATUS_SUCCESS, information: 0 }` so `TRIM` never reaches the frozen physical disk.

---

## 4. Verification Plan

1. **Protocol Tests (`openuwf-protocol`):**
   - `ProtectionMode` and `ThawSpaceConfig` defaults, TOML roundtrip, and negative validation (`drive_letter = 'C'`, lowercase `'t'`, `size_mb = 32`, empty `vhdx_path`).
2. **Driver Tests (`openuwf-driver`):**
   - `DirtyRegionBitmap` clean-range fast-path, dirty marking, modular aliasing safety, and `rollback()` reset.
   - `dispatch_volume_filter` `Read` fast-path bypasses spinlocks on clean regions and still hits `OverlayCache` on dirty regions.
   - `dispatch_volume_trim` reclaims Tier 1 & Tier 2 overlay blocks when `Frozen`, leaves blocks outside the trimmed range intact, and passes through when `Thawed` or inside a passthrough extent.
