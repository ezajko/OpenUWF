# OpenUWF Technical Specification: 05 — `openuwf.sys` RAM-Only Proof-of-Concept Driver

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-driver`  
**Target:** Ring 0 Kernel Volume Upper Filter Driver for Windows 10/11 (x64)  

---

## 1. Overview & Objectives

This specification defines the architecture, device stack placement, memory layout, I/O dispatching, and safety invariants for **`openuwf.sys`**, the Ring 0 kernel driver for OpenUWF.

### Milestone 2 Scope
Milestone 2 delivers a **RAM-Only Proof-of-Concept (PoC)** driver targeting non-system test volumes (e.g. partition `D:`).
- Intercepts raw 4 KB LBA sector write requests (`IRP_MJ_WRITE`).
- Redirects modified data into an ephemeral lookaside cache in kernel Non-Paged Pool memory (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`).
- Maintains an in-memory two-level Radix translation table mapping `PhysicalLBA -> RAM CacheSlot`.
- Reverts volume state instantaneously upon reboot or filter disarm simply by discarding the in-memory Radix tree (zero disk-zeroing overhead).
- Enforces the **Zero Hardcoding Mandate**: Cache ceilings, warning thresholds, and volume selections are transmitted dynamically from user space via control IOCTLs.

---

## 2. Storage Stack Placement & Device Architecture

```
                    Filesystem Layer (ntfs.sys / ReFS)
                                  │
                                  ▼
             ┌──────────────────────────────────────────┐
             │ openuwf.sys (Volume Upper Filter FiDO)   │
             │ * Attached via IoAttachDeviceToDeviceStack│
             └────────────────────┬─────────────────────┘
                                  │ IRP Forwarding (LowerDeviceObject)
                                  ▼
                    Volume Manager (volmgr.sys / partmgr.sys)
                                  │
                                  ▼
                    Disk Class Driver (disk.sys)
                                  │
                                  ▼
                    Host Controller / NVMe / AHCI Driver
```

### 2.1 Dual Device Object Architecture
The driver manages two distinct categories of device objects:
1. **Control Device Object (CDO):**
   - Created during `DriverEntry` at `\Device\OpenUWFControl`.
   - Symlinked to `\DosDevices\OpenUWFControl` (accessible from user mode as `\\.\OpenUWFControl`).
   - Guarded with an administrative Security Descriptor: `D:(A;;GA;;;SY)(A;;GA;;;BA)`.
   - Handles administrative control IOCTLs defined in `openuwf-protocol` (`IOCTL_OUWF_*`).
2. **Filter Device Object (FiDO):**
   - Created per volume in the PnP `AddDevice` routine or target attachment sequence.
   - Unnamed device object of type `FILE_DEVICE_DISK_FILE_SYSTEM` with `DO_DIRECT_IO`.
   - Attached to the volume stack above `partmgr.sys` via `IoAttachDeviceToDeviceStack`.
   - Stores the returned `LowerDeviceObject` in its `DeviceExtension` for IRP forwarding.
   - Clears `DO_DEVICE_INITIALIZING` before returning `STATUS_SUCCESS`.

---

## 3. Ephemeral In-Memory Radix Translation Engine

### 3.1 4 KB Block Granularity
The driver operates strictly on 4,096-byte (4 KB) blocks, corresponding to 8 physical 512-byte sectors:

$$\text{BlockIndex} = \frac{\text{SectorLBA}}{8}$$

### 3.2 Two-Level Radix Tree Layout
To achieve deterministic $O(1)$ lookup time with minimal memory overhead, mappings from `BlockIndex` to `CacheSlot` are stored in a two-level radix tree:

```
 BlockIndex (64-bit)
 ┌─────────────────────┬───────────────────┬──────────────────┐
 │ Top Bits (Unused)   │ Level 1 Index (L1)│Level 2 Index (L2)│
 └─────────────────────┴───────┬───────────┴────────┬─────────┘
                               │ (10 bits)          │ (10 bits)
                               ▼                    ▼
                        ┌──────────────┐     ┌──────────────┐
                        │ Level 1 Table│────►│ Level 2 Table│────► CacheSlot
                        │ (1,024 ptrs) │     │ (1,024 slots)│      (4 KB RAM Buffer)
                        └──────────────┘     └──────────────┘
```

- **Lookup Complexity:** Deterministic single-cycle lookup ($O(1)$). Exactly two array index operations.
- **Memory Overhead:** A 1,024-entry Level 1 table points to dynamically allocated Level 2 tables (1,024 slots each), indexing up to $1,048,576$ blocks ($4\text{ GB}$ of RAM overlay) with less than $8\text{ MB}$ of tree metadata.
- **Instant Rollback:** Dropping the Level 1 root pointer and freeing allocated tables immediately discards all modifications, restoring the pristine disk state.

---

## 4. IRP Dispatch & Flow Control Logic

### 4.1 `IRP_MJ_WRITE` (Redirection & CoW)
1. Determine if the target volume is protected (`FROZEN`).
2. If **unprotected / thawed**:
   - Call `IoSkipCurrentIrpStackLocation(Irp)` and forward directly to `LowerDeviceObject` via `IoCallDriver`.
3. If **protected / frozen**:
   - Extract `StartingOffset` and `Length` from `IO_STACK_LOCATION`.
   - Calculate target 4 KB `BlockIndex` range.
   - Check overlay capacity limit (`tier1_max_bytes`).
   - If capacity is exhausted:
     - **Fail-Safe Guard:** Fail IRP immediately with `STATUS_DISK_FULL`. Under no circumstance corrupt kernel memory or trigger bugchecks.
   - Allocate RAM cache slot from Non-Paged Pool (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`).
   - Map buffer via `MmGetSystemAddressForMdlSafe(Irp->MdlAddress, HighPagePriority)`.
   - Copy 4 KB block data into the allocated cache slot.
   - Insert `BlockIndex -> CacheSlot` into the Radix tree under spinlock protection.
   - Complete IRP:
     ```rust
     Irp->IoStatus.Status = STATUS_SUCCESS;
     Irp->IoStatus.Information = bytes_transferred;
     IoCompleteRequest(Irp, IO_NO_INCREMENT);
     ```

### 4.2 `IRP_MJ_READ` (Lookup & Merge)
1. If target volume is unprotected: forward down the device stack.
2. If protected:
   - Calculate target `BlockIndex` range.
   - Perform Radix lookup for each block:
     - **If block is present in Radix tree (dirty):**
       - Copy data directly from RAM lookaside cache slot into `Irp->MdlAddress` buffer.
     - **If block is not present (clean):**
       - Forward read IRP down to `LowerDeviceObject` to fetch unmodified data from physical disk.
3. If a read request spans both clean and dirty blocks, execute sub-read forwarding and splice dirty RAM blocks into the completion buffer.

### 4.3 Passthrough IRPs
The following major functions are passed through without modification using `IoSkipCurrentIrpStackLocation` and `IoCallDriver`:
- `IRP_MJ_CREATE` / `IRP_MJ_CLOSE` / `IRP_MJ_CLEANUP`
- `IRP_MJ_FLUSH_BUFFERS`
- `IRP_MJ_PNP`
- `IRP_MJ_POWER`

---

## 5. Kernel Memory Allocation & Tagging Standards

1. **Allocator:** `ExAllocatePool2` with `POOL_FLAG_NON_PAGED` (NX Non-Paged Pool).
2. **Pool Tag:** `'FWUO'` (`0x4657554F` in little-endian = ASCII "OUWF").
3. **Tracking & Leak Detection:** The driver maintains an atomic allocation counter (`g_AllocatedNonPagedBytes`) incremented on allocation and decremented on deallocation. Unload validation asserts zero leaked bytes.

---

## 6. Safety Architecture & `// SAFETY:` Invariant Template

Every `unsafe` block in `crates/openuwf-driver` must follow this mandatory invariant documentation structure:

```rust
// SAFETY:
// 1. Pointer Validity: `device_object` is non-null and valid for the duration of DriverEntry.
// 2. IRQL Level: Executing at PASSIVE_LEVEL as required by IoCreateDevice.
// 3. Thread Synchronization: Guarded by g_DeviceSpinLock prior to state mutation.
// 4. Memory Ownership: Allocation is tracked and released upon driver unload via ExFreePoolWithTag.
```

---

## 7. Verification & Test Plan

1. **Host-Side Logic & Algorithm Tests (Cross-Platform):**
   - Radix tree unit tests: insertions, lookups, multi-block ranges, replacement of dirty blocks, collision avoidance.
   - Sector-to-Block math unit tests: alignment handling, partial block calculations.
2. **Virtual Machine Kernel Verification (Hyper-V / QEMU with KDNET):**
   - Attach filter driver to non-system partition `D:`.
   - Write test files, verify presence in user space.
   - Disarm filter or reboot machine without commit: verify files vanish and partition returns to byte-identical initial state.

---

## 8. Architectural Revisions (2026-11-25 Audit — ADR-013)

1. **Hybrid Filesystem Minifilter (`FltMgr`) + Volume Overlay (ADR-013):**
   - Because a volume filter below `ntfs.sys` has no visibility into NTFS paths, `$MFT`, `$Bitmap`, or `$I30` indexes, file/directory exclusions (`AddExclusion`) and live commits (`CommitFile`, `CommitFileDeletion`) are handled by a **Filesystem Minifilter (`FltRegisterFilter`)** layer above `ntfs.sys`, preventing NTFS metadata split-brain.
2. **WDM Device Stack & PnP Correctness:**
   - Control Device Object (`\Device\OpenUWFControl`) and Filter Device Objects (FiDOs) must be strictly separated in `IRP_MJ_DEVICE_CONTROL` dispatch via device extension tag.
   - FiDO `DeviceType` must match `LowerDeviceObject->DeviceType` (not hardcoded `FILE_DEVICE_DISK_FILE_SYSTEM`).
   - `IRP_MJ_PNP` must handle `IRP_MN_REMOVE_DEVICE` (`IoDetachDevice` + `IoDeleteDevice`) and `IRP_MN_SURPRISE_REMOVAL`.
   - `IRP_MJ_FLUSH_BUFFERS` (`0x09`) must be registered and forwarded/handled.
   - `IRP_MJ_READ` spanning multiple blocks or unaligned offsets must register an `IoSetCompletionRoutine` to splice dirty overlay blocks into the completed MDL buffer.
3. **Kernel Allocator, `DEVICE_OBJECT` ABI & `// SAFETY:` Compliance:**
   - Production Windows builds use `ExAllocatePool2(POOL_FLAG_NON_PAGED, ..., 'FWUO')` (or `LOOKASIDE_LIST_EX`) and assert zero non-paged leaks on `DriverUnload`.
   - WDM `entry::DEVICE_OBJECT` (`#[repr(C)]`) MUST match the exact Windows x64 `wdm.h` layout (`Type: i16`, `Size: u16`, `ReferenceCount: i32` before `DriverObject`, with `DeviceType: u32` at offset `0x48` and `StackSize: i8` at `0x4C`).
   - Every `unsafe` block across `crates/openuwf-driver` (production code and tests) MUST carry the 4-point `// SAFETY:` template, and unaligned byte buffers must be read via `core::ptr::read_unaligned` rather than casting unaligned pointers directly to typed references (`&*`).
4. **IRP Bounds Validation, Overflow Safety & Shared Concurrent Read Dispatch (2026-12-01 A-03):**
   - `SectorLba::checked_to_byte_offset()` uses `u64::checked_mul(SECTOR_SIZE)` so extreme LBAs return `None` rather than wrapping in release or panicking in debug; `calculate_block_extents()` rejects overflowed start offsets, zero-sector ranges, and single-request counts exceeding `MAX_EXTENT_SECTORS` (`131_072` sectors = 64 MiB) by returning an empty extent list to prevent Non-Paged Pool / fuzzer allocation aborts on hostile or fuzzed inputs.
   - `IRP_MJ_WRITE` on a `Frozen` non-passthrough range MUST reject zero-sector or overflowed extents with `STATUS_INVALID_PARAMETER`, reject short MDL/transfer buffers (`buffer.len() < total_bytes`) with `STATUS_BUFFER_TOO_SMALL` (`CacheError::BufferTooSmall`), and report `IoStatus.Information = total_bytes` (never `buffer.len()`).
   - `IRP_MJ_READ` (`dispatch_volume_read` / `OverlayCache::read_block`) operates on shared `&VolumeFilterExtension` / `&OverlayCache` references using `AtomicU64` read counters (`total_read_ops`, `total_reads`, `cache_hits`, `cache_misses`), allowing lockless `DirtyRegionBitmap` fast-path checks and concurrent shared-lock lookups across worker threads without requiring exclusive `&mut` access.
