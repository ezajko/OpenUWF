# `openuwf-driver`

Ring 0 volume upper filter and filesystem minifilter core for OpenUWF (`openuwf.sys`).

## Problem

Microsoft's `uwfflt.sys` is restricted to Enterprise, Education, and IoT LTSC SKUs. To provide reboot-to-restore disk protection on Windows Home and Pro without modifying the underlying NTFS volume, writes must be intercepted below the filesystem and redirected to ephemeral storage, while preserving a fast read path and surviving unexpected power loss or hibernation.

## Solution

- **`radix.rs` (Arctic Adaptive Radix Tree)**: Maps 64-bit 4 KB block indices to `CacheSlot` entries (`Tier1Ram` or `Tier2Disk`) using `Node4`/`Node16`/`Node48`/`Node256` with path compression, and splits linear sector ranges into aligned `BlockExtent`s (`calculate_block_extents`).
- **`sharded_map.rs`**: Sharded concurrent overlay index protected by `KernelExSpinLock` with RAII `SharedSpinGuard`/`ExclusiveSpinGuard` so panics or early returns cannot leave a shard locked.
- **`cache.rs` (`OverlayCache` & `SwapExtentTable`)**: Two-tier overlay controller. Writes fill Tier 1 RAM first and spill over to pre-allocated Tier 2 swap extents (`FSCTL_GET_RETRIEVAL_POINTERS` physical LBAs) when RAM saturates. Failed disk writes roll back swap-block allocation to prevent slot leaks.
- **`device.rs` & `dispatch.rs`**: `ControlDeviceExtension` and `VolumeFilterExtension` handle `IRP_MJ_READ`, `IRP_MJ_WRITE`, `IRP_MJ_POWER` (blocking `POWER_SYSTEM_HIBERNATE` while frozen), and `IOCTL_OUWF_*` control requests.
- **`minifilter.rs`**: Case-insensitive path normalization and exclusion evaluation (`MinifilterExclusionTable`), including drive-root exclusions (`C:\`) and swap-file self-protection (`DenySwapTamper`) against defrag/direct modification.
- **`entry.rs`**: `DriverEntry`, `AddDevice`, and `DriverUnload` lifecycle entrypoints.

## Constraints

- `#![no_std]` (`alloc` backed by kernel non-paged pool when compiled with `kernel` feature).
- `unsafe` is isolated to FFI/pointer boundaries with `// SAFETY:` comments documenting pointer validity, alignment, synchronization, and IRQL invariants.

## References

- [Spec 05: Kernel Driver Architecture](../../docs/specs/05-kernel-driver-architecture.md)
- [Spec 06: Hybrid Overlay & Boot Immutability](../../docs/specs/06-hybrid-overlay-and-boot-immutability.md)
- [Spec 07: Lock-Free Adaptive Radix Tree](../../docs/specs/07-lockfree-arctic-art.md)
- [Microsoft WDK: Storage Filter Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)
- [Leis et al., *The Adaptive Radix Tree: ARTful Indexing for Main-Memory Databases* (ICDE 2013)](https://db.in.tum.de/~leis/papers/ART.pdf)
