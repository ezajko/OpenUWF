# OpenUWF Technical Specification: 07 — Lock-Free Adaptive Radix Tree (Arctic Architecture) for High-IOPS Storage Overlay

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-driver`  
**Target:** Ring 0 Kernel Volume Upper Filter Driver for Windows 10/11 (x64)  

---

## 1. Executive Summary & Problem Statement

OpenUWF requires an in-memory translation table inside `openuwf.sys` to redirect physical 4 KB disk sectors (`BlockIndex = SectorLBA / 8`) to RAM lookaside cache slots. 

### 1.1 The Multi-Core NVMe Scaling Challenge
In modern enterprise workstations and virtualized hypervisors, PCIe 4.0 and PCIe 5.0 NVMe solid-state storage subsystems routinely deliver:
- Upwards of **1,000,000 IOPS** at queue depths $\ge 64$.
- Sustained throughput of **7,000–14,000 MB/s**.
- Concurrent I/O dispatching across 16 to 64 logical CPU cores operating at `DISPATCH_LEVEL`.

Under such workloads, traditional concurrency models (such as single kernel spinlocks `KSPIN_LOCK` or Reader-Writer locks `ERESOURCE`/`KPushLock`) suffer severe performance degradation:
1. **Core Serialization:** Simultaneous incoming `IRP_MJ_WRITE` and `IRP_MJ_READ` requests from different CPU cores serialize around a single lock, collapsing NVMe parallelism and driving CPU core utilization to 100% in spin loops.
2. **Read Stalls:** Paging reads from critical system processes stall behind large batch writes, causing noticeable workstation micro-stutters.
3. **Sparse LBA Space Inefficiency:** On a 2 TB or 4 TB drive, physical LBAs are distributed across a sparse 64-bit integer space ($0 \dots 2^{64}-1$). Fixed multi-level page tables either waste non-paged kernel pool memory on empty intermediate levels or introduce rigid capacity ceilings (such as the 4 GB limit in our initial 2-level PoC).

### 1.2 The Arctic Breakthrough (USENIX OSDI '26)
In July 2026, researchers from UT Austin and ETH Zürich published **"Arctic: A Practical Lock-Free Adaptive Radix Tree"** (Newton Ni, Nicolas Garza, Jenny Stinehour, Michael Goppert, Michal Friedman, and Emmett Witchel) in the *20th USENIX Symposium on Operating Systems Design and Implementation (OSDI '26)*, accompanied by a 100% pure Rust reference implementation (`nwtnni/arctic`).

Arctic establishes the first practical, high-throughput indexing structure providing:
- **Lock-Free Linearizable Writes:** Writers mutate and adapt nodes via atomic operations without acquiring locks or causing priority inversion.
- **Wait-Free Linearizable Reads:** Readers traverse node pointers atomically with zero locks, zero retries, and zero restart loops.
- **Dynamic Node Adaptation:** Nodes adapt dynamically between 4, 16, 48, and 256 keys, minimizing memory footprint over sparse 64-bit LBA ranges.
- **Freezing-Based Coordination:** Structural migrations (node growth and splitting) are coordinated cooperatively via frozen-node markers and atomic pointer swings.

This specification formalizes the architectural integration of the Arctic lock-free adaptive radix design into `openuwf.sys` for production-grade, multi-terabyte, high-IOPS NVMe workstation immutability.

---

## 2. Theoretical Architecture & Data Structures

```
       64-bit Logical Block Address (BlockIndex = SectorLBA / 8)
                         │
                         ▼
        ┌───────────────────────────────────┐
        │ Root Pointer (Atomic Tagged Ptr)  │
        └─────────────────┬─────────────────┘
                          │
     ┌────────────────────┴────────────────────┐
     ▼                                         ▼
┌───────────┐                             ┌───────────┐
│  Node4    │ (Fanout 1-4)                │  Node16   │ (Fanout 5-16, SIMD accelerated)
└─────┬─────┘                             └─────┬─────┘
      │                                         │
      ▼                                         ▼
┌───────────┐                             ┌───────────┐
│  Node48   │ (Fanout 17-48)              │  Node256  │ (Fanout 49-256 direct index)
└─────┬─────┘                             └─────┬─────┘
      │                                         │
      └───────────────────┬─────────────────────┘
                          ▼
              ┌───────────────────────┐
              │ CacheSlot (4 KB Data) │
              │ Non-Paged Pool 'FWUO' │
              └───────────────────────┘
```

### 2.1 Adaptive Node Types
The adaptive tree dynamically chooses node representations based on capacity:

1. **`ArtNode4`:**
   - Holds up to 4 child pointers and 4 key bytes.
   - Keys and pointers are kept sorted to enable binary or linear search.
2. **`ArtNode16`:**
   - Holds up to 16 child pointers and 16 key bytes.
   - Keys are packed into a 128-bit SIMD register (SSE4.2/AVX2 `_mm_cmpeq_epi8`), searching 16 keys in a single CPU cycle.
3. **`ArtNode48`:**
   - Holds up to 48 child pointers and an indirect 256-byte lookup index table.
   - Index table maps a key byte directly to a pointer slot index ($0 \dots 47$), or `0xFF` if absent.
4. **`ArtNode256`:**
   - Traditional radix node containing an array of 256 direct child pointers. Single array indexing lookup ($O(1)$).

### 2.2 Path Compression & Optimistic Lazy Expansion
Consecutive single-child radix levels are compressed into a variable-length prefix byte array stored directly inside each node header (`prefix: [u8; MAX_PREFIX_LEN]`). For 64-bit LBA indexing, path compression collapses long sequences of identical high-order bits, keeping the tree depth small (typically 2 to 4 levels for clustered disk writes) and maximizing CPU L1/L2 cache locality.

---

## 3. Lock-Free Concurrency & The Freezing Protocol

### 3.1 Pointer Tagging & Atomic Node References
All child and parent references in the tree are represented as 64-bit atomic tagged pointers (`AtomicTaggedPtr`):

```
 63                                              3   2   1   0
┌───────────────────────────────────────────────┬───┬───┬───┬───┐
│ Raw Pointer to ArtNode / CacheSlot (60 bits)  │TAG│FRO│DEL│TYP│
└───────────────────────────────────────────────┴───┴───┴───┴───┘
```
- **Bit 0 (`TYP`):** Differentiates between an internal routing node (`0`) and a leaf `CacheSlot` (`1`).
- **Bit 1 (`DEL`):** Marks an entry as logically deleted.
- **Bit 2 (`FRO` - Frozen):** Indicates that the target node is frozen (immutable) because it is currently undergoing structural adaptation (expansion or contraction).
- **Bit 3 (`TAG`):** Concurrency epoch / ABA disambiguation tag.

### 3.2 Freezing-Based Coordination Protocol
When a writer thread $W_1$ needs to insert a key into a full node (e.g. inserting a 5th child into a `Node4`):
1. **Freezing Phase:**
   - $W_1$ allocates a new, larger target node (e.g. `Node16`) from the Non-Paged Pool.
   - $W_1$ copies all existing keys and child pointers from the old `Node4` into the new `Node16`, including the new 5th entry.
   - $W_1$ attempts to mark the old `Node4` as **FROZEN** by executing an atomic Compare-And-Swap (CAS) on its reference pointer:
     $$\text{CAS}(\&parent.slot, \text{old\_ptr}, \text{old\_ptr} \mid \text{FROZEN\_BIT})$$
2. **Cooperative Completion Phase:**
   - If another writer thread $W_2$ arrives at the same node while the freeze is in progress, $W_2$ detects the `FROZEN_BIT`.
   - Instead of spinning or acquiring a lock, $W_2$ assists in swinging the parent pointer to the newly allocated `Node16` via atomic CAS.
3. **Retirement & Reclamation:**
   - Once the parent pointer is atomically swung to the new node, the old frozen node is retired to the kernel Safe Memory Reclamation (SMR) pipeline.

### 3.3 Wait-Free Linearizable Reads (`IRP_MJ_READ`)
Storage reads are completely wait-free:
1. Reader traverses from root downward, matching path prefixes and key bytes.
2. Even if a reader encounters a node with `FROZEN_BIT` set, **the frozen node is strictly immutable and structurally intact**. The reader safely reads the child pointer without blocking, retrying, or waiting for the writer to complete the parent swing.
3. Once the target leaf `CacheSlot` pointer is reached, data is copied directly to the IRP's MDL system buffer (`MmGetSystemAddressForMdlSafe`).
4. Read latency is completely deterministic and independent of concurrent write volume.

---

## 4. Windows Kernel (`#[no_std]`) SMR Adaptation

In user-space (such as `nwtnni/arctic`), Safe Memory Reclamation (SMR) often relies on thread-local storage (TLS) or OS user-mode scheduling hooks. In Windows Ring 0, storage IRPs execute across arbitrary thread contexts, Kernel Work Items, and Deferred Procedure Calls (DPCs) at `IRQL <= DISPATCH_LEVEL`.

### 4.1 Non-Paged Pool Allocation & Tagging
All dynamic nodes and cache slots are allocated exclusively from the Non-Paged Pool:
- **API:** `ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'FWUO')`.
- **Zeroing:** Non-Paged memory is zero-initialized on allocation to eliminate information disclosure vulnerabilities.
- **Deallocation:** Retired nodes are reclaimed with `ExFreePoolWithTag(ptr, 'FWUO')`.

### 4.2 SMR via DPC Synchronization & S-Lists
To safely reclaim retired nodes without blocking:
1. Retired nodes are pushed onto an interlocked singly-linked list (`SLIST_HEADER`) using `InterlockedPushEntrySList`.
2. Windows guarantees that once all processors have signaled a context switch or completed their current DPC queue, any pointer dereferenced prior to the retirement is no longer in flight.
3. A background cleanup worker drains the S-List during quiescent periods via `InterlockedFlushSList` and releases the physical memory back to the Non-Paged Pool.

---

## 5. Capacity Enforcement & Zero-Leak Invariant

### 5.1 Atomic Overlay Ceilings
The driver maintains atomic 64-bit accounting of all overlay memory:
```rust
pub struct ArcticOverlayMetrics {
    pub allocated_bytes: core::sync::atomic::AtomicU64,
    pub max_bytes: core::sync::atomic::AtomicU64,
    pub dirty_leaf_count: core::sync::atomic::AtomicU64,
    pub overflow_drop_count: core::sync::atomic::AtomicU64,
}
```

Prior to allocating any `CacheSlot` or dynamic ART node:
```rust
let required = size_of::<ArtNode16>() as u64;
let current = metrics.allocated_bytes.fetch_add(required, Ordering::SeqCst);
if current + required > metrics.max_bytes.load(Ordering::Relaxed) {
    metrics.allocated_bytes.fetch_sub(required, Ordering::SeqCst);
    metrics.overflow_drop_count.fetch_add(1, Ordering::Relaxed);
    return Err(STATUS_DISK_FULL);
}
```

### 5.2 Instantaneous Rollback
When the workstation reboots or the administrator executes `ouwfctl disable` / `thaw`:
1. The driver swaps the root atomic pointer to null (`ptr::null_mut()`).
2. All subsequent incoming requests immediately bypass the overlay and pass directly to physical storage.
3. The driver walks the retired tree asynchronously and returns all memory to the Non-Paged Pool.
4. Physical disk state remains 100% pristine with zero sector-zeroing or I/O overhead.

---

## 6. Phased Implementation & Migration Plan

To maintain stability and adhere to our incremental delivery methodology:

```
┌──────────────────────────────────────┐     ┌──────────────────────────────────────┐
│ Milestone 2: RAM-Only PoC            │     │ Milestone 3 & Production Scaling     │
│ ─────────────────────────            │────►│ ────────────────────────────────     │
│ • Deterministic 2-Level Fixed Radix  │     │ • Full Arctic Lock-Free ART          │
│ • Single Volume Test Partition (D:)  │     │ • Multi-terabyte Sparse 64-bit LBA   │
│ • Kernel Spinlock Synchronization    │     │ • Wait-Free Reads on NVMe High IOPS  │
│ • Verification Baseline              │     │ • Non-Paged Pool SMR Pipeline        │
└──────────────────────────────────────┘     └──────────────────────────────────────┘
```

1. **Milestone 2 (Current Focus):** Deliver the verified two-level fixed radix engine specified in Specification 05. This establishes our baseline functional contract, device attachment, and basic IOCTL telemetry.
2. **Milestone 3 & Production:** Upgrade the internal translation engine in `crates/openuwf-driver/src/radix.rs` to the Arctic Lock-Free ART architecture defined in this specification, supporting enterprise NVMe storage arrays.

---

## 7. Citations & Authoritative References

1. **Newton Ni, Nicolas Garza, Jenny Stinehour, Michael Goppert, Michal Friedman, and Emmett Witchel.**  
   *Arctic: A Practical Lock-Free Adaptive Radix Tree.*  
   In Proceedings of the 20th USENIX Symposium on Operating Systems Design and Implementation (OSDI '26), July 2026.  
   [USENIX OSDI '26 Paper (PDF)](https://www.usenix.org/system/files/osdi26-ni.pdf) | [USENIX Presentation](https://www.usenix.org/conference/osdi26/presentation/ni)
2. **Arctic Open-Source Reference Implementation (Pure Rust):**  
   [GitHub: nwtnni/arctic](https://github.com/nwtnni/arctic)
3. **Viktor Leis, Alfons Kemper, and Thomas Neumann.**  
   *The Adaptive Radix Tree: ARTful Indexing for Main-Memory Databases.*  
   In IEEE 29th International Conference on Data Engineering (ICDE), 2013.  
   [IEEE Xplore](https://ieeexplore.ieee.org/document/6544830)
4. **Microsoft Corporation.**  
   *Writing Storage Upper Filter Drivers & Kernel Synchronization Guidelines.*  
   [Microsoft Learn: Storage Filter Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)

---

## 8. Architectural Revision (2026-11-25 Audit — Revised ADR-009)

> [!IMPORTANT]
> **Superseded Concurrency & Memory Model:** Per revised **ADR-009**, the custom lock-free ART freezing protocol, background `SLIST_HEADER` reclamation without RCU epochs, and unguarded kernel SSE4.2/AVX2 `_mm_cmpeq_epi8` intrinsics in Sections 2–4 are **superseded** for Ring 0 production safety.

1. **Sharded `EX_SPIN_LOCK` Index:**
   - Replace `writer_lock: AtomicBool` and unsafe pointer-traversal SMR with a **64- or 256-shard radix/hash map** keyed by `BlockIndex` (`u64`), where each shard is protected by a Windows **`EX_SPIN_LOCK`** (`ExAcquireSpinLockShared` for `IRP_MJ_READ`, `ExAcquireSpinLockExclusive` for `IRP_MJ_WRITE` / Tier 2 eviction).
   - `EX_SPIN_LOCK` is legal at `IRQL <= DISPATCH_LEVEL`, supports concurrent multi-core shared readers, and eliminates Use-After-Free hazards without custom epoch reclamation.
2. **`LOOKASIDE_LIST_EX` Non-Paged Slab Pool:**
   - Fixed 4 KB `Tier1` block buffers and index entries are allocated from a pre-initialized **`LOOKASIDE_LIST_EX`** (`ExInitializeLookasideListEx`, tag `'FWUO'`), avoiding `ntoskrnl` global pool lock contention and enforcing strict capacity bounds across both data blocks and index metadata.
3. **Legacy `RadixTree` Quarantine & Zero Kernel SIMD:**
   - Legacy `RadixTree` is explicitly deprecated/quarantined from Ring 0 production use (`ShardedOverlayMap` is the sole production index); `insert_internal` retires overwritten `ArtLeaf` nodes via `TAG_LEAF`-aware `retired_nodes` cleanup instead of mutating live leaves in-place.
   - Remove `_mm_cmpeq_epi8` in Ring 0 (`search_node16` uses pure scalar search) to prevent x64 FPU/XMM state corruption.
4. **Unified Tier 1 + Tier 2 Accounting, Zero Spinlock-Held I/O & Partial Write Atomicity:**
   - `OverlayCache` metrics track both Tier 1 RAM bytes, index metadata bytes, and Tier 2 disk swap blocks under a unified capacity budget.
   - **Zero I/O Under Spinlocks (IRQL Safety):** `ShardedOverlayMap` NEVER invokes synchronous/blocking disk I/O callbacks (`commit_range`, `evict_one_tier1_to_tier2`, `upsert_ram_or_disk`, `update_existing_partial`) while holding an `ExclusiveSpinGuard` (`EX_SPIN_LOCK` at `DISPATCH_LEVEL`). Instead, slots are snapshotted with per-slot `generation` tags under short shard locks, I/O executes outside spinlocks, and commits/spills/partial updates validate matching `generation` under short shard locks.
   - Partial 4 KB block overwrites of already-cached entries execute via `ShardedOverlayMap::update_existing_partial`, mutating Tier 1 RAM directly inside the shard lock (zero I/O) or executing lock-free Tier 2 read-modify-write verified by generation CAS so concurrent Tier 1->Tier 2 evictions or sibling partial writes cannot drop updates.
   - Full rollback (`ShardedOverlayMap::clear()`) acquires all shard exclusive locks in canonical ascending shard order across both map clearing and `DirtyRegionBitmap::clear()` while `insert()` marks dirty bits inside the shard exclusive lock, eliminating bitmap/shard torn visibility.
