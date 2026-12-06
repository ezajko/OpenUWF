# OpenUWF Technical Specification: 13 — WDK Kernel Driver Plumbing (`openuwf-sys`) & `.sys` Packaging

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-sys`, `crates/openuwf-driver`, `.github/workflows/ci.yml`  
**Target:** Ring 0 WDM Kernel Driver Binary (`openuwf.sys`) via `windows-drivers-rs` (`cargo-wdk`)

---

## 1. Objective & Architectural Separation

`crates/openuwf-driver` contains the `#![no_std]` data structures (`ShardedOverlayMap`, `OverlayCache`, `MinifilterExclusionTable`), device-state extensions (`ControlDeviceExtension`, `VolumeFilterExtension`), and pure IRP/IOCTL dispatch logic (`dispatch_control_device`, `dispatch_volume_*`) verified by host simulation and concurrency tests under standard `panic = "unwind"` test profiles.

Integrating `windows-drivers-rs` (`wdk-sys`, `wdk-alloc`, `wdk-panic`, `wdk-build`) directly into the main workspace `Cargo.toml` causes two conflicts:
1. `cargo-wdk` requires `[profile.dev] panic = "abort"` and `[profile.release] panic = "abort"` at the workspace root, which breaks `cargo test` across user-mode crates on host/CI.
2. `wdk-build::configure_wdk_binary_build()` requires an active Windows Driver Kit (`WDK`) + `LLVM/Clang` (`libclang`) installation on the build host, which is absent on Linux runners.

To resolve both cleanly (mirroring how `openuwf-win32` isolates user-mode Win32 FFI and `fuzz/Cargo.toml` isolates `libfuzzer-sys`), WDK FFI binding and `.sys` packaging live in a dedicated, standalone nested workspace crate: **`crates/openuwf-sys`**.

---

## 2. Crate & Toolchain Layout (`crates/openuwf-sys`)

### 2.1 `Cargo.toml` & Profile Contract
- `[workspace]` declared locally inside `crates/openuwf-sys/Cargo.toml` (decoupled from root `[workspace]`).
- `crates/openuwf-driver` builds as `crate-type = ["rlib"]` (`#![no_std]` library crate consumed by `openuwf-sys`), avoiding duplicate allocator/panic requirements on standalone `cdylib` linkage under `#[cfg(target_os = "windows")]`.
- `[package] name = "openuwf"` and `[lib] crate-type = ["cdylib"]` in `crates/openuwf-sys/Cargo.toml` so `cargo-wdk` (which derives both `.dll`->`.sys` rename and `.inx` lookup strictly from the Cargo package name) emits `openuwf.sys`.
- `[package.metadata.wdk.driver-model]`: `driver-type = "WDM"`.
- `[dependencies]`:
  - `openuwf-protocol = { path = "../openuwf-protocol", default-features = false }`
  - `openuwf-driver = { path = "../openuwf-driver", default-features = false }`
  - `wdk-sys = "0.5"`
  - `wdk-alloc = "0.4"`
  - `wdk-panic = "0.5"`
- `[build-dependencies]`:
  - `wdk-build = "0.5"`
- Profiles:
  - `[profile.dev]` and `[profile.release]` both enforce `panic = "abort"` and `lto = true`.

### 2.2 `build.rs`
```rust
fn main() -> Result<(), wdk_build::ConfigError> {
    wdk_build::configure_wdk_binary_build()
}
```

### 2.3 `openuwf.inx` Setup Template
- Named `openuwf.inx` matching `[package] name = "openuwf"` so `cargo-wdk` invokes `stampinf`, `infverif`, `inf2cat`, and `signtool` cleanly and emits `openuwf.sys` + `openuwf.inf` + `openuwf.cat`.
- Mirrors `deploy/openuwf.inf` (`Class = "ActivityMonitor"`, `ClassGuid = {b86dff51-a31e-4bac-b3cf-e8cfe75c9fc2}`, `ServiceType = 2`, `StartType = 0`, `Dependencies = "FltMgr"`, `LoadOrderGroup = "FSFilter Activity Monitor"`, `Altitude = 370050`, `PnpLockdown = 1`) and explicitly omits unconditional `StorageVolume\UpperFilters` overwrites (`volsnap`/`fvevol` preservation per Spec 06 §8).

---

## 3. Phase 1 Kernel Entry & Control Device Wiring (`crates/openuwf-sys/src/lib.rs`)

### 3.1 Allocator & Panic Boundary
- Crate enforces `#![no_std]` and `#![deny(unsafe_code)]` outside FFI entry points (with explicit 4-point `// SAFETY:` blocks documenting pointer validity, IRQL level, synchronization, and ownership on every kernel `unsafe` block).
- Registers `wdk_alloc::WdkAllocator` as `#[global_allocator]` and links `wdk_panic`.

### 3.2 `DriverEntry` & `DriverUnload`
1. Constant UTF-16 NUL-terminated device strings:
   - `DEVICE_NAME_UTF16`: `\Device\OpenUWFControl`
   - `DOS_SYMLINK_UTF16`: `\DosDevices\OpenUWFControl`
2. In `DriverEntry`:
   - Initialize `UNICODE_STRING` structures via `RtlInitUnicodeString`.
   - Call `IoCreateDevice` with `FILE_DEVICE_UNKNOWN`, `DeviceExtensionSize = 0` (CDO owns boxed `ControlDeviceExtension` initialized once and stored under atomic/spinlock-free single-owner lifetime until `DriverUnload`), and clear `DO_DEVICE_INITIALIZING`.
   - Bind `\DosDevices\OpenUWFControl` via `IoCreateSymbolicLink`; if symlink creation fails, delete CDO (`IoDeleteDevice`) and clean up `ControlDeviceExtension` before returning the failing `NTSTATUS`.
   - Populate `DRIVER_OBJECT.DriverUnload` and `MajorFunction` handlers for `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`, `IRP_MJ_CLEANUP`, and `IRP_MJ_DEVICE_CONTROL`.
3. In `DriverUnload`:
   - Delete `\DosDevices\OpenUWFControl` (`IoDeleteSymbolicLink`).
   - Delete the Control Device Object (`IoDeleteDevice`).
   - Swap `G_CDO_STATE` back to null and drop the boxed `ControlDeviceExtension` (`PASSIVE_LEVEL`, single-threaded teardown).

### 3.3 IRP Dispatch (`IRP_MJ_CREATE` / `CLOSE` / `CLEANUP` / `DEVICE_CONTROL`)
- `IRP_MJ_CREATE` / `IRP_MJ_CLOSE` / `IRP_MJ_CLEANUP`: complete synchronously with `STATUS_SUCCESS`, `Information = 0`, `IoCompleteRequest(irp, IO_NO_INCREMENT as i8)`.
- `IRP_MJ_DEVICE_CONTROL` (`METHOD_BUFFERED`):
  - Obtain current stack location (`(*irp).Tail.Overlay.__bindgen_anon_2.__bindgen_anon_1.CurrentStackLocation` / `IoGetCurrentIrpStackLocation` equivalent wrapper).
  - Read `IoControlCode`, `InputBufferLength`, and `OutputBufferLength` alongside `SystemBuffer = (*irp).AssociatedIrp.SystemBuffer`.
  - Construct safe byte slices strictly when lengths are non-zero and `SystemBuffer` is non-null:
    - Input slice: `&[u8]` of `InputBufferLength`
    - Scratch/output buffer copied safely to/from `SystemBuffer` bounded by `min(reply.len(), OutputBufferLength)`.
  - Route directly to `openuwf_driver::dispatch_control_device(&mut cdo, io_control_code, input_slice, &mut out_slice)`.
  - Map `DispatchAction::Complete { status, bytes_returned }` into `irp.IoStatus` and complete via `IoCompleteRequest`.

*(Phase 2 CI-Compiled WDM Volume Filter + `FltMgr` Extensions — §5 below — extend this entry layer so `openuwf.sys` compiles the complete Volume Upper Filter `FiDO`, `PASSIVE_LEVEL` IRP offload queue, 4K A/B superblock recovery, and `FltRegisterFilter` registration against WDK `10.0.26100` in CI while keeping `C:` unattached until VM `Driver Verifier` sign-off (`A-17b`).)*

---

## 5. Phase 2 Kernel Plumbing Specification (`FiDO`, `PASSIVE_LEVEL` Offload, 4K A/B Superblocks & `FltMgr`)

### 5.1 Device Extension Tagging & Safe Dispatch Routing
- Both CDO (`\Device\OpenUWFControl`) and every Volume `FiDO` begin their `DeviceExtension` (or tagged state pointer) with a fixed header:
  - `DeviceRoleTag::Control = 0x4F55_4344` (`"OUCD"`)
  - `DeviceRoleTag::VolumeFilter = 0x4F55_5646` (`"OUVF"`)
- Every WDM `MajorFunction` dispatch entry reads `(*device_object).DeviceExtension` first (never assuming global CDO vs filter identity) and routes strictly by `DeviceRoleTag`.

### 5.2 WDM Volume Upper Filter (`FiDO`) & `IO_REMOVE_LOCK`
- **`add_device(driver_object, physical_device_object)`:**
  - Allocates a filter `DEVICE_OBJECT` (`FILE_DEVICE_DISK`, `FILE_DEVICE_SECURE_OPEN`, non-zero `DeviceExtensionSize = size_of::<VolumeFilterDeviceExt>()`).
  - Initializes `IO_REMOVE_LOCK` via `IoInitializeRemoveLockEx`, `KSPIN_LOCK` via `KeInitializeSpinLock`, and boxed `VolumeFilterExtension::new(...)` stored in `VolumeFilterDeviceExt`.
  - Attaches to the volume stack via `IoAttachDeviceToDeviceStack`, copies `DO_DIRECT_IO` / `DO_BUFFERED_IO` / `DO_POWER_PAGABLE` bits from the lower `DEVICE_OBJECT`, and clears `DO_DEVICE_INITIALIZING`.
- **PnP Lifecycle (`IRP_MJ_PNP`):**
  - Acquires `IO_REMOVE_LOCK` (`IoAcquireRemoveLockEx`); on `IRP_MN_REMOVE_DEVICE`, forwards IRP downward (`IoSkipCurrentIrpStackLocation` + `IofCallDriver`), calls `IoReleaseRemoveLockAndWaitEx` to drain active I/O/workers, detaches via `IoDetachDevice`, drops boxed `VolumeFilterExtension`, and calls `IoDeleteDevice`.
  - On `IRP_MN_START_DEVICE` and all other PnP IRPs, passes through cleanly while releasing `IO_REMOVE_LOCK`.

### 5.3 Storage I/O & `PASSIVE_LEVEL` Worker Queue (`DISPATCH_LEVEL` Safety)
- `IRP_MJ_READ`, `IRP_MJ_WRITE`, `IRP_MJ_FLUSH_BUFFERS`, `IRP_MJ_POWER`, and `IRP_MJ_DEVICE_CONTROL` on a `FiDO` acquire `IO_REMOVE_LOCK`.
- Transparent `PassThrough` paths (thawed volume, non-hibernate `IRP_MJ_POWER`, passthrough extent, non-TRIM `DEVICE_CONTROL`) call `IoReleaseRemoveLockEx`, `IoSkipCurrentIrpStackLocation`, and `IofCallDriver` without queuing or touching `SL_PENDING_RETURNED`.
- Protected (`Frozen`) paths needing MDL access map `(*irp).MdlAddress` via `MmMapLockedPagesSpecifyCache(..., KernelMode, MmCached, null_mut(), 0, NormalPagePriority | MdlMappingNoExecute)`:
  - Reads with Tier 2 misses, Tier 2 writes (`SL_OVERRIDE_VERIFY_VOLUME`), and swap commits **never** execute blocking lower-disk `IoBuildSynchronousFsdRequest` + `KeWaitForSingleObject` at `DISPATCH_LEVEL`. Instead, dispatch marks the IRP pending (`SL_PENDING_RETURNED`), allocates an `IO_WORKITEM` (`IoAllocateWorkItem`), and queues via `IoQueueWorkItem(..., DelayedWorkQueue, ...)` retaining `IO_REMOVE_LOCK` until worker completion frees the work item (`IoFreeWorkItem`), completes the IRP (`IofCompleteRequest`), and calls `IoReleaseRemoveLockEx`.
- Lower-device synchronous disk helper reads/writes sectors (`IoBuildSynchronousFsdRequest` + `KEVENT` wait at `PASSIVE_LEVEL`) supporting Tier 2 spillover, dirty/clean read merging, and 4K A/B ping-pong boot superblocks (`ab_superblock_physical_lbas()`).

### 5.4 `FltMgr` Minifilter Registration (`FltMgr.lib` / `fltKernel.h`)
- `crates/openuwf-sys/build.rs` links `FltMgr` (`println!("cargo:rustc-link-lib=fltMgr");`) via WDK `km` search paths configured by `wdk-build`.
- Audited `#[repr(C)]` FFI definitions (`FLT_REGISTRATION`, `FLT_OPERATION_REGISTRATION`, `FltRegisterFilter`, `FltStartFiltering`, `FltUnregisterFilter`) register `OpenUwf` with `FltMgr` in `DriverEntry` (non-fatal fallback/cleanup if `FltMgr` isn't bound in non-minifilter test loads, clean `FltUnregisterFilter` in `FilterUnload` / `DriverUnload`) and maintain a spinlock-guarded `MinifilterExclusionTable` for `IRP_MJ_CREATE` / `IRP_MJ_SET_INFORMATION` exclusion/anti-tamper callbacks.
- Compile-verified in `windows-wdk` CI (`cargo wdk build`); live runtime `Driver Verifier` and multi-reboot acceptance on `D:`/`C:` remain gated on Windows 11 VM execution (`A-17b`).

---

## 4. GitHub Actions Build & Packaging Pipeline (`windows-wdk`)

1. Dedicated CI job `windows-wdk` running on `windows-2022` (which provides pre-installed WDK `10.0.26100` headers, libraries, `stampinf`, `infverif`, `inf2cat`, and `signtool`).
2. Installs `rust-toolchain` (`stable`, `x86_64-pc-windows-msvc`), LLVM/Clang (required by `wdk-sys` `bindgen`), and `cargo-wdk`.
3. Executes `cargo wdk build --release` inside `crates/openuwf-sys` (building `openuwf.sys`, processing `openuwf.inx` -> `openuwf.inf`, verifying INF syntax via `InfVerif`, generating catalog, and test-signing `openuwf.sys`).
4. Publishes an Actions bundle artifact (`openuwf-wdk-driver-x64`) containing the test-signed `openuwf.sys`, stamped `openuwf.inf`, catalog `.cat`, test `.cer` public cert, `mof/openuwf.mof`, and PowerShell deployment scripts for direct drop-in VM validation.
