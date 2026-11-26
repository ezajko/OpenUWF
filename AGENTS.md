# OpenUWF — Agentic Operating Guidelines & Developer Context

**Project:** OpenUWF (Open-Source Unified Write Filter & Workstation Lifecycle Suite)  
**Author:** Ernedin Zajko <ezajko@root.ba>  
**Repository:** `OpenUWF`  

---

## 1. Project Mission & Scope

OpenUWF provides a high-performance, resilient, and 100% pure Rust workstation state immutability framework for Windows 10 and 11. It completely eliminates Microsoft's artificial OS edition gates (which restrict native `uwfflt.sys` to Enterprise, Education, and IoT LTSC), enabling reboot-to-restore protection on **Windows Pro and Home** editions while maintaining native WMI compatibility.

---

## 2. Immutable Operational Invariants

Every agent, contributor, and automated subsystem interacting with this repository MUST strictly abide by these ten non-negotiable engineering principles:

1. **Language Protocol:**
   - The user communicates in Bosnian.
   - The assistant/agent **must communicate exclusively in technical, precise, and exhaustive English**.
2. **Zero Hardcoding & Configuration-First Mandate:**
   - **Never hardcode** any timeouts, paths, buffer sizes, retry counts, overlay limits, pipe names, thresholds, or magic numbers.
   - Every single operational parameter must be declared within typed, documented configuration structures (deserializable from TOML/JSON, CLI flags, or registry) providing explicit, validated defaults via the `Default` trait.
3. **Specification-First Development:**
   - No production code may be written until a formal technical specification document is authored, peer-reviewed, and stored under `docs/specs/`.
   - Every interface, trait, IOCTL code, binary packet layout (`#[repr(C)]`), IPC message, and state machine transition must be exhaustively specified first.
4. **Specification Invariant (The Ground Truth Principle):**
   - **If an implementation issue, edge case, or ambiguity arises during coding, it is classified as a bug in the specification.**
   - The implementation must NOT guess or introduce un-specified workarounds. The specification must be amended, documented, and approved first.
5. **Research-Driven Engineering:**
   - Prior to designing or implementing any subsystem, perform comprehensive online research across official Microsoft Win32/WDK documentation, Windows Driver Framework (WDF) guides, Rust RFCs, and crate ecosystems.
   - Every design decision must cite authoritative sources (MSDN, RFCs, crate documentation).
6. **Test-Driven Development (TDD) & Exhaustive Verification:**
   - Unit tests and contract tests must be implemented prior to or alongside production code.
   - Test suites must validate:
     - The nominal (happy) path.
     - Boundary conditions and resource exhaustion.
     - Malformed, corrupt, or hostile input (fuzzing/negative testing).
7. **Granular Task Decomposition & Atomic Git Commits:**
   - Break every objective into small, discrete, verifiable micro-tasks.
   - Execute a structured Git commit immediately upon the successful verification of each micro-task.
   - Commit messages must follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
8. **Documented Decisions & Citations:**
   - Every architectural choice, trade-off, and discarded alternative must be logged in `.agents/overview.md` (or dedicated ADRs) complete with full URL citations, API references, and rationale.
9. **Idiomatic & Safe Rust:**
   - Enforce idiomatic, type-driven Rust (newtypes, RAII, ownership semantics, zero-cost abstractions).
   - Enforce `#![forbid(unsafe_code)]` across all pure user-mode crates (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, `openuwf-ui`).
   - Isolate all user-mode Win32/COM/WFP/SetupAPI/IOCTL FFI into `crates/openuwf-win32` (`#![deny(unsafe_code)]` with explicit 4-point `// SAFETY:` comments on every FFI call).
   - In kernel mode (`openuwf-driver`), isolate `unsafe` strictly to FFI and driver hardware boundaries. Every single `unsafe` block must be accompanied by an explicit `// SAFETY:` justification detailing invariants, pointer validity, alignment, and IRQL level.
   - All code must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` with zero warnings.
10. **Direct, Technically Grounded Assessment (No Sycophancy):**
   - Never agree with a user proposal out of politeness or deference when technical trade-offs, operational complexity, or risks outweigh the benefit.
   - Always give a direct, honest, engineering-grounded critique with concrete alternatives.

---

## 3. Standard Micro-Task Execution Protocol

For any task assigned to an agent, execute the following strict 6-stage lifecycle:

```
┌─────────────────┐     ┌──────────────────────┐     ┌────────────────────────┐
│ 1. RESEARCH     │────►│ 2. SPECIFICATION     │────►│ 3. TEST DESIGN (TDD)   │
│ Online search & │     │ Formal RFC / spec in │     │ Unit & negative tests  │
│ MSDN references │     │ docs/specs/*.md      │     │ written against spec   │
└─────────────────┘     └──────────────────────┘     └───────────┬────────────┘
                                                                 │
┌─────────────────┐     ┌──────────────────────┐                 │
│ 6. ATOMIC COMMIT│◄────│ 5. VERIFICATION      │◄────────────────┘
│ Conventional    │     │ fmt, clippy, tests   │     4. IMPLEMENTATION
│ Git commit      │     │ all passing clean    │     Idiomatic & Safe Rust
└─────────────────┘     └──────────────────────┘
```

1. **Stage 1: Research:** Query official documentation, Win32/WDK APIs, and Rust crate docs. Gather authoritative URL citations.
2. **Stage 2: Specification:** Author or update the formal specification in `docs/specs/<spec_name>.md`.
3. **Stage 3: Test Design (TDD):** Write unit tests capturing expected behaviors and boundary failure modes.
4. **Stage 4: Implementation:** Implement the code strictly according to the approved specification.
5. **Stage 5: Verification:** Run formatting, lints, and test suites. Validate zero warnings.
6. **Stage 6: Atomic Commit & ADR:** Commit the verified code with a structured commit message and update `.agents/overview.md`.

---

## 4. Workspace Architecture

```
OpenUWF/
├── AGENTS.md                        # Master AI agent instructions & workspace context
├── .agents/                         # Deep-dive architectural specs and agent guidelines
│   ├── overview.md                  # Architectural Decision Records (ADR) & Citations
│   ├── coding_standards.md          # Rust safety standards, memory models & invariants
│   └── roadmap.md                   # Phased implementation plan & granular task checklist
├── Brainstorms/                     # Initial conceptual brainstorms & design notes
│   └── OpenUWF — System Architecture & Technical Design Specification.md
├── docs/                            # Formal technical specifications & documentation
│   └── specs/                       # Numbered, approved subsystem specifications
├── crates/                          # Rust workspace crates
│   ├── openuwf-protocol/            # #[no_std] IOCTL codes, shared structs, IPC contracts
│   ├── openuwf-driver/              # Ring 0 Hybrid Volume Upper Filter + FltMgr Minifilter (#[no_std])
│   ├── openuwf-win32/               # Audited Win32/COM/WFP/SetupAPI/IOCTL FFI shim crate
│   ├── openuwf-service/             # Session 0 SYSTEM Service, IPC server, WMI provider
│   ├── openuwf-ui/                  # Native Win32 GUI console & Session 1 agent (winsafe)
│   └── openuwf-ctl/                 # Administrative CLI utility (ouwfctl)
└── mof/
    └── openuwf.mof                  # WMI schema definitions
```

---

## 5. Toolchain Specifications

- **Kernel Driver (`openuwf-driver`):**
  - Toolchain: `nightly-x86_64-pc-windows-msvc`
  - Libraries: `cargo-wdk`, `windows-drivers-rs`, core `#[no_std]`
  - Allocator: Kernel non-paged pool (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`)
- **User-Mode Subsystems (`protocol`, `service`, `ui`, `openuwf-ctl`):**
  - Toolchain: `stable-x86_64-pc-windows-msvc` (or `x86_64-unknown-linux-gnu` for cross-platform protocol tests)
  - Windows API bindings: `windows` crate, `winsafe` (Win32 GUI)
  - Serialization: Typed configuration (serde, toml, postcard/bincode for IPC)

---

## 6. Verification Commands

```bash
# Build all user-mode workspace crates
cargo build --workspace --exclude openuwf-driver

# Execute comprehensive unit & contract tests
cargo test --workspace --exclude openuwf-driver

# Enforce strict zero-warning formatting and linting
cargo fmt --check
cargo clippy --workspace --exclude openuwf-driver --all-targets -- -D warnings
```
