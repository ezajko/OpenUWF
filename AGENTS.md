# OpenUWF — Agentic Guidance & Developer Context

**Project:** OpenUWF (Open-Source Unified Write Filter & Workstation Lifecycle Suite)  
**Author:** Ernedin Zajko <ezajko@root.ba>  
**Repository:** `OpenUWF`  

---

## 1. Project Overview & Mission

OpenUWF provides a high-performance, resilient, and 100% pure Rust workstation state immutability framework for Windows 10 and 11. It eliminates Microsoft's artificial OS edition gates (which restrict native `uwfflt.sys` to Enterprise, Education, and IoT LTSC), enabling reboot-to-restore protection on **Windows Pro and Home** editions.

---

## 2. Core Operating Principles & Rules of Engagement

All agents and contributors must strictly adhere to these fundamental principles:

1. **Language Protocol:**
   - The user communicates in Bosnian.
   - The assistant / agent **must always communicate strictly in technical, precise, and exhaustive English**.
2. **Zero Hardcoding & Configuration-First Mandate:**
   - **Never hardcode** paths, limits, thresholds, buffer sizes, timeouts, or magic numbers.
   - All parameters must be exposed through typed, documented configuration files, environment variables, or CLI options with sensible defaults.
3. **Specification-First Development:**
   - Every crate, interface, IOCTL packet, IPC protocol, and trait must have a formal, written specification before any implementation code is written.
   - **Specification Invariant:** If an implementation issue or ambiguity arises, it is treated as a **bug in the specification**. The specification must be updated and approved first.
4. **Research-Driven Engineering:**
   - Perform thorough online searches and documentation reviews (MSDN, Rust docs, RFCs, kernel driver guidelines) before designing or implementing any subsystem.
5. **Test-Driven Development (TDD) & Exhaustive Testing:**
   - Write comprehensive unit and integration tests prior to or in tandem with implementations.
   - Target maximum test coverage and edge-case handling.
6. **Granular Task Decomposition & Atomic Git Commits:**
   - Break every objective into small, discrete, verifiable micro-tasks.
   - Execute a meaningful, structured Git commit after the completion and verification of each task.
7. **Document Decisions with Citations:**
   - Every architectural choice and design trade-off must be documented in `.agents/overview.md` (or dedicated ADRs) complete with full URL citations, API references, and reasoning.
8. **Idiomatic & Safe Rust:**
   - Write idiomatic, expressive, and type-driven Rust.
   - Maximize `#![forbid(unsafe_code)]` wherever possible in user-mode crates.
   - In kernel mode (`openuwf-driver`), isolate `unsafe` strictly to FFI and driver hardware boundaries, with explicit `// SAFETY:` invariants and justifications.
   - Code must pass `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` with zero warnings.
9. **Author Metadata Requirement:**
   - Every file header, crate manifest (`Cargo.toml`), and documentation author field must specify:
     `Ernedin Zajko <ezajko@root.ba>`

---

## 3. Workspace Layout

```
OpenUWF/
├── AGENTS.md                        # Master AI agent instructions & workspace context
├── .agents/                         # Deep-dive architectural specs and agent guidelines
│   ├── overview.md                  # Detailed architectural decisions & component map
│   ├── coding_standards.md          # Rust kernel & user-mode safety standards
│   └── roadmap.md                   # Phased implementation plan & progress tracking
├── Brainstorms/                     # Design documents & technical specifications
│   └── OpenUWF — System Architecture & Technical Design Specification.md
├── crates/                          # Rust workspace crates
│   ├── openuwf-protocol/            # #[no_std] IOCTL codes, shared structs, IPC contracts
│   ├── openuwf-driver/              # Ring 0 WDM/KMDF Volume Upper Filter Driver (#[no_std])
│   ├── openuwf-service/             # Session 0 SYSTEM Service, IPC server, WMI provider
│   ├── openuwf-ui/                  # Native Win32 GUI console (winsafe)
│   └── ouwfctl/                     # Administrative CLI utility (clap)
└── mof/
    └── openuwf.mof                  # WMI schema definitions
```

---

## 4. Toolchain Requirements

- **Rust Toolchain:**
  - Driver crate (`openuwf-driver`): `nightly-x86_64-pc-windows-msvc` (targets kernel `#[no_std]` with `cargo-wdk` / `windows-drivers-rs`).
  - User-mode crates (`service`, `protocol`, `ui`, `ouwfctl`): `stable-x86_64-pc-windows-msvc`.
- **Target OS:** Windows 10 / Windows 11 (x64).
- **Kernel Debugging:** Hyper-V / QEMU test harness with `KDNET` network debugging and `bcdedit /set testsigning on`.

---

## 5. Verification Commands

```bash
# Build all user-mode crates
cargo build --workspace --exclude openuwf-driver

# Run user-mode unit and integration tests
cargo test --workspace --exclude openuwf-driver

# Format and lints check
cargo fmt --check
cargo clippy --workspace --exclude openuwf-driver --all-targets -- -D warnings
```
