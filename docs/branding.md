# OpenUWF — Visual Identity & Branding Specification

**Project:** OpenUWF (Open-Source Unified Write Filter & Workstation Lifecycle Suite)  
**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Standard  

---

## 1. Executive Summary & Brand Principles

OpenUWF delivers workstation state immutability, reboot-to-restore protection, and workstation lockdown for Windows 10 and 11 (Home, Pro, Enterprise, and Education editions). 

Its visual identity rejects generic, flashy "AI-slop" aesthetics (fake multi-gradient crystal shards, sci-fi HUD badges, radioactive neon blooms) in favor of **authentic, utilitarian systems engineering**:
1. **Derived from the Shell:** The primary brand mark is directly derived from the **Windows Notification Area (System Tray)** icon.
2. **The Napkin Test:** The mark can be quickly drawn by hand with a Sharpie and functions with 100% clarity in **1-bit monochrome** (pure black/white) for CLI ASCII art, terminal documentation, and laser printing.
3. **Calm, Mature Enterprise Palette:** Non-distracting, grounded dark zinc surfaces (`#18181B`), calming cobalt blue (`#0284C7`), and utilitarian status indicators.
4. **Human Typography:** Standard clean title case **`OpenUWF`** set in `Inter` / system sans-serif.

---

## 2. Master Brand Assets & Directory Layout

All production vector and compiled icon assets are organized in `assets/branding/`:

```
assets/branding/
├── logo.svg                   # Master horizontal brand lockup (vector)
├── logo-square.svg            # 512×512 square mark (app icon, avatar)
├── logo-mono-dark.svg         # 1-bit monochrome white mark (for dark backgrounds)
├── logo-mono-light.svg        # 1-bit monochrome dark mark (for light backgrounds)
├── schematic-write-filter.svg # Architectural two-tier write filter schematic
├── ascii-banner.txt           # Terminal ASCII art for ouwfctl and console tools
├── tray/
│   ├── tray-frozen.svg        # 32×32 Native shell notification icon (Protected)
│   ├── tray-thawed.svg        # 32×32 Native shell notification icon (Unprotected)
│   ├── tray-warning.svg       # 32×32 Native shell notification icon (Warning >80%)
│   ├── tray-critical.svg      # 32×32 Native shell notification icon (Critical 100%)
│   └── tray-exam.svg          # 32×32 Native shell notification icon (Workstation Lockdown)
├── png/
│   ├── logo-512.png           # 512×512 raster export
│   ├── logo-256.png           # 256×256 raster export
│   ├── logo-horizontal.png    # Horizontal lockup raster export
│   └── tray-*-*.png           # Raster mipmaps (16px, 24px, 32px, 48px)
└── ico/
    ├── openuwf.ico            # Windows multi-res binary icon (16..256px)
    ├── tray-frozen.ico        # Tray icon binary (16..48px)
    ├── tray-thawed.ico        # Tray icon binary (16..48px)
    ├── tray-warning.ico       # Tray icon binary (16..48px)
    ├── tray-critical.ico      # Tray icon binary (16..48px)
    └── tray-exam.ico          # Tray icon binary (16..48px)
```

---

## 3. Geometric Construction & Logomark Mechanics

### The Monolithic Frost Shield
- **Outer Contour:** A classic, proportioned geometric defense shield with a smooth curved taper:
  `M 0,-80 L 62,-48 L 62,15 C 62,56 0,86 0,86 C 0,86 -62,56 -62,15 L -62,-48 Z`
- **Negative Space:** A pure white (`#FFFFFF`) or transparent cutout of a 6-point radial snowflake, with 60° angled spokes, top/bottom chevron tines, and an integrated solid circular hub.
- **Aspect Ratio:** $1:1$ bounding box for standalone icon; $3.77:1$ bounding box for horizontal lockup.

---

## 4. Color Hierarchy & Palette Specification

| Semantic Role | Color Name | Hex Code | RGB | Usage |
| :--- | :--- | :--- | :--- | :--- |
| **Canvas Dark** | Neutral Zinc 900 | `#18181B` | `24, 24, 27` | Dark mode container, shell backgrounds |
| **Canvas Light** | Neutral Zinc 50 | `#F4F4F5` | `244, 244, 245` | Light mode surface |
| **Brand Primary** | Calm Cobalt | `#0284C7` | `2, 132, 199` | Master shield fill, Frozen/Protected state |
| **Brand Sky** | Arctic Sky | `#38BDF8` | `56, 189, 248` | Typography accent (`UWF`), active highlights |
| **State: Thawed** | Utilitarian Amber | `#D97706` | `217, 119, 6` | Filter suspended, maintenance mode |
| **State: Warning**| Subdued Ochre | `#EAB308` | `234, 179, 8` | Overlay consumption > 80% threshold |
| **State: Critical**| Brick Crimson | `#DC2626` | `220, 38, 38` | Overlay full (100%), writes throttled |
| **State: Exam / Lockdown** | Slate Violet | `#7C3AED` | `124, 58, 237` | Workstation Lockdown active (e.g., Academic Exam profile, WFP airgap) |
| **Text Primary** | Crisp White | `#F4F4F5` | `244, 244, 245` | High-contrast headers |
| **Text Secondary**| Cool Muted Gray | `#A1A1AA` | `161, 161, 170` | Subtitles, descriptions |

---

## 5. Windows System Tray (Notification Area) State Matrix

`openuwf-ui.exe` (`OpenUWF-UI`) sits in the Windows Notification Area across user desktop sessions. It communicates real-time filter and lockdown health via 5 discrete states:

```
┌──────────────┬──────────────┬──────────────┬──────────────┬──────────────┐
│    FROZEN    │    THAWED    │   WARNING    │   CRITICAL   │   LOCKDOWN   │
│ (PROTECTED)  │(MAINTENANCE) │ (OVERLAY >80)│  (FULL 100%) │(PROFILE LOCK)│
│   #0284C7    │   #D97706    │   #EAB308    │   #DC2626    │   #7C3AED    │
│  Solid Blue  │ Dashed Outline│ Solid Ochre  │  Solid Red   │ Solid Purple │
│  + Snowflake │  + Open Lock │+ Exclamation │  + Halt Bar  │+ Airgap Key  │
└──────────────┴──────────────┴──────────────┴──────────────┴──────────────┘
```

1. **Frozen (`tray-frozen.ico`):**
   - *Status:* Write filter enabled.
   - *Behavior:* All sector writes diverted to RAM/Disk lookaside. Physical disk remains untouched. State restored upon reboot.
2. **Thawed (`tray-thawed.ico`):**
   - *Status:* Write filter disabled.
   - *Behavior:* Direct disk commits. Windows Updates, application installs, and configuration changes persist permanently.
3. **Warning (`tray-warning.ico`):**
   - *Status:* Overlay capacity warning.
   - *Behavior:* Configured threshold (default 80%) exceeded. Windows balloon/toast notification dispatched to administrator.
4. **Critical (`tray-critical.ico`):**
   - *Status:* Overlay exhausted (`STATUS_DISK_FULL`).
   - *Behavior:* 100% overlay quota exhausted. Sector writes throttled or rejected. Immediate workstation reboot required.
5. **Workstation Lockdown (`tray-exam.ico`):**
   - *Status:* Workstation Lockdown Framework active (e.g., `academic-exam` or kiosk profile).
   - *Behavior:* Milestone 5 active: Windows Filtering Platform (WFP) network containment enforced, `USBSTOR` / hardware ID rules applied, shell/hotkey containment active, and Windows Update services suspended.

---

## 6. Windows Shell Resource Integration Guide

To link the compiled `.ico` binaries into Windows executables (`ouwfctl.exe` and `openuwf-ui.exe`):

### 1. Resource Script (`resource.rc`)
```rc
// Main application icon (displayed in File Explorer, Alt+Tab, and Taskbar)
101 ICON "assets/branding/ico/openuwf.ico"

// System Tray dynamic runtime icons
201 ICON "assets/branding/ico/tray-frozen.ico"
202 ICON "assets/branding/ico/tray-thawed.ico"
203 ICON "assets/branding/ico/tray-warning.ico"
204 ICON "assets/branding/ico/tray-critical.ico"
205 ICON "assets/branding/ico/tray-exam.ico"
```

### 2. Planned Rust Cargo Build Script (`build.rs` template)
When enabling `winres` resource embedding in Windows target builds (`crates/openuwf-ui/build.rs` and `crates/openuwf-ctl/build.rs`):
```rust
#[cfg(windows)]
fn main() {
    let mut res = winres::WindowsResource::new();
    res.set_icon("../../assets/branding/ico/openuwf.ico");
    res.compile().expect("Failed to compile Windows resource file");
}

#[cfg(not(windows))]
fn main() {}
```

---

## 7. CLI ASCII Art Banner

For administrative command-line utilities (`ouwfctl --version` and interactive consoles):

```text
  ██████╗ ██████╗ ███████╗███╗   ██╗██╗   ██╗██╗    ██╗███████╗
 ██╔═══██╗██╔══██╗██╔════╝████╗  ██║██║   ██║██║    ██║██╔════╝
 ██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║   ██║██║ █╗ ██║█████╗  
 ██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║██║   ██║██║███╗██║██╔══╝  
 ╚██████╔╝██║     ███████╗██║ ╚████║╚██████╔╝╚███╔███╔╝██║     
  ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝ ╚═════╝  ╚══╝╚══╝ ╚═╝     
  Unified Write Filter & Workstation Lifecycle Suite for Windows
  Author: Ernedin Zajko <ezajko@root.ba> • 100% Pure Safe Rust
```
