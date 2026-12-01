# OpenUWF Deployment Assets

This directory contains deployment templates for Windows 10/11 workstations and lab environments:

- **`openuwf.inf`**: Setup INF for installing `openuwf.sys` (`SERVICE_BOOT_START`, `FltMgr` altitude `370050`); see embedded `StorageVolume\UpperFilters` append/uninstall safety notes (`Spec 06 §8`).
- **`config.example.toml`**: Baseline `OpenUwfConfig` (`Uwf` mode) template for `%ProgramData%\OpenUWF\config.toml`.
- **`config.deepfreeze.example.toml`**: `DeepFreeze` protection mode + fixed-VHDX `ThawSpace` template for `%ProgramData%\OpenUWF\config.toml`.
- **`profiles/default-lab.toml`**: Default workstation/lab restriction profile.
- **`profiles/academic-exam.toml`**: Strict exam containment profile.
- **`profiles/public-kiosk.toml`**: Public kiosk browser containment profile.

PowerShell installation and administration helpers are located in [`scripts/powershell/`](../scripts/powershell/).
