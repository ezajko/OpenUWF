//! Persistent Configuration Store & Profile Repository (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::path::{Path, PathBuf};

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::{expand_system_path, OpenUwfConfig, OuwfError};

/// Environment variable overriding the default service configuration path.
pub const ENV_CONFIG_PATH: &str = "OUWF_CONFIG_PATH";

/// Default templated path for the Session 0 service configuration file.
pub const DEFAULT_CONFIG_TEMPLATE: &str = r"%ProgramData%\OpenUWF\config.toml";

/// Handles resolution, validation, and atomic persistence of `OpenUwfConfig`.
pub struct ConfigStore;

impl ConfigStore {
    /// Resolves the configuration file path in strict priority order:
    /// 1. Explicit CLI `--config <PATH>` override
    /// 2. `OUWF_CONFIG_PATH` environment variable
    /// 3. Expanded default `%ProgramData%\OpenUWF\config.toml`
    pub fn resolve_path(cli_override: Option<&Path>) -> PathBuf {
        if let Some(p) = cli_override {
            return p.to_path_buf();
        }
        if let Ok(env_path) = std::env::var(ENV_CONFIG_PATH) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        PathBuf::from(expand_system_path(DEFAULT_CONFIG_TEMPLATE))
    }

    /// Loads and validates `OpenUwfConfig` from `path`.
    ///
    /// If the file does not exist, returns validated `OpenUwfConfig::default()`.
    /// If the file exists but is unreadable, malformed TOML, or fails `validate()`,
    /// fails deterministically with `OuwfError`.
    pub fn load_or_default(path: &Path) -> Result<OpenUwfConfig, OuwfError> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(OuwfError::IpcTransport(format!(
                    "Symlink configuration files are not permitted: '{}'",
                    path.display()
                )));
            }
        } else if !path.exists() {
            return Ok(OpenUwfConfig::default());
        }

        let raw = fs::read_to_string(path).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to read configuration file '{}': {}",
                path.display(),
                e
            ))
        })?;

        let cfg: OpenUwfConfig = toml::from_str(&raw).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to parse TOML configuration '{}': {}",
                path.display(),
                e
            ))
        })?;

        cfg.validate()?;
        Ok(cfg)
    }

    /// Atomically writes and validates `OpenUwfConfig` using a staging temp file + rename.
    pub fn save_atomic(path: &Path, config: &OpenUwfConfig) -> Result<(), OuwfError> {
        config.validate()?;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    OuwfError::IpcTransport(format!(
                        "Failed to create config directory '{}': {}",
                        parent.display(),
                        e
                    ))
                })?;
            }
        }

        let serialized = toml::to_string_pretty(config).map_err(|e| {
            OuwfError::IpcTransport(format!("Failed to serialize configuration: {}", e))
        })?;

        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(OuwfError::IpcTransport(format!(
                    "Refusing to overwrite symlink configuration path '{}'",
                    path.display()
                )));
            }
        }

        let tmp_path = path.with_extension("toml.tmp");
        if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
            if meta.file_type().is_symlink() {
                return Err(OuwfError::IpcTransport(format!(
                    "Refusing to write through symlink temp file '{}'",
                    tmp_path.display()
                )));
            }
        }
        fs::write(&tmp_path, serialized.as_bytes()).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to write temporary configuration '{}': {}",
                tmp_path.display(),
                e
            ))
        })?;

        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            OuwfError::IpcTransport(format!(
                "Failed to commit configuration file '{}': {}",
                path.display(),
                e
            ))
        })?;

        Ok(())
    }
}

/// Discovers and validates declarative `LockdownProfile` `.toml` files from `profiles_dir`.
pub struct ProfileRepository;

impl ProfileRepository {
    /// Lists `(name, description)` pairs for all valid `.toml` profiles in `profiles_dir`.
    pub fn list_profiles(profiles_dir: &str) -> Result<Vec<(String, String)>, OuwfError> {
        let dir = PathBuf::from(expand_system_path(profiles_dir));
        if !dir.exists() || !dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut entries = Vec::new();
        let read_dir = fs::read_dir(&dir).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to read profiles directory '{}': {}",
                dir.display(),
                e
            ))
        })?;

        for entry in read_dir.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(profile) = toml::from_str::<LockdownProfile>(&raw) {
                        if profile.validate().is_ok() {
                            entries.push((profile.name, profile.description));
                        }
                    }
                }
            }
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    /// Loads a `LockdownProfile` strictly from `<profiles_dir>/<name>.toml`, rejecting path traversal and symlinks.
    pub fn load_profile(
        profiles_dir: &str,
        name_or_path: &str,
    ) -> Result<LockdownProfile, OuwfError> {
        let trimmed = name_or_path.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains(':')
            || trimmed.contains('\0')
            || trimmed.contains("..")
        {
            return Err(OuwfError::IpcTransport(format!(
                "Invalid profile identifier (path traversal rejected): '{}'",
                name_or_path
            )));
        }
        let mut comps = Path::new(trimmed).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(_)), None) => {}
            _ => {
                return Err(OuwfError::IpcTransport(format!(
                    "Invalid profile name '{}'",
                    name_or_path
                )));
            }
        }

        let dir = PathBuf::from(expand_system_path(profiles_dir));
        let canon_dir = fs::canonicalize(&dir).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to resolve profiles directory '{}': {}",
                dir.display(),
                e
            ))
        })?;
        let file_name = if trimmed.ends_with(".toml") {
            trimmed.to_string()
        } else {
            format!("{trimmed}.toml")
        };
        let target_path = dir.join(file_name);
        let sym_meta = fs::symlink_metadata(&target_path).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to inspect lockdown profile '{}': {}",
                target_path.display(),
                e
            ))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(OuwfError::IpcTransport(format!(
                "Symlink profile targets are not permitted: '{}'",
                target_path.display()
            )));
        }
        let canon_target = fs::canonicalize(&target_path).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to canonicalize lockdown profile '{}': {}",
                target_path.display(),
                e
            ))
        })?;
        if !canon_target.starts_with(&canon_dir) {
            return Err(OuwfError::IpcTransport(format!(
                "Profile '{}' resolves outside profiles_dir",
                name_or_path
            )));
        }

        let raw = fs::read_to_string(&canon_target).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to read lockdown profile '{}': {}",
                canon_target.display(),
                e
            ))
        })?;

        let profile: LockdownProfile = toml::from_str(&raw).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to parse lockdown profile '{}': {}",
                canon_target.display(),
                e
            ))
        })?;

        profile.validate()?;
        Ok(profile)
    }
}
