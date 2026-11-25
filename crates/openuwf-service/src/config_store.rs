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
        if !path.exists() {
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

        let tmp_path = path.with_extension("toml.tmp");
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

    /// Loads a `LockdownProfile` by exact file path or by `<name>.toml` inside `profiles_dir`.
    pub fn load_profile(
        profiles_dir: &str,
        name_or_path: &str,
    ) -> Result<LockdownProfile, OuwfError> {
        let direct = Path::new(name_or_path);
        let target_path = if direct.is_file() {
            direct.to_path_buf()
        } else {
            let dir = PathBuf::from(expand_system_path(profiles_dir));
            let file_name = if name_or_path.ends_with(".toml") {
                name_or_path.to_string()
            } else {
                format!("{name_or_path}.toml")
            };
            dir.join(file_name)
        };

        let raw = fs::read_to_string(&target_path).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to read lockdown profile '{}': {}",
                target_path.display(),
                e
            ))
        })?;

        let profile: LockdownProfile = toml::from_str(&raw).map_err(|e| {
            OuwfError::IpcTransport(format!(
                "Failed to parse lockdown profile '{}': {}",
                target_path.display(),
                e
            ))
        })?;

        profile.validate()?;
        Ok(profile)
    }
}
