//! Subdomain 1.6: Ephemeral Workspace Ingress & Egress Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::path::{Path, PathBuf};

use openuwf_protocol::config::expand_system_path;
use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::WorkspacePolicy;
use sha2::{Digest, Sha256};

use super::traits::WorkspaceManager;

/// Default Workspace Manager handling scratchpad provisioning, seeding, packaging, and purging.
#[derive(Debug, Default, Clone)]
pub struct DefaultWorkspaceManager {
    /// Optional directory override used in tests and custom environments to prevent hardcoded defaults.
    root_override: Option<PathBuf>,
}

impl DefaultWorkspaceManager {
    pub fn new() -> Self {
        Self {
            root_override: None,
        }
    }

    /// Creates a workspace manager with a custom root override for safe sandboxed operations.
    pub fn with_root_override(root: PathBuf) -> Self {
        Self {
            root_override: Some(root),
        }
    }

    /// Resolves the actual scratchpad filesystem path based on policy and environment.
    pub fn resolve_scratchpad_path(
        &self,
        policy: &WorkspacePolicy,
    ) -> Result<PathBuf, LockdownError> {
        if let Some(ref root) = self.root_override {
            return Ok(root.clone());
        }

        let expanded = expand_system_path(&policy.scratchpad_path_template);
        if expanded.is_empty() {
            return Err(LockdownError::WorkspaceError(String::from(
                "Scratchpad path template expanded to empty path",
            )));
        }
        Ok(PathBuf::from(expanded))
    }

    fn reject_if_symlink(path: &Path) -> std::io::Result<fs::Metadata> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Symlink traversal refused inside workspace: '{}'",
                    path.display()
                ),
            ));
        }
        Ok(meta)
    }

    /// Calculates total size of all files within a directory tree without following symlinks.
    pub fn calculate_dir_size(dir: &Path) -> std::io::Result<u64> {
        let meta = Self::reject_if_symlink(dir)?;
        let mut total = 0u64;
        if meta.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let child_meta = Self::reject_if_symlink(&path)?;
                if child_meta.is_dir() {
                    total += Self::calculate_dir_size(&path)?;
                } else if child_meta.is_file() {
                    total += child_meta.len();
                }
            }
        }
        Ok(total)
    }

    /// Calculates deterministic SHA-256 digest of all files in the directory tree.
    pub fn calculate_dir_hash(dir: &Path) -> std::io::Result<String> {
        let mut files = Vec::new();
        Self::collect_files(dir, &mut files)?;
        files.sort();

        let mut hasher = Sha256::new();
        for file in files {
            Self::reject_if_symlink(&file)?;
            let contents = fs::read(&file)?;
            // Include relative path and file contents
            if let Ok(rel) = file.strip_prefix(dir) {
                hasher.update(rel.to_string_lossy().as_bytes());
            }
            hasher.update(&contents);
        }

        let result = hasher.finalize();
        Ok(format!("{:x}", result))
    }

    fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
        let meta = Self::reject_if_symlink(dir)?;
        if meta.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let child_meta = Self::reject_if_symlink(&path)?;
                if child_meta.is_dir() {
                    Self::collect_files(&path, files)?;
                } else if child_meta.is_file() {
                    files.push(path);
                }
            }
        }
        Ok(())
    }

    fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
        let src_meta = Self::reject_if_symlink(src)?;
        if src_meta.is_dir() {
            fs::create_dir_all(dst)?;
            Self::reject_if_symlink(dst)?;
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                let src_path = entry.path();
                let child_meta = Self::reject_if_symlink(&src_path)?;
                let dst_path = dst.join(entry.file_name());
                if child_meta.is_dir() {
                    Self::copy_recursive(&src_path, &dst_path)?;
                } else if child_meta.is_file() {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
        } else if src_meta.is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
                Self::reject_if_symlink(parent)?;
            }
            fs::copy(src, dst)?;
        }
        Ok(())
    }
}

impl WorkspaceManager for DefaultWorkspaceManager {
    fn initialize_scratchpad(&self, policy: &WorkspacePolicy) -> Result<PathBuf, LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        if !policy.enabled {
            return Ok(PathBuf::new());
        }

        let scratchpad_path = self.resolve_scratchpad_path(policy)?;

        // Ensure clean non-symlink directory exists
        fs::create_dir_all(&scratchpad_path).map_err(|e| {
            LockdownError::WorkspaceError(format!(
                "Failed to create scratchpad directory '{}': {}",
                scratchpad_path.display(),
                e
            ))
        })?;
        Self::reject_if_symlink(&scratchpad_path)
            .map_err(|e| LockdownError::WorkspaceError(e.to_string()))?;

        // Ingress / Seeding if configured
        if let Some(ref seed_source) = policy.seed_archive_source {
            let seed_path = PathBuf::from(expand_system_path(seed_source));
            if seed_path.exists() {
                Self::copy_recursive(&seed_path, &scratchpad_path).map_err(|e| {
                    LockdownError::WorkspaceError(format!(
                        "Failed to seed workspace from '{}': {}",
                        seed_path.display(),
                        e
                    ))
                })?;
            } else {
                return Err(LockdownError::WorkspaceError(format!(
                    "Configured seed archive source does not exist: '{}'",
                    seed_path.display()
                )));
            }
        }

        Ok(scratchpad_path)
    }

    fn package_and_submit(&self, policy: &WorkspacePolicy) -> Result<String, LockdownError> {
        if !policy.enabled {
            return Ok(String::from("workspace_disabled"));
        }

        let scratchpad_path = self.resolve_scratchpad_path(policy)?;
        if !scratchpad_path.exists() {
            return Err(LockdownError::WorkspaceError(format!(
                "Scratchpad path '{}' does not exist for submission",
                scratchpad_path.display()
            )));
        }

        // Check directory size against quota
        let current_size = Self::calculate_dir_size(&scratchpad_path).map_err(|e| {
            LockdownError::WorkspaceError(format!(
                "Failed to inspect scratchpad directory size: {}",
                e
            ))
        })?;

        if current_size > policy.max_scratchpad_bytes {
            return Err(LockdownError::WorkspaceError(format!(
                "Workspace size {} bytes exceeds allowed quota of {} bytes",
                current_size, policy.max_scratchpad_bytes
            )));
        }

        // Compute SHA-256 package hash
        let digest = Self::calculate_dir_hash(&scratchpad_path).map_err(|e| {
            LockdownError::WorkspaceError(format!(
                "Failed to compute SHA-256 hash of workspace contents: {}",
                e
            ))
        })?;

        let package_id = format!("pkg_sha256_{}", digest);
        Ok(package_id)
    }

    fn purge_scratchpad(&self, policy: &WorkspacePolicy) -> Result<(), LockdownError> {
        if !policy.enabled || !policy.purge_on_exit {
            return Ok(());
        }

        let scratchpad_path = self.resolve_scratchpad_path(policy)?;
        if let Ok(meta) = fs::symlink_metadata(&scratchpad_path) {
            if meta.file_type().is_symlink() {
                fs::remove_file(&scratchpad_path).map_err(|e| {
                    LockdownError::WorkspaceError(format!(
                        "Failed to remove symlink scratchpad '{}': {}",
                        scratchpad_path.display(),
                        e
                    ))
                })?;
            } else {
                fs::remove_dir_all(&scratchpad_path).map_err(|e| {
                    LockdownError::WorkspaceError(format!(
                        "Failed to purge scratchpad directory '{}': {}",
                        scratchpad_path.display(),
                        e
                    ))
                })?;
            }
        }

        Ok(())
    }
}
