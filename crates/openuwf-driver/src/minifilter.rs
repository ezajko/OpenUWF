//! Filesystem Minifilter (FltMgr) Exclusion & Commit Engine (ADR-013)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Operates above `ntfs.sys` (`FltRegisterFilter`) to handle:
//! 1. Path & directory prefix exclusions (`AddExclusion`, `RemoveExclusion`, `GetExclusions`)
//! 2. Synchronous file commits & deletion commits (`CommitFile`, `CommitFileDeletion`)
//! 3. Swap file self-protection (blocking `FSCTL_MOVE_FILE` / defrag / truncation on `openuwf_swap.bin`)

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Action returned by the Minifilter `IRP_MJ_CREATE` / `IRP_MJ_WRITE` / `IRP_MJ_FSCTL` evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinifilterDecision {
    /// Bypass overlay: I/O proceeds directly to physical NTFS volume (excluded path).
    Passthrough,
    /// Protected path: writes are tracked/redirected by the overlay.
    Protected,
    /// Access denied (`STATUS_ACCESS_DENIED`): e.g. attempt to move/defrag/delete Tier 2 swap file.
    DenySwapTamper,
}

/// Manages file/directory exclusion rules and swap file protection above `ntfs.sys`.
#[derive(Debug, Default, Clone)]
pub struct MinifilterExclusionTable {
    exclusions: Vec<String>,
    protected_swap_path: Option<String>,
    committed_files: Vec<String>,
    committed_deletions: Vec<String>,
}

impl MinifilterExclusionTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize(path: &str) -> String {
        let trimmed = path.trim();
        let mut out = String::with_capacity(trimmed.len());
        let mut prev_slash = false;
        for ch in trimmed.chars() {
            let norm_ch = if ch == '/' {
                '\\'
            } else {
                ch.to_ascii_lowercase()
            };
            if norm_ch == '\\' {
                if prev_slash {
                    continue;
                }
                prev_slash = true;
            } else {
                prev_slash = false;
            }
            out.push(norm_ch);
        }
        while out.len() > 3 && out.ends_with('\\') {
            out.pop();
        }
        out
    }

    /// Registers the active Tier 2 swap file path so `defrag` (`FSCTL_MOVE_FILE`) and
    /// destructive writes cannot relocate or corrupt cached LCNs.
    pub fn set_protected_swap_path(&mut self, swap_path: &str) {
        if !swap_path.trim().is_empty() {
            self.protected_swap_path = Some(Self::normalize(swap_path));
        }
    }

    pub fn add_exclusion(&mut self, path: &str) -> bool {
        let norm = Self::normalize(path);
        if norm.is_empty() || self.exclusions.iter().any(|e| e == &norm) {
            return false;
        }
        self.exclusions.push(norm);
        true
    }

    pub fn remove_exclusion(&mut self, path: &str) -> bool {
        let norm = Self::normalize(path);
        let before = self.exclusions.len();
        self.exclusions.retain(|e| e != &norm);
        self.exclusions.len() < before
    }

    pub fn list_exclusions(&self) -> &[String] {
        &self.exclusions
    }

    pub fn clear_exclusions(&mut self) {
        self.exclusions.clear();
    }

    /// Returns `true` if `path` matches an exact file exclusion or resides inside an excluded directory.
    pub fn is_excluded(&self, path: &str) -> bool {
        let norm = Self::normalize(path);
        self.exclusions.iter().any(|excl| {
            if norm == *excl {
                return true;
            }
            if norm.starts_with(excl.as_str()) {
                return excl.ends_with('\\') || norm.as_bytes().get(excl.len()) == Some(&b'\\');
            }
            false
        })
    }

    /// Evaluates a filesystem operation against swap self-protection and exclusion rules.
    pub fn evaluate_path(&self, path: &str, is_modifying: bool) -> MinifilterDecision {
        let norm = Self::normalize(path);
        if is_modifying {
            if let Some(ref swap) = self.protected_swap_path {
                if &norm == swap {
                    return MinifilterDecision::DenySwapTamper;
                }
            }
        }
        if self.is_excluded(&norm) {
            MinifilterDecision::Passthrough
        } else {
            MinifilterDecision::Protected
        }
    }

    /// Records a synchronous `CommitFile` above NTFS (ensuring `$MFT`, `$Bitmap`, `$I30`, and `$DATA` stay consistent).
    pub fn record_commit_file(&mut self, path: &str) -> Result<(), &'static str> {
        let norm = Self::normalize(path);
        if norm.is_empty() {
            return Err("Commit file path cannot be empty");
        }
        self.committed_files.push(norm);
        Ok(())
    }

    /// Records a synchronous `CommitFileDeletion` above NTFS.
    pub fn record_commit_deletion(&mut self, path: &str) -> Result<(), &'static str> {
        let norm = Self::normalize(path);
        if norm.is_empty() {
            return Err("Commit deletion path cannot be empty");
        }
        self.committed_deletions.push(norm);
        Ok(())
    }

    pub fn committed_files(&self) -> &[String] {
        &self.committed_files
    }

    pub fn committed_deletions(&self) -> &[String] {
        &self.committed_deletions
    }
}
