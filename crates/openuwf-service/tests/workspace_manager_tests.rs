//! Ephemeral Workspace Ingress & Egress Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::path::PathBuf;

use openuwf_protocol::lockdown::WorkspacePolicy;
use openuwf_service::lockdown::{DefaultWorkspaceManager, WorkspaceManager};

fn create_temp_test_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("openuwf_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_workspace_manager_initialize_and_purge() {
    let temp_root = create_temp_test_dir("workspace_init");
    let mgr = DefaultWorkspaceManager::with_root_override(temp_root.clone());

    let policy = WorkspacePolicy {
        enabled: true,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: None,
        submission_endpoint: None,
        purge_on_exit: true,
        max_scratchpad_bytes: 10 * 1024 * 1024,
    };

    let resolved = mgr.initialize_scratchpad(&policy).unwrap();
    assert_eq!(resolved, temp_root);
    assert!(temp_root.exists());

    // Create a student work file
    let work_file = temp_root.join("solution.rs");
    fs::write(&work_file, b"fn main() { println!(\"Solved!\"); }").unwrap();
    assert!(work_file.exists());

    // Purge on exit
    mgr.purge_scratchpad(&policy).unwrap();
    assert!(
        !temp_root.exists(),
        "Scratchpad directory must be purged on exit"
    );
}

#[test]
fn test_workspace_manager_seed_ingress() {
    let temp_root = create_temp_test_dir("workspace_seed_dst");
    let seed_dir = create_temp_test_dir("workspace_seed_src");

    // Create seed files
    let instructions = seed_dir.join("instructions.txt");
    fs::write(&instructions, b"Please complete Task 1 to 5.").unwrap();
    let template = seed_dir.join("starter.py");
    fs::write(&template, b"# Starter code\n").unwrap();

    let mgr = DefaultWorkspaceManager::with_root_override(temp_root.clone());

    let policy = WorkspacePolicy {
        enabled: true,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: Some(seed_dir.to_str().unwrap().to_string()),
        submission_endpoint: None,
        purge_on_exit: true,
        max_scratchpad_bytes: 10 * 1024 * 1024,
    };

    let resolved = mgr.initialize_scratchpad(&policy).unwrap();
    assert_eq!(resolved, temp_root);

    // Verify seed files were successfully copied into the scratchpad
    assert!(temp_root.join("instructions.txt").exists());
    assert!(temp_root.join("starter.py").exists());
    let content = fs::read_to_string(temp_root.join("instructions.txt")).unwrap();
    assert_eq!(content, "Please complete Task 1 to 5.");

    // Clean up seed dir and purge
    let _ = fs::remove_dir_all(&seed_dir);
    mgr.purge_scratchpad(&policy).unwrap();
}

#[test]
fn test_workspace_manager_sha256_package_and_submit() {
    let temp_root = create_temp_test_dir("workspace_pkg");
    let mgr = DefaultWorkspaceManager::with_root_override(temp_root.clone());

    let policy = WorkspacePolicy {
        enabled: true,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: None,
        submission_endpoint: Some(String::from("https://lms.university.edu/api/submit")),
        purge_on_exit: false,
        max_scratchpad_bytes: 10 * 1024 * 1024,
    };

    mgr.initialize_scratchpad(&policy).unwrap();

    // Populate files
    fs::write(temp_root.join("code.cpp"), b"int main() { return 0; }").unwrap();

    let package_id = mgr.package_and_submit(&policy).unwrap();
    assert!(package_id.starts_with("pkg_sha256_"));
    assert_eq!(package_id.len(), "pkg_sha256_".len() + 64);

    let _ = fs::remove_dir_all(&temp_root);
}

#[test]
fn test_workspace_manager_quota_enforcement() {
    let temp_root = create_temp_test_dir("workspace_quota");
    let mgr = DefaultWorkspaceManager::with_root_override(temp_root.clone());

    let policy = WorkspacePolicy {
        enabled: true,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: None,
        submission_endpoint: None,
        purge_on_exit: false,
        max_scratchpad_bytes: 1024 * 1024, // 1 MB limit
    };

    mgr.initialize_scratchpad(&policy).unwrap();

    // Write file exceeding 1 MB
    let huge_data = vec![0u8; 2 * 1024 * 1024];
    fs::write(temp_root.join("huge.bin"), huge_data).unwrap();

    let result = mgr.package_and_submit(&policy);
    assert!(result.is_err(), "Exceeding quota must result in an error");
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("exceeds allowed quota"));

    let _ = fs::remove_dir_all(&temp_root);
}

#[test]
fn test_workspace_disabled_skips_operations() {
    let mgr = DefaultWorkspaceManager::new();
    let policy = WorkspacePolicy {
        enabled: false,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: None,
        submission_endpoint: None,
        purge_on_exit: true,
        max_scratchpad_bytes: 10 * 1024 * 1024,
    };

    let init = mgr.initialize_scratchpad(&policy).unwrap();
    assert_eq!(init, PathBuf::new());

    let submit = mgr.package_and_submit(&policy).unwrap();
    assert_eq!(submit, "workspace_disabled");

    assert!(mgr.purge_scratchpad(&policy).is_ok());
}

#[cfg(unix)]
#[test]
fn test_workspace_manager_refuses_symlinks() {
    let temp_root = create_temp_test_dir("workspace_symlink");
    let secret_outside = temp_root.with_file_name("outside_secret.txt");
    fs::write(&secret_outside, b"HOST_SECRET_DO_NOT_EXFILTRATE").unwrap();

    let mgr = DefaultWorkspaceManager::with_root_override(temp_root.clone());
    let policy = WorkspacePolicy {
        enabled: true,
        scratchpad_path_template: String::from(r"%SystemDrive%\TestingWorkspace"),
        seed_archive_source: None,
        submission_endpoint: None,
        purge_on_exit: true,
        max_scratchpad_bytes: 10 * 1024 * 1024,
    };
    mgr.initialize_scratchpad(&policy).unwrap();

    let link_path = temp_root.join("exfil_link.txt");
    std::os::unix::fs::symlink(&secret_outside, &link_path).unwrap();

    // Sizing and packaging must refuse symlink traversal cleanly
    assert!(DefaultWorkspaceManager::calculate_dir_size(&temp_root).is_err());
    assert!(mgr.package_and_submit(&policy).is_err());

    let _ = fs::remove_dir_all(&temp_root);
    let _ = fs::remove_file(&secret_outside);
}
