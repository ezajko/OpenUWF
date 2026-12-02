//! FltMgr Exclusion Table, Swap File Self-Protection & Commit Tracking Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::minifilter::{MinifilterDecision, MinifilterExclusionTable};

#[test]
fn test_minifilter_exclusions_and_swap_self_protection() {
    let mut table = MinifilterExclusionTable::new();
    table.set_protected_swap_path(r"C:\openuwf_swap.bin");

    assert!(table.add_exclusion(r"C:\Data\Logs\"));
    assert!(table.add_exclusion(r"C:\ProgramData\OpenUWF\config.toml"));
    assert!(!table.add_exclusion(r"c:/data/logs"));

    assert_eq!(
        table.evaluate_path(r"C:\data\logs\app.log", true),
        MinifilterDecision::Passthrough
    );
    assert_eq!(
        table.evaluate_path(r"C:\ProgramData\OpenUWF\config.toml", true),
        MinifilterDecision::Passthrough
    );
    assert_eq!(
        table.evaluate_path(r"C:\Data\LogsBackup\app.log", true),
        MinifilterDecision::Protected
    );
    assert_eq!(
        table.evaluate_path(r"C:\Users\Student\Desktop\notes.txt", true),
        MinifilterDecision::Protected
    );
    assert_eq!(
        table.evaluate_path(r"c:\openuwf_swap.bin", true),
        MinifilterDecision::DenySwapTamper
    );

    table
        .record_commit_file(r"C:\Windows\System32\drivers\etc\hosts")
        .unwrap();
    table.record_commit_deletion(r"C:\Temp\stale.tmp").unwrap();
    assert_eq!(table.committed_files().len(), 1);
    assert_eq!(table.committed_deletions().len(), 1);
}

#[test]
fn test_minifilter_edge_cases() {
    let mut table = MinifilterExclusionTable::new();
    assert!(!table.add_exclusion("   "));
    assert!(!table.remove_exclusion(r"C:\DoesNotExist"));
    assert!(table.record_commit_file("").is_err());
    assert!(table.record_commit_deletion("   ").is_err());

    table.set_protected_swap_path(r"C:\openuwf_swap.bin");
    assert_eq!(
        table.evaluate_path(r"C:/openuwf_swap.bin", false),
        MinifilterDecision::Protected
    );
    assert_eq!(
        table.evaluate_path(r"C:/openuwf_swap.bin", true),
        MinifilterDecision::DenySwapTamper
    );

    table.add_exclusion(r"C:\Temp\");
    assert!(table.remove_exclusion(r"c:/temp"));
    assert!(table.list_exclusions().is_empty());
}

#[test]
fn test_minifilter_drive_root_and_duplicate_slashes() {
    let mut table = MinifilterExclusionTable::new();
    assert!(table.add_exclusion(r"C:\"));
    assert!(table.is_excluded(r"C:\Users\Student\doc.txt"));
    assert!(table.is_excluded(r"c://users//student/doc.txt"));
    assert!(!table.is_excluded(r"D:\Users\Student\doc.txt"));
}
