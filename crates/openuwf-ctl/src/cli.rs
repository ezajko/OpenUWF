//! CLI Argument Grammar and Parsing Definitions for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug, Clone, PartialEq)]
#[command(
    name = "ouwfctl",
    version,
    about = "OpenUWF Administrative Command-Line Interface",
    long_about = "Administrative CLI utility for OpenUWF write filtering and workstation lockdown."
)]
pub struct Cli {
    #[arg(
        short = 'j',
        long,
        global = true,
        env = "OUWF_JSON",
        help = "Emit output strictly as machine-readable JSON"
    )]
    pub json: bool,

    #[arg(
        short = 'q',
        long,
        global = true,
        env = "OUWF_QUIET",
        help = "Suppress informational headers and non-error banners"
    )]
    pub quiet: bool,

    #[arg(
        short = 'c',
        long,
        global = true,
        env = "OUWF_CONFIG_PATH",
        help = "Path to OpenUWF TOML configuration file"
    )]
    pub config: Option<String>,

    #[arg(
        short = 'p',
        long,
        global = true,
        env = "OUWF_PIPE_NAME",
        default_value = r"\\.\pipe\OpenUWF_IPC",
        help = "Named pipe path for local Session 0 IPC"
    )]
    pub pipe: String,

    #[arg(
        short = 't',
        long,
        global = true,
        env = "OUWF_TIMEOUT_SECS",
        default_value_t = 15,
        help = "Execution timeout in seconds"
    )]
    pub timeout: u64,

    #[arg(
        long,
        global = true,
        env = "OUWF_PASSWORD",
        help = "Administrative authentication passphrase"
    )]
    pub password: Option<String>,

    #[arg(
        long,
        global = true,
        help = "Read administrative authentication passphrase from standard input"
    )]
    pub password_stdin: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum Commands {
    #[command(about = "Display operational write filter status and overlay telemetry")]
    Status {
        #[arg(
            short,
            long,
            help = "Show extended telemetry including raw byte metrics"
        )]
        verbose: bool,
    },
    #[command(about = "Configure write filter to enable on next boot (or immediately)")]
    Enable {
        #[arg(long, help = "Request immediate activation without reboot")]
        now: bool,
    },
    #[command(about = "Configure write filter to disable on next boot (or immediately)")]
    Disable {
        #[arg(long, help = "Request immediate deactivation without reboot")]
        now: bool,
    },
    #[command(about = "Configure system to remain thawed for N consecutive boot cycles")]
    Thaw {
        #[arg(
            short,
            long,
            default_value_t = 1,
            help = "Number of thawed reboot cycles"
        )]
        reboots: u32,
    },
    #[command(about = "Manage volume write protection status")]
    Volume(VolumeArgs),
    #[command(about = "Synchronously commit modified file blocks from overlay to physical disk")]
    Commit {
        #[arg(help = "Path to file whose modified overlay blocks should be committed to disk")]
        path: String,
    },
    #[command(about = "Manage persistent file and directory exclusions")]
    Exclude(ExcludeArgs),
    #[command(about = "Trigger or schedule automated package maintenance cycles")]
    Maintenance(MaintenanceArgs),
    #[command(about = "Classroom and kiosk exam lockdown mode controls")]
    Exam(ExamArgs),
    #[command(about = "Manage workstation security lockdown and containment sessions")]
    Lock(LockArgs),
    #[command(about = "Fleet telemetry and remote management status")]
    Fleet(FleetArgs),
    #[command(about = "Manage DeepFreeze ThawSpace persistent virtual volume configuration")]
    Thawspace(ThawspaceArgs),
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct ThawspaceArgs {
    #[command(subcommand)]
    pub action: ThawspaceAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum ThawspaceAction {
    #[command(about = "Display configured ThawSpace state and validation status")]
    Status,
    #[command(about = "Validate and plan Fixed-VHDX ThawSpace provisioning")]
    Init,
    #[command(about = "Validate and plan ThawSpace VHDX attach + passthrough registration")]
    Attach,
    #[command(about = "Validate and plan ThawSpace VHDX detach")]
    Detach,
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct FleetArgs {
    #[command(subcommand)]
    pub action: FleetAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum FleetAction {
    #[command(about = "Display local fleet telemetry & mTLS endpoint status")]
    Status,
    #[command(about = "Listen for UDP fleet discovery beacons on the network")]
    Discover {
        #[arg(long, default_value = "0.0.0.0:9555", help = "Local UDP bind address")]
        bind: String,
        #[arg(
            long,
            default_value = "239.255.77.88",
            help = "IPv4 multicast group to join (empty to disable)"
        )]
        multicast: String,
        #[arg(
            long,
            default_value_t = 2000,
            help = "Discovery listen window in milliseconds"
        )]
        listen_ms: u64,
        #[arg(long, default_value_t = 64, help = "Maximum beacon packets to inspect")]
        max_packets: usize,
    },
    #[command(about = "Sign and optionally dispatch a remote fleet management command")]
    Send {
        #[arg(
            long,
            help = "Target workstation host:port (omit with --dry-run to print signed envelope)"
        )]
        target: Option<String>,
        #[arg(long, default_value = "admin-cli", help = "Signer key identifier")]
        key_id: String,
        #[arg(
            long,
            env = "OUWF_FLEET_KEY",
            help = "Shared HMAC/SHA-256 fleet signing key"
        )]
        secret: String,
        #[arg(
            long,
            value_enum,
            help = "Remote command to execute: query, protect, unprotect, release-lock, reboot"
        )]
        action: RemoteActionKind,
        #[arg(long, help = "Apply immediately (for protect/unprotect)")]
        immediate: bool,
        #[arg(long, default_value_t = 5, help = "Delay in seconds (for reboot)")]
        delay_seconds: u32,
        #[arg(long, help = "Print the signed JSON envelope without sending over TCP")]
        dry_run: bool,
        #[arg(
            long,
            help = "Path to 256-bit PSK file for ChaCha20-Poly1305 PskAead transport"
        )]
        psk_file: Option<String>,
        #[arg(long, help = "Path to CA PEM certificate for mTLS verification")]
        tls_ca: Option<String>,
        #[arg(long, help = "Path to client PEM certificate for mTLS")]
        tls_cert: Option<String>,
        #[arg(long, help = "Path to client PEM private key for mTLS")]
        tls_key: Option<String>,
        #[arg(
            long,
            default_value = "localhost",
            help = "TLS server name (SNI) for mTLS"
        )]
        tls_server_name: String,
    },
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteActionKind {
    Query,
    Protect,
    Unprotect,
    ReleaseLock,
    Reboot,
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct LockArgs {
    #[command(subcommand)]
    pub action: LockAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum LockAction {
    #[command(about = "Apply a declarative lockdown profile")]
    Apply {
        #[arg(
            long,
            help = "Name of pre-configured profile or path to profile TOML file"
        )]
        profile: String,
        #[arg(long, help = "Optional session duration override in minutes")]
        duration_minutes: Option<u32>,
    },
    #[command(about = "Release the currently active lockdown session")]
    Release {
        #[arg(long, help = "Optional authorization or unlock token")]
        token: Option<String>,
    },
    #[command(about = "Query live lockdown state, active profile, and timer")]
    Status,
    #[command(about = "Execute pre-flight compliance check without applying profile")]
    Check {
        #[arg(
            long,
            help = "Name of pre-configured profile or path to profile TOML file"
        )]
        profile: String,
    },
    #[command(about = "Perform emergency offline break-glass unlock")]
    BreakGlass {
        #[arg(long, help = "Break-glass shared secret or administrative PIN")]
        secret: String,
    },
    #[command(about = "List pre-configured profiles in the profile repository")]
    List,
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct VolumeArgs {
    #[command(subcommand)]
    pub action: VolumeAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum VolumeAction {
    #[command(about = "Protect specified drive letter")]
    Protect {
        #[arg(help = "Drive letter to protect (e.g. 'C')")]
        drive: char,
    },
    #[command(about = "Unprotect specified drive letter")]
    Unprotect {
        #[arg(help = "Drive letter to unprotect (e.g. 'C')")]
        drive: char,
    },
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct ExcludeArgs {
    #[command(subcommand)]
    pub action: ExcludeAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum ExcludeAction {
    #[command(about = "Add a persistent path exclusion")]
    Add {
        #[arg(help = "File or folder path to exclude from write redirection")]
        path: String,
    },
    #[command(about = "Remove a persistent path exclusion")]
    Remove {
        #[arg(help = "File or folder path to remove from exclusion list")]
        path: String,
    },
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct MaintenanceArgs {
    #[command(subcommand)]
    pub action: MaintenanceAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum MaintenanceAction {
    #[command(about = "Trigger an immediate package maintenance cycle")]
    Run {
        #[arg(
            long,
            default_value = "default",
            help = "Profile or meta-package name to execute"
        )]
        profile: String,
        #[arg(long, help = "Optional execution timeout override in seconds")]
        timeout: Option<u64>,
    },
}

#[derive(Args, Debug, Clone, PartialEq)]
pub struct ExamArgs {
    #[command(subcommand)]
    pub action: ExamAction,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
pub enum ExamAction {
    #[command(about = "Activate classroom exam lockdown mode")]
    Start {
        #[arg(long, default_value = "", help = "Allowed LMS or testing server URL")]
        allow_url: String,
        #[arg(long, help = "Block USB Mass Storage Class devices")]
        block_usb: bool,
    },
    #[command(about = "Deactivate exam mode and restore normal operation")]
    Stop,
}
