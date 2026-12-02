//! IOCTL ABI, Boot Superblock & Fuzz Tests for openuwf-protocol
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[path = "ioctl/abi_layout.rs"]
mod abi_layout;
#[path = "ioctl/codes.rs"]
mod codes;
#[path = "ioctl/fuzz.rs"]
mod fuzz;
#[path = "ioctl/superblock.rs"]
mod superblock;
