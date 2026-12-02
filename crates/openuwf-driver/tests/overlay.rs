//! Hybrid RAM/Disk Overlay Domain Tests for openuwf-driver
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "overlay/ram_lifecycle.rs"]
mod ram_lifecycle;
#[path = "overlay/tier_spillover.rs"]
mod tier_spillover;
#[path = "overlay/trim_reclaim.rs"]
mod trim_reclaim;
