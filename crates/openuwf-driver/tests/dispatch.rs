//! Volume I/O, Control IOCTL & Power IRP Dispatch Domain Tests for openuwf-driver
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "dispatch/ioctl_control.rs"]
mod ioctl_control;
#[path = "dispatch/power.rs"]
mod power;
#[path = "dispatch/volume_io.rs"]
mod volume_io;
