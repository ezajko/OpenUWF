//! Kernel Data Structures Domain Tests for openuwf-driver
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "data_structures/bitmap_and_swap.rs"]
mod bitmap_and_swap;
#[path = "data_structures/concurrency_stress.rs"]
mod concurrency_stress;
#[path = "data_structures/radix_art.rs"]
mod radix_art;
#[path = "data_structures/sharded_map.rs"]
mod sharded_map;
