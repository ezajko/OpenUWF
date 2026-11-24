//! CLI Structured Output Formatter for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CliOutput<T> {
    pub version: String,
    pub success: bool,
    pub exit_code: i32,
    pub data: Option<T>,
    pub error: Option<CliErrorOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CliErrorOutput {
    pub code: i32,
    pub message: String,
}

impl<T> CliOutput<T> {
    pub fn ok(data: T) -> Self {
        Self {
            version: String::from("1.0.0"),
            success: true,
            exit_code: 0,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(exit_code: i32, message: String) -> Self {
        Self {
            version: String::from("1.0.0"),
            success: false,
            exit_code,
            data: None,
            error: Some(CliErrorOutput {
                code: exit_code,
                message,
            }),
        }
    }
}
