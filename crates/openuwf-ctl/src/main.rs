//! Entrypoint for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use clap::Parser;

use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::execute_command;
use openuwf_ctl::transport::NamedPipeTransport;

fn main() {
    let cli = Cli::parse();
    let mut transport = NamedPipeTransport::new(cli.pipe.clone(), cli.timeout);
    let result = execute_command(&cli, &mut transport);

    if !result.message.is_empty() {
        if cli.json || result.exit_code == 0 {
            println!("{}", result.message);
        } else {
            eprintln!("{}", result.message);
        }
    }

    std::process::exit(result.exit_code);
}
