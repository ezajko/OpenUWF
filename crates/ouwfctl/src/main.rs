//! Entrypoint for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use ouwfctl::cli::Cli;
use ouwfctl::executor::execute_command;
use ouwfctl::transport::NamedPipeTransport;

fn main() {
    let cli = Cli::parse();
    let mut transport = NamedPipeTransport::new(cli.pipe.clone(), cli.timeout);
    let result = execute_command(&cli, &mut transport);

    if !result.message.is_empty() {
        if result.exit_code == 0 {
            println!("{}", result.message);
        } else {
            eprintln!("{}", result.message);
        }
    }

    std::process::exit(result.exit_code);
}
