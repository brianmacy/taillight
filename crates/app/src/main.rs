//! Taillight's menu bar app, and its command line when given a command.

use std::process::ExitCode;

const USAGE: &str = "usage: taillight version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["version"] => {
            println!("taillight {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        // The menu bar app comes with plan phase 3.
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
