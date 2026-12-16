//! Taillight's menu bar app, and its command line when given a command.

mod cli;
mod run;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The menu bar app comes with the rest of task 3.4.
    match cli::parse(&args) {
        Ok(command) => taillight_mac_sys::off_main::run(move || run::run(command)),
        Err(usage) => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}
