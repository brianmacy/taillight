//! Taillight's menu bar app, and its command line when given a command.

mod cli;
mod edit;
mod menu;
mod run;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // For the notification that the internet is blocked.
        taillight_mac_sys::notification::ask_permission();
        taillight_mac_sys::menu_bar::run(menu::AppMenu::default());
    }
    match cli::parse(&args) {
        Ok(command) => taillight_mac_sys::off_main::run(move || run::run(command)),
        Err(usage) => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}
