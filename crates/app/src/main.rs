//! Taillight's menu bar app, and its command line when given a command.

mod cli;
mod edit;
#[cfg(debug_assertions)]
mod looks;
mod menu;
mod receive;
mod run;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // For the notification that the internet is blocked.
        taillight_mac_sys::notification::ask_permission();
        let menu = menu::AppMenu::default();
        if let Err(message) = run::offer_login() {
            menu.set_notice(Some(message));
        }
        receive::start();
        taillight_mac_sys::menu_bar::run(menu);
    }
    #[cfg(debug_assertions)]
    if let [command, folder, rest @ ..] = args.as_slice()
        && command == "looks"
    {
        let on_screen = rest.first().is_some_and(|a| a == "--on-screen");
        looks::run(folder.into(), on_screen, &rest[usize::from(on_screen)..]);
    }
    match cli::parse(&args) {
        Ok(command) => taillight_mac_sys::off_main::run(move || run::run(command)),
        Err(usage) => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}
