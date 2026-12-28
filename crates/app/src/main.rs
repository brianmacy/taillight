//! Taillight's menu bar app, and its command line when given a command.

// deny.toml leaves out RUSTSEC-2026-0620, which is only about Intel's AVX-512: no Intel build may exist (#8).
#[cfg(not(target_arch = "aarch64"))]
compile_error!("Taillight is for Apple silicon only: see deny.toml");

mod cli;
mod edit;
#[cfg(debug_assertions)]
mod looks;
mod menu;
mod preferences;
mod quit;
mod receive;
mod run;
mod updates;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // For the notification that the internet is blocked.
        taillight_mac_sys::notification::ask_permission();
        let menu = menu::AppMenu::default();
        if let Err(message) = run::offer_login() {
            menu::log_failure("Open at Login", &message);
            menu.set_notice(
                Some("Open at Login could not be turned on. Turn it on in Settings.".into()),
                menu::Until::NextAction,
            );
        }
        // If the user's quit is what disconnected it, connect again (#42), meanwhile the menu shows.
        std::thread::spawn(quit::connect_if_quit_disconnected);
        receive::start();
        run::follow_company();
        updates::follow();
        taillight_mac_sys::menu_bar::run(menu);
    }
    #[cfg(debug_assertions)]
    if let [command, folder, rest @ ..] = args.as_slice()
        && command == "looks"
    {
        return looks::run(folder.into(), rest);
    }
    match cli::parse(&args) {
        Ok(command) => taillight_mac_sys::off_main::run(move || run::run(command)),
        Err(usage) => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}
