//! Carries out a command of the command line. Runs off the main thread (see `off_main`).

use std::{
    io,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use taillight_core::{
    Settings,
    ipc::{self, Request, Response, State, Status},
    settings::LoadError,
};
use taillight_mac_sys::{
    system_extension::{self, Activation},
    vpn::{Manager, TUNNEL_ID, VpnStatus},
};

use crate::{
    cli::{self, BypassCommand, Command},
    edit, go_json,
};

/// The settings file, under the user's home.
const SETTINGS_FILE: &str = "Library/Application Support/Taillight/settings.yaml";
/// How long to wait for the user to allow the extension.
const APPROVAL_WAIT: Duration = Duration::from_secs(10 * 60);
/// How long connecting may take.
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// How long to wait for the sign-in in the browser.
const LOGIN_WAIT: Duration = Duration::from_secs(10 * 60);
/// How often to look again while waiting.
const POLL: Duration = Duration::from_millis(500);

/// Runs `command` and returns the exit code, having printed any error.
pub fn run(command: Command) -> i32 {
    match execute(command) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("taillight: {message}");
            1
        }
    }
}

fn execute(command: Command) -> Result<(), String> {
    match command {
        Command::Install => install(),
        Command::Up => up(),
        Command::Down => {
            installed()?.stop()?;
            println!("Disconnected");
            Ok(())
        }
        Command::Status { json } => status(json),
        Command::Whois { address, json } => whois(address, json),
        Command::Login => login(),
        Command::ExitNode(name) => {
            let mut settings = load_settings()?;
            settings.exit_node = name.clone().unwrap_or_default();
            apply(&settings)?;
            match name {
                Some(name) => println!("Exit node: {name}"),
                None => println!("No exit node"),
            }
            Ok(())
        }
        Command::ExitNodeList => {
            let manager = installed()?;
            if manager.status() != VpnStatus::Connected {
                return Err("connect first: `taillight up`".into());
            }
            print!("{}", cli::format_exit_nodes(&ask_status(&manager)?));
            Ok(())
        }
        Command::Bypass(command) => bypass(command),
        Command::Routes(on) => {
            let settings = Settings {
                accept_routes: on,
                ..load_settings()?
            };
            apply(&settings)?;
            println!("Subnet routes {}", if on { "on" } else { "off" });
            Ok(())
        }
        Command::Dns(on) => {
            let settings = Settings {
                accept_dns: on,
                ..load_settings()?
            };
            apply(&settings)?;
            println!("Tailnet DNS {}", if on { "on" } else { "off" });
            Ok(())
        }
        Command::Version => {
            println!("taillight {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn settings_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(SETTINGS_FILE))
}

/// The settings file, or the defaults if there is none yet.
pub(crate) fn load_settings() -> Result<Settings, String> {
    let path = settings_path()?;
    match Settings::load(&path) {
        Ok((settings, _)) => Ok(settings),
        Err(LoadError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(Settings::defaults()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn save_settings(settings: &Settings) -> Result<(), String> {
    let path = settings_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    settings
        .save(&path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn installed() -> Result<Manager, String> {
    Manager::load()?
        .ok_or_else(|| "Taillight is not installed: run `taillight install`".to_string())
}

fn ask(manager: &Manager, request: &Request) -> Result<Response, String> {
    let answer = manager.send(&ipc::encode(request))?;
    ipc::decode(&answer).map_err(|e| e.to_string())
}

pub(crate) fn ask_status(manager: &Manager) -> Result<Status, String> {
    match ask(manager, &Request::Status)? {
        Response::Status(status) => Ok(*status),
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Polls `done` until it says yes or `limit` passes.
fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if done() {
            return true;
        }
        thread::sleep(POLL);
    }
    done()
}

pub(crate) fn install() -> Result<(), String> {
    let activation = system_extension::activate(TUNNEL_ID, APPROVAL_WAIT, || {
        println!(
            "Allow Taillight in System Settings > General > Login Items & Extensions > Network Extensions. Waiting…"
        );
    })?;
    Manager::load_or_create()?.save(&load_settings()?.to_yaml())?;
    match activation {
        Activation::Activated => println!("Installed. Connect with `taillight up`."),
        Activation::AfterRestart => println!("Installed; macOS finishes after a restart."),
    }
    Ok(())
}

pub(crate) fn up() -> Result<(), String> {
    let manager = installed()?;
    // The tunnel reads the settings from the configuration when it starts.
    manager.save(&load_settings()?.to_yaml())?;
    manager.start()?;
    if !wait_until(CONNECT_WAIT, || manager.status() == VpnStatus::Connected) {
        return Err(format!(
            "not connected after {} s: {:?}",
            CONNECT_WAIT.as_secs(),
            manager.status()
        ));
    }
    let status = ask_status(&manager)?;
    println!("{}", cli::state_line(&status));
    Ok(())
}

fn status(json: bool) -> Result<(), String> {
    let manager = installed()?;
    let connected = manager.status() == VpnStatus::Connected;
    let status = if connected {
        ask_status(&manager)?
    } else {
        Status {
            state: State::Stopped,
            ..Status::default()
        }
    };
    if json {
        println!("{:#}", go_json::status_json(&status));
    } else if !connected {
        println!("Disconnected");
    } else {
        print!("{}", cli::format_status(&status));
    }
    Ok(())
}

fn whois(address: std::net::IpAddr, json: bool) -> Result<(), String> {
    let manager = installed()?;
    if manager.status() != VpnStatus::Connected {
        return Err("not connected: `taillight up`".into());
    }
    let status = ask_status(&manager)?;
    let found = go_json::whois_json(&status, address)
        .ok_or_else(|| format!("no device has the address {address}"))?;
    if json {
        println!("{found:#}");
    } else {
        print!("{}", cli::format_whois(&found));
    }
    Ok(())
}

/// Asks the tunnel for a sign-in and opens the page in the browser. `None` if already signed in.
pub(crate) fn start_login(manager: &Manager) -> Result<Option<String>, String> {
    if manager.status() != VpnStatus::Connected {
        return Err("connect first: `taillight up`".into());
    }
    let url = match ask(manager, &Request::Login)? {
        Response::Ok => return Ok(None),
        Response::NeedsLogin { url } => url,
        Response::Error { message } => return Err(message),
        other => return Err(format!("unexpected answer: {other:?}")),
    };
    if !url.starts_with("https://") {
        return Err(format!(
            "control sent a sign-in address that is not https: {url}"
        ));
    }
    // Opening the browser is a convenience; the caller shows the address either way.
    if let Err(e) = std::process::Command::new("/usr/bin/open")
        .arg(&url)
        .status()
    {
        eprintln!("taillight: could not open the browser: {e}");
    }
    Ok(Some(url))
}

fn login() -> Result<(), String> {
    let manager = installed()?;
    let Some(url) = start_login(&manager)? else {
        println!("Already signed in");
        return Ok(());
    };
    println!("Sign in at {url}");
    let signed_in = wait_until(LOGIN_WAIT, || {
        ask_status(&manager).is_ok_and(|s| s.state == State::Running)
    });
    if !signed_in {
        return Err(format!(
            "not signed in after {} minutes",
            LOGIN_WAIT.as_secs() / 60
        ));
    }
    println!("Signed in");
    Ok(())
}

/// Checks the settings, writes the file, saves them into the VPN configuration and sends them to the tunnel if it is up.
pub(crate) fn apply(settings: &Settings) -> Result<(), String> {
    let settings = edit::checked(settings)?;
    save_settings(&settings)?;
    if let Some(manager) = Manager::load()? {
        let yaml = settings.to_yaml();
        manager.save(&yaml)?;
        if manager.status() == VpnStatus::Connected {
            match ask(
                &manager,
                &Request::Apply {
                    settings_yaml: yaml,
                },
            )? {
                Response::Ok => {}
                Response::Error { message } => return Err(message),
                other => return Err(format!("unexpected answer: {other:?}")),
            }
        }
    }
    Ok(())
}

fn bypass(command: BypassCommand) -> Result<(), String> {
    let settings = load_settings()?;
    match command {
        BypassCommand::List => {
            if settings.bypass.is_empty() {
                println!("The bypass list is empty");
            }
            for entry in &settings.bypass {
                println!("{entry}");
            }
        }
        BypassCommand::Add(entry) => {
            let (new, notice) = edit::bypass_add(&settings, &entry)?;
            if let Some(notice) = notice {
                println!("{notice}");
            }
            apply(&new)?;
            println!("Added");
        }
        BypassCommand::Remove(entry) => {
            apply(&edit::bypass_remove(&settings, &entry)?)?;
            println!("Removed");
        }
        // load_settings has checked the file; a file with an error stopped there and is not applied.
        BypassCommand::Reload => {
            apply(&settings)?;
            println!("Applied {} entries", settings.bypass.len());
        }
    }
    Ok(())
}
