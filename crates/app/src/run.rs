//! Carries out a command of the command line. Runs off the main thread (see `off_main`).

use std::{
    io,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use taillight_core::{
    Settings,
    ipc::{self, Request, Response, State, Status},
    layer::{self, Layer},
    login_offer, portal, taildrop,
    traffic::Sample,
};
use taillight_mac_sys::{
    company, login_item, program,
    system_extension::{self, Activation},
    vpn::{Manager, TUNNEL_ID, VpnStatus},
};

use crate::{
    cli::{self, BypassCommand, Command, PortalCommand},
    edit,
    menu::{lock, log_failure},
    updates,
};

/// The settings file, under the user's home.
const SETTINGS_FILE: &str = "Library/Application Support/Taillight/settings.yaml";
/// How long to wait for the user to allow the extension.
const APPROVAL_WAIT: Duration = Duration::from_secs(10 * 60);
/// How long connecting may take.
pub(crate) const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// How long to wait for the sign-in in the browser.
const LOGIN_WAIT: Duration = Duration::from_secs(10 * 60);
/// How often to look again while waiting.
const POLL: Duration = Duration::from_millis(500);
/// How often `ping` asks, as `tailscale ping`, and the time between two.
const PINGS: usize = 10;
const PING_PAUSE: Duration = Duration::from_secs(1);
/// How often the app looks for new company defaults.
const FOLLOW: Duration = Duration::from_secs(60);

/// Held while the settings are read, changed and written, so that two changes don't undo each other.
pub(crate) static CHANGING: Mutex<()> = Mutex::new(());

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
        Command::Up => {
            // The user's own word since the last quit has the last word (#42).
            crate::quit::forget();
            up()
        }
        Command::Down => {
            crate::quit::forget();
            down(&installed()?)?;
            println!("Disconnected");
            Ok(())
        }
        Command::Status { json } => status(json),
        Command::Traffic { json } => traffic(json),
        Command::Ip(device) => {
            let status = ask_status(&connected()?)?;
            let device = match &device {
                Some(name) => Some(cli::find(&status, name)?),
                None => status.this_device.as_ref(),
            };
            let device = device.ok_or("this Mac has no addresses yet")?;
            for address in device.addresses() {
                println!("{address}");
            }
            Ok(())
        }
        Command::Whois { who, json } => {
            let status = ask_status(&connected()?)?;
            let device = cli::find(&status, &who)?;
            let user = status.owner(device).filter(|_| !device.tagged);
            if json {
                print_json(&serde_json::json!({ "device": device, "user": user }))
            } else {
                print!("{}", cli::format_whois(device, user));
                Ok(())
            }
        }
        Command::Ping(device) => ping(&device),
        Command::Netcheck { json } => match ask_twice(&connected()?, &Request::Network)? {
            Response::Network(report) if json => print_json(&report),
            Response::Network(report) => {
                print!("{}", cli::format_network(&report));
                Ok(())
            }
            Response::Error { message } => Err(message),
            other => Err(format!("unexpected answer: {other:?}")),
        },
        Command::Login => login(),
        Command::Logout => {
            if let Err(why) = sign_out(&installed()?) {
                return Err(not_signed_out(why, crate::quit::noted()?));
            }
            println!("Signed out; `taillight up` and `taillight login` to sign in again");
            Ok(())
        }
        Command::ExitNode(names) => {
            let mut settings = load_settings()?;
            settings.exit_nodes = names.clone();
            apply(&settings)?;
            if names.is_empty() {
                println!("No exit node");
            } else {
                println!("Exit nodes, in order: {}", names.join(", "));
            }
            Ok(())
        }
        Command::ExitNodeList => {
            print!("{}", cli::format_exit_nodes(&ask_status(&connected()?)?));
            Ok(())
        }
        Command::Bypass(command) => bypass(command),
        Command::Portal(command) => portal_command(command),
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
        Command::Defaults => {
            match company_text()? {
                None => println!("No company defaults"),
                Some(text) => {
                    let (company, notices) = Layer::from_yaml(&text)
                        .map_err(|e| format!("the company defaults are not used: {e}"))?;
                    if let (.., Some(why)) = layer::merged(Some(&company), &own_layer()?) {
                        return Err(format!("the company defaults are not used: {why}"));
                    }
                    print!("{}", company.to_yaml());
                    for notice in notices {
                        println!("# {notice}");
                    }
                }
            }
            Ok(())
        }
        Command::LoginItem(on) => {
            login_item::set(on)?;
            println!("Open at Login {}", if on { "on" } else { "off" });
            Ok(())
        }
        Command::FileTargets => {
            let status = ask_status(&installed()?)?;
            let targets = taildrop::targets(&status);
            if !status.taildrop {
                println!("The tailnet does not allow Taildrop for this Mac");
            } else if targets.is_empty() {
                println!("No device can take files now");
            }
            for device in targets {
                println!("{}\t{}", device.name, device.address_text());
            }
            Ok(())
        }
        Command::FileCp { files, target } => {
            let status = ask_status(&installed()?)?;
            let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
            for (file, result) in files.iter().zip(send_files(&status, &target, &files)?) {
                let bytes = result?;
                println!("{}: {bytes} bytes sent to {target}", file.display());
            }
            Ok(())
        }
        Command::UpdateCheck => updates::check_command(),
        Command::UpdateInstall => updates::install_command(),
        Command::Version => {
            let build = program::build().map_or_else(String::new, |build| format!(" ({build})"));
            println!("taillight {}{build}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

pub(crate) fn settings_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(SETTINGS_FILE))
}

/// What the user changed.
fn own_layer() -> Result<Layer, String> {
    let path = settings_path()?;
    Layer::load_own(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn company_text() -> Result<Option<String>, String> {
    company::defaults().map_err(|e| format!("the company defaults can't be read: {e}"))
}

/// The company's defaults, if there are any.
fn company_layer() -> Result<Option<Layer>, String> {
    company_text()?
        .map(|text| Layer::from_yaml(&text).map(|(layer, _)| layer))
        .transpose()
        .map_err(|e| e.to_string())
}

/// Logs why the company's defaults are not used, if that is new.
fn not_used(why: Option<String>) {
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let mut last = lock(&LAST);
    if *last != why
        && let Some(why) = &why
    {
        log_failure("the company defaults are not used", why);
    }
    *last = why;
}

/// The settings, and those that they would be without the user's changes. With a mistake in the company's
/// defaults none of them are used.
fn settings_over_company(own: &Layer) -> (Settings, Settings) {
    let (company, unread) = match company_layer() {
        Ok(company) => (company, None),
        Err(why) => (None, Some(why)),
    };
    let (settings, below, too_long) = layer::merged(company.as_ref(), own);
    not_used(unread.or(too_long.map(|why| why.to_string())));
    (settings, below)
}

/// The settings: what the user changed, over the company's defaults and Taillight's.
pub(crate) fn load_settings() -> Result<Settings, String> {
    Ok(settings_over_company(&own_layer()?).0)
}

/// Where an app has to be for macOS to take its extension.
const APPLICATIONS: &str = "/Applications";

/// Has macOS run this app's tunnel if it still has the one of another version, as after an update, and connects again
/// if it was connected.
fn replace_extension() -> Result<(), String> {
    let Some(build) = program::build().filter(|_| program::bundle().starts_with(APPLICATIONS))
    else {
        return Ok(());
    };
    let Some(manager) = Manager::load()? else {
        return Ok(());
    };
    match system_extension::installed_build(TUNNEL_ID)? {
        // Before disconnecting for nothing: macOS is told to keep the newer one.
        Some(installed) if system_extension::is_older(&build, &installed) => {
            return Err(system_extension::older(&build, &installed));
        }
        Some(installed) if installed != build => {}
        _ => return Ok(()),
    }
    let stays_connected = manager.stays_connected();
    down(&manager)?;
    wait_until(CONNECT_WAIT, || manager.status() != VpnStatus::Connected);
    let replaced = system_extension::activate(TUNNEL_ID, APPROVAL_WAIT, || {});
    // Also with the old one, if macOS did not take this one.
    if stays_connected {
        let connected = connect(|| true);
        installed()?.set_stays_connected(true)?;
        if connected?.is_none() {
            return Err("not connected again in time; macOS keeps trying".into());
        }
    }
    replaced.map(|_| ())
}

/// Applies the company's defaults when they change, for as long as the app runs.
pub(crate) fn follow_company() {
    thread::spawn(|| {
        // First, so that the tunnel knows the settings that this app sends.
        if let Err(why) = replace_extension() {
            log_failure("the tunnel of another version could not be replaced", &why);
        }
        // At the start too: they may have changed, or gone, while the app did not run.
        let (mut applied, mut problem) = (None, None);
        loop {
            let company = Some(company_text());
            if company != applied {
                let failed = send_if_new().err();
                if failed.is_none() {
                    applied = company;
                } else if failed != problem
                    && let Some(why) = &failed
                {
                    log_failure("the company defaults were not applied", why);
                }
                problem = failed;
            }
            thread::sleep(FOLLOW);
        }
    });
}

/// Has the tunnel use the settings, if it does not yet. Before the installation there is no tunnel, and
/// the installation takes the settings as they are then.
fn send_if_new() -> Result<(), String> {
    let _changing = lock(&CHANGING);
    let settings = load_settings()?;
    match Manager::load()? {
        Some(manager) if !manager.is_current(&settings.to_yaml()) => send(&settings),
        _ => Ok(()),
    }
}

/// Sends `files` one after another to the device `target` names, through the tunnel, and returns
/// each one's size or why it failed.
pub(crate) fn send_files(
    status: &Status,
    target: &str,
    files: &[PathBuf],
) -> Result<Vec<Result<u64, String>>, String> {
    let device = taildrop::find_target(status, target)?
        .ok_or_else(|| format!("{target} can't take files now: see `taillight file targets`"))?;
    let port = device.peerapi_port.ok_or("no PeerAPI")?;
    let address = device
        .address()
        .ok_or_else(|| format!("{target} has no tailnet address"))?;
    let address = std::net::SocketAddr::new(address, port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    Ok(files
        .iter()
        .map(|file| runtime.block_on(taillight_taildrop::send(address, file)))
        .collect())
}

/// Turns Open at Login on at the menu bar app's first start; after that only the user changes it.
/// The offer is kept only once macOS took it, so an app not yet in Applications tries again.
pub(crate) fn offer_login() -> Result<(), String> {
    let path = settings_path()?.with_file_name(login_offer::FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) if login_offer::from_yaml(&text)? => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    login_item::set(true)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&path, login_offer::to_yaml()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes down what the user changed.
pub(crate) fn save_settings(settings: &Settings) -> Result<(), String> {
    let path = settings_path()?;
    let own = own_layer()?;
    let (before, below) = settings_over_company(&own);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    own.changed(&below, &before, settings)
        .save_own(&path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn installed() -> Result<Manager, String> {
    Manager::load()?
        .ok_or_else(|| "Taillight is not installed: run `taillight install`".to_string())
}

/// The tunnel, which has to be up.
fn connected() -> Result<Manager, String> {
    let manager = installed()?;
    if manager.status() != VpnStatus::Connected {
        return Err("connect first: `taillight up`".into());
    }
    Ok(manager)
}

fn print_json(value: &impl serde::Serialize) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Pings a device until the way to it is direct, as `tailscale ping`: the first pings have the two devices look
/// for a direct way.
fn ping(who: &str) -> Result<(), String> {
    let manager = connected()?;
    let status = ask_status(&manager)?;
    let device = cli::find(&status, who)?;
    let request = Request::Ping {
        address: device
            .known_ipv4()
            .ok_or_else(|| format!("{who} has no IPv4 tailnet address to ping"))?,
    };
    let mut answered = false;
    for turn in 0..PINGS {
        if turn > 0 {
            thread::sleep(PING_PAUSE);
        }
        match ask(&manager, &request)? {
            Response::Ping {
                round_trip_us,
                cur_addr,
                relay,
                peer_relay,
            } => {
                let way = cli::Way {
                    cur_addr: &cur_addr,
                    relay: &relay,
                    peer_relay: &peer_relay,
                };
                println!("{}", cli::format_ping(device, round_trip_us, way));
                answered |= round_trip_us.is_some();
                if round_trip_us.is_some() && !cur_addr.is_empty() {
                    return Ok(());
                }
            }
            Response::Error { message } => return Err(message),
            other => return Err(format!("unexpected answer: {other:?}")),
        }
    }
    if answered {
        println!("No direct way found: it stays with the relay");
        Ok(())
    } else {
        Err(format!("{} does not answer", device.name))
    }
}

pub(crate) fn ask(manager: &Manager, request: &Request) -> Result<Response, String> {
    ipc::ask(request, |message| manager.send(message))
}

/// Asks for something that changes nothing, so it can be asked again.
fn ask_twice(manager: &Manager, request: &Request) -> Result<Response, String> {
    ask(manager, request).or_else(|error| {
        if manager.status() != VpnStatus::Connected {
            return Err(error);
        }
        // macOS at times drops a message that crosses one of the app's.
        std::thread::sleep(Duration::from_millis(200));
        ask(manager, request)
    })
}

/// The tunnel's answer to a request that changes something: `Ok` or why not.
fn ask_ok(manager: &Manager, request: &Request) -> Result<(), String> {
    match ask(manager, request)? {
        Response::Ok => Ok(()),
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// `taillight portal …`: check, sign in after asking, or end (ADR 0013).
fn portal_command(command: PortalCommand) -> Result<(), String> {
    let manager = connected()?;
    match command {
        PortalCommand::Check => {
            check_for_portal(&manager)?;
            let status = ask_status(&manager)?;
            println!(
                "{}",
                match status.captive_portal {
                    Some(ipc::CaptivePortal::Found) =>
                        "this network wants a sign-in: `taillight portal sign-in`",
                    _ => "no sign-in wanted: this network lets this Mac out",
                }
            );
            Ok(())
        }
        PortalCommand::SignIn => {
            println!("{}\n\n{}", portal::CONFIRM_TITLE, portal::CONFIRM_TEXT);
            print!("Type yes to go on: ");
            std::io::Write::flush(&mut std::io::stdout()).map_err(|e| e.to_string())?;
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .map_err(|e| e.to_string())?;
            if answer.trim() != "yes" {
                println!("Nothing changed");
                return Ok(());
            }
            open_portal_window(&manager)?;
            println!(
                "Sign in in your browser; Taillight blocks again within 5 minutes, or with `taillight portal end`"
            );
            Ok(())
        }
        PortalCommand::End => {
            end_portal_window(&manager)?;
            println!("Blocking again while no exit node works");
            Ok(())
        }
    }
}

/// Checks this network for a captive portal once (ADR 0013).
pub(crate) fn check_for_portal(manager: &Manager) -> Result<(), String> {
    ask_ok(manager, &Request::CheckForPortal)?;
    // The tunnel checks in the background and says how it went in the status; one of the version before has already
    // checked when it answers, and says nothing.
    let until = std::time::Instant::now() + PORTAL_CHECK_PATIENCE;
    loop {
        match ask_status(manager)?.portal_check {
            Some(ipc::PortalCheck::Checking) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Some(ipc::PortalCheck::Checking | ipc::PortalCheck::NoAnswer) => {
                return Err("the network didn't answer the check".into());
            }
            Some(ipc::PortalCheck::Portal | ipc::PortalCheck::Open) | None => return Ok(()),
        }
    }
}

/// How long the app waits for a check the user asked for: the tunnel ends it after twice
/// [`portal::CHECK_TIMEOUT`].
const PORTAL_CHECK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);

/// Opens the window to sign in to a captive portal, after the user confirmed, and Apple's page in the browser: never
/// an address the network gave (ADR 0013).
pub(crate) fn open_portal_window(manager: &Manager) -> Result<(), String> {
    ask_ok(manager, &Request::PortalWindow { open: true })?;
    let opened = match std::process::Command::new("/usr/bin/open")
        .arg(portal::SIGN_IN_PAGE)
        .status()
    {
        Ok(status) if status.success() => return Ok(()),
        Ok(status) => format!("the browser could not be opened: {status}"),
        Err(e) => format!("the browser could not be opened: {e}"),
    };
    // Without the page, the window is of no use: block again at once.
    end_portal_window(manager)
        .map_err(|e| format!("{opened}; and the window could not be ended: {e}"))?;
    Err(opened)
}

/// Opens a page of control's in the browser: only an https one.
pub(crate) fn open_link(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err(format!("control sent a page that is not https: {url}"));
    }
    match std::process::Command::new("/usr/bin/open")
        .arg(url)
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("the browser could not be opened: {status}")),
        Err(e) => Err(format!("the browser could not be opened: {e}")),
    }
}

/// Ends the window to sign in to a captive portal, so that `block` is back.
pub(crate) fn end_portal_window(manager: &Manager) -> Result<(), String> {
    ask_ok(manager, &Request::PortalWindow { open: false })
}

pub(crate) fn ask_status(manager: &Manager) -> Result<Status, String> {
    match ask_twice(manager, &Request::Status)? {
        Response::Status(status) => Ok(*status),
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// The traffic's samples after `since`, in seconds since the epoch.
pub(crate) fn ask_traffic(manager: &Manager, since: u64) -> Result<Vec<Sample>, String> {
    match ask_twice(manager, &Request::Traffic { since })? {
        Response::Traffic { samples } => Ok(samples),
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Prints the last minute's traffic.
fn traffic(json: bool) -> Result<(), String> {
    let manager = connected()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let samples = ask_traffic(&manager, now.saturating_sub(60))?;
    if json {
        return print_json(&samples);
    }
    print!("{}", cli::format_traffic(&samples));
    Ok(())
}

/// Polls `done` until it says yes or `limit` passes.
pub(crate) fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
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

fn up() -> Result<(), String> {
    let Some(manager) = connect(|| true)? else {
        return Err(format!(
            "not connected after {} s: {:?}",
            CONNECT_WAIT.as_secs(),
            installed()?.status()
        ));
    };
    manager.set_stays_connected(true)?;
    println!("{}", cli::state_line(&ask_status(&manager)?));
    Ok(())
}

/// Connects. `None` if it took longer than [`CONNECT_WAIT`], or once `still_wanted` says no. With
/// [`Manager::set_stays_connected`], macOS then connects at boot and again after a drop, until [`down`].
pub(crate) fn connect(still_wanted: impl Fn() -> bool) -> Result<Option<Manager>, String> {
    let manager = installed()?;
    // The tunnel reads the settings from the configuration when it starts.
    manager.save(&load_settings()?.to_yaml())?;
    manager.start()?;
    let connected = || manager.status() == VpnStatus::Connected;
    wait_until(CONNECT_WAIT, || connected() || !still_wanted());
    Ok((connected() && still_wanted()).then_some(manager))
}

/// Disconnects, and keeps macOS from connecting again until `up`.
pub(crate) fn down(manager: &Manager) -> Result<(), String> {
    if manager.stays_connected() {
        manager.set_stays_connected(false)?;
    }
    manager.stop()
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
        print_json(&status)?;
    } else if !connected {
        println!("Disconnected");
    } else {
        print!("{}", cli::format_status(&status));
    }
    Ok(())
}

/// Stops the tunnel and starts it again, as after a new node key.
fn restart(manager: &Manager) -> Result<(), String> {
    manager.stop()?;
    // VPN on demand may bring it back up by itself; either way it must go down first.
    wait_until(CONNECT_WAIT, || manager.status() != VpnStatus::Connected);
    if manager.status() != VpnStatus::Connected {
        manager.start()?;
    }
    if !wait_until(CONNECT_WAIT, || manager.status() == VpnStatus::Connected) {
        return Err(format!(
            "not connected again after {} s: {:?}",
            CONNECT_WAIT.as_secs(),
            manager.status()
        ));
    }
    Ok(())
}

/// Why `taillight logout` failed; `after_quit` if the user's quit disconnected the tunnel, which is then down and
/// connects when the app opens again (#42).
fn not_signed_out(why: String, after_quit: bool) -> String {
    if after_quit {
        format!(
            "{why}. Quitting Taillight disconnected it, and it connects when Taillight opens again"
        )
    } else {
        why
    }
}

/// Signs out: control expires this Mac's key, then the tunnel disconnects and stays so, as `down`.
pub(crate) fn sign_out(manager: &Manager) -> Result<(), String> {
    if manager.status() != VpnStatus::Connected {
        return Err("signing out needs control: connect first, with `taillight up`".into());
    }
    match ask(manager, &Request::Logout)? {
        Response::Ok => {
            // Signed out: no start connects again for an earlier quit (#42).
            crate::quit::forget();
            down(manager)
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Asks the tunnel for a sign-in and opens the page in the browser. `None` if already signed in.
pub(crate) fn start_login(manager: &Manager) -> Result<Option<String>, String> {
    if manager.status() != VpnStatus::Connected {
        return Err("connect first: `taillight up`".into());
    }
    let mut answer = ask(manager, &Request::Login)?;
    if answer == Response::Restart {
        // A new node key, after the old one expired: the tunnel starts again to use it.
        restart(manager)?;
        answer = ask(manager, &Request::Login)?;
    }
    let url = match answer {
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

/// Checks the settings, writes down what changed, and has the tunnel use them.
pub(crate) fn apply(settings: &Settings) -> Result<(), String> {
    let settings = edit::checked(settings)?;
    save_settings(&settings)?;
    send(&settings)
}

/// Whether the app is telling a tunnel that hasn't heard it yet, so that the menu's states start one telling at most.
static TELLING_A_NEW_TUNNEL: AtomicBool = AtomicBool::new(false);

/// Whether a tunnel's status says that it hasn't heard yet whether updates install by themselves: it started since the
/// app last told one, after an update of the extension, a new connection or an engine started again. A tunnel of the
/// version before says nothing, and isn't asked.
pub(crate) fn has_not_heard(status: &Status) -> bool {
    status.allows_update_heard == Some(false)
}

/// Tells a tunnel whose status says it hasn't heard whether updates install by themselves, away from the caller's
/// thread, so that control isn't left with a no until the next of [`crate::updates`]'s rounds, 10 minutes away.
pub(crate) fn tell_if_not_heard(status: &Status) {
    if !has_not_heard(status) || TELLING_A_NEW_TUNNEL.swap(true, Ordering::SeqCst) {
        return;
    }
    let telling = Telling;
    thread::spawn(move || {
        let _telling = telling;
        match load_settings() {
            Ok(settings) => tell_allows_update(&settings),
            Err(why) => crate::menu::log_failure(
                "the tunnel was not told whether updates install by themselves",
                &why,
            ),
        }
    });
}

/// A telling under way: it is over once this is dropped, even by a panic, so that a later state may start one again.
struct Telling;

impl Drop for Telling {
    fn drop(&mut self) {
        TELLING_A_NEW_TUNNEL.store(false, Ordering::SeqCst);
    }
}

/// What went wrong when the tunnel was last told whether updates install by themselves, so that it is logged once.
static TOLD_ALLOWS_UPDATE: Mutex<Option<String>> = Mutex::new(None);

/// Tells the tunnel, if it is up, whether this copy installs its updates by itself now, for control. A tunnel of the
/// version before doesn't know the request: that is logged once, and the settings still apply.
pub(crate) fn tell_allows_update(settings: &Settings) {
    tell(crate::updates::installs_by_itself(settings));
}

/// Tells the tunnel, as the app quits, that updates no longer install by themselves.
pub(crate) fn tell_no_updates() {
    tell(false);
}

fn tell(allows_update: bool) {
    let manager = match Manager::load() {
        Ok(Some(manager)) if manager.status() == VpnStatus::Connected => manager,
        _ => return,
    };
    let failed = match ask(&manager, &Request::AllowsUpdate { allows_update }) {
        Ok(Response::Ok) => None,
        Ok(Response::Error { message }) => Some(message),
        Ok(other) => Some(format!("unexpected answer: {other:?}")),
        Err(e) => Some(e),
    };
    let mut told = lock(&TOLD_ALLOWS_UPDATE);
    if failed != *told
        && let Some(why) = &failed
    {
        crate::menu::log_failure(
            "the tunnel was not told whether updates install by themselves",
            why,
        );
    }
    *told = failed;
}

/// Saves the settings into the VPN configuration and sends them to the tunnel if it is up.
fn send(settings: &Settings) -> Result<(), String> {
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
            tell_allows_update(settings);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_tunnel_that_says_it_has_not_heard_is_told() {
        // A tunnel of the version before sends no such field: it isn't asked, since it doesn't know the request.
        let mut old = serde_json::to_value(Status::default()).unwrap();
        old.as_object_mut().unwrap().remove("allows_update_heard");
        let old: Status = serde_json::from_value(old).unwrap();
        assert_eq!(old.allows_update_heard, None);
        assert!(!has_not_heard(&old));

        let new = |heard| Status {
            allows_update_heard: Some(heard),
            ..Status::default()
        };
        assert!(has_not_heard(&new(false)));
        assert!(!has_not_heard(&new(true)));
    }

    #[test]
    fn a_telling_that_panics_lets_the_next_one_start() {
        TELLING_A_NEW_TUNNEL.store(true, Ordering::SeqCst);
        let telling = Telling;
        let panicked = thread::spawn(move || {
            let _telling = telling;
            panic!("a telling that went wrong");
        })
        .join();
        assert!(panicked.is_err());
        assert!(!TELLING_A_NEW_TUNNEL.load(Ordering::SeqCst));
    }

    /// `taillight logout` after the user's quit can't reach the tunnel, and says why it is down.
    #[test]
    fn logout_after_a_quit_says_why_the_tunnel_is_down() {
        let why = || "signing out needs control: connect first, with `taillight up`".to_string();
        assert_eq!(not_signed_out(why(), false), why());
        let after_quit = not_signed_out(why(), true);
        assert!(after_quit.starts_with(&why()));
        assert!(after_quit.ends_with(
            "Quitting Taillight disconnected it, and it connects when Taillight opens again"
        ));
    }
}
