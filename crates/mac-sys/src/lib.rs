//! Every macOS call. The only crate with unsafe code, behind functions that are safe to call.

pub mod backups;
pub mod company;
#[cfg(feature = "counting-alloc")]
pub mod counting_alloc;
pub mod dates;
mod firefly;
pub mod host;
pub mod interfaces;
pub mod keychain;
pub mod login_item;
#[cfg(debug_assertions)]
pub mod looks;
pub mod menu_bar;
mod menu_header;
pub mod network_dns;
mod network_settings;
pub mod notification;
pub mod off_main;
pub mod os_log;
mod palette;
pub mod program;
pub mod quarantine;
mod quit_event;
pub mod settings_window;
pub mod system_extension;
pub mod traffic_window;
pub mod tunnel;
mod views;
pub mod vpn;
mod windows;
pub mod xpc;
