//! Every macOS call. The only crate with unsafe code, behind functions that are safe to call.

pub mod host;
pub mod interfaces;
pub mod login_item;
pub mod menu_bar;
mod network_settings;
pub mod notification;
pub mod off_main;
pub mod os_log;
pub mod system_extension;
pub mod traffic_window;
pub mod tunnel;
pub mod vpn;
pub mod xpc;
