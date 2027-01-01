//! Taillight's core: the settings, the bypass list, and the tunnel's routes. It knows nothing
//! about macOS, so it is tested with `cargo test` alone.

pub mod addresses;
pub mod bypass;
pub mod dns;
pub mod icmp;
pub mod ipc;
pub mod layer;
pub mod login_offer;
pub mod magic_dns;
pub mod portal;
pub mod renew;
pub mod routes;
pub mod settings;
pub mod taildrop;
pub mod text;
pub mod traffic;
pub mod tunnel_settings;
pub mod udp;

pub use bypass::{BypassEntry, EntryError, Notice, parse_entry};
pub use settings::{LoadError, MAX_BYPASS, Settings, SettingsError, SettingsErrorKind};
