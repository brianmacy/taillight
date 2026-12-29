//! Which exit node to use, from the user's ordered list of names and `auto`, and when to change it (Taillight's
//! ADR 0007). Shared by Taillight and taillightd (brianmacy/taillightd#31).
//!
//! Pure: no I/O and no clock of its own. The caller probes and pings the nodes and hands in the results, the peers,
//! whether its traffic is quiet, and the time.

mod failover;
mod peer;
mod wanted;
mod way_out;

pub use failover::*;
pub use peer::{NotFound, Peer, find};
pub use wanted::{AUTO, AutoSwitch, Wanted, WhenNone, validate};
pub use way_out::Answer;
