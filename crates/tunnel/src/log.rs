//! Tracing events and panics, written to the system log under [`SUBSYSTEM`].
//! Read them with `log show --info --predicate 'subsystem == "com.brianmacy.taillight"'`.

use std::{
    fmt::{Debug, Write},
    sync::LazyLock,
};

use taillight_engine::debug_log;
use taillight_mac_sys::os_log::{self, Logger};
use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span,
};

/// The system log's subsystem: the app's bundle id.
pub const SUBSYSTEM: &str = "com.brianmacy.taillight";

/// The extension's log.
pub static LOG: LazyLock<Logger> = LazyLock::new(|| Logger::new(SUBSYSTEM, "tunnel"));

/// Where tailscale-rs says that a peer is reached another way (direct, or through DERP).
const PATHS: &str = "ts_runtime::path";

/// Taillight's own crates log from INFO up, as do changes of a peer's path; the rest from WARN up.
/// The targets in the settings' `debug_log` log from DEBUG up.
fn wanted(metadata: &Metadata<'_>) -> bool {
    let level = *metadata.level();
    let target = metadata.target();
    level <= Level::WARN
        || (level <= Level::INFO && (target.starts_with("taillight") || target == PATHS))
        || (level <= Level::DEBUG && debug_log::wanted(target))
}

/// An event's message, then its fields as `name=value`.
#[derive(Default)]
struct Line {
    message: String,
    fields: String,
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        // A field named `message` besides the event's own reads as a field.
        if field.name() == "message" && self.message.is_empty() {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &format_args!("{value}"));
    }
}

/// Writes tracing events to a [`Logger`]. Spans are not kept.
pub struct OsLog(&'static Logger);

impl OsLog {
    /// Events go to `logger`.
    pub fn new(logger: &'static Logger) -> OsLog {
        OsLog(logger)
    }
}

impl Subscriber for OsLog {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        wanted(metadata)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(if debug_log::any() {
            LevelFilter::DEBUG
        } else {
            LevelFilter::INFO
        })
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        let mut line = Line::default();
        event.record(&mut line);
        let level = match *metadata.level() {
            Level::ERROR => os_log::Level::Error,
            // Info is kept only in memory, and is soon gone: what passes `wanted` is worth keeping.
            _ => os_log::Level::Default,
        };
        let text = format!("{}: {}{}", metadata.target(), line.message, line.fields);
        self.0.write(level, &text);
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// Sends tracing events and panics to the system log.
pub fn init() {
    if tracing::subscriber::set_global_default(OsLog::new(&LOG)).is_err() {
        LOG.write(os_log::Level::Fault, "a tracing subscriber was already set");
    }
    std::panic::set_hook(Box::new(|info| {
        LOG.write(os_log::Level::Fault, &format!("panic: {info}"));
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `text` is in the test subsystem's log, looking `tries` times a quarter second apart. Without
    /// `--info`, as a person would look and as the log keeps it.
    fn in_system_log(text: &str, tries: usize) -> bool {
        (0..tries).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let output = std::process::Command::new("/usr/bin/log")
                .args(["show", "--last", "1m", "--style", "compact", "--predicate"])
                .arg(format!("subsystem == \"com.brianmacy.taillight.test\" AND eventMessage CONTAINS \"{text}\""))
                .output()
                .expect("log show runs");
            String::from_utf8_lossy(&output.stdout).contains(text)
        })
    }

    #[test]
    fn events_reach_the_system_log_with_their_fields() {
        static TEST_LOG: LazyLock<Logger> =
            LazyLock::new(|| Logger::new("com.brianmacy.taillight.test", "tunnel"));
        let marker = format!("taillight-tunnel-test-{}", std::process::id());
        tracing::subscriber::with_default(OsLog::new(&TEST_LOG), || {
            tracing::error!(reason = "boom", "{marker}");
            tracing::error!(message = "the cause", "{marker} with two messages");
            tracing::warn!(target: "ts_control", "{marker} from the fork");
            tracing::info!(target: "ts_control", "{marker} fork chatter");
            tracing::info!(target: PATHS, peer = "mini", "{marker} direct path");
            tracing::info!(target: "taillight_engine", "{marker} ours");
            tracing::debug!(target: "taillight_engine", "{marker} our detail");
        });
        assert!(in_system_log(
            &format!("{marker} direct path peer=mini"),
            20
        ));
        assert!(in_system_log(
            &format!("taillight_engine: {marker} ours"),
            20
        ));
        assert!(in_system_log(&format!("{marker} reason=boom"), 20));
        assert!(in_system_log(
            &format!("{marker} with two messages message=the cause"),
            20
        ));
        assert!(in_system_log(
            &format!("ts_control: {marker} from the fork"),
            20
        ));
        // Written at the same moment as the two found above.
        assert!(!in_system_log(&format!("{marker} fork chatter"), 1));
        assert!(!in_system_log(&format!("{marker} our detail"), 1));
    }
}
