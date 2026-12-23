//! The unified system log. Read it with `log show --predicate 'subsystem == "com.brianmacy.taillight"'`.

use std::ffi::{CString, c_char, c_void};

unsafe extern "C" {
    fn taillight_os_log_create(subsystem: *const c_char, category: *const c_char) -> *mut c_void;
    fn taillight_os_log(log: *mut c_void, kind: u8, message: *const c_char);
    fn taillight_os_log_private(
        log: *mut c_void,
        kind: u8,
        message: *const c_char,
        detail: *const c_char,
    );
}

/// How much a message matters, as os_log's types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Kept in memory only, and shown only when asked for.
    Debug,
    /// Kept in memory only.
    Info,
    /// Written to disk.
    Default,
    /// A failure, written to disk.
    Error,
    /// A bug, written to disk.
    Fault,
}

impl Level {
    fn os_log_type(self) -> u8 {
        // The values of os_log_type_t in <os/log.h>.
        match self {
            Level::Default => 0x00,
            Level::Info => 0x01,
            Level::Debug => 0x02,
            Level::Error => 0x10,
            Level::Fault => 0x11,
        }
    }
}

/// One subsystem and category of the system log.
pub struct Logger(*mut c_void);

// SAFETY: os_log objects may be used from any thread (os_log(3)); the pointer is never freed.
unsafe impl Send for Logger {}
// SAFETY: as for Send.
unsafe impl Sync for Logger {}

/// A C string from text, with any NUL bytes made spaces.
fn c_text(text: &str) -> CString {
    CString::new(text.replace('\0', " ")).unwrap_or_default()
}

impl Logger {
    /// A logger for `subsystem` (such as the bundle id) and `category`. Kept for the life of the process.
    pub fn new(subsystem: &str, category: &str) -> Logger {
        let (subsystem, category) = (c_text(subsystem), c_text(category));
        // SAFETY: two valid C strings, which os_log_create copies; it returns a log object, never null.
        Logger(unsafe { taillight_os_log_create(subsystem.as_ptr(), category.as_ptr()) })
    }

    /// Writes `message` at `level`. Messages are public, for every program that can read the log: never pass keys,
    /// passwords, or names of files; those that help to find a fault go to [`Logger::write_private`].
    pub fn write(&self, level: Level, message: &str) {
        let message = c_text(message);
        // SAFETY: a log object from os_log_create and a valid C string, which os_log copies.
        unsafe { taillight_os_log(self.0, level.os_log_type(), message.as_ptr()) }
    }

    /// Writes `message` at `level`, then `detail`, which the log shows as `<private>` unless a profile on this Mac
    /// lets it show private data. Never pass keys or passwords here either.
    pub fn write_private(&self, level: Level, message: &str, detail: &str) {
        let (message, detail) = (c_text(message), c_text(detail));
        // SAFETY: a log object from os_log_create and two valid C strings, which os_log copies.
        unsafe {
            taillight_os_log_private(
                self.0,
                level.os_log_type(),
                message.as_ptr(),
                detail.as_ptr(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Writes a line with a unique marker and reads it back from the system log.
    #[test]
    fn messages_reach_the_system_log() {
        let marker = format!("taillight-test-{}", std::process::id());
        let logger = Logger::new("com.brianmacy.taillight.test", "test");
        logger.write_private(Level::Error, &format!("{marker} about"), "lawn plan.pdf");
        logger.write(Level::Error, &format!("{marker} with a \0 NUL"));
        let mut log = String::new();
        let found = (0..20).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let output = std::process::Command::new("/usr/bin/log")
                .args(["show", "--last", "1m", "--style", "compact", "--predicate"])
                .arg(format!("subsystem == \"com.brianmacy.taillight.test\" AND eventMessage CONTAINS \"{marker}\""))
                .output()
                .expect("log show runs");
            log = String::from_utf8_lossy(&output.stdout).into_owned();
            log.contains(&format!("{marker} with a   NUL"))
        });
        assert!(found, "the message did not reach the system log");
        // Written before the one that was found.
        assert!(log.contains(&format!("{marker} about <private>")), "{log}");
        assert!(!log.contains("lawn"), "{log}");
    }
}
