//! Runs a command line's work off the main thread, so macOS can answer on the main queue while the work waits.

use std::{process, thread};

/// Runs `work` on a thread of its own while the main thread serves the main queue, then exits with its code.
pub fn run(work: impl FnOnce() -> i32 + Send + 'static) -> ! {
    thread::spawn(move || process::exit(work()));
    dispatch2::dispatch_main()
}
