//! What the app waits for instead of asking for the status again and again: a count of the status's changes, kept
//! by the [`Keeper`](crate::Keeper) across engines, and waited for outside its lock.

use std::{
    sync::{Condvar, Mutex, PoisonError},
    time::Duration,
};

/// Counts the changes of what the status says.
#[derive(Debug, Default)]
pub struct Changes {
    count: Mutex<u64>,
    changed: Condvar,
}

impl Changes {
    /// Something the app shows changed.
    pub fn bump(&self) {
        let mut count = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        *count = count.wrapping_add(1);
        self.changed.notify_all();
    }

    /// The count, once it is no longer `seen`, or after `wait`. At once if `seen` is `None`.
    pub fn wait(&self, seen: Option<u64>, wait: Duration) -> u64 {
        let count = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        let (count, _) = self
            .changed
            .wait_timeout_while(count, wait, |count| seen == Some(*count))
            .unwrap_or_else(PoisonError::into_inner);
        *count
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Instant};

    use super::*;

    #[test]
    fn a_wait_ends_at_a_change_or_its_time() {
        let changes = Arc::new(Changes::default());
        let now = changes.wait(None, Duration::from_secs(10));
        // Nothing changes: the whole wait.
        let start = Instant::now();
        assert_eq!(changes.wait(Some(now), Duration::from_millis(200)), now);
        assert!(start.elapsed() >= Duration::from_millis(200));
        // A count the app hasn't seen: at once.
        assert_eq!(changes.wait(Some(now + 5), Duration::from_secs(10)), now);
        // A change while it waits ends the wait.
        let bumper = changes.clone();
        let bump = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            bumper.bump();
        });
        let start = Instant::now();
        assert_eq!(changes.wait(Some(now), Duration::from_secs(10)), now + 1);
        assert!(start.elapsed() < Duration::from_secs(5));
        bump.join().unwrap();
    }
}
