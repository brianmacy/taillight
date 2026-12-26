//! What the app waits for instead of asking for the status again and again: a count of the status's changes, kept
//! by the [`Keeper`](crate::Keeper) across engines, and waited for outside its lock.

use std::{
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Looks at the status again, and bumps the count if it changed.
pub type Look = Arc<dyn Fn() + Send + Sync>;

/// Counts the changes of what the status says. The running engine looks at its status only while an app waits, and
/// each wait looks first, so that a change while nobody waited still ends the next wait at once.
#[derive(Default)]
pub struct Changes {
    count: Mutex<u64>,
    changed: Condvar,
    /// How many wait now.
    waiting: AtomicUsize,
    /// The running engine's look, while one runs.
    look: Mutex<Option<Look>>,
}

impl std::fmt::Debug for Changes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Changes")
            .field("count", &self.count)
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

impl Changes {
    /// How many wait now.
    #[cfg(test)]
    pub fn waiters(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// The count now, without looking or waiting.
    #[cfg(test)]
    pub fn peek(&self) -> u64 {
        *self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What looks at the status again before each wait: the running engine's.
    pub fn set_look(&self, look: Option<Look>) {
        *self.look.lock().unwrap_or_else(PoisonError::into_inner) = look;
    }

    /// Whether an app waits now. Read after a change: either it sees the waiter, or the waiter, counted before it
    /// looks, sees the change.
    pub fn anyone_waits(&self) -> bool {
        self.waiting.load(Ordering::SeqCst) > 0
    }

    /// Something the app shows changed.
    pub fn bump(&self) {
        let mut count = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        *count = count.wrapping_add(1);
        self.changed.notify_all();
    }

    /// The count, once it is no longer `seen`, or after `wait`. At once if `seen` is `None`.
    pub fn wait(&self, seen: Option<u64>, wait: Duration) -> u64 {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        self.waited(seen, wait)
    }

    /// As [`Changes::wait`], unless `most` wait already: then `None` at once (#38).
    pub fn wait_unless(&self, most: usize, seen: Option<u64>, wait: Duration) -> Option<u64> {
        self.waiting
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < most).then_some(n + 1)
            })
            .ok()?;
        Some(self.waited(seen, wait))
    }

    /// The wait of one already counted in `waiting`.
    fn waited(&self, seen: Option<u64>, wait: Duration) -> u64 {
        /// One waits while it lives, also if a look panics (#38).
        struct Waits<'a>(&'a AtomicUsize);
        impl Drop for Waits<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _waits = Waits(&self.waiting);
        let look = self
            .look
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(look) = look
            && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| look())).is_err()
        {
            // The wait goes on: what the look missed shows at the next change, or after `wait`.
            tracing::error!("looking at the status for changes failed; see the system log");
        }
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
    fn a_look_that_panics_still_waits_and_leaves_nobody_waiting() {
        let changes = Changes::default();
        changes.set_look(Some(Arc::new(|| panic!("a look that fails"))));
        let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            changes.wait(None, Duration::ZERO)
        }));
        assert!(waited.is_ok(), "the wait failed with its look");
        assert!(!changes.anyone_waits(), "one still counts as waiting");
    }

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
