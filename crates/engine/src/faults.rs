//! Panics in the engine's own work (brianmacy/taillight#6). One loses only what it was at: a batch of packets, or a
//! moment of a task. Several in a row, with nothing done in between, mean that the tunnel passes nothing although its
//! phase is Running; then the engine is broken, and [`crate::Keeper`] starts another.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use crate::lock;

/// This many panics in a row, over at least this long, are not a matter of a few bad packets.
const IN_A_ROW: u32 = 3;
const FOR_AT_LEAST: Duration = Duration::from_secs(2);
/// How soon a task that panicked runs again.
const AGAIN: Duration = Duration::from_secs(1);
/// A task that ran this long worked.
const STEADY: Duration = Duration::from_secs(60);

/// Told once, with what failed, when the engine is broken.
pub(crate) type OnBroken = Box<dyn Fn(&str) + Send + Sync>;

/// Panics of one kind of work since it last went well: when the first was, and how many.
#[derive(Default)]
pub(crate) struct Streak(Mutex<Option<(Instant, u32)>>);

impl Streak {
    fn went_well(&self) {
        *lock(&self.0) = None;
    }

    /// Counts a panic at `now`; whether the work is broken.
    fn panicked(&self, now: Instant) -> bool {
        let mut streak = lock(&self.0);
        let (since, count) = streak.map_or((now, 1), |(since, count)| (since, count + 1));
        *streak = Some((since, count));
        count >= IN_A_ROW && now.duration_since(since) >= FOR_AT_LEAST
    }
}

/// What went wrong in one engine.
pub(crate) struct Faults {
    /// Packets from macOS, and those for it.
    pub(crate) from_mac: Streak,
    pub(crate) to_mac: Streak,
    on_broken: OnBroken,
    told: AtomicBool,
}

impl Faults {
    pub(crate) fn new(on_broken: OnBroken) -> Faults {
        Faults {
            from_mac: Streak::default(),
            to_mac: Streak::default(),
            on_broken,
            told: AtomicBool::new(false),
        }
    }

    /// The engine can't go on: `what` failed.
    pub(crate) fn broken(&self, what: &str) {
        if !self.told.swap(true, Ordering::Relaxed) {
            tracing::error!(what, "the engine is broken");
            (self.on_broken)(what);
        }
    }

    /// Passes a batch of packets on with `pass`. A panic, which is in the system log, loses only that batch.
    pub(crate) fn guard(&self, streak: &Streak, what: &str, pass: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(pass)).is_ok() {
            streak.went_well();
            return;
        }
        tracing::error!("{what} were dropped after a panic");
        if streak.panicked(Instant::now()) {
            self.broken(what);
        }
    }

    /// Runs a `task` that never ends, and again a moment after it panicked.
    pub(crate) async fn keep_running<F>(&self, what: &str, task: impl Fn() -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let streak = Streak::default();
        loop {
            let started = Instant::now();
            match tokio::spawn(task()).await {
                Err(ended) if ended.is_panic() => {}
                // The runtime stops.
                _ => return,
            }
            tracing::error!(what, "a task panicked; it runs again");
            if started.elapsed() >= STEADY {
                streak.went_well();
            }
            if streak.panicked(Instant::now()) {
                self.broken(what);
            }
            tokio::time::sleep(AGAIN).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// Faults, and what they told.
    fn faults() -> (Faults, Arc<Mutex<Vec<String>>>) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let tell = told.clone();
        let faults = Faults::new(Box::new(move |what| lock(&tell).push(what.to_owned())));
        (faults, told)
    }

    #[tokio::test(start_paused = true)]
    async fn only_panics_with_nothing_passed_in_between_break_the_engine() {
        let (faults, told) = faults();
        let streak = Streak::default();
        let bad = || faults.guard(&streak, "packets", || panic!("a bad packet"));
        // Many at once, and many over a long time with others that pass.
        for _ in 0..100 {
            bad();
        }
        for _ in 0..100 {
            faults.guard(&streak, "packets", || {});
            bad();
            tokio::time::advance(FOR_AT_LEAST).await;
        }
        assert!(lock(&told).is_empty());
        for _ in 0..10 {
            bad();
        }
        assert_eq!(*lock(&told), ["packets"], "told once");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_runs_again_after_a_panic_and_breaks_the_engine_if_it_goes_on() {
        let (faults, told) = faults();
        let runs = Arc::new(Mutex::new(0));
        let task = || {
            let runs = runs.clone();
            async move {
                *lock(&runs) += 1;
                // From the fourth on, each lasts long enough to have worked.
                if *lock(&runs) > 3 {
                    tokio::time::sleep(STEADY).await;
                }
                panic!("the task fails");
            }
        };
        let running = faults.keep_running("the task", task);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), running)
                .await
                .is_err()
        );
        assert_eq!((*lock(&runs), lock(&told).len()), (2, 0));

        let running = faults.keep_running("the task", task);
        let long = tokio::time::timeout(STEADY * 10, running);
        assert!(long.await.is_err());
        assert!(*lock(&runs) > 8);
        assert!(lock(&told).is_empty(), "each run worked for a while");

        *lock(&runs) = 0;
        let running = faults.keep_running("the task", task);
        assert!(
            tokio::time::timeout(FOR_AT_LEAST * 2, running)
                .await
                .is_err()
        );
        assert_eq!(*lock(&told), ["the task"]);
    }
}
