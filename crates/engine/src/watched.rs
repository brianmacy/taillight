//! What the engine waits for in the packets for macOS (DNS answers, pings' answers, its own TCP connections), with a
//! flag that says without a lock whether anything waits: every packet for macOS asks, and almost always nothing does.

use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, Hash},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

/// A collection that can say whether it is empty.
pub trait Collection {
    /// Whether it holds nothing.
    fn is_empty(&self) -> bool;
}

impl<K, V, S> Collection for HashMap<K, V, S> {
    fn is_empty(&self) -> bool {
        HashMap::is_empty(self)
    }
}

impl<T: Eq + Hash, S: BuildHasher> Collection for HashSet<T, S> {
    fn is_empty(&self) -> bool {
        HashSet::is_empty(self)
    }
}

/// A collection behind a lock, and whether it holds anything, readable without the lock.
///
/// The flag is set under the lock, after each change. A waiter registers with [`Watched::with`] before it sends what
/// is answered; the answer comes back after that send, through the tunnel's channels, so whoever then calls
/// [`Watched::any`] sees the flag set (release on the store, acquire on the load).
#[derive(Debug, Default)]
pub struct Watched<T> {
    inner: Mutex<T>,
    any: AtomicBool,
}

impl<T: Collection> Watched<T> {
    /// Changes or reads the collection.
    pub fn with<R>(&self, act: impl FnOnce(&mut T) -> R) -> R {
        let mut inner = self.lock();
        let result = act(&mut inner);
        self.any.store(!inner.is_empty(), Ordering::Release);
        result
    }

    /// Whether anything waits. A `false` is never wrong for anything registered before this call began.
    pub fn any(&self) -> bool {
        self.any.load(Ordering::Acquire)
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier, mpsc};

    use super::*;

    #[test]
    fn says_whether_anything_waits() {
        let waiting = Watched::<HashSet<u16>>::default();
        assert!(!waiting.any());
        waiting.with(|w| w.insert(1));
        assert!(waiting.any());
        waiting.with(|w| w.insert(2));
        waiting.with(|w| w.remove(&1));
        assert!(waiting.any());
        waiting.with(|w| w.remove(&2));
        assert!(!waiting.any());
    }

    /// A waiter that registers just before its answer arrives is never missed: the answer is passed on only after
    /// the registration, as the tunnel passes a reply only after the query went out, and the reader always finds it.
    #[test]
    fn a_registration_just_before_the_answer_is_never_missed() {
        const ROUNDS: u16 = 20_000;
        let waiting = Arc::new(Watched::<HashSet<u16>>::default());
        let (sent, arrives) = mpsc::channel::<u16>();
        let (done, finished) = mpsc::channel::<()>();
        let start = Arc::new(Barrier::new(2));
        let reader = {
            let (waiting, start) = (waiting.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                for answer in arrives {
                    // The packet path: the flag first, then the lock only if it is set.
                    let found = waiting.any() && waiting.with(|w| w.remove(&answer));
                    assert!(found, "the answer for {answer} was not taken");
                    done.send(()).unwrap();
                }
            })
        };
        start.wait();
        for round in 0..ROUNDS {
            waiting.with(|w| w.insert(round));
            sent.send(round).unwrap();
            finished.recv().unwrap();
        }
        drop(sent);
        reader.join().unwrap();
        assert!(!waiting.any());
    }
}
