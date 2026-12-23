//! For tests: the system's allocator, counting the allocations a thread makes while it asks, so that a test can hold
//! a path to its budget of allocations per packet. Only a test binary makes it its global allocator.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

thread_local! {
    /// The allocations this thread made while counting, or `None` while it doesn't count.
    static COUNTED: Cell<Option<u64>> = const { Cell::new(None) };
}

/// The system's allocator, counting allocations and reallocations on the threads that count.
pub struct Counting;

fn count() {
    // Not while the thread ends: its counter may be gone, and nothing counts then.
    let _ = COUNTED.try_with(|counted| {
        if let Some(n) = counted.get() {
            counted.set(Some(n + 1));
        }
    });
}

// SAFETY: every call goes to the system allocator with its own arguments; counting touches only a thread-local cell,
// which allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promises for `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promises for `layout`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: as the caller promises for `ptr`, `layout` and `new_size`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator with `layout`, as the caller promises.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Runs `work` and returns what it returned and how many allocations this thread made meanwhile. Allocations on
/// other threads are not counted, nor those of macOS's own frameworks, which don't use Rust's allocator.
pub fn counted<R>(work: impl FnOnce() -> R) -> (R, u64) {
    COUNTED.with(|counted| counted.set(Some(0)));
    let result = work();
    let n = COUNTED.with(|counted| counted.replace(None)).unwrap_or(0);
    (result, n)
}

/// Whether this thread is counting now.
pub fn counting() -> bool {
    COUNTED
        .try_with(|counted| counted.get().is_some())
        .unwrap_or(false)
}
