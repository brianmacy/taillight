//! The log targets whose debug lines the tunnel writes too, from the settings' `debug_log`.

use std::sync::{PoisonError, RwLock};

static TARGETS: RwLock<Vec<String>> = RwLock::new(Vec::new());

/// Logs debug lines from `targets` (and the targets under them) from now on, and no others.
pub fn set(targets: &[String]) {
    let mut wanted = TARGETS.write().unwrap_or_else(PoisonError::into_inner);
    if *wanted == targets {
        return;
    }
    *wanted = targets.to_vec();
    drop(wanted);
    // Each place that logs remembers whether it was wanted; ask them all again.
    tracing::callsite::rebuild_interest_cache();
}

/// Whether debug lines from `target` are wanted.
pub fn wanted(target: &str) -> bool {
    TARGETS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|t| {
            target == t
                || target
                    .strip_prefix(t.as_str())
                    .is_some_and(|rest| rest.starts_with("::"))
        })
}

/// Whether any target is wanted.
pub fn any() -> bool {
    !TARGETS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_and_those_under_it() {
        set(&["ts_runtime::path_discoverer".into()]);
        assert!(wanted("ts_runtime::path_discoverer"));
        assert!(wanted("ts_runtime::path_discoverer::peer"));
        assert!(!wanted("ts_runtime::path_discoverer_x"));
        assert!(!wanted("ts_runtime"));
        assert!(any());
        set(&[]);
        assert!(!wanted("ts_runtime::path_discoverer"));
        assert!(!any());
    }
}
