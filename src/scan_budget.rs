//! How much one analysis may spend on the checks that stop on a budget rather than at the end of
//! the file.
//!
//! Three parts of a scan give up when a file costs too much: the YARA rules (a time limit per
//! scan), the archive inspection (a time budget) and the ClamAV byte patterns (a count of steps).
//! A real-time scan has the driver waiting, so they stay tight there. But a file that ran out of
//! one of them was not completely analysed, and a file built to be slow must not get away with
//! being called clean: such a file is analysed again afterwards, in the background, with every
//! budget [`DEEP_FACTOR`] times as large.

//!
//! A real-time scan also has a deadline: the moment the driver stops waiting for its answer and
//! lets the file through unjudged. Every check that can stop early stops by then (see [`until`]),
//! so the driver gets an answer built on everything that fitted, rather than none at all. What did
//! not fit makes the analysis incomplete (`TimedOut`), never a full clean bill of health, and is
//! finished by the same deep follow-up.

use std::cell::Cell;
use std::time::Instant;

/// How many times its usual budgets a deep analysis may spend.
pub const DEEP_FACTOR: u32 = 16;

thread_local! {
    static DEEP: Cell<bool> = const { Cell::new(false) };
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Runs `analysis` on this thread so that every check that can stop early stops by `deadline`.
pub fn until<T>(deadline: Instant, analysis: impl FnOnce() -> T) -> T {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.with(|deadline| deadline.set(self.0));
        }
    }
    let _restore = Restore(DEADLINE.with(|current| current.replace(Some(deadline))));
    analysis()
}

/// When this thread's analysis must stop, if it has to by a set time. Work it hands to other
/// threads must carry this along: the setting is the calling thread's alone.
pub fn deadline() -> Option<Instant> {
    DEADLINE.with(Cell::get)
}

/// Whether `deadline` has come.
pub fn passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// Whether this thread's analysis has run past its deadline.
pub fn past_deadline() -> bool {
    passed(deadline())
}

/// Runs `analysis` on this thread with every budget [`DEEP_FACTOR`] times as large.
pub fn deep<T>(analysis: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEEP.with(|deep| deep.set(self.0));
        }
    }
    let _restore = Restore(DEEP.with(|deep| deep.replace(true)));
    analysis()
}

/// How many times its usual budgets an analysis on this thread may spend.
pub fn factor() -> u32 {
    if DEEP.with(Cell::get) {
        DEEP_FACTOR
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_are_deep_only_inside_a_deep_analysis_and_only_on_its_thread() {
        assert_eq!(factor(), 1);
        let inside = deep(|| {
            let other_thread = std::thread::spawn(factor).join().unwrap();
            (factor(), other_thread)
        });
        assert_eq!(inside, (DEEP_FACTOR, 1));
        assert_eq!(factor(), 1);
        // Restored even when the analysis panics.
        let _ = std::panic::catch_unwind(|| deep(|| panic!("the analysis panicked")));
        assert_eq!(factor(), 1);
    }

    #[test]
    fn a_deadline_holds_only_inside_its_analysis_and_only_on_its_thread() {
        assert_eq!(deadline(), None);
        assert!(!past_deadline());
        let gone = Instant::now() - std::time::Duration::from_millis(1);
        let later = Instant::now() + std::time::Duration::from_secs(60);
        let inside = until(gone, || {
            let other_thread = std::thread::spawn(deadline).join().unwrap();
            let nested = until(later, past_deadline);
            (past_deadline(), other_thread, nested, past_deadline())
        });
        // Past inside; unset elsewhere; a nested deadline replaces it and is undone after.
        assert_eq!(inside, (true, None, false, true));
        assert_eq!(deadline(), None);
        let _ = std::panic::catch_unwind(|| until(gone, || panic!("the analysis panicked")));
        assert_eq!(deadline(), None);
    }
}
