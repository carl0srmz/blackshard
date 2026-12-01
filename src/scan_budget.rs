//! How much one analysis may spend on the checks that stop on a budget rather than at the end of
//! the file.
//!
//! Three parts of a scan give up when a file costs too much: the YARA rules (a time limit per
//! scan), the archive inspection (a time budget) and the ClamAV byte patterns (a count of steps).
//! A real-time scan has the driver waiting, so they stay tight there. But a file that ran out of
//! one of them was not completely analysed, and a file built to be slow must not get away with
//! being called clean: such a file is analysed again afterwards, in the background, with every
//! budget [`DEEP_FACTOR`] times as large.

use std::cell::Cell;

/// How many times its usual budgets a deep analysis may spend.
pub const DEEP_FACTOR: u32 = 16;

thread_local! {
    static DEEP: Cell<bool> = const { Cell::new(false) };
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
}
