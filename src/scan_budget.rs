use std::cell::Cell;
use std::time::Instant;

pub const DEEP_FACTOR: u32 = 16;

thread_local! {
    static DEEP: Cell<bool> = const { Cell::new(false) };
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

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

pub fn deadline() -> Option<Instant> {
    DEADLINE.with(Cell::get)
}

pub fn passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

pub fn past_deadline() -> bool {
    passed(deadline())
}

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
        assert_eq!(inside, (true, None, false, true));
        assert_eq!(deadline(), None);
        let _ = std::panic::catch_unwind(|| until(gone, || panic!("the analysis panicked")));
        assert_eq!(deadline(), None);
    }
}
