//! One scan of a file at a time, however many requests for it arrive together.
//!
//! Starting a program asks about its file twice almost at once (the process start, then the
//! mapping of its image), and a DLL that many programs load at sign-in is asked about by each of
//! them. Each request missed the verdict cache while the first scan of the file was still running,
//! so each scanned the file again: on a two-CPU machine both real-time workers could spend
//! themselves on one large file while the requests queued behind them ran out of time. Now the
//! first request scans, and the others wait for its answer.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Work in progress, by key.
pub struct SingleFlight<K, V> {
    flights: Mutex<HashMap<K, Arc<Flight<V>>>>,
}

struct Flight<V> {
    /// `None` while the work runs; then the answer, or `Some(None)` if it may not be shared (or
    /// the work panicked).
    answer: Mutex<Option<Option<V>>>,
    landed: Condvar,
}

impl<V> Flight<V> {
    fn answer(&self) -> MutexGuard<'_, Option<Option<V>>> {
        self.answer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<K: Eq + Hash + Clone, V: Clone> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self {
            flights: Mutex::new(HashMap::new()),
        }
    }
}

/// Ends a flight however its work ends, a panic included, so no one waits on it forever.
struct Landing<'a, K: Eq + Hash, V> {
    flights: &'a Mutex<HashMap<K, Arc<Flight<V>>>>,
    key: &'a K,
    flight: Arc<Flight<V>>,
}

impl<K: Eq + Hash, V> Drop for Landing<'_, K, V> {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(self.key);
        let mut answer = self.flight.answer();
        if answer.is_none() {
            *answer = Some(None);
        }
        drop(answer);
        self.flight.landed.notify_all();
    }
}

impl<K: Eq + Hash + Clone, V: Clone> SingleFlight<K, V> {
    /// The answer of `work` for `key`, and whether it came from another thread. If another thread
    /// is already working on `key`, its answer is waited for, up to `patience`, and taken if
    /// `shareable` says so; otherwise, or if it does not come in time, `work` runs here as well.
    pub fn run(
        &self,
        key: &K,
        patience: Duration,
        shareable: impl Fn(&V) -> bool,
        work: impl FnOnce() -> V,
    ) -> (V, bool) {
        let (flight, leading) = {
            let mut flights = self
                .flights
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match flights.get(key) {
                Some(flight) => (Arc::clone(flight), false),
                None => {
                    let flight = Arc::new(Flight {
                        answer: Mutex::new(None),
                        landed: Condvar::new(),
                    });
                    flights.insert(key.clone(), Arc::clone(&flight));
                    (flight, true)
                }
            }
        };
        if leading {
            let landing = Landing {
                flights: &self.flights,
                key,
                flight,
            };
            let value = work();
            *landing.flight.answer() = Some(shareable(&value).then(|| value.clone()));
            drop(landing);
            return (value, false);
        }
        let give_up = Instant::now() + patience;
        let mut answer = flight.answer();
        while answer.is_none() {
            let left = give_up.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            answer = flight
                .landed
                .wait_timeout(answer, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        if let Some(Some(value)) = answer.as_ref() {
            return (value.clone(), true);
        }
        drop(answer);
        (work(), false)
    }

    /// How many keys are being worked on.
    pub fn in_flight(&self) -> usize {
        self.flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    const PATIENCE: Duration = Duration::from_secs(30);

    /// Runs `requests` threads asking for `key` at once; the work takes 100 ms. Returns each
    /// answer and whether it was shared, and how often the work ran.
    fn together(
        flights: &SingleFlight<u32, String>,
        requests: usize,
        answer: &str,
        shareable: bool,
    ) -> (Vec<(String, bool)>, usize) {
        let runs = AtomicUsize::new(0);
        let start = Barrier::new(requests);
        let answers = std::thread::scope(|scope| {
            let running: Vec<_> = (0..requests)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        flights.run(
                            &7,
                            PATIENCE,
                            |_| shareable,
                            || {
                                runs.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(Duration::from_millis(100));
                                answer.to_owned()
                            },
                        )
                    })
                })
                .collect();
            running
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        });
        (answers, runs.load(Ordering::SeqCst))
    }

    #[test]
    fn requests_for_one_key_at_once_share_one_answer() {
        let flights = SingleFlight::default();
        let (answers, runs) = together(&flights, 4, "clean", true);
        assert_eq!(runs, 1);
        assert!(answers.iter().all(|(answer, _)| answer == "clean"));
        assert_eq!(answers.iter().filter(|(_, shared)| *shared).count(), 3);
        assert_eq!(flights.in_flight(), 0);
    }

    #[test]
    fn an_answer_that_may_not_be_shared_is_worked_out_again() {
        let flights = SingleFlight::default();
        let (answers, runs) = together(&flights, 3, "error", false);
        assert_eq!(runs, 3);
        assert!(answers.iter().all(|(_, shared)| !shared));
    }

    #[test]
    fn a_panic_does_not_leave_the_others_waiting() {
        let flights: SingleFlight<u32, String> = SingleFlight::default();
        let started = Barrier::new(2);
        std::thread::scope(|scope| {
            let leader = scope.spawn(|| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    flights.run(
                        &1,
                        PATIENCE,
                        |_| true,
                        || {
                            started.wait();
                            std::thread::sleep(Duration::from_millis(50));
                            panic!("the scan panicked");
                        },
                    )
                }))
            });
            started.wait();
            let waited = Instant::now();
            let (answer, shared) = flights.run(&1, PATIENCE, |_| true, || "own".to_owned());
            assert_eq!((answer.as_str(), shared), ("own", false));
            assert!(waited.elapsed() < Duration::from_secs(5));
            assert!(leader.join().unwrap().is_err());
        });
        assert_eq!(flights.in_flight(), 0);
    }

    #[test]
    fn different_keys_do_not_wait_for_each_other() {
        let flights: SingleFlight<u32, u32> = SingleFlight::default();
        let started = Instant::now();
        std::thread::scope(|scope| {
            for key in 0..4 {
                let flights = &flights;
                scope.spawn(move || {
                    flights.run(
                        &key,
                        PATIENCE,
                        |_| true,
                        || {
                            std::thread::sleep(Duration::from_millis(100));
                            key
                        },
                    )
                });
            }
        });
        assert!(started.elapsed() < Duration::from_millis(350));
    }

    #[test]
    fn a_follower_that_runs_out_of_patience_works_it_out_itself() {
        let flights: SingleFlight<u32, u32> = SingleFlight::default();
        let started = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                flights.run(
                    &1,
                    PATIENCE,
                    |_| true,
                    || {
                        started.wait();
                        std::thread::sleep(Duration::from_millis(300));
                        1
                    },
                )
            });
            started.wait();
            let (answer, shared) = flights.run(&1, Duration::from_millis(20), |_| true, || 2);
            assert_eq!((answer, shared), (2, false));
        });
    }
}
