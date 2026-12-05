//! Real-time checks come before on-demand scans.
//!
//! A real-time request is a program waiting on the driver, which gives up and lets the file through
//! after 1.5 s for an open (longer for a process start). An on-demand scan, and above all the hunt
//! after protection is paused, can keep every CPU busy for minutes; on a small machine the
//! real-time workers then miss the driver's deadline, and files open unjudged. On a two-CPU VM one
//! three-minute hunt cost 81 such checks.
//!
//! So on-demand scan workers run below normal priority, and before each file they wait, briefly,
//! while any real-time request is between being taken from the driver and answered.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The longest an on-demand scan worker holds back before one file. A steady stream of real-time
/// requests then slows a scan down rather than stopping it.
pub const MAX_YIELD: Duration = Duration::from_millis(100);

/// Marks one real-time request as taken from the driver and not yet answered, until dropped. It
/// travels with the request, so one dropped unanswered (a queue torn down on disconnect) is not
/// counted as pending forever.
#[derive(Debug)]
pub struct RealtimeRequest(());

impl RealtimeRequest {
    pub fn begin() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
        Self(())
    }
}

impl Drop for RealtimeRequest {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How many real-time requests are pending.
pub fn realtime_in_flight() -> usize {
    IN_FLIGHT.load(Ordering::Acquire)
}

/// Called by an on-demand scan worker before each file: waits while real-time requests are
/// pending, for at most [`MAX_YIELD`]. Returns how long it waited.
pub fn yield_to_realtime() -> Duration {
    let started = Instant::now();
    while realtime_in_flight() > 0 && started.elapsed() < MAX_YIELD {
        std::thread::sleep(Duration::from_millis(1));
    }
    started.elapsed()
}

/// Runs the calling thread below normal priority, so the scheduler hands a busy CPU to a real-time
/// worker first. Nothing changes while CPUs are free.
pub fn lower_current_thread_priority() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
        };
        // SAFETY: the pseudo-handle for the current thread needs no closing and is always valid.
        unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        }
    }
}

/// The counter is process-wide, so tests that make or count real-time requests take turns.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn test_turn() -> std::sync::MutexGuard<'static, ()> {
    TEST_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_holds_back_while_a_real_time_request_is_pending_and_goes_on_once_answered() {
        let _turn = test_turn();
        assert!(yield_to_realtime() < Duration::from_millis(5));

        let request = RealtimeRequest::begin();
        let (sender, receiver) = std::sync::mpsc::channel();
        let answer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let answered = Instant::now();
            drop(request);
            sender.send(answered).unwrap();
        });
        let started = Instant::now();
        let waited = yield_to_realtime();
        answer.join().unwrap();
        let answered = receiver.recv().unwrap();
        // It held back until the request was answered, or for its most, whichever came first.
        // How soon after that it noticed depends on how busy the machine is, so that is only
        // bounded loosely: a test run with builds alongside once took over 70 ms to wake it.
        assert!(waited >= Duration::from_millis(25), "waited {waited:?}");
        assert!(
            started + waited >= answered || waited >= MAX_YIELD,
            "went on before the answer: waited {waited:?}"
        );
        assert!(waited < MAX_YIELD * 3, "waited {waited:?}");
        assert_eq!(realtime_in_flight(), 0);
    }

    #[test]
    fn a_steady_stream_of_real_time_requests_only_slows_a_scan() {
        let _turn = test_turn();
        let request = RealtimeRequest::begin();
        let waited = yield_to_realtime();
        drop(request);
        assert!(waited >= MAX_YIELD, "waited {waited:?}");
        assert!(waited < MAX_YIELD * 3, "waited {waited:?}");
    }

    #[test]
    fn requests_dropped_unanswered_are_not_pending_forever() {
        let _turn = test_turn();
        let (sender, receiver) = std::sync::mpsc::sync_channel::<RealtimeRequest>(4);
        sender.send(RealtimeRequest::begin()).unwrap();
        sender.send(RealtimeRequest::begin()).unwrap();
        assert_eq!(realtime_in_flight(), 2);
        drop(sender);
        drop(receiver);
        assert_eq!(realtime_in_flight(), 0);
    }
}
