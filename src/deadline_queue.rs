//! The queue real-time requests wait in for a worker, ordered by when the driver stops waiting.
//!
//! The driver waits a different time for each kind of request: 1.5 s for an open, 5 s for a
//! protected write, 10 s for a process start and 30 s for an execution (`blackshard_driver.c`).
//! A first-come queue made an open that arrived behind a burst of executions wait for all of them,
//! though they had many seconds to spare and the open had a second and a half: starting one
//! program maps dozens of DLLs. So requests are taken earliest deadline first.
//!
//! A request whose deadline has passed is still answered, because its verdict is cached and a
//! detection is acted on, but only after every request that can still be answered in time. Under
//! load, earliest deadline first would otherwise spend the workers on requests the driver has
//! already let through, and every request behind them would miss its deadline as well. For the
//! same reason a full queue makes room for a request that can still be answered in time by
//! dropping the one longest past its deadline: in a flood, stale requests would otherwise fill the
//! queue and turn away the fresh ones, which the driver is still waiting on. A dropped request
//! costs only its scan: the driver let it through already, its verdict was never cached, so the
//! file is scanned at its next open.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Instant;

/// Why an item was not queued; it is handed back.
pub enum Refused<T> {
    Full(T),
    /// Every consumer is gone, as when the workers stopped.
    Closed(T),
}

impl<T> std::fmt::Debug for Refused<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Full(_) => "Full(..)",
            Self::Closed(_) => "Closed(..)",
        })
    }
}

/// A bounded queue several workers take from, earliest deadline first, expired items last.
pub struct DeadlineQueue<T> {
    state: Mutex<State<T>>,
    /// Signalled when an item arrives or the queue closes.
    filled: Condvar,
    capacity: usize,
}

struct State<T> {
    /// Items whose deadline had not passed when last looked at, soonest first; ties in the order
    /// they came.
    live: BinaryHeap<Reverse<Waiting<T>>>,
    /// Items found past their deadline, in the order they were found.
    expired: VecDeque<T>,
    /// Numbers the items in the order they come.
    arrivals: u64,
    consumers: usize,
    /// No more items will come.
    closed: bool,
}

struct Waiting<T> {
    deadline: Instant,
    arrival: u64,
    item: T,
}

impl<T> PartialEq for Waiting<T> {
    fn eq(&self, other: &Self) -> bool {
        (self.deadline, self.arrival) == (other.deadline, other.arrival)
    }
}

impl<T> Eq for Waiting<T> {}

impl<T> PartialOrd for Waiting<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Waiting<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deadline, self.arrival).cmp(&(other.deadline, other.arrival))
    }
}

impl<T> State<T> {
    fn len(&self) -> usize {
        self.live.len() + self.expired.len()
    }

    /// Moves the items whose deadline has passed by `now` to the expired ones, soonest first.
    fn expire(&mut self, now: Instant) {
        while let Some(Reverse(soonest)) = self.live.peek() {
            if soonest.deadline > now {
                break;
            }
            let Some(Reverse(gone)) = self.live.pop() else {
                break;
            };
            self.expired.push_back(gone.item);
        }
    }

    /// The live item with the soonest deadline, or else the one longest expired.
    fn take(&mut self, now: Instant) -> Option<T> {
        self.expire(now);
        match self.live.pop() {
            Some(Reverse(soonest)) => Some(soonest.item),
            None => self.expired.pop_front(),
        }
    }

    /// Queues `item`, making room if the queue holds `capacity` items already by dropping the one
    /// longest expired, but only for an item that is itself still live. Returns what was dropped,
    /// or hands the item back if there was no room.
    fn admit(
        &mut self,
        item: T,
        deadline: Instant,
        capacity: usize,
        now: Instant,
    ) -> Result<Option<T>, T> {
        let mut dropped = None;
        if self.len() >= capacity {
            if deadline <= now {
                return Err(item);
            }
            self.expire(now);
            match self.expired.pop_front() {
                Some(stale) => dropped = Some(stale),
                None => return Err(item),
            }
        }
        let arrival = self.arrivals;
        self.arrivals += 1;
        self.live.push(Reverse(Waiting {
            deadline,
            arrival,
            item,
        }));
        Ok(dropped)
    }
}

impl<T> DeadlineQueue<T> {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                live: BinaryHeap::with_capacity(capacity),
                expired: VecDeque::new(),
                arrivals: 0,
                consumers: 0,
                closed: false,
            }),
            filled: Condvar::new(),
            capacity: capacity.max(1),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A handle to take items with. The queue refuses items once every handle is dropped.
    pub fn consumer(self: &Arc<Self>) -> Consumer<T> {
        self.lock().consumers += 1;
        Consumer {
            queue: Arc::clone(self),
        }
    }

    /// Queues `item`, to be answered by `deadline`. In a full queue, an item that is still live
    /// takes the place of the one longest expired, which is returned for the caller to drop and
    /// count. Hands the item back if the queue is full of live items (or it is expired itself), or
    /// if no one is left to take it.
    pub fn try_push(&self, item: T, deadline: Instant) -> Result<Option<T>, Refused<T>> {
        let mut state = self.lock();
        if state.consumers == 0 || state.closed {
            return Err(Refused::Closed(item));
        }
        let dropped = state
            .admit(item, deadline, self.capacity, Instant::now())
            .map_err(Refused::Full)?;
        drop(state);
        self.filled.notify_one();
        Ok(dropped)
    }

    /// No more items will come: consumers take what is left, then are told the queue is done.
    pub fn close(&self) {
        self.lock().closed = true;
        self.filled.notify_all();
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Takes items from a [`DeadlineQueue`].
pub struct Consumer<T> {
    queue: Arc<DeadlineQueue<T>>,
}

impl<T> Consumer<T> {
    /// The next item, waiting for one to come. `None` once the queue is closed and empty.
    pub fn take(&self) -> Option<T> {
        let mut state = self.queue.lock();
        loop {
            if let Some(item) = state.take(Instant::now()) {
                return Some(item);
            }
            if state.closed {
                return None;
            }
            state = self
                .queue
                .filled
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl<T> Drop for Consumer<T> {
    fn drop(&mut self) {
        self.queue.lock().consumers -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn state<T>() -> State<T> {
        State {
            live: BinaryHeap::new(),
            expired: VecDeque::new(),
            arrivals: 0,
            consumers: 1,
            closed: false,
        }
    }

    fn push<T>(state: &mut State<T>, item: T, deadline: Instant) {
        let arrival = state.arrivals;
        state.arrivals += 1;
        state.live.push(Reverse(Waiting {
            deadline,
            arrival,
            item,
        }));
    }

    #[test]
    fn the_soonest_deadline_goes_first_and_equal_ones_in_the_order_they_came() {
        let start = Instant::now();
        let at = |millis: u64| start + Duration::from_millis(millis);
        let mut queue = state();
        push(&mut queue, "execute", at(30_000));
        push(&mut queue, "first open", at(1_500));
        push(&mut queue, "process start", at(10_000));
        push(&mut queue, "second open", at(1_500));
        let order: Vec<_> = std::iter::from_fn(|| queue.take(start)).collect();
        assert_eq!(
            order,
            ["first open", "second open", "process start", "execute"]
        );
    }

    #[test]
    fn requests_already_let_through_wait_until_the_live_ones_are_answered() {
        let start = Instant::now();
        let at = |millis: u64| start + Duration::from_millis(millis);
        let mut queue = state();
        push(&mut queue, "stale", at(100));
        push(&mut queue, "staler", at(50));
        push(&mut queue, "live", at(5_000));
        let now = at(1_000);
        let order: Vec<_> = std::iter::from_fn(|| queue.take(now)).collect();
        // The expired ones, longest expired first, once nothing live is left.
        assert_eq!(order, ["live", "staler", "stale"]);
    }

    /// Plays requests through `workers` workers that take them as `take` says: each is `(arrives,
    /// driver wait, scan time)` in milliseconds. Returns how many were answered after their
    /// driver wait ran out.
    fn missed(
        requests: &[(u64, u64, u64)],
        workers: usize,
        take: impl Fn(&mut Vec<(u64, u64, u64)>, u64) -> (u64, u64, u64),
    ) -> usize {
        let mut pending: Vec<(u64, u64, u64)> = Vec::new();
        let mut arrivals = requests.to_vec();
        arrivals.sort_by_key(|request| request.0);
        let mut arrivals = arrivals.into_iter().peekable();
        let mut free_at = vec![0u64; workers];
        let mut missed = 0;
        loop {
            // The next worker to be free takes the next request once one has come.
            let (worker, &free) = free_at
                .iter()
                .enumerate()
                .min_by_key(|(_, free)| **free)
                .unwrap();
            let mut now = free;
            if pending.is_empty() {
                match arrivals.peek() {
                    Some(next) => now = now.max(next.0),
                    None => break,
                }
            }
            while arrivals.peek().is_some_and(|next| next.0 <= now) {
                pending.push(arrivals.next().unwrap());
            }
            let (arrives, wait, scan) = take(&mut pending, now);
            let done = now + scan;
            missed += usize::from(done > arrives + wait);
            free_at[worker] = done;
        }
        missed
    }

    fn first_come(pending: &mut Vec<(u64, u64, u64)>, _now: u64) -> (u64, u64, u64) {
        pending.remove(0)
    }

    fn by_deadline(pending: &mut Vec<(u64, u64, u64)>, now: u64) -> (u64, u64, u64) {
        let start = Instant::now();
        let mut queue = state();
        for (index, request) in pending.iter().enumerate() {
            push(
                &mut queue,
                index,
                start + Duration::from_millis(request.0 + request.1),
            );
        }
        let index = queue.take(start + Duration::from_millis(now)).unwrap();
        pending.remove(index)
    }

    #[test]
    fn opens_behind_a_program_start_are_answered_in_time() {
        // A program start maps 40 DLLs (30 s each, 150 ms to scan) while 40 files are opened
        // (1.5 s each, 20 ms to scan), on two workers.
        let mut requests: Vec<(u64, u64, u64)> = (0..40).map(|_| (0, 30_000, 150)).collect();
        requests.extend((0..40).map(|index| (10 + index, 1_500, 20)));
        let fifo = missed(&requests, 2, first_come);
        let deadline = missed(&requests, 2, by_deadline);
        assert!(fifo >= 30, "{fifo}");
        assert_eq!(deadline, 0);
    }

    #[test]
    fn an_overload_does_not_make_every_later_request_late_too() {
        // 150 opens at once, then one every 20 ms for three seconds; each takes 30 ms on one of
        // two workers. Answering the ones the driver gave up on first makes the newer ones late.
        let mut requests: Vec<(u64, u64, u64)> = (0..150).map(|_| (0, 1_500, 30)).collect();
        requests.extend((0..150).map(|index| (index * 20, 1_500, 30)));
        let fifo = missed(&requests, 2, first_come);
        let deadline = missed(&requests, 2, by_deadline);
        assert!(
            deadline * 2 < fifo,
            "{deadline} late by deadline, {fifo} first come"
        );
    }

    #[test]
    fn consumers_take_from_other_threads_and_a_closed_queue_drains_first() {
        let queue = DeadlineQueue::new(4);
        let consumer = queue.consumer();
        let far = Instant::now() + Duration::from_secs(60);
        queue.try_push(1, far).unwrap();
        queue.try_push(2, far).unwrap();
        let taker = std::thread::spawn(move || {
            let mut taken = Vec::new();
            while let Some(item) = consumer.take() {
                taken.push(item);
            }
            taken
        });
        std::thread::sleep(Duration::from_millis(20));
        queue.try_push(3, far).unwrap();
        queue.close();
        assert_eq!(taker.join().unwrap(), [1, 2, 3]);
        // The consumer is gone: nothing more is taken in.
        assert!(matches!(queue.try_push(4, far), Err(Refused::Closed(4))));
    }

    #[test]
    fn a_full_queue_hands_the_item_back() {
        let queue = DeadlineQueue::new(1);
        let _consumer = queue.consumer();
        let far = Instant::now() + Duration::from_secs(60);
        queue.try_push("kept", far).unwrap();
        assert!(matches!(
            queue.try_push("refused", far),
            Err(Refused::Full("refused"))
        ));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn a_full_queue_of_requests_already_let_through_still_takes_a_live_one() {
        let start = Instant::now();
        let at = |millis: u64| start + Duration::from_millis(millis);
        let mut queue = state();
        push(&mut queue, "stale", at(10));
        push(&mut queue, "staler", at(5));
        let now = at(100);
        // The one longest past its deadline makes room.
        assert_eq!(queue.admit("live", at(1_000), 2, now), Ok(Some("staler")));
        assert_eq!(queue.len(), 2);
        // Full of one stale and one live item: the stale one goes next.
        assert_eq!(queue.admit("fresh", at(2_000), 2, now), Ok(Some("stale")));
        // Full of live items, a live one is turned away, and so is an expired one.
        assert_eq!(
            queue.admit("turned away", at(3_000), 2, now),
            Err("turned away")
        );
        assert_eq!(queue.admit("late", at(50), 2, now), Err("late"));
        let order: Vec<_> = std::iter::from_fn(|| queue.take(now)).collect();
        assert_eq!(order, ["live", "fresh"]);
    }

    #[test]
    fn a_full_shared_queue_drops_a_stale_request_for_a_live_one() {
        let queue = DeadlineQueue::new(1);
        let _consumer = queue.consumer();
        let past = Instant::now();
        let far = past + Duration::from_secs(60);
        queue.try_push("stale", past).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(matches!(queue.try_push("live", far), Ok(Some("stale"))));
        assert!(matches!(
            queue.try_push("also live", far),
            Err(Refused::Full("also live"))
        ));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn without_consumers_nothing_is_queued() {
        let queue = DeadlineQueue::new(4);
        let consumer = queue.consumer();
        drop(consumer);
        assert!(matches!(
            queue.try_push((), Instant::now()),
            Err(Refused::Closed(()))
        ));
    }
}
