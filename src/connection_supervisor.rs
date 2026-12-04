use crate::behavior::RansomwareMonitor;
use crate::config::Settings;
use crate::deadline_queue::{DeadlineQueue, Refused};
use crate::history::{EventHistory, EventKind, SecurityEvent};
use crate::quarantine::QuarantineStore;
use crate::realtime::{
    follow_up_worker, hresult_text, interruptible_wait, missing_driver_features, notification_path,
    query_driver_health, realtime_worker, reply, reply_status, valid_notification,
    BlackshardMessage, DriverVerdict, FilterConnectCommunicationPort, FilterGetMessage, FollowUp,
    ProtectionConnection, RealtimeCounters, RealtimeEvent, SharedDetectionEngine, WorkItem,
    FOLLOW_UP_QUEUE, OPERATION_EXECUTE_SECTION, OPERATION_IMAGE_LOAD, OPERATION_PROCESS_CREATE,
    OPERATION_PROTECTED_METADATA, OPERATION_PROTECTED_WRITE,
};
use crate::verdict_cache::VerdictCache;
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, HANDLE, S_OK, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const HRESULT_IO_PENDING: i32 = (0x8007_0000u32 | ERROR_IO_PENDING) as i32;
const RECEIVE_WAIT_MILLISECONDS: u32 = 250;

/// How many real-time scan workers to run: one per CPU, at least two and at most eight.
///
/// This used to be the "scan workers" setting, which low-resource mode keeps small to throttle
/// on-demand scans: one worker on a two-CPU machine. Real-time requests are a person or a program
/// waiting, and an idle worker costs nothing, so they are not throttled with it.
fn realtime_worker_count() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(2, 8)
}

/// How long a request may wait for a free worker when every one is busy: half of what the driver
/// waits for its verdict (blackshard_driver.c), leaving the other half for the scan.
///
/// A full queue used to let the request through unscanned at once, though the driver would have
/// waited a second and a half for an open and longer for anything else: a burst of opens behind
/// one large file was enough to let files past unjudged.
fn queue_wait_budget(operation: u32) -> Duration {
    Duration::from_millis(match operation {
        OPERATION_EXECUTE_SECTION => 15_000,
        OPERATION_PROCESS_CREATE => 5_000,
        OPERATION_PROTECTED_WRITE | OPERATION_PROTECTED_METADATA => 2_500,
        _ => 750,
    })
}

/// Queues `item` for a worker, waiting up to its [`queue_wait_budget`] for room. Returns a request
/// the driver had already stopped waiting for, dropped to make room (see `deadline_queue`). Gives
/// the item back if the queue stayed full, or if the workers are gone.
fn queue_for_worker(
    queue: &DeadlineQueue<Box<WorkItem>>,
    mut item: Box<WorkItem>,
    stop: &AtomicBool,
) -> Result<Option<Box<WorkItem>>, Refused<Box<WorkItem>>> {
    let give_up = Instant::now() + queue_wait_budget(item.message.notification.operation);
    loop {
        let deadline = item.deadline();
        match queue.try_push(item, deadline) {
            Err(Refused::Full(full))
                if Instant::now() < give_up && !stop.load(Ordering::Acquire) =>
            {
                item = full;
                thread::sleep(Duration::from_millis(1));
            }
            other => return other,
        }
    }
}

fn cancel_receive(port: HANDLE, overlapped: &OVERLAPPED) {
    unsafe {
        CancelIoEx(port, overlapped);
        let mut transferred = 0u32;
        GetOverlappedResult(port, overlapped, &mut transferred, 1);
    }
}

fn receive_message(
    port: HANDLE,
    event: HANDLE,
    message: &mut BlackshardMessage,
    stop: &AtomicBool,
) -> Result<bool, String> {
    let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
    overlapped.hEvent = event;
    let result = unsafe {
        FilterGetMessage(
            port,
            (message as *mut BlackshardMessage).cast(),
            std::mem::size_of::<BlackshardMessage>() as u32,
            (&mut overlapped as *mut OVERLAPPED).cast(),
        )
    };
    if result == S_OK {
        return Ok(true);
    }
    if result != HRESULT_IO_PENDING {
        return Err(hresult_text(result));
    }

    loop {
        if stop.load(Ordering::Acquire) {
            cancel_receive(port, &overlapped);
            return Ok(false);
        }
        match unsafe { WaitForSingleObject(event, RECEIVE_WAIT_MILLISECONDS) } {
            WAIT_OBJECT_0 => {
                let mut transferred = 0u32;
                if unsafe { GetOverlappedResult(port, &overlapped, &mut transferred, 0) } == 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                return Ok(true);
            }
            WAIT_TIMEOUT => {}
            WAIT_FAILED => {
                let error = std::io::Error::last_os_error().to_string();
                cancel_receive(port, &overlapped);
                return Err(error);
            }
            status => {
                cancel_receive(port, &overlapped);
                return Err(format!("unexpected receive wait status {status}"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn connection_loop(
    engine: SharedDetectionEngine,
    quarantine: Arc<QuarantineStore>,
    history: Arc<EventHistory>,
    settings: Arc<RwLock<Settings>>,
    events: mpsc::SyncSender<RealtimeEvent>,
    counters: Arc<Mutex<RealtimeCounters>>,
    stop: Arc<AtomicBool>,
    published_port: Arc<AtomicIsize>,
    verdict_cache: Arc<RwLock<VerdictCache>>,
    definition_generation: Arc<AtomicU64>,
) {
    let port_name: Vec<u16> = "\\BlackshardPort\0".encode_utf16().collect();
    let ransomware_monitor = Arc::new(Mutex::new(RansomwareMonitor::default()));
    let process_trust_cache = Arc::new(Mutex::new(HashMap::new()));

    let mut generation_count = 0u64;
    let mut backoff_secs = 2;

    while !stop.load(Ordering::Acquire) {
        generation_count += 1;
        let _ = events.try_send(RealtimeEvent::Connection(ProtectionConnection::Connecting));
        let mut port_handle: HANDLE = 0;

        log::info!(
            "Attempting connection to driver port (generation {})",
            generation_count
        );
        let connect_result = unsafe {
            FilterConnectCommunicationPort(
                port_name.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &mut port_handle,
            )
        };

        if connect_result != S_OK {
            let error_text = hresult_text(connect_result);
            log::error!(
                "FilterConnectCommunicationPort failed: connect {} (HRESULT {:X})",
                error_text,
                connect_result
            );
            let _ = events.try_send(RealtimeEvent::Connection(
                ProtectionConnection::Disconnected(format!("connect {error_text}")),
            ));

            interruptible_wait(&stop, Duration::from_secs(backoff_secs));
            backoff_secs = (backoff_secs * 2).min(60);
            continue;
        }

        let receive_event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if receive_event == 0 {
            let error = format!(
                "could not create the minifilter receive event: {}",
                std::io::Error::last_os_error()
            );
            unsafe { CloseHandle(port_handle) };
            let _ = events.try_send(RealtimeEvent::Connection(
                ProtectionConnection::Disconnected(error),
            ));
            interruptible_wait(&stop, Duration::from_secs(backoff_secs));
            backoff_secs = (backoff_secs * 2).min(60);
            continue;
        }

        backoff_secs = 2;
        let uptime_start = Instant::now();

        published_port.store(port_handle, Ordering::Release);
        log::info!("Kernel real-time protection connected via FilterConnectCommunicationPort (generation {})", generation_count);
        let _ = history.append(&SecurityEvent::new(
            EventKind::ProtectionStarted,
            "Kernel real-time protection connected",
        ));
        let _ = events.try_send(RealtimeEvent::Connection(ProtectionConnection::Connected));
        match query_driver_health(port_handle).map(|health| missing_driver_features(health.features))
        {
            Ok(missing) if missing.is_empty() => log::info!("Minifilter self-protection is active"),
            Ok(missing) => log::warn!(
                "The minifilter loaded without: {}. Check that it was linked with /INTEGRITYCHECK and signed",
                missing.join(", ")
            ),
            Err(error) => log::warn!("Could not read the minifilter's health: {error}"),
        }

        let worker_count = realtime_worker_count();

        log::info!("Spawning {} realtime workers", worker_count);
        // Requests are about 6 KB each (a path and a command line), so the queue holds boxes:
        // handing one over moves a pointer.
        let queue = DeadlineQueue::<Box<WorkItem>>::new(worker_count * 32);
        let follow_ups = DeadlineQueue::<FollowUp>::new(FOLLOW_UP_QUEUE);
        let follow_up_thread = {
            let consumer = follow_ups.consumer();
            let engine = Arc::clone(&engine);
            let quarantine = Arc::clone(&quarantine);
            let history = Arc::clone(&history);
            let settings = Arc::clone(&settings);
            let events = events.clone();
            let counters = Arc::clone(&counters);
            let stop = Arc::clone(&stop);
            let verdict_cache = Arc::clone(&verdict_cache);
            let definition_generation = Arc::clone(&definition_generation);
            thread::Builder::new()
                .name("realtime-follow-up".to_owned())
                .spawn(move || {
                    follow_up_worker(
                        consumer,
                        engine,
                        quarantine,
                        history,
                        settings,
                        events,
                        counters,
                        stop,
                        verdict_cache,
                        definition_generation,
                    )
                })
                .expect("failed to spawn the real-time follow-up thread")
        };
        let mut scan_workers = Vec::with_capacity(worker_count);
        for index in 0..worker_count {
            let consumer = queue.consumer();
            let engine = Arc::clone(&engine);
            let quarantine = Arc::clone(&quarantine);
            let history = Arc::clone(&history);
            let settings = Arc::clone(&settings);
            let events = events.clone();
            let counters = Arc::clone(&counters);
            let worker_stop = Arc::clone(&stop);
            let ransomware_monitor = Arc::clone(&ransomware_monitor);
            let process_trust_cache = Arc::clone(&process_trust_cache);
            let worker_verdict_cache = Arc::clone(&verdict_cache);
            let worker_definition_generation = Arc::clone(&definition_generation);
            let worker_follow_ups = Arc::clone(&follow_ups);
            // Named, so a panic in the service log says which thread it took down.
            let spawned = thread::Builder::new()
                .name(format!("realtime-worker-{index}"))
                .spawn(move || {
                    realtime_worker(
                        consumer,
                        engine,
                        quarantine,
                        history,
                        settings,
                        events,
                        counters,
                        worker_stop,
                        ransomware_monitor,
                        process_trust_cache,
                        worker_verdict_cache,
                        worker_definition_generation,
                        worker_follow_ups,
                    )
                });
            scan_workers.push(spawned.expect("failed to spawn a real-time worker thread"));
        }
        let disconnect_reason = loop {
            if stop.load(Ordering::Acquire) {
                break "real-time protection stopped".to_owned();
            }

            #[repr(C, align(16))]
            struct AlignedMessage(BlackshardMessage);

            let mut message = unsafe { std::mem::zeroed::<AlignedMessage>() };
            match receive_message(port_handle, receive_event, &mut message.0, &stop) {
                Ok(true) => {}
                Ok(false) => break "real-time protection stopped".to_owned(),
                Err(error) => {
                    log::error!("FilterGetMessage failed: {error}");
                    break format!("get {error}");
                }
            }

            let message = message.0;
            if !valid_notification(&message.notification) {
                let _ = reply(
                    port_handle,
                    message.header.message_id,
                    DriverVerdict::Allow,
                    0,
                );
                continue;
            }

            let path = notification_path(&message.notification);
            // Telemetry the driver does not wait on; nothing to scan or reply to yet.
            if message.notification.operation == OPERATION_IMAGE_LOAD {
                log::debug!(
                    "Process {} loaded {path:?}",
                    message.notification.process_id
                );
                continue;
            }
            let item = Box::new(WorkItem {
                port: port_handle,
                answer: reply_status,
                message,
                _in_flight: crate::scan_priority::RealtimeRequest::begin(),
                received_at: Instant::now(),
            });
            match queue_for_worker(&queue, item, &stop) {
                Ok(None) => {}
                Ok(Some(stale)) => {
                    // Already let through by the driver; its file is scanned at its next open.
                    let dropped = counters
                        .lock()
                        .map(|mut value| {
                            value.dropped_after_deadline += 1;
                            value.dropped_after_deadline
                        })
                        .unwrap_or(0);
                    if dropped == 1 || dropped.is_multiple_of(100) {
                        log::warn!(
                            "Dropped {dropped} real-time requests in all that the driver had already let through, to make room for ones it still waits on; the last for {:?}",
                            notification_path(&stale.message.notification)
                        );
                    }
                }
                Err(Refused::Full(item)) => {
                    let overload_verdict = if item.message.notification.must_enforce != 0 {
                        DriverVerdict::Block
                    } else {
                        DriverVerdict::Allow
                    };
                    let accepted = reply(
                        item.port,
                        item.message.header.message_id,
                        overload_verdict,
                        0,
                    );
                    let _ = accepted;
                    if let Ok(mut value) = counters.lock() {
                        value.bypassed_due_to_load += 1;
                    }
                    let _ = events.try_send(RealtimeEvent::QueueSaturated {
                        process_id: item.message.notification.process_id,
                        path,
                    });
                }
                Err(Refused::Closed(item)) => {
                    let disconnected_verdict = if item.message.notification.must_enforce != 0 {
                        DriverVerdict::Block
                    } else {
                        DriverVerdict::Allow
                    };
                    let _ = reply(
                        item.port,
                        item.message.header.message_id,
                        disconnected_verdict,
                        0,
                    );
                    break "real-time scan workers stopped unexpectedly".to_owned();
                }
            }
        };

        let uptime = uptime_start.elapsed();
        unsafe { CloseHandle(receive_event) };

        queue.close();
        for worker in scan_workers {
            let _ = worker.join();
        }
        follow_ups.close();
        let _ = follow_up_thread.join();

        log::warn!(
            "Disconnected. Reason: {}. Uptime: {}s. Generation: {}. Workers: {}.",
            disconnect_reason,
            uptime.as_secs(),
            generation_count,
            worker_count
        );

        if published_port
            .compare_exchange(port_handle, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            unsafe { CloseHandle(port_handle) };
        }
        let _ = history.append(&SecurityEvent::new(
            EventKind::ProtectionStopped,
            disconnect_reason.clone(),
        ));
        let _ = events.try_send(RealtimeEvent::Connection(if stop.load(Ordering::Acquire) {
            ProtectionConnection::Stopped
        } else {
            ProtectionConnection::Disconnected(disconnect_reason)
        }));
        if !stop.load(Ordering::Acquire) {
            interruptible_wait(&stop, Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realtime::OPERATION_OPEN;

    fn item(operation: u32) -> Box<WorkItem> {
        // A notification is plain data; zeros are a valid, empty one.
        let mut message: BlackshardMessage = unsafe { std::mem::zeroed() };
        message.notification.operation = operation;
        Box::new(WorkItem {
            port: 0,
            answer: |_, _, _, _| Ok(()),
            message,
            _in_flight: crate::scan_priority::RealtimeRequest::begin(),
            received_at: Instant::now(),
        })
    }

    #[test]
    fn a_full_queue_is_waited_out_rather_than_skipped() {
        let _turn = crate::scan_priority::test_turn();
        let queue = DeadlineQueue::new(1);
        let consumer = queue.consumer();
        let stop = AtomicBool::new(false);
        queue_for_worker(&queue, item(OPERATION_OPEN), &stop).unwrap();
        // A worker frees a slot after 50 ms, well within an open's budget.
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            let first = consumer.take().unwrap();
            let second = consumer.take().unwrap();
            (
                first.message.notification.operation,
                second.message.notification.operation,
            )
        });
        let started = Instant::now();
        queue_for_worker(&queue, item(OPERATION_OPEN), &stop).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert_eq!(worker.join().unwrap(), (OPERATION_OPEN, OPERATION_OPEN));
    }

    #[test]
    fn a_queue_that_stays_full_gives_the_request_back_after_its_budget() {
        let _turn = crate::scan_priority::test_turn();
        let queue = DeadlineQueue::new(1);
        let _consumer = queue.consumer();
        let stop = AtomicBool::new(false);
        queue_for_worker(&queue, item(OPERATION_OPEN), &stop).unwrap();
        let started = Instant::now();
        let refused = queue_for_worker(&queue, item(OPERATION_OPEN), &stop);
        assert!(matches!(refused, Err(Refused::Full(_))));
        let waited = started.elapsed();
        assert!(waited >= queue_wait_budget(OPERATION_OPEN), "{waited:?}");
        assert!(waited < Duration::from_secs(1), "{waited:?}");
        // Program starts get longer than opens; the driver waits longer for them too.
        assert!(queue_wait_budget(OPERATION_PROCESS_CREATE) > queue_wait_budget(OPERATION_OPEN));
    }

    #[test]
    fn a_request_the_driver_still_waits_on_displaces_one_it_let_through() {
        let _turn = crate::scan_priority::test_turn();
        let queue = DeadlineQueue::new(1);
        let _consumer = queue.consumer();
        let stop = AtomicBool::new(false);
        // Received long enough ago that the driver stopped waiting for it.
        let mut stale = item(OPERATION_OPEN);
        stale.received_at = Instant::now() - Duration::from_secs(5);
        assert!(queue_for_worker(&queue, stale, &stop).unwrap().is_none());
        assert_eq!(crate::scan_priority::realtime_in_flight(), 1);
        let started = Instant::now();
        let dropped = queue_for_worker(&queue, item(OPERATION_OPEN), &stop)
            .unwrap()
            .expect("the stale request makes room");
        // At once, without waiting for a worker.
        assert!(started.elapsed() < queue_wait_budget(OPERATION_OPEN));
        assert_eq!(crate::scan_priority::realtime_in_flight(), 2);
        drop(dropped);
        // Dropped, it no longer holds on-demand scans back.
        assert_eq!(crate::scan_priority::realtime_in_flight(), 1);
        assert_eq!(queue.len(), 1);
    }
}
