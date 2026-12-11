//! Dedicated background OS worker thread communicating over `async-channel`.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use async_channel::{Receiver, Sender, TryRecvError, TrySendError};
use injector_domain::error::DomainError;

use crate::command::AppCommand;
use crate::event::AppEvent;
use crate::service::InjectionService;

const COMMAND_CHANNEL_CAPACITY: usize = 64;
const EVENT_CHANNEL_CAPACITY: usize = 256;
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const WATCH_COMMAND_SLICE: Duration = Duration::from_millis(50);

/// Handle to the dedicated background worker thread that owns [`InjectionService`].
///
/// The UI thread dispatches commands via non-blocking [`AppWorkerHandle::send`] and awaits
/// incoming [`AppEvent`]s on [`AppWorkerHandle::events`] using GPUI's native async executor.
pub struct AppWorkerHandle {
    cmd_tx: Sender<AppCommand>,
    event_rx: Receiver<AppEvent>,
    shutdown_flag: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for AppWorkerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppWorkerHandle")
            .field("cmd_closed", &self.cmd_tx.is_closed())
            .field("event_closed", &self.event_rx.is_closed())
            .field("shutdown", &self.shutdown_flag.load(Ordering::SeqCst))
            .field("running", &self.join_handle.is_some())
            .finish()
    }
}

impl AppWorkerHandle {
    /// Spawns the named `"condor-worker"` OS thread owning `service`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if the OS fails to spawn the worker thread.
    pub fn spawn(service: InjectionService) -> Result<Self, DomainError> {
        let (cmd_tx, cmd_rx) = async_channel::bounded::<AppCommand>(COMMAND_CHANNEL_CAPACITY);
        let (event_tx, event_rx) = async_channel::bounded::<AppEvent>(EVENT_CHANNEL_CAPACITY);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown_flag);

        let join_handle = thread::Builder::new()
            .name(String::from("condor-worker"))
            .spawn(move || {
                run_worker_loop(service, &cmd_rx, &event_tx, &worker_shutdown);
            })
            .map_err(|err| DomainError::OsError {
                operation: "thread::Builder::spawn(condor-worker)",
                code: err
                    .raw_os_error()
                    .map_or(0, |raw| u32::from_ne_bytes(raw.to_ne_bytes())),
                message: err.to_string(),
            })?;

        Ok(Self {
            cmd_tx,
            event_rx,
            shutdown_flag,
            join_handle: Some(join_handle),
        })
    }

    /// Enqueues a command without blocking the calling (UI) thread.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if the command channel is full or closed.
    pub fn send(&self, command: AppCommand) -> Result<(), DomainError> {
        self.cmd_tx.try_send(command).map_err(|err| {
            let message = match err {
                TrySendError::Full(_) => String::from("worker command queue is full"),
                TrySendError::Closed(_) => String::from("worker command channel is closed"),
            };
            DomainError::OsError {
                operation: "AppWorkerHandle::send",
                code: 0,
                message,
            }
        })
    }

    /// Returns a reference to the executor-agnostic event receiver.
    #[must_use]
    pub const fn events(&self) -> &Receiver<AppEvent> {
        &self.event_rx
    }

    /// Requests immediate graceful shutdown and waits for the worker thread to join.
    pub fn shutdown(mut self) {
        self.signal_stop();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    fn signal_stop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.cmd_tx.close();
        self.event_rx.close();
    }
}

fn run_worker_loop(
    mut service: InjectionService,
    cmd_rx: &Receiver<AppCommand>,
    event_tx: &Sender<AppEvent>,
    shutdown: &AtomicBool,
) {
    tracing::debug!("Condor background worker thread started");
    let mut deferred: Option<AppCommand> = None;
    let mut next_watch_tick: Option<Instant> = None;

    while !shutdown.load(Ordering::SeqCst) {
        if service.is_watching() {
            next_watch_tick.get_or_insert_with(|| Instant::now() + WATCH_POLL_INTERVAL);
        } else {
            next_watch_tick = None;
        }

        let next = next_worker_step(&mut deferred, next_watch_tick, cmd_rx, shutdown);
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let command = match next {
            WorkerNext::Closed => break,
            WorkerNext::WatchTick => {
                next_watch_tick = Some(Instant::now() + WATCH_POLL_INTERVAL);
                if !run_watch_tick(&mut service, event_tx, shutdown) {
                    break;
                }
                continue;
            }
            WorkerNext::Command(cmd) => coalesce_refresh(cmd, cmd_rx, &mut deferred),
        };
        let mut keep_running = true;
        let cont = service.handle_command(command, &mut |event| {
            if shutdown.load(Ordering::SeqCst) || event_tx.send_blocking(event).is_err() {
                keep_running = false;
            }
        });
        if !cont || !keep_running {
            break;
        }
    }
    tracing::debug!("Condor background worker thread stopped");
}

fn next_worker_step(
    deferred: &mut Option<AppCommand>,
    next_watch_tick: Option<Instant>,
    cmd_rx: &Receiver<AppCommand>,
    shutdown: &AtomicBool,
) -> WorkerNext {
    if let Some(deadline) = next_watch_tick
        && Instant::now() >= deadline
    {
        return WorkerNext::WatchTick;
    }
    if let Some(next) = deferred.take() {
        return WorkerNext::Command(next);
    }
    if let Some(deadline) = next_watch_tick {
        return wait_command_or_watch_tick(cmd_rx, shutdown, deadline);
    }
    cmd_rx
        .recv_blocking()
        .map_or(WorkerNext::Closed, WorkerNext::Command)
}

fn coalesce_refresh(
    command: AppCommand,
    cmd_rx: &Receiver<AppCommand>,
    deferred: &mut Option<AppCommand>,
) -> AppCommand {
    if matches!(command, AppCommand::RefreshProcesses) {
        while let Ok(peeked) = cmd_rx.try_recv() {
            if !matches!(peeked, AppCommand::RefreshProcesses) {
                *deferred = Some(peeked);
                break;
            }
        }
    }
    command
}

fn run_watch_tick(
    service: &mut InjectionService,
    event_tx: &Sender<AppEvent>,
    shutdown: &AtomicBool,
) -> bool {
    let mut keep_running = true;
    service.poll_watch(&mut |event| {
        if shutdown.load(Ordering::SeqCst) || event_tx.send_blocking(event).is_err() {
            keep_running = false;
        }
    });
    keep_running
}

enum WorkerNext {
    Command(AppCommand),
    WatchTick,
    Closed,
}

fn wait_command_or_watch_tick(
    cmd_rx: &Receiver<AppCommand>,
    shutdown: &AtomicBool,
    deadline: Instant,
) -> WorkerNext {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return WorkerNext::Closed;
        }
        match cmd_rx.try_recv() {
            Ok(cmd) => return WorkerNext::Command(cmd),
            Err(TryRecvError::Closed) => return WorkerNext::Closed,
            Err(TryRecvError::Empty) => {
                let now = Instant::now();
                if now >= deadline {
                    return WorkerNext::WatchTick;
                }
                thread::sleep((deadline - now).min(WATCH_COMMAND_SLICE));
            }
        }
    }
}

impl Drop for AppWorkerHandle {
    fn drop(&mut self) {
        // Signal shutdown and close channels without blocking on `join()`, so dropping the handle
        // from the GPUI UI thread cannot freeze the window during an in-flight Win32 call.
        self.signal_stop();
        drop(self.join_handle.take());
    }
}
