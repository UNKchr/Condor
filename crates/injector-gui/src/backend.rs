//! Non-blocking bridge between GPUI `AppState` and `injector-app`.

use async_channel::{Receiver, Sender, TrySendError};
use gpui_kit::{App, Task};
use injector_app::command::AppCommand;
use injector_app::event::AppEvent;
use injector_app::service::InjectionService;
use injector_app::worker::AppWorkerHandle;
use injector_domain::error::DomainError;

const TEST_CMD_CAPACITY: usize = 64;
const TEST_EVENT_CAPACITY: usize = 256;

/// Abstraction over either a dedicated OS worker thread (production) or a GPUI
/// background-executor task (deterministic `#[gpui_kit::test]` scheduling).
#[derive(Debug)]
pub(crate) enum WorkerBridge {
    /// Production backend backed by the dedicated `"condor-worker"` OS thread.
    OsThread(AppWorkerHandle),
    /// Deterministic backend driven on GPUI's `background_executor` for headless UI tests.
    Executor {
        cmd_tx: Sender<AppCommand>,
        event_rx: Receiver<AppEvent>,
        _task: Task<()>,
    },
}

impl WorkerBridge {
    /// Wraps a production [`AppWorkerHandle`].
    #[must_use]
    pub(crate) const fn from_os_worker(worker: AppWorkerHandle) -> Self {
        Self::OsThread(worker)
    }

    /// Runs [`InjectionService`] on GPUI's `background_executor` for deterministic UI tests.
    #[must_use]
    pub(crate) fn from_service_on_executor(mut service: InjectionService, cx: &App) -> Self {
        let (cmd_tx, cmd_rx) = async_channel::bounded::<AppCommand>(TEST_CMD_CAPACITY);
        let (event_tx, event_rx) = async_channel::bounded::<AppEvent>(TEST_EVENT_CAPACITY);

        let task = cx.background_executor().spawn(async move {
            while let Ok(command) = cmd_rx.recv().await {
                let mut buffered = Vec::new();
                let keep_going = service.handle_command(command, &mut |ev| buffered.push(ev));
                for event in buffered {
                    if event_tx.send(event).await.is_err() {
                        return;
                    }
                }
                if !keep_going {
                    break;
                }
            }
        });

        Self::Executor {
            cmd_tx,
            event_rx,
            _task: task,
        }
    }

    /// Enqueues a command without blocking the UI thread.
    pub(crate) fn send(&self, command: AppCommand) -> Result<(), DomainError> {
        match self {
            Self::OsThread(worker) => worker.send(command),
            Self::Executor { cmd_tx, .. } => cmd_tx.try_send(command).map_err(|err| {
                let message = match err {
                    TrySendError::Full(_) => String::from("executor command queue is full"),
                    TrySendError::Closed(_) => String::from("executor command channel is closed"),
                };
                DomainError::OsError {
                    operation: "WorkerBridge::send",
                    code: 0,
                    message,
                }
            }),
        }
    }

    /// Clones the executor-agnostic event receiver.
    #[must_use]
    pub(crate) fn subscribe_events(&self) -> Receiver<AppEvent> {
        match self {
            Self::OsThread(worker) => worker.events().clone(),
            Self::Executor { event_rx, .. } => event_rx.clone(),
        }
    }
}
