//! One running review job and one replaceable pending job; no UI-thread waiting.
use crate::review::{Cancellation, Ticket};
use lithosphere_engine::{Error, Result};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
type Work = Box<dyn FnOnce(&Cancellation) + Send + 'static>;
struct Pending {
    ticket: Ticket,
    work: Work,
}
#[derive(Default)]
struct State {
    pending: Option<Pending>,
    running: Option<Cancellation>,
    closed: bool,
}
struct Shared {
    state: Mutex<State>,
    ready: Condvar,
}
pub struct SerialWorker {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}
impl SerialWorker {
    pub fn new() -> Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
        });
        let owned = shared.clone();
        let thread = thread::Builder::new()
            .name("lithosphere-review".into())
            .spawn(move || {
                loop {
                    let job = {
                        let mut state = owned
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        while state.pending.is_none() && !state.closed {
                            state = owned
                                .ready
                                .wait(state)
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                        }
                        if state.closed {
                            break;
                        }
                        let Some(job) = state.pending.take() else {
                            continue;
                        };
                        state.running = Some(job.ticket.cancellation.clone());
                        job
                    };
                    if job.ticket.cancellation.check().is_ok() {
                        // A panicking job drops its reply sender. The caller receives a
                        // visible failure; immutable artifact state remains reusable.
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            (job.work)(&job.ticket.cancellation)
                        }));
                    }
                    owned
                        .state
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .running = None;
                }
            })
            .map_err(|e| Error::new("worker_start", e.to_string()))?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }
    pub fn submit(
        &self,
        ticket: Ticket,
        work: impl FnOnce(&Cancellation) + Send + 'static,
    ) -> Result<()> {
        ticket.cancellation.check()?;
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed {
            return Err(Error::new("worker_closed", "review worker is closed"));
        }
        if let Some(running) = &state.running {
            running.cancel();
        }
        if let Some(pending) = state.pending.take() {
            pending.ticket.cancellation.cancel();
        }
        state.pending = Some(Pending {
            ticket,
            work: Box::new(work),
        });
        self.shared.ready.notify_one();
        Ok(())
    }
    fn close(&self) {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        state.closed = true;
        if let Some(running) = &state.running {
            running.cancel();
        }
        if let Some(pending) = state.pending.take() {
            pending.ticket.cancellation.cancel();
        }
        self.shared.ready.notify_one();
    }
    /// Tests/CLI may join explicitly; window teardown only signals cancellation.
    pub fn shutdown(mut self) -> Result<()> {
        self.close();
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| Error::new("worker_panic", "review worker failed"))?;
        }
        Ok(())
    }
}
impl Drop for SerialWorker {
    fn drop(&mut self) {
        self.close();
    }
}
