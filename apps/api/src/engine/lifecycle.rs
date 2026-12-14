//! Graceful drain for the background workers (scans, AI fixes, PR gates).
//!
//! On SIGTERM a worker process stops taking new jobs, lets the ones already
//! running finish (bounded), and only then exits. A rolling deploy therefore
//! never cuts a scan in half; queued jobs simply wait for the new process.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

static DRAINING: AtomicBool = AtomicBool::new(false);
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// True once a drain has started: worker loops must not take new jobs.
pub fn draining() -> bool {
    DRAINING.load(Ordering::SeqCst)
}

/// Called by a worker loop instead of taking a job while draining. Never
/// returns; the process exits when the drain completes.
pub async fn park() -> ! {
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Marks one job as running for as long as the guard lives.
pub struct InFlight(());

impl InFlight {
    pub fn start() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Self(())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn in_flight() -> usize {
    IN_FLIGHT.load(Ordering::SeqCst)
}

/// Stops new work and waits up to `max` for running jobs to finish. Returns
/// how many were still running when it gave up (0 = clean drain).
pub async fn drain(max: Duration) -> usize {
    DRAINING.store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + max;
    while in_flight() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    in_flight()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_waits_for_running_jobs_then_reports_leftovers() {
        let g = InFlight::start();
        let h = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(g);
        });
        assert!(!draining());
        assert_eq!(drain(Duration::from_secs(5)).await, 0);
        assert!(draining());
        h.await.unwrap();
        let _stuck = InFlight::start();
        assert_eq!(drain(Duration::from_millis(100)).await, 1);
    }
}
