//! Bounded scoped worker pool.

use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;

/// Runs `worker` over `jobs` with at most `concurrency` threads.
///
/// Results are returned in input order. The job queue is bounded by the
/// already-materialized input, and workers pull through a shared receiver.
#[inline]
#[must_use]
pub fn run_bounded<J, R, F>(jobs: Vec<J>, concurrency: usize, worker: F) -> Vec<R>
where
    J: Send,
    R: Send,
    F: Fn(J) -> R + Sync,
{
    if jobs.is_empty() {
        return Vec::new();
    }

    let job_count = jobs.len();
    let worker_count = concurrency.clamp(1, job_count);
    let (job_tx, job_rx) = mpsc::sync_channel::<(usize, J)>(job_count);
    for (index, job) in jobs.into_iter().enumerate() {
        if job_tx.send((index, job)).is_err() {
            return Vec::new();
        }
    }
    drop(job_tx);

    let job_rx = Mutex::new(job_rx);
    let (result_tx, result_rx) = mpsc::channel::<(usize, R)>();

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let result_tx = result_tx.clone();
            let job_rx = &job_rx;
            let worker = &worker;
            scope.spawn(move || {
                loop {
                    let job = match job_rx.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_poisoned) => break,
                    };
                    let Ok((index, job)) = job else {
                        break;
                    };
                    if result_tx.send((index, worker(job))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(result_tx);
    });

    let mut results: Vec<(usize, R)> = result_rx.iter().collect();
    results.sort_by_key(|(index, _output)| *index);
    results.into_iter().map(|(_index, output)| output).collect()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::run_bounded;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn preserves_input_order() {
        let results = run_bounded((1..=20).collect(), 4, |value| value * 2);
        assert_eq!(results, (1..=20).map(|value| value * 2).collect::<Vec<_>>());
    }

    #[test]
    fn handles_empty_and_zero_concurrency() {
        assert_eq!(run_bounded(Vec::<u8>::new(), 4, |value| value), Vec::new());
        assert_eq!(
            run_bounded(vec![1, 2, 3], 0, |value| value + 1),
            vec![2, 3, 4]
        );
    }

    #[test]
    fn respects_concurrency_cap() {
        let active = AtomicUsize::new(0);
        let maximum = AtomicUsize::new(0);

        let results = run_bounded((0..32).collect(), 4, |value| {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            maximum.fetch_max(current, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
            active.fetch_sub(1, Ordering::SeqCst);
            value
        });

        assert_eq!(results.len(), 32);
        assert!(maximum.load(Ordering::SeqCst) <= 4);
        assert!(maximum.load(Ordering::SeqCst) > 1);
    }
}
