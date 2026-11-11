//! Bounded fan-out for a layer's agent pool.
//!
//! Every layer parallelizes across agents; the pool caps how many run at once
//! (`pipeline.max_parallel_agents`) and returns results in task order so a
//! layer can correlate findings with the task that produced them. One task
//! failing never cancels its siblings — the layer decides what a partial
//! result means.

use std::future::Future;
use std::sync::Arc;

use ngnomes_core::error::{Error, Result};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

type Progress = Arc<dyn Fn(usize, usize) + Send + Sync>;

#[derive(Clone)]
pub struct AgentPool {
    permits: Arc<Semaphore>,
    max_parallel: usize,
    progress: Option<Progress>,
    control: Option<Arc<crate::layer::Control>>,
}

impl std::fmt::Debug for AgentPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentPool").field("max_parallel", &self.max_parallel).finish()
    }
}

impl AgentPool {
    /// `max_parallel` is clamped to at least 1.
    pub fn new(max_parallel: usize) -> Self {
        let n = max_parallel.max(1);
        Self { permits: Arc::new(Semaphore::new(n)), max_parallel: n, progress: None, control: None }
    }

    /// Called with (done, total) after every task completes.
    pub fn with_progress(mut self, f: Progress) -> Self {
        self.progress = Some(f);
        self
    }

    /// Once the operator cancels, tasks that have not started return
    /// `Error::Cancelled` instead of running; running ones finish.
    pub fn cancellable(mut self, control: Arc<crate::layer::Control>) -> Self {
        self.control = Some(control);
        self
    }

    pub fn max_parallel(&self) -> usize {
        self.max_parallel
    }

    /// Run `work` over every task with bounded concurrency. The output vector
    /// is index-aligned with `tasks`.
    pub async fn run_all<T, R, F, Fut>(&self, tasks: Vec<T>, work: F) -> Vec<Result<R>>
    where
        T: Send + 'static,
        R: Send + 'static,
        F: Fn(T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
    {
        let work = Arc::new(work);
        let mut set = JoinSet::new();
        for (idx, task) in tasks.into_iter().enumerate() {
            let permits = Arc::clone(&self.permits);
            let work = Arc::clone(&work);
            let control = self.control.clone();
            set.spawn(async move {
                let _permit = permits.acquire_owned().await.expect("semaphore closed");
                if control.as_ref().map(|c| c.cancelled()).unwrap_or(false) {
                    return (idx, Err(Error::Cancelled));
                }
                (idx, work(task).await)
            });
        }

        let total = set.len();
        let mut done = 0usize;
        let mut slots: Vec<Option<Result<R>>> = Vec::new();
        while let Some(joined) = set.join_next().await {
            // Work a cancel stopped is not done: progress stays where it was.
            if !matches!(joined, Ok((_, Err(Error::Cancelled)))) {
                done += 1;
                if let Some(p) = &self.progress {
                    p(done, total);
                }
            }
            match joined {
                Ok((idx, res)) => {
                    if slots.len() <= idx {
                        slots.resize_with(idx + 1, || None);
                    }
                    slots[idx] = Some(res);
                }
                Err(e) => {
                    // A panic in one agent must not take the layer down.
                    // We cannot recover the index from a panicked task, so
                    // record it at the end; the layer sees an error either way.
                    slots.push(Some(Err(Error::Other(format!("agent task panicked: {e}")))));
                }
            }
        }
        slots
            .into_iter()
            .map(|s| s.unwrap_or_else(|| Err(Error::Other("agent task vanished".into()))))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_cancelled_control_stops_tasks_that_have_not_started() {
        let control = Arc::new(crate::layer::Control::default());
        let pool = AgentPool::new(1).cancellable(Arc::clone(&control));
        let c2 = Arc::clone(&control);
        let results = pool
            .run_all(vec![1u32, 2, 3], move |n| {
                let c = Arc::clone(&c2);
                async move {
                    if n == 1 {
                        c.cancel();
                    }
                    Ok(n * 10)
                }
            })
            .await;
        assert_eq!(results[0].as_ref().unwrap(), &10, "the running task finishes");
        assert!(matches!(results[1], Err(Error::Cancelled)));
        assert!(matches!(results[2], Err(Error::Cancelled)));
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_tasks_do_not_count_as_progress() {
        let control = Arc::new(crate::layer::Control::default());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = Arc::clone(&seen);
        let pool = AgentPool::new(1).cancellable(Arc::clone(&control)).with_progress(Arc::new(move |done, total| s2.lock().unwrap().push((done, total))));
        let c2 = Arc::clone(&control);
        pool.run_all(vec![1u32, 2, 3], move |n| {
            let c = Arc::clone(&c2);
            async move {
                if n == 1 {
                    c.cancel();
                }
                Ok(n)
            }
        })
        .await;
        assert_eq!(*seen.lock().unwrap(), vec![(1, 3)]);
    }

    #[tokio::test]
    async fn results_are_index_aligned_and_concurrency_is_bounded() {
        let pool = AgentPool::new(2);
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (r, p) = (Arc::clone(&running), Arc::clone(&peak));
        let out = pool
            .run_all((0..6u32).collect(), move |i| {
                let (r, p) = (Arc::clone(&r), Arc::clone(&p));
                async move {
                    let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(now, Ordering::SeqCst);
                    // Reverse-order sleeps so completion order != task order.
                    tokio::time::sleep(Duration::from_millis(5 * (6 - i as u64))).await;
                    r.fetch_sub(1, Ordering::SeqCst);
                    if i == 3 {
                        Err(Error::Other("task 3 failed".into()))
                    } else {
                        Ok(i * 10)
                    }
                }
            })
            .await;
        assert_eq!(out.len(), 6);
        for (i, res) in out.iter().enumerate() {
            if i == 3 {
                assert!(res.is_err());
            } else {
                assert_eq!(*res.as_ref().unwrap(), i as u32 * 10);
            }
        }
        assert!(peak.load(Ordering::SeqCst) <= 2);
        assert!(peak.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn zero_parallelism_is_clamped_to_one() {
        let pool = AgentPool::new(0);
        assert_eq!(pool.max_parallel(), 1);
        let out = pool.run_all(vec![1, 2], |x| async move { Ok(x + 1) }).await;
        assert_eq!(out.into_iter().map(|r| r.unwrap()).collect::<Vec<_>>(), vec![2, 3]);
    }
}
