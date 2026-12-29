//! A small helper to do independent work on several threads.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// How many threads to use for work that only needs the processor.
pub(crate) fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(8))
}

/// Run `work` for every item, at most `jobs` at a time. Results keep the order of the items.
pub(crate) fn in_parallel<T: Sync, R: Send>(
    items: &[T],
    jobs: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                while let Some((n, item)) = {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    items.get(n).map(|item| (n, item))
                } {
                    let result = work(item);
                    done.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((n, result));
                }
            });
        }
    });
    let mut done = done
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    done.sort_by_key(|(n, _)| *n);
    done.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_uses_more_than_one_core_if_there_are_any_and_never_too_many() {
        let there = std::thread::available_parallelism().map_or(1, usize::from);
        assert_eq!(cores() > 1, there > 1);
        assert!((1..=8).contains(&cores()));
    }

    #[test]
    fn work_is_shared_and_keeps_its_order() {
        let items: Vec<usize> = (0..50).collect();
        for jobs in [0, 1, 4, 100] {
            let doubled = in_parallel(&items, jobs, |n| n * 2);
            assert_eq!(doubled, (0..50).map(|n| n * 2).collect::<Vec<_>>());
        }
    }
}
