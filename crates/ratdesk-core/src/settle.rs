//! `put_end` 的落盘屏障：等所有在途的分段写完、所有非空分段都登记为完成之后，再比对文件大小。
//!
//! 控制端发 `put_end` 时，并发的 `put` 数据连接可能还在写。这时直接读文件大小会读到偏小的值，
//! 被误判为失败并留下 `.lpart`。等待有两个上限，避免对端断线时把控制连接挂死：
//! 总上限 [`SETTLE_MAX`]；既没有在途写入、也没有新分段完成时的空闲上限 [`SETTLE_IDLE`]。
//!
//! Note: 为什么由被控端等、等待节奏怎么定，见
//! .agents/notes/implemented/bug-fix/2026-12-04-rust-put-end-settle-barrier.md

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// 等待落盘的总上限。
pub const SETTLE_MAX: Duration = Duration::from_secs(30);
/// 没有在途写入也没有新进展时，最多再等这么久。
pub const SETTLE_IDLE: Duration = Duration::from_secs(5);

/// 一次上传的进度。
#[derive(Debug, Default)]
pub struct PutProgress {
    /// 已完整收到的分段 `(offset, length)`。
    pub done: Vec<(u64, u64)>,
    /// 正在写这个文件的 `put` 数据连接数。
    pub active: usize,
}

/// 一条 `put` 令牌的共享进度，数据连接和控制连接共用。
#[derive(Debug, Default)]
pub struct PutSettle {
    progress: Mutex<PutProgress>,
    wake: Condvar,
}

impl PutSettle {
    /// 续传时用 sidecar 里记录的已完成分段起步。
    pub fn with_done(done: Vec<(u64, u64)>) -> Self {
        Self {
            progress: Mutex::new(PutProgress { done, active: 0 }),
            wake: Condvar::new(),
        }
    }

    /// 已完整收到的分段。
    pub fn done(&self) -> Vec<(u64, u64)> {
        lock(&self.progress).done.clone()
    }

    /// 一条数据连接开始写这个文件。
    pub fn enter(&self) {
        lock(&self.progress).active += 1;
    }

    /// 一条数据连接结束写这个文件；`segment` 为 `Some` 表示这一段完整收到了。
    /// `on_done` 在锁内执行，看到的 `done` 和内存进度一致：用它写 `.lpart`，
    /// 同时结束的两条连接就不会把旧进度写回去。
    pub fn leave<F>(&self, segment: Option<(u64, u64)>, on_done: F)
    where
        F: FnOnce(&[(u64, u64)]),
    {
        let mut progress = lock(&self.progress);
        progress.active = progress.active.saturating_sub(1);
        if let Some(segment) = segment
            && !progress.done.contains(&segment)
        {
            progress.done.push(segment);
        }
        on_done(&progress.done);
        drop(progress);
        self.wake.notify_all();
    }

    /// 等到 `ranges` 里所有非空分段都完成、且没有在途写入，或者到达任一上限。
    pub fn wait_settled(&self, ranges: &[(u64, u64)]) {
        self.wait_settled_within(ranges, SETTLE_MAX, SETTLE_IDLE);
    }

    fn wait_settled_within(&self, ranges: &[(u64, u64)], max: Duration, idle: Duration) {
        let need: Vec<(u64, u64)> = ranges.iter().copied().filter(|(_, len)| *len > 0).collect();
        let start = Instant::now();
        let mut idle_since: Option<Instant> = None;
        // 初值取不可能的数：第一轮一定算作有进展，空闲计时从下一轮才开始。
        let mut last_done = usize::MAX;
        let mut progress = lock(&self.progress);
        loop {
            if progress.active == 0 && need.iter().all(|range| progress.done.contains(range)) {
                return;
            }
            let Some(until_max) = max.checked_sub(start.elapsed()) else {
                return;
            };
            let progressed = progress.active > 0 || progress.done.len() != last_done;
            last_done = progress.done.len();
            let wait = if progressed {
                idle_since = None;
                until_max.min(Duration::from_secs(1))
            } else {
                let idle_start = idle_since.get_or_insert_with(Instant::now);
                let Some(until_idle) = idle.checked_sub(idle_start.elapsed()) else {
                    return;
                };
                until_max.min(until_idle).min(Duration::from_millis(500))
            };
            let (guard, _) = self
                .wake
                .wait_timeout(progress, wait)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            progress = guard;
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;

    const LIMIT: Duration = Duration::from_secs(10);

    /// 等待线程的句柄：先有界地等「等待结束」的信号，再 join，断言失败时测试不会挂在 join 上。
    struct Waiter {
        done: mpsc::Receiver<Duration>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl Waiter {
        fn start(
            settle: &Arc<PutSettle>,
            ranges: &[(u64, u64)],
            max: Duration,
            idle: Duration,
        ) -> Self {
            let settle = Arc::clone(settle);
            let ranges = ranges.to_vec();
            let (tx, done) = mpsc::channel();
            let thread = thread::spawn(move || {
                let start = Instant::now();
                settle.wait_settled_within(&ranges, max, idle);
                let _ = tx.send(start.elapsed());
            });
            Self {
                done,
                thread: Some(thread),
            }
        }

        /// 返回等待线程实际等了多久。
        fn elapsed(mut self) -> Duration {
            match self.done.recv_timeout(Duration::from_secs(30)) {
                Ok(elapsed) => {
                    self.thread.take().unwrap().join().unwrap();
                    elapsed
                }
                // 超时后不再 join：让断言带着诊断信息失败，而不是把测试进程挂死。
                Err(RecvTimeoutError::Timeout) => {
                    panic!("等待落盘的线程 30s 内没有返回")
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.thread.take().unwrap().join().unwrap();
                    panic!("等待落盘的线程没有报告耗时就结束了")
                }
            }
        }
    }

    #[test]
    fn returns_after_every_range_lands() {
        let settle = Arc::new(PutSettle::default());
        settle.enter();
        let waiter = Waiter::start(&settle, &[(0, 5), (5, 5)], LIMIT, LIMIT);
        settle.leave(Some((0, 5)), |_| {});
        settle.leave(Some((5, 5)), |_| {});
        // 只断言能返回：实际等了多久取决于线程何时被调度，不该影响结果。
        waiter.elapsed();
    }

    #[test]
    fn keeps_waiting_while_a_stream_is_in_flight() {
        let settle = Arc::new(PutSettle::default());
        settle.enter();
        settle.leave(Some((0, 5)), |_| {}); // 分段都齐了
        settle.enter(); // 但还有一条连接在写
        let max = Duration::from_millis(300);
        let elapsed = Waiter::start(&settle, &[(0, 5)], max, LIMIT).elapsed();
        assert!(
            elapsed >= max,
            "还有在途写入时应当等到总上限，实际只等了 {elapsed:?}"
        );
    }

    #[test]
    fn gives_up_after_idle_when_nothing_changes() {
        // 条件变量上的等待只能用真实时间，上限由测试传入；断言只卡下界，机器再慢也不会误报。
        let settle = Arc::new(PutSettle::default()); // 没有在途写入，分段也没到齐
        let idle = Duration::from_millis(200);
        let elapsed = Waiter::start(&settle, &[(0, 5)], LIMIT, idle).elapsed();
        // 首轮固定等 1s，给还没连上的数据连接留时间（与参考实现一致），之后才开始计空闲。
        let expected = Duration::from_secs(1) + idle;
        assert!(
            elapsed >= expected,
            "没有进展时应当等到空闲上限，实际只等了 {elapsed:?}"
        );
    }

    #[test]
    fn leave_records_only_complete_segments() {
        let settle = Arc::new(PutSettle::default());
        settle.enter();
        settle.enter();
        let mut seen = Vec::new();
        settle.leave(Some((0, 5)), |done| seen = done.to_vec());
        assert_eq!(seen, vec![(0, 5)]);
        settle.leave(None, |_| {}); // 传了一半断掉的段
        settle.leave(Some((0, 5)), |_| {}); // 同一段重复完成
        assert_eq!(settle.done(), vec![(0, 5)]);
        assert_eq!(lock(&settle.progress).active, 0);
    }
}
