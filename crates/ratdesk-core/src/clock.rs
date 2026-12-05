//! 时间来源。令牌 TTL、认证锁定都依赖时间，测试要能拨表。

use std::time::{Duration, Instant};

pub trait Clock: Send + Sync {
    /// 单调时间：从某个固定起点算起的时长。
    fn now(&self) -> Duration;
}

/// 真实单调时钟。
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}
