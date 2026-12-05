//! 认证失败锁定：同一来源连续失败 8 次锁 30 s（spec §4.1；py:566–581）。
//! 经中继进来的连接来源统一记作 `"relay"`——这是现行为，已知有问题，先照搬（参 任务卡「已知问题」）。

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub const FAIL_MAX: u32 = 8;
pub const LOCK_FOR: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Lockout {
    /// 来源 → (连续失败次数, 锁定截止时刻)。
    state: Mutex<HashMap<String, (u32, Duration)>>,
}

impl Lockout {
    /// `now` 时刻该来源是否允许尝试。
    pub fn allowed(&self, source: &str, now: Duration) -> bool {
        let state = self.lock();
        state.get(source).is_none_or(|(_, until)| *until <= now)
    }

    /// 记一次失败；满 [`FAIL_MAX`] 次则锁定 [`LOCK_FOR`] 并清零计数（与 Python 一致）。
    pub fn record_failure(&self, source: &str, now: Duration) {
        let mut state = self.lock();
        let record = state
            .entry(source.to_owned())
            .or_insert((0, Duration::ZERO));
        record.0 += 1;
        if record.0 >= FAIL_MAX {
            record.0 = 0;
            record.1 = now + LOCK_FOR;
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, (u32, Duration)>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
