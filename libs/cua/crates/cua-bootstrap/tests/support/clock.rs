// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cua_bootstrap::engine::Clock;

pub struct TestClock {
    pub now: AtomicU64,
    start: Instant,
}

impl TestClock {
    pub fn new(now: u64) -> Self {
        Self {
            now: AtomicU64::new(now),
            start: Instant::now(),
        }
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
    fn sleep(&self, d: Duration) {
        thread::sleep(d);
    }
    fn monotonic_elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}
