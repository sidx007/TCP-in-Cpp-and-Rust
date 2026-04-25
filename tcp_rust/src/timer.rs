// timer.rs — Timer thread (re-exported through tcp_listener.rs)
// Part of: TCP from Scratch (Rust)
//
// The timer thread is embedded inside tcp_listener.rs (timer_loop function).
// This module provides standalone timer utilities for use in tests.

use std::time::{Duration, Instant};

/// Simple one-shot deadline timer.
pub struct Timer {
    deadline: Instant,
}

impl Timer {
    pub fn new(after: Duration) -> Self {
        Timer { deadline: Instant::now() + after }
    }

    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub fn reset(&mut self, after: Duration) {
        self.deadline = Instant::now() + after;
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}
