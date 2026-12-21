// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

pub struct Results {
    checks: AtomicU32,
    failures: AtomicU32,
}

impl Results {
    pub const fn new() -> Self {
        Self { checks: AtomicU32::new(0), failures: AtomicU32::new(0) }
    }

    pub fn record(&self, ok: bool) {
        let _ = self.checks.fetch_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
        if !ok {
            let _ = self.failures.fetch_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
        }
    }

    pub fn checks(&self) -> u32 { self.checks.load(Relaxed) }
    pub fn failures(&self) -> u32 { self.failures.load(Relaxed) }
    pub fn exit_status(&self) -> i32 { i32::from(self.failures() != 0) }
}

pub fn phase_p(spawn_server: impl FnOnce() -> isize, report: impl FnOnce(&[u8], bool, isize), events: impl FnOnce()) {
    let pid = spawn_server();
    if pid < 0 {
        report(b"P/fork-server", false, pid);
        return;
    }
    events();
}
