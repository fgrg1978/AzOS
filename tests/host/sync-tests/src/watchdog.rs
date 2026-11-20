// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A test that deadlocks ends the run, red and named, instead of hanging it.
//!
//! A test arms the watchdog once it holds its suite's serialising lock (armed
//! before, the tests queued behind a hung one would be blamed too). One
//! thread checks the armed tests every second; a test armed for longer than
//! [`LIMIT`] is reported by name and the process exits 101.

use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

/// A full run takes seconds; this leaves room for a host at load 120.
pub const LIMIT: Duration = Duration::from_secs(120);

static ARMED: Mutex<Vec<(u64, String, Instant)>> = Mutex::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(0);

/// The calling test, armed until this is dropped.
#[must_use]
pub struct Armed(u64);

pub fn arm() -> Armed {
    static START: Once = Once::new();
    START.call_once(|| {
        std::thread::Builder::new()
            .name("sync-tests watchdog".into())
            .spawn(watch)
            .expect("watchdog thread");
    });
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = std::thread::current().name().unwrap_or("<unnamed>").to_owned();
    ARMED.lock().unwrap_or_else(|e| e.into_inner()).push((id, name, Instant::now()));
    Armed(id)
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.lock().unwrap_or_else(|e| e.into_inner()).retain(|e| e.0 != self.0);
    }
}

fn watch() {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let hung: Vec<(String, u64)> = ARMED.lock().unwrap_or_else(|e| e.into_inner()).iter()
            .filter(|e| e.2.elapsed() >= LIMIT)
            .map(|e| (e.1.clone(), e.2.elapsed().as_secs()))
            .collect();
        if hung.is_empty() {
            continue;
        }
        // Straight to stderr: `eprintln!` from a thread a test spawned goes to
        // that test's capture, which an exit discards. The gate row prints the
        // line after each `panicked at`.
        let mut err = std::io::stderr().lock();
        for (name, secs) in &hung {
            let _ = writeln!(err, "thread '{name}' panicked at the sync-tests watchdog:\n\
                {name} still runs after {secs} s (limit {} s): a deadlock", LIMIT.as_secs());
        }
        let _ = err.flush();
        std::process::exit(101);
    }
}
