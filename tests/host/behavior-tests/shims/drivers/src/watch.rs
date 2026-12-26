// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the control-loop watchdog (`actuation/src/watchdog.rs`) asks of the CPU, the hardware watchdog and the configuration.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};

pub trait Cpu {
    fn hart_id(&self) -> usize;
    fn halt(&self) -> !;
}

pub struct HostCpu;
pub static ARCH: HostCpu = HostCpu;

/// The CPU the next timer tick is taken on.
pub static HART: AtomicUsize = AtomicUsize::new(0);

impl Cpu for HostCpu {
    fn hart_id(&self) -> usize { HART.load(SeqCst) }
    fn halt(&self) -> ! { panic!("the CPU halts") }
}

/// The CPU whose timer interrupt is due and not taken, and since when.
pub static OVERDUE: std::sync::Mutex<Option<(usize, u64)>> = std::sync::Mutex::new(None);

pub fn timer_overdue(cpu: usize, now: u64) -> u64 {
    match *OVERDUE.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((c, due)) if c == cpu => now.saturating_sub(due),
        _ => 0,
    }
}

/// The idle keepalive of CPU 0, microseconds. 0: none.
pub static KEEPALIVE_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn idle_keepalive_us() -> Option<u64> {
    Some(KEEPALIVE_US.load(SeqCst)).filter(|&us| us != 0)
}

/// Times the hardware watchdog was fed.
pub static KICKS: AtomicU32 = AtomicU32::new(0);

pub fn wdt_kick() { KICKS.fetch_add(1, SeqCst); }
pub fn wdt_init(_ms: u32) {}
pub fn wdt_has_hardware() -> bool { true }
pub fn wdt_counter() -> u32 { 0 }
pub fn watchdog() -> super::watchdog::Armed { super::watchdog::Armed::Hardware(CFG_WATCHDOG_MS.load(SeqCst)) }

pub static CFG_WATCHDOG_MS: AtomicU32 = AtomicU32::new(1000);
