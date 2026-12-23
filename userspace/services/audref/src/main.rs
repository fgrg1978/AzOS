// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy `klog.sec` (`READ|MAP`) into `SECn.TXT` under `/fat/AUDIT`, in the line `logd` writes, so the security history outlives the kernel log's rotation.
//! No detection and no action. No endpoint, no network, no real-time grant, and no write to the ring. `logd` stays the sink whose losses the kernel declares. Tools priority: real-time tasks never do block I/O (owner rule).
//! Exit 0 when there is nothing to do (no ring, one of another format, no tree). The supervisor restarts a failure, and a restart would find the same.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod sink;
#[path = "../../logd/src/vol.rs"]
mod vol;

use azos_libsys as sys;
use sink::{Sink, BATCH};
use vol::SysVol;

static LINES: sys::Lock<[u8; BATCH]> = sys::Lock::new([0; BATCH]);

fn say(b: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, b);
}

/// Now, in the ring's timebase.
fn ticks(hz: u64) -> u64 {
    (sys::vdso_now_ns() as u128 * hz as u128 / 1_000_000_000) as u64
}

#[sys::main(panic_exit = 70)]
fn run() -> i32 {
    let Some(region) = azos_audit::map() else {
        say(b"audref: no klog.sec granted (Kconfig AUDIT off, or the row has none)\n");
        return 0;
    };
    let rd = match azos_audit::Reader::open(&region) {
        Ok(r) => r,
        Err(_) => {
            say(b"audref: klog.sec holds no security ring of the format this auditor reads\n");
            return 0;
        }
    };
    let Ok(root) = sys::fs::own_dir() else {
        say(b"audref: no directory granted\n");
        return 0;
    };
    let hz = region.ts_hz();
    let limit = azos_limits::AUDREF_FILE_KB as u64 * 1024;
    // The one reference, for the life of the program.
    let lines = LINES.lock().leak();
    let (mut sink, _) = Sink::open(SysVol { root }, rd, lines, hz, azos_limits::AUDREF_FILES_KEEP as u8, limit, ticks(hz));
    say(b"[audref] AzOS reference auditor (klog.sec to SECn.TXT)\n");
    let period_ns = azos_limits::AUDREF_PERIOD_MS as u64 * 1_000_000;
    let mut next = sys::vdso_now_ns() + period_ns;
    let (mut written, mut refused) = (0u32, false);
    loop {
        if sink.drain(ticks(hz)) {
            if written < 2 {
                written += 1;
                if written == 2 {
                    say(b"[audref] two periods on the volume\n");
                }
            }
        } else if !refused {
            refused = true;
            say(b"audref: the volume refused a write under /fat/AUDIT; the ring is the buffer until it takes one\n");
        }
        let _ = sys::time::sleep_until(next);
        next = next.max(sys::vdso_now_ns()) + period_ns;
    }
}
