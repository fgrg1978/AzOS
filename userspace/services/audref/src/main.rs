// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `AUDREF.ELF`: the AzOS reference auditor (Kconfig `USERSPACE_AUDREF`).
//!
//! The auditor contract's first client, built against what a certified
//! vendor's auditor gets and nothing else: the contract's SDK
//! (`userspace/lib/audit`) and libsys. Its row has the auditor role and the
//! grant a vendor's row would ask for: the sealed security log's ring alone
//! (`MemObj klog.sec`, `READ|MAP`), plus its own tree (`/fat/AUDIT`). It maps
//! the ring, reads it every `AUDREF_PERIOD_MS` with a cursor of its own, and
//! appends every record to its ring of `SECn.TXT` files (`sink.rs`) in the
//! line `logd` writes, so `make seclog-verify` reads them as it reads `logd`'s
//! and the security history outlives the kernel log's rotation.
//!
//! It detects nothing and acts on nothing. It holds no endpoint, no network,
//! no real-time grant, and cannot write the ring; `logd` stays the one sink
//! whose losses the kernel declares. Real-time tasks never do block I/O
//! (owner rule): this program runs at the tools' priority.
//!
//! A start that finds nothing to do (no ring granted, one of another format,
//! no tree) says so and exits 0: the supervisor restarts a failure, and a
//! restart would find the same.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

mod sink;

use azos_libsys as sys;
use azos_logstore::store::Vol;
use sink::{Sink, BATCH};

/// The period's lines, in `.bss`.
static LINES: sys::Lock<[u8; BATCH]> = sys::Lock::new([0; BATCH]);

/// `O_WRONLY`, `O_CREAT`, `O_TRUNC`, `O_APPEND` (`azos_fs` values).
const O_WRONLY: u64 = 0x1;
const O_CREAT: u64 = 0x40;
const O_TRUNC: u64 = 0x200;
const O_APPEND: u64 = 0x400;

/// The tree the row grants, beneath the root directory.
const DIR: &[u8] = b"fat/AUDIT/";

/// The volume, over libsys: opens are beneath the root `Cap<Dir>`, and the
/// write authority is the row's `/fat/AUDIT` tree.
struct SysVol {
    root: u32,
}

impl SysVol {
    /// `fat/AUDIT/SECn.TXT\0` for `name`.
    fn path(name: &[u8]) -> ([u8; 32], usize) {
        let mut p = [0u8; 32];
        p[..DIR.len()].copy_from_slice(DIR);
        p[DIR.len()..DIR.len() + name.len()].copy_from_slice(name);
        (p, DIR.len() + name.len())
    }
}

impl Vol for SysVol {
    fn read_file(&mut self, name: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
        let (p, n) = Self::path(name);
        let h = sys::open_at(self.root, &p[..n], 0);
        if h < 0 {
            return false;
        }
        let mut buf = [0u8; 512];
        loop {
            let r = sys::file_read_typed(h as u32, &mut buf);
            if r <= 0 {
                break;
            }
            f(&buf[..r as usize]);
        }
        let _ = sys::close_typed(h as u32);
        true
    }

    fn append(&mut self, name: &[u8], truncate: bool, data: &[u8]) -> bool {
        let (p, n) = Self::path(name);
        let flags = O_WRONLY | O_CREAT | if truncate { O_TRUNC } else { O_APPEND };
        let h = sys::open_at(self.root, &p[..n], flags);
        if h < 0 {
            return false;
        }
        let mut done = 0;
        while done < data.len() {
            let r = sys::file_write_typed(h as u32, &data[done..]);
            if r <= 0 {
                let _ = sys::close_typed(h as u32);
                return false;
            }
            done += r as usize;
        }
        let ok = sys::fsync_typed(h as u32) >= 0;
        let _ = sys::close_typed(h as u32) >= 0;
        ok
    }
}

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
    let root = sys::root_dir();
    if root < 0 {
        say(b"audref: no root directory granted\n");
        return 0;
    }
    let hz = region.ts_hz();
    let limit = azos_limits::AUDREF_FILE_KB as u64 * 1024;
    // The one reference, for the life of the program.
    let lines = LINES.lock().leak();
    let (mut sink, _) = Sink::open(SysVol { root: root as u32 }, rd, lines, hz, azos_limits::AUDREF_FILES_KEEP as u8, limit, ticks(hz));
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
        let _ = sys::sleep_until_ns(next);
        next = next.max(sys::vdso_now_ns()) + period_ns;
    }
}
