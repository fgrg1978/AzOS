// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory lanes: map/unmap, first-touch faults and the kernel's user-memory accesses.
use crate::bench_core::{batch, ns_per_op, Abi, Mem, Uaccess, N_UA, N_UA_BIG, UA_BIG_BYTES, UA_FILE_BYTES, rdtime, N_FAULT_PAGES, N_MEM, N_MEM_ROUNDS, PAGE};
use crate::{report, fail_line};

pub(crate) fn mem_lanes(abi: &(impl Abi + Mem), floor_ns: u64) {
    // mmap+munmap of one untouched page: VMA insert and remove, not allocation.
    let mut failed = 0i64;
    let t_map = batch(N_MEM, || {
        if let Err(e) = abi.map(PAGE).and_then(|base| abi.unmap(base, PAGE)) { failed = e; }
    });
    if failed != 0 {
        fail_line(abi, b"mmap+munmap", failed);
    } else {
        report(abi, b"mmap+munmap  ", t_map, N_MEM, floor_ns);
    }

    // Map and touch one byte per page, both timed. AzOS `sys_mmap` (`crates/core/syscall/src/handlers.rs`) populates with ACCESSED|DIRTY, so a touch-only window is a store. Linux demand-pages. The number is usable memory, paid wherever each kernel pays it.
    let len = N_FAULT_PAGES * PAGE;
    let mut failed_touch = 0i64;
    #[cfg(all(feature = "azos", feature = "pmm-counters"))]
    let pmm_tid = crate::abi_azos::pmm_begin();
    let t_ready = batch(N_MEM_ROUNDS, || {
        match abi.map(len) {
            Err(e) => failed_touch = e,
            Ok(base) => {
                let mut page = 0u64;
                while page < N_FAULT_PAGES {
                    // `write_volatile`: the store is the measurement.
                    unsafe { core::ptr::write_volatile((base + page * PAGE) as *mut u8, 1) };
                    page += 1;
                }
                if let Err(e) = abi.unmap(base, len) { failed_touch = e; }
            }
        }
    });
    #[cfg(all(feature = "azos", feature = "pmm-counters"))]
    crate::abi_azos::pmm_end(pmm_tid);
    if failed_touch != 0 {
        fail_line(abi, b"map+touch", failed_touch);
    } else {
        report(abi, b"map+touch/pg ", t_ready, N_MEM_ROUNDS * N_FAULT_PAGES, floor_ns);
    }

    fault_anon_lane(abi, floor_ns);
}

/// `fault-anon`: first touch only. Map and unmap sit outside the span (`map+touch/pg` includes both). Each round maps fresh pages.
/// A touch that took no fault is a store, so a cost under a tenth of the floor per page refuses the number.
fn fault_anon_lane(abi: &(impl Abi + Mem), floor_ns: u64) {
    let len = N_FAULT_PAGES * PAGE;
    const SPLIT: bool = cfg!(feature = "charge-fence-cost");
    let ticks = crate::fault_cost::measure::<SPLIT>(N_MEM_ROUNDS, rdtime, || abi.map(len), |base| {
        if !cfg!(feature = "fault-anon-no-touch-canary") {
            for page in 0..N_FAULT_PAGES {
                // SAFETY: map succeeded for this entire writable range.
                unsafe { core::ptr::write_volatile((base + page * PAGE) as *mut u8, 1) };
            }
        }
    }, |base| abi.unmap(base, len));
    let pages = N_MEM_ROUNDS * N_FAULT_PAGES;
    match ticks {
        Err(e) => fail_line(abi, b"fault-anon", e),
        Ok(t) if ns_per_op(t.fault, pages) * 10 < floor_ns => {
            abi.write(b"[VSBENCH] fault-anon: no fault was taken (cost under a tenth of the floor), no number\n");
        }
        Ok(t) => {
            report(abi, b"fault-anon   ", t.fault, pages, floor_ns);
            if SPLIT {
                report(abi, b"map-anon", t.map, N_MEM_ROUNDS, floor_ns);
                report(abi, b"unmap-anon", t.unmap, N_MEM_ROUNDS, floor_ns);
            }
        }
    }
}

/// Read buffer for the `uaccess` lanes. Static: 64 KiB is more than a ring-3 stack should carry.
struct UaBuf(core::cell::UnsafeCell<[u8; UA_FILE_BYTES]>);
unsafe impl Sync for UaBuf {}
static UA_BUF: UaBuf = UaBuf(core::cell::UnsafeCell::new([0; UA_FILE_BYTES]));

/// `uaccess-cstr-*` head: a first component no file system has, then filler.
const UA_CSTR_HEAD: &[u8] = b"/vsbnx";
/// Long path length, NUL included.
const UA_CSTR_LONG: usize = 256;

/// The kernel's user-memory accesses, the same call on both sides ([`crate::bench_core::Uaccess`]).
/// `uaccess-get-u32` is a futex wait whose word does not match (`Again`): one 4-byte read and nothing else. `uaccess-cstr-7` / `-256` is `stat` of a missing first component, 7 and 256 bytes with the NUL. `NotFound` is required. The difference is 249 bytes of string copy. `uaccess-read-8` / `-4k` / `-64k` is open + read from the start + close of a RAM file. The differences are the copy out of 4,088 and 65,528 bytes.
pub(crate) fn uaccess_lanes<U: Abi + Mem + Uaccess>(abi: &U, floor_ns: u64) {
    static WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let mut rc = 0i64;
    let t = batch(N_UA, || rc = abi.ua_get(&WORD, 1));
    if rc != U::UA_AGAIN {
        fail_line(abi, b"uaccess-get-u32 (expected Again)", rc);
    } else {
        report(abi, b"uaccess-get-u32", t, N_UA, floor_ns);
    }

    let mut long = [b'a'; UA_CSTR_LONG];
    long[..UA_CSTR_HEAD.len()].copy_from_slice(UA_CSTR_HEAD);
    long[UA_CSTR_HEAD.len()] = b'/';
    long[UA_CSTR_LONG - 1] = 0;
    let mut short = [0u8; 7];
    short[..UA_CSTR_HEAD.len()].copy_from_slice(UA_CSTR_HEAD);
    for (path, label) in [(&short[..], &b"uaccess-cstr-7"[..]), (&long[..], &b"uaccess-cstr-256"[..])] {
        let mut rc = 0i64;
        let t = batch(N_UA, || rc = abi.ua_cstr(path));
        // `NotFound` (`-ENOENT` on Linux) is the lookup after the copy. Any other answer may have copied nothing.
        if rc != U::UA_NOT_FOUND {
            fail_line(abi, label, rc);
        } else {
            report(abi, label, t, N_UA, floor_ns);
        }
    }

    file_read_1m_lane(abi, floor_ns);

    if let Err(e) = abi.ua_file_setup() {
        fail_line(abi, b"uaccess-read setup", e);
        return;
    }
    // Single-threaded: the only reference to the buffer while this runs.
    let buf = unsafe { &mut *UA_BUF.0.get() };
    for (len, label) in [(8, &b"uaccess-read-8"[..]), (4096, &b"uaccess-read-4k"[..]), (UA_FILE_BYTES, &b"uaccess-read-64k"[..])] {
        let mut err = 0i64;
        let t = batch(N_UA, || {
            if err == 0 {
                if let Err(e) = abi.ua_read(&mut buf[..len]) { err = e; }
            }
        });
        if err != 0 {
            fail_line(abi, label, err);
        } else {
            report(abi, label, t, N_UA, floor_ns);
        }
    }
}

/// `file-read-1m`: 1 MiB from the start of an open RAM file into memory that is already there. The copy is the cost, so a
/// second one through a kernel buffer shows here.
fn file_read_1m_lane<U: Abi + Mem + Uaccess>(abi: &U, floor_ns: u64) {
    const BYTE: u8 = 0x5A;
    let base = match abi.map(UA_BIG_BYTES as u64) {
        Ok(b) => b,
        Err(e) => { fail_line(abi, b"file-read-1m buffer", e); return; }
    };
    // SAFETY: the mapping just made, which only this function names, until the unmap below.
    let buf = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, UA_BIG_BYTES) };
    buf.fill(BYTE);
    match abi.ua_big_open(buf) {
        Err(e) => fail_line(abi, b"file-read-1m setup", e),
        Ok(h) => {
            buf.fill(0);
            let mut err = 0i64;
            let t = batch(N_UA_BIG, || {
                if err == 0 {
                    if let Err(e) = abi.ua_big_read(h, buf) { err = e; }
                }
            });
            abi.ua_big_close(h);
            if err != 0 {
                fail_line(abi, b"file-read-1m", err);
            } else if buf.iter().any(|&b| b != BYTE) {
                fail_line(abi, b"file-read-1m (wrong bytes)", 0);
            } else {
                report(abi, b"file-read-1m", t, N_UA_BIG, floor_ns);
            }
        }
    }
    let _ = abi.unmap(base, UA_BIG_BYTES as u64);
}
