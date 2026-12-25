// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 ring-3 vector state: a task's v0-v31, `vl` and `vtype` survive its yields while three other tasks use
//! theirs, and a new process starts with all of them zero.

use crate::*;
use core::sync::atomic::{AtomicU64, Ordering as AO};
use shared::vregs;

/// The rounds in which v0-v31, `vl` or `vtype` came back changed from a yield.
fn v_rounds(seed: u64, rounds: u64) -> u64 {
    let mut bad = 0;
    for r in 0..rounds {
        let p = seed ^ (r << 8);
        vregs::fill(p);
        sys::yield_now();
        let mut got = [0u64; 32 * vregs::ELEMS];
        let (vl, vtype, _) = vregs::dump(&mut got);
        if !vregs::holds(p, &got, vl, vtype) {
            bad += 1;
        }
    }
    bad
}

static V_BAD: [AtomicU64; 3] = [const { AtomicU64::new(u64::MAX) }; 3];

extern "C" fn v_thread(_z: u64, _stack: u64, k: u64) -> ! {
    V_BAD[k as usize].store(v_rounds(0x7EC0_0000_0000_0000 | ((k + 1) << 40), 300), AO::Release);
    sys::thread_exit(0)
}

pub(crate) fn check_vector_state() {
    if !vregs::present() {
        outln(b"[ABITEST] rvv: no V in the hwcap word, vector checks not run");
        return;
    }
    const THREADS: usize = 3;
    let mut made = 0;
    for k in 0..THREADS {
        V_BAD[k].store(u64::MAX, AO::Release);
        T_CTID[k].store(u32::MAX, AO::Release);
        if t_start(v_thread, k, k as u64) > 0 {
            made += 1;
        }
    }
    expect_eq(b"rvv: start three vector-using threads", made, THREADS as isize);
    let own_bad = v_rounds(0x7EC0_0000_0000_0000, 300);
    let mut thread_bad: isize = 0;
    for k in 0..THREADS {
        if t_join(k) {
            let bad = V_BAD[k].load(AO::Acquire);
            thread_bad += if bad == u64::MAX { 1 } else { bad as isize };
        } else {
            thread_bad += 1;
        }
    }
    expect_eq(b"rvv: parent's v0-v31/vl/vtype survived 300 yields", own_bad as isize, 0);
    expect_eq(b"rvv: threads' v0-v31/vl/vtype survived 300 yields each", thread_bad, 0);

    // Dirty registers of this task are on the hart when the child first runs there (the row boots one hart).
    vregs::fill(0x7EC0_DEAD_0000_0000);
    let pid = spawn_child(&[b"vzero"]);
    expect_pos(b"rvv: spawn a child that reads its vector registers first", pid);
    if pid <= 0 {
        return;
    }
    let (got, status) = reap_by_tid(pid);
    expect_eq(b"rvv: a new process starts with zero vector registers and CSRs",
        if got > 0 { status as isize } else { -1 }, shared::VZERO_OK as isize);
}
