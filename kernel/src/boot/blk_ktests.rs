// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cost of one block request's submit, in guest instructions.
//!
//! `blk_submit_instructions`: a one-sector read of the boot disk is queued
//! (`blkdev::submit_raw`: the request layer's enqueue, no device register
//! touched) and then waited for, `ROUNDS` times; the submits alone are timed.
//! Under QEMU `-icount shift=0` one nanosecond is one guest instruction, so
//! the line it prints is the instruction count per submit that the request
//! layer's dispatch is measured by (before and after, three ISAs). Printed,
//! not judged; `not ok` only when a request fails.

use azos_ktest::skip;

const ROUNDS: u64 = 64;

#[repr(align(512))]
struct Sector {
    _bytes: [u8; 512],
}

static mut BUF: Sector = Sector { _bytes: [0; 512] };

azos_ktest::ktest_late! {
    fn blk_submit_instructions() {
        use azos_arch::{Cpu as _, ARCH};
        use azos_drv_block::blkdev;
        if blkdev::raw_max_sectors().is_none() {
            return skip!("no boot disk behind the request layer");
        }
        let buf = (&raw mut BUF).cast::<u8>();
        let (mut sum, mut min, mut max) = (0u64, u64::MAX, 0u64);
        for _ in 0..ROUNDS {
            let t0 = ARCH.now_ticks();
            // SAFETY: `BUF` is one sector, owned by this test, and untouched
            // until `wait_raw` returns for the ticket.
            let t = unsafe { blkdev::submit_raw(azos_devif::block::OWNER_KERNEL, false, 0, 1, buf) };
            let dt = ARCH.now_ticks().wrapping_sub(t0);
            blkdev::wait_raw(t.map_err(|()| "the submit was refused")?).map_err(|()| "the read failed")?;
            sum += dt;
            min = min.min(dt);
            max = max.max(dt);
        }
        let ns = |t: u64| t.saturating_mul(1_000_000_000) / azos_drv_sys::timebase::TIMER_FREQ;
        azos_drv_sys::kprintln!(
            "[KTEST] blk submit: {} ns mean, {} min, {} max over {} submits (one ns is one instruction under -icount shift=0)",
            ns(sum) / ROUNDS, ns(min), ns(max), ROUNDS
        );
        Ok(())
    }
}
