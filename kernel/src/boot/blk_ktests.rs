// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `blk_submit_instructions`: guest instructions per submit. Under QEMU `-icount shift=0` one nanosecond is one instruction. Printed, not judged; `not ok` only when a request fails.

use azos_ktest::skip;

const ROUNDS: u64 = 64;

#[repr(align(512))]
struct Sector {
    _bytes: [u8; 512],
}

static BUF: azos_common::cell::TryCell<Sector> = azos_common::cell::TryCell::new(Sector { _bytes: [0; 512] });

azos_ktest::ktest_late! {
    fn blk_submit_instructions() {
        use azos_arch::{Cpu as _, ARCH};
        use azos_drv_block::blkdev;
        if blkdev::raw_max_sectors(azos_drv_block::registry::Disk::Boot).is_none() {
            return skip!("no boot disk behind the request layer");
        }
        let mut sector = BUF.try_lock().ok_or("the sector buffer is another test's")?;
        let buf = core::ptr::from_mut(&mut *sector).cast::<u8>();
        let (mut sum, mut min, mut max) = (0u64, u64::MAX, 0u64);
        for _ in 0..ROUNDS {
            let t0 = ARCH.now_ticks();
            // SAFETY: `sector` is one sector, held by this test, and untouched until `wait_raw` returns for the ticket.
            let t = unsafe { blkdev::submit_raw(azos_drv_block::registry::Disk::Boot, azos_devif::block::OWNER_KERNEL, false, 0, 1, buf, 0) };
            let dt = ARCH.now_ticks().wrapping_sub(t0);
            blkdev::wait_raw(t.map_err(|_| "the submit was refused")?).map_err(|_| "the read failed")?;
            sum += dt;
            min = min.min(dt);
            max = max.max(dt);
        }
        let ns = |t: u64| t.saturating_mul(1_000_000_000) / azos_time::TIMER_FREQ;
        azos_records::kprintln!(
            "[KTEST] blk submit: {} ns mean, {} min, {} max over {} submits (one ns is one instruction under -icount shift=0)",
            ns(sum) / ROUNDS, ns(min), ns(max), ROUNDS
        );
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn blk_a_durable_record_is_written_in_the_real_time_class() {
        use azos_drv_block::queue::{rt_admitted, Sched};
        if !azos_fs::fat32_mounted() {
            return skip!("no mounted volume behind the request layer");
        }
        if (Sched::CONFIGURED == Sched::RtDeadline) != Sched::RT_CONFIGURED {
            return Err("the scheduler in force is not the one Kconfig chose");
        }
        if !azos_actuation::logger::logger_active() {
            return Err("the recorder is not armed on the mounted volume");
        }
        let before = rt_admitted();
        azos_actuation::logger::log_release_nonce_floor_durable(0).map_err(|_| "the durable record was not written")?;
        match (Sched::RT_CONFIGURED, rt_admitted().wrapping_sub(before)) {
            (true, 0) => Err("no write of a durable record took the real-time class: the class source is not wired"),
            (false, 1..) => Err("a request took the real-time class under a scheduler that has none"),
            _ => Ok(()),
        }
    }
}

azos_ktest::ktest_late! {
    fn blk_a_timeout_report_leaves_a_decision_record() {
        use azos_decision::{Rule, Verdict};
        use azos_drv_block::queue::TimeoutAction;
        const SECTOR: u64 = 0x5EC7_0123;
        const WAITED_MS: u64 = 4_321;
        if !azos_decision::ON {
            return skip!("the decision ring is not built");
        }
        crate::drv_supervisor::block_timeout_sink(TimeoutAction::Failed, SECTOR, WAITED_MS);
        let mut found = false;
        azos_decision::for_each(|r| {
            found |= r.rule == Rule::BlockTimeout as u8
                && r.verdict == Verdict::Deny as u8
                && r.n == [SECTOR, WAITED_MS, TimeoutAction::Failed as u64];
        });
        if found { Ok(()) } else { Err("the timeout report left no block-timeout decision record") }
    }
}

static PROBE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PROBE_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const PROBE_UNSET: u32 = 0;
const PROBE_REFUSED: u32 = 1;
const PROBE_OTHER: u32 = 2;
const PROBE_SECTOR: u64 = 0x5EC7_0456;

fn rt_probe(_: usize) {
    use azos_drv_api::block::{BlockDev as _, BlockError, BlockReq};
    use core::sync::atomic::Ordering::Release;
    PROBE_TID.store(azos_sched::current_task_tid(), Release);
    let mut buf = [0u8; 512];
    let r = azos_drv_block::blkdev::Boot::observed().submit(BlockReq::read(PROBE_SECTOR, &mut buf));
    PROBE.store(if r == Err(BlockError::Refused) { PROBE_REFUSED } else { PROBE_OTHER }, Release);
    azos_sched::task_exit();
}

azos_ktest::ktest_late! {
    fn blk_a_real_time_task_is_refused_at_the_block_layer() {
        use azos_drv_block::blkdev::{rt_io_refused, RT_OP_READ};
        use core::sync::atomic::Ordering::{Acquire, Release};
        let before = rt_io_refused();
        if before != 0 && !canary!("ioring-rt-inline") {
            return Err("a real-time task reached the block layer earlier in the boot");
        }
        PROBE.store(PROBE_UNSET, Release);
        azos_sched::task_create_affinity("blk-rt-probe", rt_probe, 0, azos_sched::HARD_RT_PRIORITY, -1);
        crate::ktest::wait("the real-time probe never ran", || PROBE.load(Acquire) != PROBE_UNSET)?;
        if PROBE.load(Acquire) != PROBE_REFUSED {
            return Err("a real-time task's block request was not refused with BlockError::Refused");
        }
        if rt_io_refused() != before + 1 {
            return Err("the refusal was not counted exactly once");
        }
        if azos_decision::ON {
            let tid = PROBE_TID.load(Acquire);
            let mut recorded = false;
            azos_decision::for_each(|r| {
                recorded |= r.rule == azos_decision::Rule::RtBlockIo as u8
                    && r.verdict == azos_decision::Verdict::Deny as u8
                    && r.subject == tid
                    && r.n[1] == u64::from(RT_OP_READ)
                    && r.n[2] == PROBE_SECTOR;
            });
            if !recorded {
                return Err("the refusal left no rt-block-io decision record");
            }
        }
        Ok(())
    }
}
