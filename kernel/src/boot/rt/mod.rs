// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Base priority. A donation does not make a task real-time.
fn current_task_is_rt() -> bool {
    azos_sched::RT_PRIORITY_THRESHOLD > azos_sched::scheduler::current_task_base_priority()
}

/// Gate canary `rt-console-own`: the canary's task is told to wait for the wire.
fn rt_console_caller() -> u8 {
    if !current_task_is_rt() {
        return azos_console::uart::RT_CALLER_NONE;
    }
    if (canary!("rt-console-own") || canary!("rt-console-own-user"))
        && crate::canary_rt::RT_CONSOLE_TID.load(core::sync::atomic::Ordering::Relaxed)
            == azos_sched::current_task_tid()
    {
        return azos_console::uart::RT_CALLER_CANARY;
    }
    azos_console::uart::RT_CALLER_RT
}

/// Gate canary `console-drop`: is the caller the ktest probe it applies to?
fn console_drop_veto() -> bool {
    let tid = crate::canary_rt::CONSOLE_DROP_TID.load(core::sync::atomic::Ordering::Relaxed);
    tid != 0 && tid == azos_sched::current_task_tid()
}

/// Not once a panic is under way. The panic report goes out synchronously.
fn rt_console_wire_check() {
    if current_task_is_rt() && !azos_common::is_panicked() {
        panic!("[RT-CONSOLE] tid {} '{}' (base prio {}) waited for the console wire: \
                an RT task only appends",
            azos_sched::current_task_tid(), azos_sched::current_task_name(),
            azos_sched::scheduler::current_task_base_priority());
    }
}

/// A bus owner must know before it queues. The wait seam refuses a sleep elsewhere.
#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
fn task_may_sleep() -> bool {
    azos_sched::current_task_tid() != 0 && azos_sync::preempt::irqs_enabled() && !azos_sync::preempt::disabled()
}

/// Refusals a boot prints. Every one is recorded.
const RT_IO_PRINT_MAX: u32 = 8;
static RT_IO_PRINTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// True refuses the request. Not once a panic is under way: the crash-log dump is the one disk write a dying RT task makes.
fn rt_block_io_refusal(op: u8, sector: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let prio = azos_sched::scheduler::current_task_base_priority();
    if prio >= azos_sched::RT_PRIORITY_THRESHOLD || azos_common::is_panicked() {
        return false;
    }
    let tid = azos_sched::current_task_tid();
    azos_decision::record(azos_decision::Rule::RtBlockIo, azos_decision::Verdict::Deny, tid,
        [prio as u64, op as u64, sector]);
    // The load first keeps the counter from wrapping back under the limit.
    if RT_IO_PRINTED.load(Relaxed) < RT_IO_PRINT_MAX && RT_IO_PRINTED.fetch_add(1, Relaxed) < RT_IO_PRINT_MAX {
        azos_records::kwarn!("[RT-IO] task {} '{}' (base prio {}) refused at the block layer: \
                              an RT task never does block I/O",
            tid, azos_sched::current_task_name(), prio);
    }
    true
}

/// What a write-back pass may write ahead of every other request for a record that waits, whoever runs it. The rest of its data is ordinary.
const WRITEBACK_LENT_BYTES: u64 = azos_limits::BLK_RT_WRITEBACK_KB as u64 * 1024;

fn block_request_serves_record() -> bool {
    use azos_actuation::logger::{durable_record_pending, rt_request_class_now};
    azos_fs::fat32_request_serves_record(WRITEBACK_LENT_BYTES, durable_record_pending, rt_request_class_now)
}

/// 0 is the kernel. The block layer reads it that way.
fn block_request_owner() -> u32 {
    azos_sched::scheduler::current_task_slot().map_or(0, |(idx, _)| azos_sched::task_domain(idx))
}

#[inline(always)]
pub(super) fn install_rt_hooks() {
    azos_drv_block::blkdev::set_rt_io_refusal(rt_block_io_refusal);
    azos_drv_block::blkdev::set_owner_source(block_request_owner);
    // Same timer and TID wake the disk completion uses, so no request-layer wait is unbounded.
    azos_sync::wait_seam::install::<super::blk_irq::KernelWait>();
    azos_drv_block::write_observer::set_account(azos_sched::domain::add_written);
    azos_console::uart::set_rt_console_hooks(rt_console_caller, rt_console_wire_check);
    // Gate canary `console-drop`: the ktest probe's kernel line is dropped into the full deferred buffer.
    if canary!("console-drop") {
        azos_console::uart::set_console_wait_veto(console_drop_veto);
    }
    // Elsewhere the caller is answered BUSY.
    #[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
    azos_drv_bus::spi::set_can_sleep_hook(task_may_sleep);
    // Runtime canary `canary=rt-probe-skip`: the probe is never installed (ktest `logger_rt_probe_installed`).
    if !canary!("rt-probe-skip") {
        azos_actuation::logger::logger_set_rt_probe(current_task_is_rt);
    }
    azos_drv_block::queue::set_rt_class_source(block_request_serves_record);
    crate::drv_supervisor::register_block_sink();
}

#[inline(always)]
pub(super) fn install_decision_hooks() {
    // An RT caller, and a caller that may not block, is deferred to the flusher. The sink is idle until the recorder is armed.
    if azos_decision::DURABLE {
        azos_decision::set_durable_sink(azos_actuation::logger::decision_refusal_sink);
    }
    if azos_decision::DURABLE || azos_decision::ON {
        azos_decision::set_tai_offset(azos_syscall::clock::record_tai_offset);
    }

    crate::boot::isa::record_fallbacks();
    crate::boot::security::record_weaker_than_level();
}
