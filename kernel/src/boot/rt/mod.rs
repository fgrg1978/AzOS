// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Whether the task running on this CPU is real-time: its own (base)
/// priority is in the RT band. A donation does not make a task RT.
fn current_task_is_rt() -> bool {
    azos_sched::RT_PRIORITY_THRESHOLD > azos_sched::scheduler::current_task_base_priority()
}

/// The console's "is the caller real-time" question (`uart::RT_CALLER_*`):
/// the task running on this CPU has its own priority in the RT band. Gate
/// canary `rt-console-own`: the canary's task is told to wait for the wire.
fn rt_console_caller() -> u8 {
    if !current_task_is_rt() {
        return azos_drv_sys::uart::RT_CALLER_NONE;
    }
    if (canary!("rt-console-own") || canary!("rt-console-own-user"))
        && crate::canary_rt::RT_CONSOLE_TID.load(core::sync::atomic::Ordering::Relaxed)
            == azos_sched::current_task_tid()
    {
        return azos_drv_sys::uart::RT_CALLER_CANARY;
    }
    azos_drv_sys::uart::RT_CALLER_RT
}

/// Gate canary `console-drop`: is the caller the ktest probe it applies to?
fn console_drop_veto() -> bool {
    let tid = crate::canary_rt::CONSOLE_DROP_TID.load(core::sync::atomic::Ordering::Relaxed);
    tid != 0 && tid == azos_sched::current_task_tid()
}

/// Kconfig `RT_CONSOLE_WIRE_CHECK`: an RT task is about to wait for room on
/// the console wire. Panics naming the task (dev builds only). Not once a
/// panic is under way: the panic report goes out synchronously by design.
fn rt_console_wire_check() {
    if current_task_is_rt() && !azos_common::is_panicked() {
        panic!("[RT-CONSOLE] tid {} '{}' (base prio {}) waited for the console wire: \
                an RT task only appends",
            azos_sched::current_task_tid(), azos_sched::current_task_name(),
            azos_sched::scheduler::current_task_base_priority());
    }
}

/// This context may sleep: a task, preemption on, interrupts on (the
/// `WaitSeam` refuses a sleep elsewhere, but a bus owner's wait must know
/// before it queues).
#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
fn task_may_sleep() -> bool {
    azos_sched::current_task_tid() != 0 && azos_sync::preempt::irqs_enabled() && !azos_sync::preempt::disabled()
}

/// Kconfig `RT_BLOCK_IO_CHECK`: the block layer's entry check. A task whose
/// own (base) priority is in the RT band has reached the disk — the owner
/// rule says it never does; its records go through the logger's ring and the
/// `log-flush` task. Panics naming the task (dev builds only; the option is
/// off in every deployment profile, where nothing registers this). Not once
/// a panic is under way: the panic path's crash-log dump is the one disk
/// write a dying RT task makes.
fn rt_block_io_check() {
    if current_task_is_rt() && !azos_common::is_panicked() {
        panic!("[RT-IO] tid {} '{}' (base prio {}) entered the block layer: \
                an RT task never does block I/O",
            azos_sched::current_task_tid(), azos_sched::current_task_name(),
            azos_sched::scheduler::current_task_base_priority());
    }
}

/// Kconfig `BLK_IOSCHED_RT_DEADLINE`: does the block request made now serve a
/// durable flight-recorder record (the e-stop latch, the release nonce floor,
/// a decision refusal) that waits for the medium? The flush that carries it,
/// or a write-back pass of the FAT32 cache its lines go through (the `fs-wb`
/// task, or any task that runs a pass meanwhile).
fn block_request_serves_record() -> bool {
    azos_actuation::logger::rt_request_class_now()
        || (azos_fs::fat32_wb_pass_here() && azos_actuation::logger::durable_record_pending())
}

/// The Domain a block request made now is for: the running task's (0, which
/// the block layer reads as the kernel, in a context with none).
fn block_request_owner() -> u32 {
    azos_sched::scheduler::current_task_slot().map_or(0, |(idx, _)| azos_sched::task_domain(idx))
}

#[inline(always)]
pub(super) fn install_rt_hooks() {
    // Owner rule: an RT task never does block I/O. Dev builds
    // (Kconfig RT_BLOCK_IO_CHECK) panic at the block layer's entry.
    azos_drv_block::blkdev::set_rt_io_check(rt_block_io_check);
    // The block request layer charges a request to the calling task's Domain.
    azos_drv_block::blkdev::set_owner_source(block_request_owner);
    // A task that waits for a block request sleeps on a timer and is woken by
    // TID: the same pair the disk's completion interrupt uses, so no wait in
    // the request layer is unbounded.
    azos_sync::wait_seam::install::<super::blk_irq::KernelWait>();
    // ... and the bytes of every write the device completes to its ledger.
    azos_drv_block::write_observer::set_account(azos_sched::domain::add_written);
    // Owner rule: an RT caller of the kernel log only appends
    // to the console (Kconfig CONSOLE_RT_APPEND_ONLY); dev builds (Kconfig
    // RT_CONSOLE_WIRE_CHECK) panic if one waits for the wire.
    azos_drv_sys::uart::set_rt_console_hooks(rt_console_caller, rt_console_wire_check);
    // Gate canary `console-drop` (XC): the ktest probe's kernel line may not
    // wait for the console, and is dropped into the full deferred buffer.
    if canary!("console-drop") {
        azos_drv_sys::uart::set_console_wait_veto(console_drop_veto);
    }
    // A caller that finds a SPI bus owned waits for it only where it may sleep
    // (Kconfig SPI_BUS_WAIT); elsewhere it is answered BUSY.
    #[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
    azos_drv_bus::spi::set_can_sleep_hook(task_may_sleep);
    // The flight recorder asks the same question: an RT caller of
    // `logger_flush` hands the flush to the `log-flush` task. Runtime gate
    // canary `canary=rt-probe-skip`: the probe is never installed (ktest
    // `logger_rt_probe_installed`).
    if !canary!("rt-probe-skip") {
        azos_actuation::logger::logger_set_rt_probe(current_task_is_rt);
    }
    // Kconfig BLK_IOSCHED_RT_DEADLINE: which block requests are of the
    // real-time class.
    azos_drv_block::queue::set_rt_class_source(block_request_serves_record);
    // A command that times out, a device found dead, and what the device
    // timeout policy did (reset, latched) are decision records.
    crate::drv_supervisor::register_block_sink();
}

#[inline(always)]
pub(super) fn install_decision_hooks() {
    // Kconfig DECISION_REFUSALS_DURABLE: a refusal that goes through
    // `azos_decision::record` also becomes a flight-recorder record. The
    // recorder defers the write of an RT caller, and of one that may not block,
    // to the flusher, and the sink does nothing until the recorder is armed.
    if azos_decision::DURABLE {
        azos_decision::set_durable_sink(azos_actuation::logger::decision_refusal_sink);
    }
    if azos_decision::DURABLE || azos_decision::ON {
        // Records are stamped on TAI: the timebase plus
        // the offset the vDSO publishes once PTP or NTP has set it.
        azos_decision::set_tai_offset(|| azos_mm::vdso::clock_offsets().tai);
    }
    // The guards the CPU lacked at the `[ISA]` report leave their records now
    // that the sink and the clock exist.
    crate::boot::isa::record_fallbacks();
}
