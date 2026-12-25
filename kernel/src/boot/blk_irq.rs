// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-blk completions, and the SD/eMMC host (`wire_mmc_irq`) where the board or the QEMU row has one.
//! The line is the one the firmware gives the transport: a PLIC/APLIC source on riscv64, an SPI's INTID on aarch64 (level: the device holds it until its interrupt is acknowledged, which the handler does first).
//! x86_64 microvm: the GSI the boot discovered (already routed to this CPU and masked by `irqchip_init`; unmasked here).

use azos_irq::IrqHost as _;

use super::irq_host::Host;
use crate::kprintln;

/// `Some(false)` where a task cannot block (tid 0, irqs or preemption off), `Some(true)` if `deadline` has passed, `None` to block.
fn sleep_precheck(deadline: u64) -> Option<bool> {
    if Host::current_tid() == 0
        || !azos_sync::preempt::irqs_enabled()
        || azos_sync::preempt::disabled()
    {
        return Some(false);
    }
    if azos_time::now() >= deadline {
        return Some(true);
    }
    None
}

/// Block until a TID wake or `deadline` (timebase ticks). `false` where a task cannot block: the driver then spins.
pub(crate) fn blk_block_until(deadline: u64) -> bool {
    if let Some(r) = sleep_precheck(deadline) {
        return r;
    }
    Host::sleep_until(deadline);
    true
}

/// Interrupt context: a TID wake of a `Timer` sleeper, stamped when the task has not blocked yet.
pub(crate) fn blk_wake(tid: u32) {
    Host::wake_sleeper(tid);
}

/// Scheduler side of `azos_sync::wait_seam`. Installed once from scheduler bring-up.
pub(crate) struct KernelWait;

impl azos_sync::wait_seam::WaitSeam for KernelWait {
    fn current() -> u32 {
        Host::current_tid()
    }
    fn block_until(deadline: u64) -> bool {
        blk_block_until(deadline)
    }
    /// A wait a kill ends. Refused where [`blk_block_until`] is, and when a forced stop is pending.
    fn block_until_killable(deadline: u64) -> bool {
        if let Some(r) = sleep_precheck(deadline) {
            return r;
        }
        Host::sleep_until_killable(deadline)
    }
    fn wake(tid: u32) {
        blk_wake(tid);
    }
}

// A second reaper between the first's check and set must not report, or the layer releases the slot and the first ends the next command with the old status.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn blk_reap_reports_once() {
        use azos_drv_virtio::virtio::blk::{report_once, ReportFlags};
        use core::sync::atomic::{AtomicBool, Ordering};
        let lock = azos_sync::kmutex::Mutex::new(());
        let (inflight, done, reported) = (AtomicBool::new(true), AtomicBool::new(true), AtomicBool::new(false));
        let f = || ReportFlags { inflight: &inflight, done: &done, reported: &reported };

        let mut second = None;
        let first = report_once(&lock, f(), false, || {
            if lock.try_lock().is_some() {
                second = report_once(&lock, f(), false, || ());
                done.store(false, Ordering::Relaxed);
                reported.store(false, Ordering::Relaxed);
            }
        });
        if second.is_some() {
            return Err("a second reaper reported a slot the first had checked");
        }
        if first != Some(true) {
            return Err("the first reaper did not report a finished command");
        }
        if report_once(&lock, f(), false, || ()).is_some() {
            return Err("a slot already reported was reported again");
        }

        reported.store(false, Ordering::Relaxed);
        done.store(false, Ordering::Relaxed);
        if report_once(&lock, f(), false, || ()).is_some() {
            return Err("a command in the device was reported");
        }
        if report_once(&lock, f(), true, || ()) != Some(false) {
            return Err("a command in a dead device was not reported");
        }
        reported.store(false, Ordering::Relaxed);
        inflight.store(false, Ordering::Relaxed);
        if report_once(&lock, f(), true, || ()).is_some() {
            return Err("an idle slot was reported");
        }
        Ok(())
    }
}

/// The disk-line stage has run. A later rebind wires the line again.
static BLK_WIRED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn virtio_blk_irq_stage_ran() -> bool {
    BLK_WIRED.load(core::sync::atomic::Ordering::Acquire)
}

/// Route the block device's line and switch the driver to it. No device, or a line that cannot be routed: the driver stays polled.
/// The line is booked to the device's bus handle (`driver_records::hold`); unbind gives it back.
pub(crate) fn wire_virtio_blk_irq() {
    BLK_WIRED.store(true, core::sync::atomic::Ordering::Release);
    if canary!("blk-reap-unlocked") {
        azos_drv_virtio::virtio::blk::set_reap_unlocked(true);
        kprintln!("[CANARY] blk-reap-unlocked: reapers check and set a slot's report with no lock");
    }
    let Some((slot, base)) = azos_drv_virtio::virtio::blk::mmio_slot() else {
        if azos_drv_virtio::virtio::blk::set_msi_mode(blk_block_until, blk_wake) {
            kprintln!("[VIRTIO-BLK] completions by MSI-X");
        }
        return;
    };
    let Some(line) = virtio_line(slot) else {
        kprintln!("[VIRTIO-BLK] no interrupt line for slot {}: polled", slot);
        return;
    };
    // Each virtio-mmio transport has its own line (PLIC source, GIC SPI, or a per-transport GSI), so the NIC's cannot be this one. A shared line would make both handlers claim it, and the disk stays polled.
    if azos_drv_virtio::virtio::net::mmio_irq_line() == Some(line) {
        kprintln!("[VIRTIO-BLK] line {} is the NIC's: polled", line);
        return;
    }
    // The handler must know the line, and a stale interrupt be acknowledged, before the controller enables it. A level line already asserted would otherwise be taken, unrecognised, forever.
    if !azos_drv_virtio::virtio::blk::set_irq_mode(line, blk_block_until, blk_wake) {
        kprintln!("[VIRTIO-BLK] line {} not taken: polled", line);
        return;
    }
    if !super::line_handlers::bind(line, azos_drv_virtio::virtio::blk::irq, super::line_handlers::THREADABLE) {
        azos_drv_virtio::virtio::blk::irq_mode_off();
        return;
    }
    let Some(target) = crate::boot_hooks::kernel_line_enable(line) else {
        // No interrupt will come: a wait that slept to its deadline would run the disk at timeout speed.
        super::line_handlers::unbind(line);
        azos_drv_virtio::virtio::blk::irq_mode_off();
        kprintln!("[VIRTIO-BLK] line {} not routable: polled", line);
        return;
    };
    kprintln!("[VIRTIO-BLK] completions by interrupt on line {} (slot {}){}", line, slot,
        if azos_drv_virtio::virtio::blk::irq_mode() { "" } else { " — NOT taken (polled)" });
    if azos_drv_virtio::virtio::blk::irq_mode() {
        crate::irq_thread::register(line, crate::irq_thread::IrqLineClass::Disk);
    }
    if let Some(h) = super::driver_records::handle_at(base) {
        super::driver_records::hold_line(h, line, target);
    }
}

/// Give back a line enabled for `target` (`kernel_line_enable`'s return). The IRQ thread drops it (a late ACK unmasks nothing), the controller masks it on the context it was enabled on, any CPU, and ring 3 may take it.
/// The driver stops naming the line after this, so an event already latched is still recognised. `false` while a call of the handler is still
/// running: the device's memory and window stay the driver's.
#[must_use]
pub(crate) fn unwire_line(line: u32, target: u32) -> bool {
    crate::irq_thread::unregister(line);
    crate::boot_hooks::kernel_line_release(line, target);
    super::line_handlers::release(line)
}

#[cfg(any(feature = "starfive", feature = "spacemit", feature = "mmc-flush-smoke"))]
static MMC_HOOKS: azos_drv_block::dev_queue::IrqHooks = azos_drv_block::dev_queue::IrqHooks {
    tid: azos_sync::waitqueue::caller_tid,
    block_until: blk_block_until,
    wake: blk_wake,
};

/// Route initialised SD/eMMC lines onto interrupt completions (`irq-thread` when `IRQ_THREADED`). No known line, or one that will not route: the host stays polled.
#[cfg(any(feature = "starfive", feature = "spacemit", feature = "mmc-flush-smoke"))]
pub(crate) fn wire_mmc_irq() {
    #[cfg(any(feature = "spacemit", feature = "mmc-flush-smoke"))]
    wire_sdhci_irq();
    #[cfg(feature = "starfive")]
    wire_mshc_irq();
}

#[cfg(any(feature = "spacemit", feature = "mmc-flush-smoke"))]
fn wire_sdhci_irq() {
    use azos_drv_block::mmc::{self, MmcSlot};
    for slot in [MmcSlot::Emmc, MmcSlot::Sd] {
        let Some(line) = mmc::mmc_irq_line(slot) else { continue; };
        // The handler must know the line before the controller enables it. A level line already asserted would otherwise be taken, unrecognised, forever.
        if !mmc::mmc_set_irq_mode(slot, line, &MMC_HOOKS) {
            kprintln!("[MMC] slot {}: line {} not taken: polled", slot as usize, line);
            continue;
        }
        if !super::line_handlers::bind(line, mmc::irq, super::line_handlers::THREADABLE) {
            mmc::mmc_irq_off(slot);
            continue;
        }
        if !enable_line(line) {
            super::line_handlers::unbind(line);
            mmc::mmc_irq_off(slot);
            kprintln!("[MMC] slot {}: line {} not routable: polled", slot as usize, line);
            continue;
        }
        kprintln!("[MMC] slot {}: completions by interrupt on line {}", slot as usize, line);
        crate::irq_thread::register(line, crate::irq_thread::IrqLineClass::Disk);
    }
}

/// JH7110 DesignWare MSHC. The line is the one its device-tree node named when the bus bound it.
#[cfg(feature = "starfive")]
fn wire_mshc_irq() {
    use azos_drv_block::dwmshc;
    let Some(line) = dwmshc::irq_line() else { return; };
    if !dwmshc::set_irq_mode(line, &MMC_HOOKS) {
        kprintln!("[SDMMC] line {} not taken: polled", line);
        return;
    }
    if !super::line_handlers::bind(line, dwmshc::irq, super::line_handlers::THREADABLE) {
        dwmshc::irq_off();
        return;
    }
    if !enable_line(line) {
        super::line_handlers::unbind(line);
        dwmshc::irq_off();
        kprintln!("[SDMMC] line {} not routable: polled", line);
        return;
    }
    kprintln!("[SDMMC] completions by interrupt on line {}", line);
    crate::irq_thread::register(line, crate::irq_thread::IrqLineClass::Disk);
}

/// The interrupt line of the device whose virtio-mmio registers start at `base`. `None`, said as `who`, when it has none.
#[cfg(any(feature = "virtio-snd", feature = "fb-generic"))]
pub(super) fn window_line(who: &str, base: usize) -> Option<u32> {
    let Some(slot) = azos_drv_virtio::virtio::slots::SLOTS.at(base) else {
        kprintln!("{} window {:#x} is no virtio-mmio transport: polled", who, base);
        return None;
    };
    let line = virtio_line(slot);
    if line.is_none() {
        kprintln!("{} no interrupt line for slot {}: polled", who, slot);
    }
    line
}

/// The line the firmware gives virtio-mmio transport `slot`. `None`: none, and the device stays polled.
pub(crate) fn virtio_line(slot: usize) -> Option<u32> {
    azos_drv_virtio::virtio::slots::SLOTS.get(slot).map(|w| w.line).filter(|&l| l != 0)
}

/// Enable a kernel driver's line on this CPU. `false` when the controller will not.
pub(super) fn enable_line(line: u32) -> bool {
    crate::boot_hooks::kernel_line_enable(line).is_some()
}
