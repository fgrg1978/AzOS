// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`dispatch`] sends the EOI itself. Never for the spurious vector.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_arch::irq::apic;
use azos_arch::irq::encode;

use super::TrapFrame;
use azos_arch_api::Frame;
use crate::trap::Kernel;

pub static TICK_COUNT: AtomicU64 = AtomicU64::new(0);
pub static TICK_PER_HART: [AtomicU64; crate::MAX_HARTS] = [const { AtomicU64::new(0) }; crate::MAX_HARTS];
pub static TICK_PERIOD: AtomicU64 = AtomicU64::new(0);
pub static IPI_RECEIVED: [AtomicU64; crate::MAX_HARTS] = [const { AtomicU64::new(0) }; crate::MAX_HARTS];
pub static CORE_ONLINE: [AtomicBool; crate::MAX_HARTS] = [const { AtomicBool::new(false) }; crate::MAX_HARTS];
pub static STRAY: AtomicU64 = AtomicU64::new(0);
pub static COM1_GSI: AtomicU32 = AtomicU32::new(u32::MAX);

azos_common::ro_hook! {
    /// Unset: the IPI is only acknowledged.
    static TLB_IPI_HANDLER: fn();
}

pub fn set_tlb_ipi_handler(f: fn()) {
    TLB_IPI_HANDLER.set(f);
}

pub fn arm_periodic_timer(period: u64) {
    use azos_arch::{Cpu, ARCH};
    TICK_PERIOD.store(period, Ordering::Relaxed);
    let now = ARCH.now_ticks();
    azos_time::program_at(0, now.wrapping_add(period));
}

/// Out of line so the syscall path's frame does not grow with the guard's registers.
#[inline(never)]
pub(super) fn irq_arm(frame: &mut TrapFrame) {
    azos_syscall::trap::irq::arm::<Kernel, TrapFrame>(frame, |frame| {
        if frame.vector == encode::TIMER_VECTOR as u64 {
            crate::prof::on_tick(|| interrupted(frame));
        } else if frame.vector == encode::PMI_VECTOR as u64 {
            crate::prof::on_overflow(|| interrupted(frame));
        }
        handle_irq(frame.vector as usize);
    });
}

fn interrupted(frame: &TrapFrame) -> crate::prof::Interrupted {
    crate::prof::Interrupted {
        pc: frame.rip as usize,
        fp: frame.regs[super::gpr::RBP] as usize,
        sp: frame.rsp as usize,
        user: frame.came_from_user(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn x86_64_trap_resched(frame: &mut TrapFrame) {
    // The masked window ends here, on the way to `iretq`.
    #[cfg(feature = "lat-trace")]
    let _lat_exit = crate::lat_trace::IrqExit(core::panic::Location::caller());
    azos_syscall::trap::irq::resched_exit::<Kernel, TrapFrame, { crate::MAX_HARTS }>(&crate::trap::RESCHED, frame);
}

fn handle_irq(vector: usize) {
    let _scope = azos_trace::IrqScope::enter(vector as u32);
    if dispatch(vector as u8) {
        crate::trap::RESCHED.request(azos_sched::smp::current_cpu_id());
    }
}

pub fn dispatch(vector: u8) -> bool {
    match vector {
        encode::SPURIOUS_VECTOR => {
            // Never EOI'd: no in-service bit was set.
            STRAY.fetch_add(1, Ordering::Relaxed);
            false
        }
        encode::TIMER_VECTOR => {
            apic::eoi();
            timer_tick();
            true
        }
        encode::PMI_VECTOR => {
            apic::eoi();
            false
        }
        encode::RESCHED_VECTOR => {
            // Parked here, so it never returns and owes no EOI.
            Kernel::ipi_work();
            if let Some(slot) = IPI_RECEIVED.get(azos_sched::smp::current_cpu_id()) {
                slot.fetch_add(1, Ordering::Release);
            }
            apic::eoi();
            true
        }
        encode::TLB_VECTOR => {
            if let Some(f) = TLB_IPI_HANDLER.get() {
                f();
            }
            apic::eoi();
            false
        }

        encode::CALL_VECTOR => {
            #[cfg(all(feature = "energy", not(feature = "thermal-smoke")))]
            super::ext::thermal_hw::call_ipi();
            apic::eoi();
            false
        }
        encode::ERROR_VECTOR => {
            // ESR latches on a write. The read is the error.
            apic::write(encode::LAPIC_ESR, 0);
            let _ = apic::read(encode::LAPIC_ESR);
            STRAY.fetch_add(1, Ordering::Relaxed);
            apic::eoi();
            false
        }
        v if (encode::PIC_VECTOR_BASE..encode::PIC_VECTOR_BASE + 16).contains(&v) => {
            // A masked 8259's spurious IRQ 7/15: not through the LAPIC, no EOI.
            STRAY.fetch_add(1, Ordering::Relaxed);
            false
        }
        v if apic::msi_owns(v) => msi(v),
        v => match encode::vector_gsi(apic::IRQ_VECTOR_BASE, v) {
            Some(gsi) => device(azos_sched::smp::current_cpu_id() as u32, gsi),
            None => {
                STRAY.fetch_add(1, Ordering::Relaxed);
                apic::eoi();
                false
            }
        },
    }
}

/// Nothing to acknowledge at the device. The waiter reaps its queue.
fn msi(vector: u8) -> bool {
    apic::msi_note(vector);
    let token = vector as u32;
    #[cfg(feature = "nvme")]
    if let Some(woke) = azos_drv_block::nvme::msi_irq(token) {
        apic::eoi();
        return woke;
    }
    #[cfg(feature = "virtio-snd")]
    if let Some(woke) = crate::boot::snd_irq::msi(token) {
        apic::eoi();
        return woke;
    }
    #[cfg(feature = "ahci")]
    if let Some(woke) = azos_drv_block::ahci::msi_irq(token) {
        apic::eoi();
        return woke;
    }
    // No kernel driver: queued on the port, or dropped while the handler is out of budget.
    let resched = if azos_drv_net::net_queue::pci_msi_irq(token) || azos_drv_virtio::virtio::net::msi_irq(token) {
        crate::net_msi_wake()
    } else {
        azos_ipc::irq_msi_dispatch(token)
    };
    apic::eoi();
    resched
}


fn device(cpu: u32, gsi: u32) -> bool {
    use azos_irq::{IrqChip, CHIP};
    if gsi == COM1_GSI.load(Ordering::Relaxed) {
        let resched = Kernel::console_rx().1;
        // Edge-triggered: a cause still pending gets a fresh edge.
        azos_console::uart::irq_rearm();
        CHIP.complete(cpu, gsi);
        return resched;
    }

    if let Some(woke) = azos_drv_virtio::virtio::blk::irq(gsi) {
        CHIP.complete(cpu, gsi);
        return woke;
    }

    #[cfg(feature = "virtio-input")]
    if let Some(pushed) = azos_drv_virtio::virtio::input::irq(gsi) {
        CHIP.complete(cpu, gsi);
        return pushed && crate::console_rx_wake();
    }

    #[cfg(feature = "virtio-snd")]
    if let Some(woke) = crate::boot::snd_irq::line(gsi) {
        CHIP.complete(cpu, gsi);
        return woke;
    }

    #[cfg(feature = "ps2")]
    if let Some(pushed) = azos_drv_input::ps2::irq(gsi) {
        CHIP.complete(cpu, gsi);
        return pushed && crate::console_rx_wake();
    }
    if CHIP.owned(gsi) {
        // Masked until the ring-3 owner acknowledges (a level line would
        // otherwise fire again at once).
        CHIP.mask(gsi);
        CHIP.complete(cpu, gsi);
        azos_ipc::irq_dispatch(gsi);
        return true;
    }
    // Level line: acknowledge the device before EOI.
    if azos_drv_virtio::virtio::net::mmio_irq(gsi) {
        CHIP.complete(cpu, gsi);
        return crate::net_msi_wake();
    }

    CHIP.complete(cpu, gsi);
    false
}

/// A nearer sleeper deadline is armed ahead of the next tick.
fn timer_tick() {
    use azos_arch::{Cpu, ARCH};
    let period = TICK_PERIOD.load(Ordering::Relaxed);
    let now = ARCH.now_ticks();
    if period != 0 {
        azos_time::program_at(0, now.wrapping_add(period));
    }
    let ticks = TICK_COUNT.fetch_add(1, Ordering::Release) + 1;
    if let Some(slot) = TICK_PER_HART.get(azos_sched::smp::current_cpu_id()) {
        slot.fetch_add(1, Ordering::Release);
    }

    let hz = azos_arch::timer::TICK_HZ;
    let uptime_ms = (hz >= 1000).then(|| now / (hz / 1000));
    azos_syscall::trap::irq::tick_work::<Kernel, TrapFrame>(now, Some(ticks), uptime_ms);

    if period != 0 {
        if let Some(d) = azos_sched::nearest_timer_deadline() {
            azos_time::arm_if_earlier(d);
        }
    }
}
