// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot decision for H: cpu@0's `riscv,isa`, the policy, then one trap-safe `hstatus` read.

use azos_arch_api::isa::riscv64 as policy;

pub(crate) fn select(dt_declares_h: bool) -> bool {
    azos_arch::ext::hv::probe::select(
        policy::H.allowed(),
        dt_declares_h,
        azos_arch::ext::hv::probe::trap_probe,
    )
}

pub(crate) fn present() -> bool {
    azos_arch::ext::hv::probe::available()
}

/// Sstc as the host timer resolved it (`RV_SSTC`), Smstateen from a trap-safe `hstateen0` read, IMSIC guest files when the host runs AIA (`RV_AIA`). After [`select`].
#[cfg(feature = "hv")]
pub(crate) fn wire(sstc_on: bool) {
    use azos_arch::ext::hv::{inject::{self, Wiring}, probe};
    let h = probe::available();
    let (ids, files) = azos_irq::irqchip::imsic_guest_files();
    let w = Wiring::resolve(h, sstc_on, h && probe::smstateen_probe(), ids, files);
    inject::wire(w);
    if h {
        azos_records::kprintln!("[HV] guest wiring: sstc={} smstateen={} imsic-guest-ids={}",
            w.sstc, w.smstateen, w.guest_ids);
    }
}

#[cfg(feature = "hv")]
pub(crate) fn guest_external(hart: usize) {
    // SAFETY: the interrupt is taken only on a hart that enabled it, and that is only a hart with H and guest files (`Hart::guest_files` of the entry); the handler runs with the interrupts off.
    unsafe {
        azos_arch::ext::hv::inject::sgei_take(hart, |owner| azos_syscall::vm::wake_file_owner(owner.key()));
    }
}
