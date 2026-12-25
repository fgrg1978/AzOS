// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Registers every CPU must hold as the boot CPU decided, read back on each CPU.

use core::sync::atomic::{AtomicUsize, Ordering};

static RAN: AtomicUsize = AtomicUsize::new(0);
static GOOD: AtomicUsize = AtomicUsize::new(0);

const TCR: usize = 0;
const BHB: usize = 1;
const BHB_GUEST_EXIT: usize = 2;

fn holds(check: usize) -> bool {
    use azos_arch::ext::mitigations as m;
    if check == TCR {
        return azos_arch::sysregs::read_tcr_el1() == azos_arch::mmu::setup::TCR_BOOT_VALUE.load(Ordering::Acquire);
    }
    let pol = m::policies();
    let r = m::decide(&m::probe_with_firmware(&pol), &pol);
    match check {
        BHB_GUEST_EXIT => {
            use azos_arch::firmware::{conduit, Conduit};
            let k = m::AZOS_BHB_K.load(Ordering::Acquire);
            m::guest_exit_word() == m::guest_exit_word_with(r.bhb_clear, r.fw_v2, conduit() == Conduit::Smc, k)
        }
        _ => {
            let vbar: usize;
            // SAFETY: reads a register.
            unsafe { core::arch::asm!("mrs {0}, VBAR_EL1", out(reg) vbar, options(nomem, nostack, preserves_flags)) };
            let k_ok = match r.bhb_clear {
                m::BhbClear::Loop(k) => m::AZOS_BHB_K.load(Ordering::Acquire) >= k as u64,
                _ => true,
            };
            vbar == crate::boot_hooks::vectors_for(&r) && k_ok
        }
    }
}

fn readback(check: usize) {
    if holds(check) {
        GOOD.fetch_add(1, Ordering::AcqRel);
    }
    RAN.fetch_add(1, Ordering::AcqRel);
}

fn on_every_cpu(check: usize) -> Result<usize, &'static str> {
    RAN.store(0, Ordering::Release);
    GOOD.store(0, Ordering::Release);
    let cpus = azos_percpu::nr_cpu_ids();
    for cpu in 0..cpus {
        azos_sched::task_create_affinity("a64-readback", readback, check, azos_sched::DEFAULT_PRIORITY, cpu as i8);
    }
    crate::ktest::wait("a CPU did not read its registers back", || RAN.load(Ordering::Acquire) == cpus)?;
    Ok(cpus - GOOD.load(Ordering::Acquire))
}

azos_ktest::ktest_late! {
    fn a64_tcr_is_the_boot_value_on_every_cpu() {
        if on_every_cpu(TCR)? != 0 {
            return Err("a CPU runs a TCR_EL1 other than TCR_BOOT_VALUE");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn a64_bhb_clear_is_installed_on_every_cpu() {
        if on_every_cpu(BHB)? != 0 {
            return Err("a CPU's VBAR_EL1 is not the vector table its Spectre-BHB verdict needs");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn a64_bhb_guest_exit_clear_on_every_cpu() {
        if on_every_cpu(BHB_GUEST_EXIT)? != 0 {
            return Err("a CPU's guest exits to EL2 do not run the Spectre-BHB clear its EL0 entries run");
        }
        Ok(())
    }
}
