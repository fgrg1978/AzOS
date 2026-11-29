// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kconfig `A64_PAUTH_PROC_KEYS`: two tasks that each drew their keys as an image does sign the same
//! pointer under the APIA key their EL0 would run with.

use azos_arch::Interrupts;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const PTR: u64 = 0x0000_007f_1234_5670;
const MODIFIER: u64 = 0x5a;

static SIGNED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static OWN_AUTH: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
static DONE: AtomicUsize = AtomicUsize::new(0);

// The user key is live only inside the asm, with interrupts masked; the kernel key is back before
// anything signs or authenticates a return address.
fn sign_under_this_harts_user_key() -> (u64, u64) {
    let saved = azos_arch::ARCH.disable_all();
    let user = &azos_arch::cpu::cfi::AZOS_PAC_USER_APIA[azos_sched::smp::current_cpu_id()];
    let (ulo, uhi) = (user[0].load(Ordering::Relaxed), user[1].load(Ordering::Relaxed));
    let (klo, khi) = azos_arch::cpu::cfi::kernel_key();
    let (signed, back): (u64, u64);
    // SAFETY: FEAT_PAuth (the caller checked the keys are live); no call, load or store between the two key writes.
    unsafe {
        core::arch::asm!(
            ".arch_extension pauth",
            "msr S3_0_C2_C1_0, {ulo}",
            "msr S3_0_C2_C1_1, {uhi}",
            "isb",
            "mov {s}, {p}",
            "pacia {s}, {m}",
            "mov {b}, {s}",
            "autia {b}, {m}",
            "msr S3_0_C2_C1_0, {klo}",
            "msr S3_0_C2_C1_1, {khi}",
            "isb",
            ulo = in(reg) ulo, uhi = in(reg) uhi, klo = in(reg) klo, khi = in(reg) khi,
            p = in(reg) PTR, m = in(reg) MODIFIER, s = out(reg) signed, b = out(reg) back,
            options(nomem, nostack, preserves_flags),
        );
    }
    azos_arch::ARCH.restore(saved);
    (signed, back)
}

fn signer(i: usize) {
    if let Some((slot, _)) = azos_sched::current_task_slot() {
        azos_sched::pac::draw(slot);
        azos_sched::pac::install_current();
    }
    let (signed, back) = sign_under_this_harts_user_key();
    SIGNED[i].store(signed, Ordering::Relaxed);
    OWN_AUTH[i].store(back == PTR && signed != PTR, Ordering::Relaxed);
    DONE.fetch_add(1, Ordering::AcqRel);
}

azos_ktest::ktest_late! {
    fn a64_user_pac_keys_differ_between_processes() {
        if !azos_arch::cpu::cfi::proc_keys_active() {
            return azos_ktest::skip!("needs FEAT_PAuth and A64_PAUTH_PROC_KEYS");
        }
        DONE.store(0, Ordering::Release);
        for i in 0..2 {
            azos_sched::task_create_affinity("pac-signer", signer, i, azos_sched::DEFAULT_PRIORITY, -1);
        }
        crate::ktest::wait("a signer never finished", || DONE.load(Ordering::Acquire) == 2)?;
        if !OWN_AUTH[0].load(Ordering::Relaxed) || !OWN_AUTH[1].load(Ordering::Relaxed) {
            return Err("a task's own key did not sign, or did not authenticate its own pointer");
        }
        // AUTIA passes only when the word's PAC equals the one its key computes for the same pointer
        // and modifier: unequal words mean each fails under the other's key.
        if SIGNED[0].load(Ordering::Relaxed) == SIGNED[1].load(Ordering::Relaxed) {
            return Err("two tasks with keys of their own signed a pointer to the same word");
        }
        Ok(())
    }
}
