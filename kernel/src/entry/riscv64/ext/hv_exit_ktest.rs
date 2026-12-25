// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A guest whose caller-saved registers hold a pattern stops at its first instruction, an `ecall`; the host stores
//! those registers the instruction after `azos_hv_enter` returns. Both stages Bare and nothing delegated, so the
//! guest runs from a host frame and every trap comes back. Canary `rv-guest-exit-canary`: not ok.

use azos_arch::ext::hv::{csr, enter::GuestFrame, gstage, probe, sbi};
use azos_arch::ArchPlatform;
use azos_arch_api::Interrupts;
use azos_mm::{addr, pmm};

const PATTERN: u64 = 0xa5a5_5a5a_0bad_f00d;
/// a1-a7, t1-t6: what the exit clears, in the probe's store order.
const CLEARED: [usize; 13] = [11, 12, 13, 14, 15, 16, 17, 6, 7, 28, 29, 30, 31];
const ECALL: u32 = 0x0000_0073;

core::arch::global_asm!(
    ".pushsection .text.rv_hv_exit_probe, \"ax\"",
    ".globl rv_hv_exit_probe",
    ".p2align 2",
    // rv_hv_exit_probe(a0 = &mut GuestFrame, a1 = &mut [u64; 13]).
    "rv_hv_exit_probe:",
    "    addi   sp, sp, -64",
    "    sd     ra,  0(sp)",
    "    sd     s0,  8(sp)",
    "    mv     s0, a1",
    "    csrrw  t0, {hgatp}, zero",
    "    sd     t0, 16(sp)",
    "    csrrw  t0, {vsatp}, zero",
    "    sd     t0, 24(sp)",
    "    csrrw  t0, {hedeleg}, zero",
    "    sd     t0, 32(sp)",
    "    csrrw  t0, {hideleg}, zero",
    "    sd     t0, 40(sp)",
    "    csrrw  t0, {hvip}, zero",
    "    sd     t0, 48(sp)",
    "    .word  {gvma}",
    "    .word  {vvma}",
    "    call   azos_hv_enter",
    "    sd     a1,  0(s0)",
    "    sd     a2,  8(s0)",
    "    sd     a3, 16(s0)",
    "    sd     a4, 24(s0)",
    "    sd     a5, 32(s0)",
    "    sd     a6, 40(s0)",
    "    sd     a7, 48(s0)",
    "    sd     t1, 56(s0)",
    "    sd     t2, 64(s0)",
    "    sd     t3, 72(s0)",
    "    sd     t4, 80(s0)",
    "    sd     t5, 88(s0)",
    "    sd     t6, 96(s0)",
    "    ld     t0, 16(sp)",
    "    csrw   {hgatp}, t0",
    "    ld     t0, 24(sp)",
    "    csrw   {vsatp}, t0",
    "    ld     t0, 32(sp)",
    "    csrw   {hedeleg}, t0",
    "    ld     t0, 40(sp)",
    "    csrw   {hideleg}, t0",
    "    ld     t0, 48(sp)",
    "    csrw   {hvip}, t0",
    "    .word  {gvma}",
    "    .word  {vvma}",
    "    ld     ra,  0(sp)",
    "    ld     s0,  8(sp)",
    "    addi   sp, sp, 64",
    "    ret",
    ".popsection",
    hgatp = const csr::HGATP,
    vsatp = const csr::VSATP,
    hedeleg = const csr::HEDELEG,
    hideleg = const csr::HIDELEG,
    hvip = const csr::HVIP,
    gvma = const gstage::hfence_gvma_word(0, 0),
    vvma = const sbi::hfence_vvma_word(0, 0),
);

unsafe extern "C" {
    fn rv_hv_exit_probe(frame: *mut GuestFrame, out: *mut [u64; 13]);
}

azos_ktest::ktest_late! {
    fn rv_guest_exit_zeroes_regs() {
        if !probe::available() {
            return azos_ktest::skip!("no H on this hart");
        }
        let code = pmm::alloc_page().map_err(|_| "no frame")?.as_usize();
        // SAFETY: a fresh frame in the kernel's RAM map; the guest fetches it through Bare stages.
        unsafe { core::ptr::write(addr::phys_to_virt(code) as *mut u32, ECALL) };
        azos_arch::ARCH.icache_sync_all();
        let mut frame = GuestFrame::new(code as u64, azos_arch::ext::hv::guest::VM_HSTATUS);
        for r in CLEARED {
            frame.gpr[r] = PATTERN;
        }
        let mut seen = [PATTERN; 13];
        let irq = azos_arch::ARCH.disable_all();
        // SAFETY: H is on (`probe::available`); interrupts stay off, so the CSRs the probe zeroes and puts back are this hart's; the guest owns no FP and runs one `ecall` from a frame this test holds.
        unsafe { rv_hv_exit_probe(&mut frame, &mut seen) };
        azos_arch::ARCH.restore(irq);
        pmm::free_page(addr::PhysAddr::new(code));
        if frame.scause != csr::EXC_ECALL_VS {
            return Err("the guest did not stop at its ecall");
        }
        if CLEARED.iter().any(|&r| frame.gpr[r] != PATTERN) {
            return Err("the exit did not save the guest's registers");
        }
        match seen.iter().position(|&v| v != 0) {
            None => Ok(()),
            Some(_) => Err("a guest register reached the host after the exit"),
        }
    }
}
