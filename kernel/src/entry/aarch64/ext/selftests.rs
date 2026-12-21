// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot self-tests. The tick bound is not taken from `period_ticks`.

use core::sync::atomic::Ordering as AOrdering;
use azos_records::kprintln;
#[cfg(feature = "boot-selftests")]
use azos_arch::{timer as arch_timer, Cpu, ARCH};
#[cfg(feature = "boot-selftests")]
use crate::boot_hooks::AARCH64_SCHED_HZ;

#[inline(always)]
pub(crate) fn boot_selftests() {
    #[cfg(feature = "boot-selftests")]
    interrupt_selftests();
    translation_readbacks();
}

#[cfg(feature = "boot-selftests")]
#[inline(always)]
fn interrupt_selftests() {
    let live_hz = arch_timer::freq_hz();
    let selftest_x0: u64;
    unsafe {
        core::arch::asm!(
            "mov x0, #0",
            "svc #0",
            "mov {0}, x0",
            out(reg) selftest_x0,
            out("x0") _,
            options(nostack),
        );
    }
    if selftest_x0 == crate::entry::aarch64::SELFTEST_SVC_REPLY {
        kprintln!("[TRAP] svc #0 self-test: PASS (returned, x0={:#x})", selftest_x0);
    } else {
        azos_records::kerr!("[TRAP] FAILED: svc #0 self-test — expected x0={:#x}, got {:#x}",
            crate::entry::aarch64::SELFTEST_SVC_REPLY, selftest_x0);
    }

    // A bound from `period_ticks` would pass a wrong period. `a64clk-ppi-canary`.
    const TICK_TARGET: u64 = 5;
    const EXPECTED_MS: u64 = 1000 * TICK_TARGET / AARCH64_SCHED_HZ;
    let ticks_before = crate::entry::aarch64::TICK_COUNT.load(AOrdering::Acquire);
    let target = ticks_before + TICK_TARGET;
    let start_cntvct = ARCH.now_ticks();
    let hard_timeout_ticks = live_hz.saturating_mul(2); // 2 s, not from `period_ticks`.
    let deadline_cntvct = start_cntvct.wrapping_add(hard_timeout_ticks);
    loop {
        let now_count = crate::entry::aarch64::TICK_COUNT.load(AOrdering::Acquire);
        if now_count >= target { break; }
        if ARCH.now_ticks() >= deadline_cntvct { break; }
        ARCH.wait_for_interrupt();
    }
    let ticks_after = crate::entry::aarch64::TICK_COUNT.load(AOrdering::Acquire);
    let elapsed_cntvct = ARCH.now_ticks().wrapping_sub(start_cntvct);
    let elapsed_ms = if live_hz == 0 { 0 } else { elapsed_cntvct * 1000 / live_hz };
    // 4x either way: a 16x frequency mixup or a re-arm-after-EOI storm falls outside it.
    if ticks_after < target {
        azos_records::kerr!("[TIMER] FAILED: only {} of {} ticks arrived in {} ms (expected ~{} ms)",
            ticks_after - ticks_before, TICK_TARGET, elapsed_ms, EXPECTED_MS);
    } else if elapsed_ms < EXPECTED_MS / 4 || elapsed_ms > EXPECTED_MS * 4 {
        azos_records::kerr!("[TIMER] FAILED: {} ticks arrived in {} ms, expected ~{} ms \
                   (period computed wrong, or re-arming too fast/slow)",
            ticks_after - ticks_before, elapsed_ms, EXPECTED_MS);
    } else {
        kprintln!("[TIMER] ticks: {} in {} ms (target {}, expected ~{} ms)",
            ticks_after - ticks_before, elapsed_ms, TICK_TARGET, EXPECTED_MS);
    }

    let probe_deadline = ARCH.now_ticks().wrapping_add(live_hz.saturating_mul(2));
    let (v8_lo, v8_hi, local_ticks) =
        crate::entry::aarch64::irq::fp_survives_interrupt_probe(
            TICK_TARGET, azos_arch::timer::ticks_to_counter(probe_deadline));
    let pattern = crate::entry::aarch64::FP_PROBE_PATTERN;
    match azos_arch::ext::boot_checks::simd_result(local_ticks, TICK_TARGET, [v8_lo, v8_hi], pattern) {
        Ok(()) => kprintln!("[TRAP] FP/SIMD survives interrupt: PASS (v8=[{:#x},{:#x}])", v8_hi, v8_lo),
        Err(reason) => azos_records::kerr!("[TRAP] FAILED: FP/SIMD {} after {} local ticks, v8=[{:#x},{:#x}], expected {:#x}",
            reason, local_ticks, v8_hi, v8_lo, pattern),
    }

    let (probed, took_own_stack) = crate::entry::aarch64::irq_stack_probe_result();
    if probed && took_own_stack {
        kprintln!("[AARCH64-IRQSTACK] hart 0 handles interrupts on its own stack");
    } else if probed {
        azos_records::kerr!("[AARCH64-IRQSTACK] FAILED: hart 0 handled an interrupt off its own IRQ stack");
    } else {
        azos_records::kerr!("[AARCH64-IRQSTACK] FAILED: no interrupt was observed to probe");
    }
    if !crate::aarch64_irq_stack_intact() {
        azos_records::kerr!("[AARCH64-IRQSTACK] FAILED: hart 0's IRQ-stack magic word was \
                   overwritten (overflow)");
    }
}

#[inline(always)]
fn translation_readbacks() {
    let ttbr1_boot = azos_arch::mmu::setup::TTBR1_BOOT_VALUE.load(AOrdering::Acquire);
    let tcr_boot = azos_arch::mmu::setup::TCR_BOOT_VALUE.load(AOrdering::Acquire);
    let t0sz = azos_arch::mmu::tcr_t0sz(tcr_boot);
    let t1sz = azos_arch::mmu::tcr_t1sz(tcr_boot);
    let ttbr1_now = azos_arch::sysregs::read_ttbr1_el1();
    let (canary_low, canary_high, canary_match) = crate::entry::aarch64::ttbr1_alias_verify();
    kprintln!("[AARCH64-TTBR1] T0SZ={} T1SZ={} TTBR1_EL1={:#x} \
               KERNEL_VA_OFFSET={:#x}",
        t0sz, t1sz, ttbr1_boot, azos_arch::mmu::KERNEL_VA_OFFSET);
    // 25 (39-bit halves) at a 4 or 16 KiB granule, 16 (48-bit) at 64 KiB:
    // the input range this build's granule walks in three levels.
    let want_tsz = azos_arch::mmu::GRANULE.tsz();
    if t0sz != want_tsz || t1sz != want_tsz {
        azos_records::kerr!("[AARCH64-TTBR1] FAILED: expected T0SZ=T1SZ={} ({}-bit \
                   halves), read T0SZ={} T1SZ={}", want_tsz, 64 - want_tsz, t0sz, t1sz);
    } else if ttbr1_boot == 0 {
        azos_records::kerr!("[AARCH64-TTBR1] FAILED: TTBR1_EL1 read back 0 — \
                   enable_ttbr1_alias did not run or did not publish it");
    } else if !canary_match {
        azos_records::kerr!("[AARCH64-TTBR1] FAILED: alias read mismatch — low={:#x} \
                   high={:#x}, expected both == {:#x}",
            canary_low, canary_high, crate::entry::aarch64::TTBR1_ALIAS_CANARY);
    } else if ttbr1_now as usize & !0xFFF != azos_mm::vmm::kernel_pagetable() {
        // A TTBR1 still holding the boot alias is a flat 1 GiB map with no W^X.
        azos_records::kerr!("[AARCH64-TTBR1] FAILED: TTBR1_EL1 is not the kernel page table — \
                   kernel PT {:#x}, TTBR1 {:#x} (boot alias was {:#x})",
                  azos_mm::vmm::kernel_pagetable(), ttbr1_now, ttbr1_boot);
    } else {
        kprintln!("[AARCH64-TTBR1] kernel runs in the upper half: alias low={:#x} \
                   high={:#x} match, TTBR1_EL1 = kernel PT {:#x}",
                  canary_low, canary_high, ttbr1_now);
    }

    // TG0 bits [15:14] and TG1 [31:30] use different encodings. Read from the live TCR_EL1.
    {
        let tcr = azos_arch::sysregs::read_tcr_el1();
        let tg0_kib = match (tcr >> 14) & 0b11 { 0b00 => 4, 0b10 => 16, 0b01 => 64, _ => 0 };
        let tg1_kib = match (tcr >> 30) & 0b11 { 0b10 => 4, 0b01 => 16, 0b11 => 64, _ => 0 };
        let g = azos_arch::mmu::GRANULE;
        let want_kib = g.page_size() / 1024;
        let kpt = azos_mm::vmm::kernel_pagetable();
        let tables = azos_mm::vmm::table_frames(kpt);
        let verdict = if tg0_kib == want_kib && tg1_kib == want_kib { "ok" } else { "MISMATCH" };
        kprintln!("[AARCH64-GRANULE] {}: TG0={} KiB TG1={} KiB (built for {} KiB), \
                   T0SZ={} T1SZ={}, root {} entries, level-1 block {} KiB; \
                   kernel page tables: {} frames = {} KiB",
            verdict, tg0_kib, tg1_kib, want_kib,
            azos_arch::mmu::tcr_t0sz(tcr), azos_arch::mmu::tcr_t1sz(tcr),
            g.root_entries(), g.level_size(1) / 1024,
            tables, tables * g.page_size() / 1024);
    }

    let tcr_live = azos_arch::sysregs::read_tcr_el1();
    let ips = azos_arch::mmu::tcr_ips(tcr_live);
    let as_bit = azos_arch::mmu::tcr_as(tcr_live);
    kprintln!("[AARCH64-TCR] IPS={} AS={}", ips, as_bit);
    // PARange 0 keeps IPS=0. ASIDBits 0 makes `AS` RES0. Both read back 0.
    let mmfr0 = azos_arch::sysregs::read_id_aa64mmfr0_el1();
    let pa_range = mmfr0 & 0xF;
    let asid16 = (mmfr0 >> 4) & 0xF == 0b0010;
    if ips == 0 && pa_range != 0 {
        azos_records::kerr!("[AARCH64-TCR] FAILED: IPS=0 but PARange={} — TCR_EL1 still describes \
                   32-bit physical addresses only", pa_range);
    }
    if as_bit == 0 && asid16 {
        azos_records::kerr!("[AARCH64-TCR] FAILED: AS=0 on a CPU with 16-bit ASIDs — TCR_EL1 still \
                   selects an 8-bit ASID");
    }
}

/// Boot-only, before any user task. The one kernel FP use outside save/restore.
#[inline(never)]
pub(crate) fn fp_self_check(a_bits: u64, b_bits: u64) -> u64 {
    let out: u64;
    unsafe {
        core::arch::asm!(
            ".arch_extension fp",
            "fmov d0, {a}",
            "fmov d1, {b}",
            "fmul d0, d0, d0",
            "fadd d0, d0, d1",
            "fmov {out}, d0",
            a = in(reg) a_bits,
            b = in(reg) b_bits,
            out = lateout(reg) out,
            options(nomem, nostack),
        );
    }
    out
}
