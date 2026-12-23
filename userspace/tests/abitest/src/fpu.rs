// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-task FP/vector state across switches and syscalls (aarch64 NEON, x86_64 SSE).

use crate::*;
use core::sync::atomic::{AtomicU64, Ordering as AO};

// A task's first FP instruction after a switch-in traps (CPACR_EL1.FPEN) and loads that task's state. The state is saved on switch-out only if the task used FP since it came in. The kernel's aarch64 dispatcher reads x8.
// arch-only: the syscall number the FP probes (aarch64, x86_64) issue raw.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const NEON_SYS_YIELD: u64 = 11;

/// Fill V0-V31 with `p + n` in both lanes and FPCR with `fpcr`, make one
/// syscall (`nr`, with `a0` and `a1`: a yield), then read everything back. One asm block,
/// so nothing but the kernel can touch the registers in between. Returns
/// (syscall x0, OR of every lane's difference from its expected value, 0
/// when FPCR also read back unchanged).
#[cfg(target_arch = "aarch64")]
fn neon_fill_syscall_check(p: u64, fpcr: u64, nr: u64, a0: u64, a1: u64) -> (isize, u64) {
    let rc: isize;
    let mut acc: u64 = 0;
    unsafe {
        core::arch::asm!(
            "msr FPCR, {fpcr}",
            "add x10, {p}, #0", "dup v0.2d, x10",
            "add x10, {p}, #1", "dup v1.2d, x10",
            "add x10, {p}, #2", "dup v2.2d, x10",
            "add x10, {p}, #3", "dup v3.2d, x10",
            "add x10, {p}, #4", "dup v4.2d, x10",
            "add x10, {p}, #5", "dup v5.2d, x10",
            "add x10, {p}, #6", "dup v6.2d, x10",
            "add x10, {p}, #7", "dup v7.2d, x10",
            "add x10, {p}, #8", "dup v8.2d, x10",
            "add x10, {p}, #9", "dup v9.2d, x10",
            "add x10, {p}, #10", "dup v10.2d, x10",
            "add x10, {p}, #11", "dup v11.2d, x10",
            "add x10, {p}, #12", "dup v12.2d, x10",
            "add x10, {p}, #13", "dup v13.2d, x10",
            "add x10, {p}, #14", "dup v14.2d, x10",
            "add x10, {p}, #15", "dup v15.2d, x10",
            "add x10, {p}, #16", "dup v16.2d, x10",
            "add x10, {p}, #17", "dup v17.2d, x10",
            "add x10, {p}, #18", "dup v18.2d, x10",
            "add x10, {p}, #19", "dup v19.2d, x10",
            "add x10, {p}, #20", "dup v20.2d, x10",
            "add x10, {p}, #21", "dup v21.2d, x10",
            "add x10, {p}, #22", "dup v22.2d, x10",
            "add x10, {p}, #23", "dup v23.2d, x10",
            "add x10, {p}, #24", "dup v24.2d, x10",
            "add x10, {p}, #25", "dup v25.2d, x10",
            "add x10, {p}, #26", "dup v26.2d, x10",
            "add x10, {p}, #27", "dup v27.2d, x10",
            "add x10, {p}, #28", "dup v28.2d, x10",
            "add x10, {p}, #29", "dup v29.2d, x10",
            "add x10, {p}, #30", "dup v30.2d, x10",
            "add x10, {p}, #31", "dup v31.2d, x10",
            "blr {entry}",
            "mrs x12, FPCR",
            "eor x12, x12, {fpcr}",
            "orr {acc}, {acc}, x12",
            "add x12, {p}, #0", "mov x10, v0.d[0]", "mov x11, v0.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #1", "mov x10, v1.d[0]", "mov x11, v1.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #2", "mov x10, v2.d[0]", "mov x11, v2.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #3", "mov x10, v3.d[0]", "mov x11, v3.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #4", "mov x10, v4.d[0]", "mov x11, v4.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #5", "mov x10, v5.d[0]", "mov x11, v5.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #6", "mov x10, v6.d[0]", "mov x11, v6.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #7", "mov x10, v7.d[0]", "mov x11, v7.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #8", "mov x10, v8.d[0]", "mov x11, v8.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #9", "mov x10, v9.d[0]", "mov x11, v9.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #10", "mov x10, v10.d[0]", "mov x11, v10.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #11", "mov x10, v11.d[0]", "mov x11, v11.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #12", "mov x10, v12.d[0]", "mov x11, v12.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #13", "mov x10, v13.d[0]", "mov x11, v13.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #14", "mov x10, v14.d[0]", "mov x11, v14.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #15", "mov x10, v15.d[0]", "mov x11, v15.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #16", "mov x10, v16.d[0]", "mov x11, v16.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #17", "mov x10, v17.d[0]", "mov x11, v17.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #18", "mov x10, v18.d[0]", "mov x11, v18.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #19", "mov x10, v19.d[0]", "mov x11, v19.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #20", "mov x10, v20.d[0]", "mov x11, v20.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #21", "mov x10, v21.d[0]", "mov x11, v21.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #22", "mov x10, v22.d[0]", "mov x11, v22.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #23", "mov x10, v23.d[0]", "mov x11, v23.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #24", "mov x10, v24.d[0]", "mov x11, v24.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #25", "mov x10, v25.d[0]", "mov x11, v25.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #26", "mov x10, v26.d[0]", "mov x11, v26.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #27", "mov x10, v27.d[0]", "mov x11, v27.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #28", "mov x10, v28.d[0]", "mov x11, v28.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #29", "mov x10, v29.d[0]", "mov x11, v29.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #30", "mov x10, v30.d[0]", "mov x11, v30.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "add x12, {p}, #31", "mov x10, v31.d[0]", "mov x11, v31.d[1]",
            "eor x10, x10, x12", "eor x11, x11, x12", "orr {acc}, {acc}, x10", "orr {acc}, {acc}, x11",
            "msr FPCR, xzr",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            p = inout(reg) p => _,
            fpcr = inout(reg) fpcr => _,
            acc = inout(reg) acc,
            inout("x0") a0 as isize => rc,
            in("x1") a1,
            in("x2") 0u64, in("x3") 0u64, in("x4") 0u64, in("x5") 0u64,
            in("x8") nr,
            out("x10") _, out("x11") _, out("x12") _,
            out("v0") _,
            out("v1") _,
            out("v2") _,
            out("v3") _,
            out("v4") _,
            out("v5") _,
            out("v6") _,
            out("v7") _,
            out("v8") _,
            out("v9") _,
            out("v10") _,
            out("v11") _,
            out("v12") _,
            out("v13") _,
            out("v14") _,
            out("v15") _,
            out("v16") _,
            out("v17") _,
            out("v18") _,
            out("v19") _,
            out("v20") _,
            out("v21") _,
            out("v22") _,
            out("v23") _,
            out("v24") _,
            out("v25") _,
            out("v26") _,
            out("v27") _,
            out("v28") _,
            out("v29") _,
            out("v30") _,
            out("v31") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x13") _,
            lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
    }
    (rc, acc)
}

/// One task's share of `check_neon_state_is_per_task`: `rounds` yields, each
/// with a fresh pattern derived from `seed`. Returns the number of rounds in
/// which any V register (or FPCR) came back changed.
#[cfg(target_arch = "aarch64")]
fn neon_task_rounds(seed: u64, fpcr: u64, rounds: u64) -> u64 {
    let mut bad = 0;
    for r in 0..rounds {
        let (_, acc) = neon_fill_syscall_check(seed ^ (r << 8), fpcr, NEON_SYS_YIELD, 0, 0);
        if acc != 0 {
            bad += 1;
        }
    }
    bad
}

/// The threads of [`check_neon_state_is_per_task`]: the rounds in which each
/// saw a register change, `u64::MAX` until it finished.
#[cfg(target_arch = "aarch64")]
static NEON_BAD: [AtomicU64; 3] = [const { AtomicU64::new(u64::MAX) }; 3];

/// One thread of [`check_neon_state_is_per_task`]: thread `k` fills its own
/// pattern and an FPCR rounding mode of its own.
#[cfg(target_arch = "aarch64")]
extern "C" fn neon_thread(_z: u64, _stack: u64, k: u64) -> ! {
    let seed = 0x5EED_0000_0000_0000 | ((k + 1) << 40);
    NEON_BAD[k as usize].store(neon_task_rounds(seed, (k + 1) << 22, 300), AO::Release);
    sys::thread_exit(0)
}

/// Four tasks (this one + three threads) each fill V0-V31/FPCR with their own
/// values and yield, 300 times, checking every register after every yield.
/// With lazy FP a task's values survive only if the kernel saves them when
/// another FP-using task takes the registers and loads them back on its next
/// first use; a skipped save or restore makes some task read another's
/// values. On `-smp 1` all four share one hart, so they necessarily take the
/// registers from each other.
#[cfg(target_arch = "aarch64")]
pub(crate) fn check_neon_state_is_per_task() {
    const ROUNDS: u64 = 300;
    const THREADS: usize = 3;
    // FPCR RMode (bits 23:22) differs per task, so FPCR is per-task too.
    let mut made = 0;
    for k in 0..THREADS {
        NEON_BAD[k].store(u64::MAX, AO::Release);
        T_CTID[k].store(u32::MAX, AO::Release);
        if t_start(neon_thread, k, k as u64) > 0 {
            made += 1;
        }
    }
    expect_eq(b"neon: start three FP-using threads", made, THREADS as isize);
    let own_bad = neon_task_rounds(0x5EED_0000_0000_0000, 0, ROUNDS);
    let mut thread_bad: isize = 0;
    let mut joined = 0;
    for k in 0..THREADS {
        if t_join(k) {
            joined += 1;
            let bad = NEON_BAD[k].load(AO::Acquire);
            thread_bad += if bad == u64::MAX { 1 } else { bad as isize };
        }
    }
    expect_eq(b"neon: all three threads joined", joined, THREADS as isize);
    expect_eq(b"neon: parent's V0-V31/FPCR survived 300 yields", own_bad as isize, 0);
    expect_eq(b"neon: threads' V0-V31/FPCR survived 300 yields each", thread_bad, 0);
}

/// Load XMM0-XMM15 with `p + n` in both quadwords and MXCSR with the
/// default plus `rc` (rounding control, bits 14:13), make one syscall (`nr`,
/// with `a0` and `a1`: a yield), then store everything back. One asm block, so nothing
/// but the kernel can touch the registers in between. Returns (rax, OR of
/// every quadword's difference from its expected value, and MXCSR's).
// arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
#[cfg(target_arch = "x86_64")]
fn sse_fill_syscall_check(p: u64, rc: u32, nr: u64, a0: u64, a1: u64) -> (isize, u64) {
    const MXCSR_DEFAULT: u32 = 0x1F80;
    // Past the XMM words: the MXCSR to load, then the default to put back. The argument registers the call
    // does not name are zero, so the block has three registers left for its pointers.
    let input: [u64; 34] = core::array::from_fn(|k| match k {
        32 => u64::from(MXCSR_DEFAULT | rc),
        33 => u64::from(MXCSR_DEFAULT),
        _ => p + (k / 2) as u64,
    });
    let mut output = [0u64; 33];
    let rv: isize;
    unsafe {
        core::arch::asm!(
            "ldmxcsr [{i} + 256]",
            "movdqu xmm0, [{i} + 0]",
            "movdqu xmm1, [{i} + 16]",
            "movdqu xmm2, [{i} + 32]",
            "movdqu xmm3, [{i} + 48]",
            "movdqu xmm4, [{i} + 64]",
            "movdqu xmm5, [{i} + 80]",
            "movdqu xmm6, [{i} + 96]",
            "movdqu xmm7, [{i} + 112]",
            "movdqu xmm8, [{i} + 128]",
            "movdqu xmm9, [{i} + 144]",
            "movdqu xmm10, [{i} + 160]",
            "movdqu xmm11, [{i} + 176]",
            "movdqu xmm12, [{i} + 192]",
            "movdqu xmm13, [{i} + 208]",
            "movdqu xmm14, [{i} + 224]",
            "movdqu xmm15, [{i} + 240]",
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            "movdqu [{o} + 0], xmm0",
            "movdqu [{o} + 16], xmm1",
            "movdqu [{o} + 32], xmm2",
            "movdqu [{o} + 48], xmm3",
            "movdqu [{o} + 64], xmm4",
            "movdqu [{o} + 80], xmm5",
            "movdqu [{o} + 96], xmm6",
            "movdqu [{o} + 112], xmm7",
            "movdqu [{o} + 128], xmm8",
            "movdqu [{o} + 144], xmm9",
            "movdqu [{o} + 160], xmm10",
            "movdqu [{o} + 176], xmm11",
            "movdqu [{o} + 192], xmm12",
            "movdqu [{o} + 208], xmm13",
            "movdqu [{o} + 224], xmm14",
            "movdqu [{o} + 240], xmm15",
            "stmxcsr [{o} + 256]",
            "ldmxcsr [{i} + 264]",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            i = in(reg) input.as_ptr(),
            o = in(reg) output.as_mut_ptr(),
            inlateout("rax") nr as isize => rv,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") 0u64, in("r10") 0u64, in("r8") 0u64, in("r9") 0u64,
            // Not late: `syscall` writes them, and the pointers above are
            // read after it.
            out("rcx") _,
            out("r11") _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            out("xmm7") _,
            out("xmm8") _,
            out("xmm9") _,
            out("xmm10") _,
            out("xmm11") _,
            out("xmm12") _,
            out("xmm13") _,
            out("xmm14") _,
            out("xmm15") _,
            out("r12") _,
            options(nostack),
        );
    }
    let acc = output.iter().zip(&input).fold(0, |acc, (o, i)| acc | (o ^ i));
    (rv, acc)
}

/// `rounds` yields, each after loading XMM0-XMM15/MXCSR with a fresh
/// pattern derived from `seed`; the rounds in which anything came back
/// changed.
// arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
#[cfg(target_arch = "x86_64")]
fn sse_task_rounds(seed: u64, rc: u32, rounds: u64) -> u64 {
    (0..rounds).filter(|r| sse_fill_syscall_check(seed ^ (r << 8), rc, NEON_SYS_YIELD, 0, 0).1 != 0).count() as u64
}

/// The threads of [`check_sse_state_is_per_task`]: the rounds in which each
/// saw a register change, `u64::MAX` until it finished.
// arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
#[cfg(target_arch = "x86_64")]
static SSE_BAD: [AtomicU64; 3] = [const { AtomicU64::new(u64::MAX) }; 3];

/// One thread of [`check_sse_state_is_per_task`]: thread `k` loads its own
/// pattern and an MXCSR rounding mode of its own.
// arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
#[cfg(target_arch = "x86_64")]
extern "C" fn sse_thread(_z: u64, _stack: u64, k: u64) -> ! {
    let seed = 0x5EED_0000_0000_0000 | ((k + 1) << 40);
    SSE_BAD[k as usize].store(sse_task_rounds(seed, ((k + 1) as u32) << 13, 300), AO::Release);
    sys::thread_exit(0)
}

/// Four tasks (this one and three threads) each load their own XMM0-XMM15
/// and MXCSR rounding mode and yield 300 times, checking every register
/// after every yield: a save or restore the switch skipped shows up as
/// another task's values.
// arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
#[cfg(target_arch = "x86_64")]
pub(crate) fn check_sse_state_is_per_task() {
    const ROUNDS: u64 = 300;
    const THREADS: usize = 3;
    let mut made = 0;
    for k in 0..THREADS {
        SSE_BAD[k].store(u64::MAX, AO::Release);
        T_CTID[k].store(u32::MAX, AO::Release);
        if t_start(sse_thread, k, k as u64) > 0 {
            made += 1;
        }
    }
    expect_eq(b"sse: start three FP-using threads", made, THREADS as isize);
    let own_bad = sse_task_rounds(0x5EED_0000_0000_0000, 0, ROUNDS);
    let mut thread_bad: isize = 0;
    let mut joined = 0;
    for k in 0..THREADS {
        if t_join(k) {
            joined += 1;
            let bad = SSE_BAD[k].load(AO::Acquire);
            thread_bad += if bad == u64::MAX { 1 } else { bad as isize };
        }
    }
    expect_eq(b"sse: all three threads joined", joined, THREADS as isize);
    expect_eq(b"sse: parent's XMM0-XMM15/MXCSR survived 300 yields", own_bad as isize, 0);
    expect_eq(b"sse: threads' XMM0-XMM15/MXCSR survived 300 yields each", thread_bad, 0);
}
