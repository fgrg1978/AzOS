// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Halt the CPU until an interrupt arrives.
#[inline(always)]
pub fn wfi() {
    unsafe {
        core::arch::asm!("wfi");
    }
}

/// This hart's logical id from `tp` (dense; boot hart is 0), not `mhartid`.
#[inline(always)]
pub fn hart_id() -> usize {
    let id: usize;
    unsafe {
        core::arch::asm!("mv {}, tp", out(reg) id);
    }
    id
}

/// Monotonic `rdtime`. Same timebase `set_timer` programs, so a deadline
/// needs no conversion. Units are platform-defined.
#[inline(always)]
pub fn now_ticks() -> u64 {
    let t: u64;
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)) };
    t
}

/// Does `time` complete without a trap into S-mode? Boot hart, once.
///
/// U-mode reads it when `mcounteren.TM` (firmware) and `scounteren.TM`
/// (this kernel) allow it. A hart with no `time` CSR is answered by OpenSBI
/// from `mtime` in M-mode. What neither serves reaches S-mode as illegal,
/// which this private-`stvec` probe sees.
pub fn time_readable() -> bool {
    // SAFETY: the routine installs its own stvec with interrupts off and
    // restores both; it reads one CSR; no memory.
    unsafe { azos_time_probe() != 0 }
}

// a0 = 1 if `time` read, 0 if it trapped. SIE off, private stvec.
core::arch::global_asm!(
    ".pushsection .text.azos_time_probe, \"ax\"",
    ".globl azos_time_probe",
    ".p2align 2",
    "azos_time_probe:",
    "    csrrci t3, sstatus, 2",
    "    csrr   t1, stvec",
    "    la     t0, 1f",
    "    csrw   stvec, t0",
    "    li     a0, 1",
    "    csrr   t2, time",
    "    csrw   stvec, t1",
    "    andi   t3, t3, 2",
    "    csrs   sstatus, t3",
    "    ret",
    ".p2align 2",
    "1:  li     a0, 0",
    "    csrr   t0, sepc",
    "    addi   t0, t0, 4",
    "    csrw   sepc, t0",
    "    sret",
    ".popsection",
);

unsafe extern "C" {
    fn azos_time_probe() -> usize;
}

#[inline(always)]
pub fn read_satp() -> usize {
    let val: usize;
    unsafe { core::arch::asm!("csrr {}, satp", out(reg) val) };
    val
}

/// Install `val` in `satp` and flush this hart's TLB. Publishes the root first.
#[inline(always)]
pub fn write_satp(val: usize) {
    // percpu-hint: callers run with interrupts off (switch, exec install, boot): the published record and the csrw are one hart
    let hart = hart_id();
    crate::tlb::publish(hart, val);
    // Installed outside `azos_sched::asid::prepare_switch`: the hart's TLB
    // generation is unknown from here on, so its next user switch flushes
    // (Kconfig `TLB_RETAIN`; nothing with it off).
    azos_arch_api::tlb_gen::mark_stale(hart);
    unsafe {
        core::arch::asm!(
            "csrw satp, {}",
            "sfence.vma zero, zero",
            in(reg) val,
            options(nostack)
        );
    }
}

#[inline(always)]
pub fn sfence_vma() {
    unsafe { core::arch::asm!("sfence.vma zero, zero", options(nostack)) };
}

#[inline(always)]
pub fn sfence_vma_addr(vaddr: usize) {
    unsafe { core::arch::asm!("sfence.vma {}, zero", in(reg) vaddr, options(nostack)) };
}

/// Every non-global entry tagged `asid` (`sfence.vma zero, asid`).
#[inline(always)]
pub fn sfence_vma_asid(asid: usize) {
    unsafe { core::arch::asm!("sfence.vma zero, {}", in(reg) asid, options(nostack)) };
}

/// The non-global entry for `vaddr` tagged `asid` (`sfence.vma vaddr, asid`).
#[inline(always)]
pub fn sfence_vma_addr_asid(vaddr: usize, asid: usize) {
    unsafe { core::arch::asm!("sfence.vma {}, {}", in(reg) vaddr, in(reg) asid, options(nostack)) };
}

#[inline(always)]
pub fn read_sstatus() -> usize {
    let val: usize;
    // A compiler barrier on purpose (no `nomem`): `sstatus` holds `SIE`, and
    // no memory access may move across an interrupt-mask change. The
    // `irq-nomem-canary` arm exists only for the gate's `irq order` canary.
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe { core::arch::asm!("csrr {}, sstatus", out(reg) val) };
    #[cfg(feature = "irq-nomem-canary")]
    unsafe { core::arch::asm!("csrr {}, sstatus", out(reg) val, options(nomem, nostack)) };
    val
}

#[inline(always)]
pub fn write_sstatus(val: usize) {
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe { core::arch::asm!("csrw sstatus, {}", in(reg) val, options(nostack)) };
    #[cfg(feature = "irq-nomem-canary")]
    unsafe { core::arch::asm!("csrw sstatus, {}", in(reg) val, options(nomem, nostack)) };
}

#[inline(always)]
pub fn read_stvec() -> usize {
    let val: usize;
    unsafe { core::arch::asm!("csrr {}, stvec", out(reg) val) };
    val
}

#[inline(always)]
pub fn write_stvec(val: usize) {
    unsafe { core::arch::asm!("csrw stvec, {}", in(reg) val, options(nostack)) };
}

#[inline(always)]
pub fn read_sie() -> usize {
    let val: usize;
    unsafe { core::arch::asm!("csrr {}, sie", out(reg) val) };
    val
}

#[inline(always)]
pub fn write_sie(val: usize) {
    unsafe { core::arch::asm!("csrw sie, {}", in(reg) val, options(nostack)) };
}

#[inline(always)]
pub fn write_sscratch(val: usize) {
    unsafe { core::arch::asm!("csrw sscratch, {}", in(reg) val, options(nostack)) };
}

#[inline(always)]
pub fn write_scounteren(val: usize) {
    unsafe { core::arch::asm!("csrw scounteren, {}", in(reg) val, options(nostack)) };
}

/// Clear `sip.SSIP` (bit 1): acknowledge an IPI.
#[inline(always)]
pub fn clear_sip_ssip() {
    unsafe { core::arch::asm!("csrc sip, {}", in(reg) 1usize << 1, options(nostack)) };
}

pub const SSTATUS_SIE: usize = 1 << 1;
pub const SSTATUS_SPIE: usize = 1 << 5;
pub const SSTATUS_SPP: usize = 1 << 8;
/// `sstatus.SUM` (bit 18). Left 0: S-mode faults on every `U=1` PTE.
/// `copy_*` uses the kernel `phys_to_virt` window, so a raw ring-3 VA is
/// what this catches. Same protection as aarch64 `PAN=1`, opposite polarity.
pub const SSTATUS_SUM: usize = 1 << 18;
/// `sstatus.MXR` (bit 19). Left 0: a load from an execute-only page faults.
pub const SSTATUS_MXR: usize = 1 << 19;
/// `sstatus.VS` (bits 10:9): the vector state, Off (0) to Dirty (3).
pub const SSTATUS_VS_MASK: usize = 3 << 9;
/// VS Clean: the vector registers equal the saved state.
pub const SSTATUS_VS_CLEAN: usize = 2 << 9;
const SSTATUS_VS_INITIAL: usize = 1 << 9;
/// `user_fp`'s FS field values, as this file's `usize` CSR words.
const SSTATUS_FS_MASK: usize = crate::user_fp::SSTATUS_FS_MASK as usize;
const SSTATUS_FS_INITIAL: usize = crate::user_fp::SSTATUS_FS_INITIAL as usize;

/// What every hart clears in `sstatus` at its first instruction (`boot.S`),
/// whatever firmware left there: interrupts masked, no access to user pages,
/// no MXR, F/D and vector state Off. `user_fp` turns FS on around its own
/// instructions.
pub const SSTATUS_ENTRY_CLEAR: usize = SSTATUS_SIE
    | SSTATUS_SUM
    | SSTATUS_MXR
    | SSTATUS_FS_MASK
    | SSTATUS_VS_MASK;
/// Then sets: the `rvv` kernel runs vector code (`fp.rs`,
/// `context_switch_rvv.S`) without turning VS on around it, and its vector
/// floating-point instructions need FS on as well.
pub const SSTATUS_ENTRY_SET: usize = if cfg!(feature = "rvv") { SSTATUS_VS_INITIAL | SSTATUS_FS_INITIAL } else { 0 };

/// Sets `sstatus.SUM` for its lifetime (`csrs`/`csrc`, cleared on drop).
pub struct UserAccess;

impl UserAccess {
    #[inline(always)]
    pub fn enable() -> Self {
        unsafe {
            core::arch::asm!("csrs sstatus, {0}", in(reg) SSTATUS_SUM, options(nostack));
        }
        UserAccess
    }
}

impl Drop for UserAccess {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            core::arch::asm!("csrc sstatus, {0}", in(reg) SSTATUS_SUM, options(nostack));
        }
    }
}

pub const SIE_SSIE: usize = 1 << 1;
pub const SIE_STIE: usize = 1 << 5;
pub const SIE_SEIE: usize = 1 << 9;

// Numeric addresses: the `siselect`/`sireg`/`stopei` mnemonics need Ssaia,
// which this build's RUSTFLAGS do not enable. The only caller is `imsic`,
// after the DTB named a `riscv,imsics` group.

/// `siselect`.
pub const CSR_SISELECT: usize = 0x150;
/// `sireg`, the window selected by `siselect`.
pub const CSR_SIREG: usize = 0x151;
/// `stopei`: IMSIC claim.
pub const CSR_STOPEI: usize = 0x15c;

/// Identity field in a `stopei` read.
pub const TOPEI_ID_SHIFT: u32 = 16;
/// Identity mask after the shift (11 bits).
pub const TOPEI_ID_MASK: u32 = 0x7ff;

/// Select the IMSIC register for the next [`read_sireg`] / [`write_sireg`].
/// No handler here writes `siselect` (claim uses `stopei`), so a trap in
/// between leaves the selection intact.
#[inline(always)]
pub fn write_siselect(val: usize) {
    unsafe { core::arch::asm!("csrw 0x150, {}", in(reg) val, options(nostack)) };
}

#[inline(always)]
pub fn read_sireg() -> usize {
    let val: usize;
    unsafe { core::arch::asm!("csrr {}, 0x151", out(reg) val) };
    val
}

#[inline(always)]
pub fn write_sireg(val: usize) {
    unsafe { core::arch::asm!("csrw 0x151, {}", in(reg) val, options(nostack)) };
}

/// `csrrw rd, stopei, x0`: claim. 0 means nothing pending.
#[inline(always)]
pub fn swap_stopei_zero() -> usize {
    let val: usize;
    unsafe { core::arch::asm!("csrrw {}, 0x15c, zero", out(reg) val) };
    val
}
