// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARMv8-A system-register helpers for the arch-api impls.

/// `DAIF` mask bits. Set means masked, the opposite of x86 and RISC-V.
pub const DAIF_D: u64 = 1 << 9;
pub const DAIF_A: u64 = 1 << 8;
pub const DAIF_I: u64 = 1 << 7;
pub const DAIF_F: u64 = 1 << 6;

pub const DAIF_MASK_ALL: u64 = DAIF_D | DAIF_A | DAIF_I | DAIF_F;

/// Context synchronization: what follows sees every earlier system register write. Not `nomem`: no access moves across it.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn isb() {
    // SAFETY: a barrier; it writes no register or memory.
    unsafe { core::arch::asm!("isb", options(nostack, preserves_flags)) };
}

/// Every earlier store reaches the Inner Shareable domain (table walkers, other PEs, the GIC) before a later access.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn dsb_ishst() {
    // SAFETY: a barrier; it writes no register or memory.
    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
}

/// [`dsb_ishst`] for loads too, and for earlier TLB and cache maintenance.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn dsb_ish() {
    // SAFETY: a barrier; it writes no register or memory.
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
}

/// `sy`, not `ish`: a device and a non-coherent DMA master sit outside the inner-shareable domain. Not `nomem`: accesses must not move across it.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn dsb_sy() {
    // SAFETY: a barrier; it writes no register or memory.
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_daif() -> u64 {
    let v: u64;
    // Not `nomem`, so a memory access cannot cross the mask. `irq-nomem-canary` puts
    // `nomem` back for the gate's `irq order` canary rows.
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe {
        core::arch::asm!("mrs {0}, DAIF", out(reg) v, options(nostack, preserves_flags));
    }
    #[cfg(feature = "irq-nomem-canary")]
    unsafe {
        core::arch::asm!("mrs {0}, DAIF", out(reg) v, options(nomem, nostack, preserves_flags));
    }
    v
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_daif(val: u64) {
    // No `nomem`: with it, LLVM can move loads and stores out of the masked window.
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe {
        core::arch::asm!("msr DAIF, {0}", in(reg) val, options(nostack, preserves_flags));
    }
    #[cfg(feature = "irq-nomem-canary")]
    unsafe {
        core::arch::asm!("msr DAIF, {0}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn disable_irq_fiq() -> u64 {
    let prev = read_daif();
    write_daif(prev | DAIF_I | DAIF_F);
    prev
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn enable_irq() {
    unsafe {
        // Same barrier as `write_daif`: a store from the masked window must not sink below this.
        core::arch::asm!(
            "msr DAIFClr, #2",
            options(nostack),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_cntfrq_el0() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, CNTFRQ_EL0",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// Kernel clock (`CNTPCT - CNTVOFF_EL2`). The vDSO reads this same register.
/// The read may run ahead of earlier instructions: the `isb` orders it after them, and without `nomem` the compiler keeps it after earlier accesses.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_cntvct_el0() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {0}, CNTVCT_EL0",
            out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v
}

/// The virtual counter's event stream, which ends a `WFE` at a fixed rate.
pub const CNTKCTL_EVNTEN: u64 = 1 << 2;

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn event_stream_on() -> bool {
    let v: u64;
    // SAFETY: an EL1 read of a control register.
    unsafe {
        core::arch::asm!("mrs {0}, CNTKCTL_EL1", out(reg) v, options(nomem, nostack, preserves_flags));
    }
    v & CNTKCTL_EVNTEN != 0
}

pub const CNTKCTL_EL0PCTEN: u64 = 1 << 0;
pub const CNTKCTL_EL0VCTEN: u64 = 1 << 1;
pub const CNTKCTL_EL0VTEN: u64 = 1 << 8;
pub const CNTKCTL_EL0PTEN: u64 = 1 << 9;

/// EL0 reads the virtual counter only. Those bits reset UNKNOWN. `EL0VTEN` would let ring 3 rewrite the tick. Bits 7:2 stay.
pub const fn cntkctl_el0_access(v: u64) -> u64 {
    if cfg!(feature = "el0-state-canary") {
        // Gate canary: the old read-OR-write, which kept the reset value.
        return v | CNTKCTL_EL0VCTEN;
    }
    (v & !(CNTKCTL_EL0PCTEN | CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN)) | CNTKCTL_EL0VCTEN
}

/// Per PE, before ring 3. Resets are UNKNOWN (QEMU writes 0). `CNTVCT_EL0` must not trap (EC=0x18). `TPIDRRO_EL0` held firmware's value.
/// `MDSCR_EL1` at 0 leaves EL0's debug channel open. `AMUSERENR_EL0` is UNDEFINED without FEAT_AMUv1, and the write needs `CPTR_EL2.TAM` clear.
/// Gate canary `el0-state-canary`: reset values stay. A non-zero `TPIDRRO_EL0` and the EL0 timer bits stand for firmware. `MDSCR_EL1` keeps its reset. ktest `user_visible_state_is_set_on_every_cpu` is `not ok`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn init_el0_state() {
    // SAFETY: EL1 writes EL0-access controls, an EL0-read-only register and
    // the debug control word; none touches memory. AMUSERENR_EL0 is written
    // only where ID_AA64PFR0_EL1 reports the AMU.
    unsafe {
        let (mut v, pfr0): (u64, u64);
        core::arch::asm!("mrs {0}, CNTKCTL_EL1", "mrs {1}, ID_AA64PFR0_EL1", out(reg) v, out(reg) pfr0,
            options(nomem, nostack, preserves_flags));
        if cfg!(feature = "el0-state-canary") {
            v |= CNTKCTL_EL0PCTEN | CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN;
        }
        let ro: u64 = if cfg!(feature = "el0-state-canary") { 0x5a5a_0000_0000_0e10 } else { 0 };
        core::arch::asm!(
            "msr CNTKCTL_EL1, {0}",
            "msr TPIDRRO_EL0, {1}",
            in(reg) cntkctl_el0_access(v),
            in(reg) ro,
            options(nomem, nostack, preserves_flags),
        );
        if !cfg!(feature = "el0-state-canary") {
            core::arch::asm!("msr MDSCR_EL1, {0}", in(reg) MDSCR_EL1_BOOT, options(nomem, nostack, preserves_flags));
        }
        if amu_present(pfr0) {
            // Encoding: the Armv8.4 name is not in every assembler.
            core::arch::asm!("msr S3_3_C13_C2_3, xzr", options(nomem, nostack, preserves_flags));
        }
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
}

pub const MDSCR_EL1_SS: u64 = 1 << 0;
pub const MDSCR_EL1_TDCC: u64 = 1 << 12;
pub const MDSCR_EL1_KDE: u64 = 1 << 13;
pub const MDSCR_EL1_MDE: u64 = 1 << 15;
/// Debug channel closed to EL0. No breakpoint or software step.
pub const MDSCR_EL1_BOOT: u64 = MDSCR_EL1_TDCC;

/// AMU field of `ID_AA64PFR0_EL1`, bits 47:44.
pub const fn amu_present(pfr0: u64) -> bool {
    (pfr0 >> 44) & 0xF != 0
}

/// PPI 27 fires when `CNTVCT_EL0 >= CNTV_CVAL_EL0` and `CNTV_CTL_EL0` has the timer enabled.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_cntv_cval_el0(deadline: u64) {
    unsafe {
        core::arch::asm!(
            "msr CNTV_CVAL_EL0, {0}",
            in(reg) deadline,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn enable_virt_timer() {
    let ctl: u64 = 1; // ENABLE bit, IMASK clear
    unsafe {
        core::arch::asm!(
            "msr CNTV_CTL_EL0, {0}",
            in(reg) ctl,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// ASID in [63:48] when `TCR_EL1.AS = 1`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn write_ttbr0_el1(root_phys: usize, asid: u16) {
    let val = ((asid as u64) << 48) | (root_phys as u64);
    unsafe {
        core::arch::asm!(
            "msr TTBR0_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// Local `tlbi` only. Other PEs may keep the ASID until the next generation.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn install_ttbr0_flush_local(root_phys: usize) {
    // SAFETY: only this crate calls it, with a word it built for the mappings that are live.
    unsafe { load_ttbr0_flush_local(root_phys) }
}

/// The write itself. Code of this crate goes through [`install_ttbr0_flush_local`].
///
/// # Safety
/// `word` names a root whose every mapping the running code may use, with an ASID no other address space holds here.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn load_ttbr0_flush_local(word: usize) {
    // SAFETY: the caller's contract.
    unsafe {
        core::arch::asm!(
            "msr TTBR0_EL1, {0}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            in(reg) word as u64,
            options(nostack, preserves_flags),
        );
    }
}

/// Writes back the root and ASID `TTBR0_EL1` already holds, with the local flush: what an address-space switch costs.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn reload_ttbr0_flush_local() {
    install_ttbr0_flush_local(read_ttbr0_el1() as usize);
}

/// The device-only install returns a page count, not the PA, so boot reads the register back.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_ttbr0_el1() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, TTBR0_EL1",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn tlbi_vmalle1is() {
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags),
        );
    }
}

/// `VA[55:12]` in bits 43:0. Bits 47:44 are the TTL hint (a wrong one skips the invalidation) and 63:48 an ASID. An unmasked kernel VA plants ones in both.
pub const fn tlbi_va_operand(va: u64) -> u64 {
    (va >> 12) & ((1 << 44) - 1)
}

/// Not `nomem`: the page-table store has to stay before the invalidate.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn tlbi_vaae1is(va: usize) {
    let op = tlbi_va_operand(va as u64);
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {0}",
            "dsb ish",
            "isb",
            in(reg) op,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn write_mair_el1(val: u64) {
    unsafe {
        core::arch::asm!(
            "msr MAIR_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn write_tcr_el1(val: u64) {
    // SAFETY: only this crate calls it, with a word it built for the mappings that are live.
    unsafe { load_tcr_el1(val) }
}

/// The write itself. Code of this crate goes through [`write_tcr_el1`].
///
/// # Safety
/// `val` keeps every walk the running code relies on: the same granules, sizes and shareability, or the TLB is flushed
/// before a translation that changed is used.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn load_tcr_el1(val: u64) {
    // SAFETY: the caller's contract.
    unsafe {
        core::arch::asm!(
            "msr TCR_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// `TCR_EL1.IPS` must come from `PARange` bits [3:0]. A larger value is CONSTRAINED UNPREDICTABLE. Illegal at EL0, so the host stub returns 0.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
pub fn read_id_aa64mmfr0_el1() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, ID_AA64MMFR0_EL1",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// Host stub. The register is illegal at EL0.
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
#[inline]
pub fn read_id_aa64mmfr0_el1() -> u64 { 0 }

/// What the hardware latched, not what was written.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_tcr_el1() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, TCR_EL1",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// Every high-VA access uses whatever this PE has latched.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn write_ttbr1_el1(root_phys: usize, asid: u16) {
    let val = ((asid as u64) << 48) | (root_phys as u64);
    unsafe {
        core::arch::asm!(
            "msr TTBR1_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}


#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_ttbr1_el1() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, TTBR1_EL1",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_sctlr_el1() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, SCTLR_EL1",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// The `isb` makes the write visible to the next instruction.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn write_sctlr_el1(val: u64) {
    // SAFETY: only this crate calls it, with a word it built for the mappings that are live.
    unsafe { load_sctlr_el1(val) }
}

/// The write itself. Code of this crate goes through [`write_sctlr_el1`].
///
/// # Safety
/// `val` keeps the MMU, the caches, alignment checks and the execute-never rules the running code relies on.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn load_sctlr_el1(val: u64) {
    // SAFETY: the caller's contract.
    unsafe {
        core::arch::asm!(
            "msr SCTLR_EL1, {0}",
            "isb",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

pub const SCTLR_EL1_M: u64 = 1 << 0;
pub const SCTLR_EL1_C: u64 = 1 << 2;
pub const SCTLR_EL1_I: u64 = 1 << 12;
/// Clear: `pacia`/`autia` are no-ops.
pub const SCTLR_EL1_ENIA: u64 = 1 << 31;
/// At EL1, `PACIASP`/`PACIBSP` are not valid `br` targets except through x16/x17. The check itself is the leaf's GP bit.
pub const SCTLR_EL1_BT1: u64 = 1 << 36;
/// The same at EL0.
pub const SCTLR_EL1_BT0: u64 = 1 << 35;
/// Clear: EL0 tag loads read 0 and tag stores are ignored.
pub const SCTLR_EL1_ATA0: u64 = 1 << 42;
/// Set: an exception to EL1 leaves `PSTATE.PAN` alone (reset 0). Clear: every EL0 to EL1 exception sets PAN.
pub const SCTLR_EL1_SPAN: u64 = 1 << 23;
pub const SCTLR_EL1_UMA: u64 = 1 << 9;
pub const SCTLR_EL1_ENRCTX: u64 = 1 << 10;
pub const SCTLR_EL1_DZE: u64 = 1 << 14;
pub const SCTLR_EL1_UCT: u64 = 1 << 15;
pub const SCTLR_EL1_NTWI: u64 = 1 << 16;
pub const SCTLR_EL1_NTWE: u64 = 1 << 18;
/// EL0 access to `SCXTNUM_EL0` traps. RES1 on a core without FEAT_CSV2_2 / CSV2_1p2.
pub const SCTLR_EL1_TSCXT: u64 = 1 << 20;
pub const SCTLR_EL1_E0E: u64 = 1 << 24;
pub const SCTLR_EL1_UCI: u64 = 1 << 26;
pub const SCTLR_EL1_ENTP2: u64 = 1 << 60;

/// Boot word. RES1 bits 11, 20, 22, 23, 28, 29 are set. Of the EL0 bits only `WFI`/`WFE` are open.
/// SPAN is 1 here; [`sctlr_el1_boot`] clears it where PAN is in use. A firmware word with SPAN 1 would keep EL0's PAN (0)
/// across the exception, and one with TSCXT 0 would let ring 3 write `SCXTNUM_EL0`.
pub const SCTLR_EL1_BOOT: u64 = 0x30D5_0838;
const _: () = assert!(SCTLR_EL1_BOOT >> 32 == 0, "boot.S builds the word with movz/movk of two halves");
#[cfg(target_os = "none")]
const _: () = assert!(crate::ext::hv::world::SCTLR_EL1_RESET == SCTLR_EL1_BOOT, "a guest starts from the host's word");

/// EL0 permission bits plus SPAN. The ktest reads this mask on every PE.
pub const SCTLR_EL1_EL0: u64 = SCTLR_EL1_UMA | SCTLR_EL1_ENRCTX | SCTLR_EL1_DZE | SCTLR_EL1_UCT
    | SCTLR_EL1_NTWI | SCTLR_EL1_NTWE | SCTLR_EL1_TSCXT | SCTLR_EL1_SPAN | SCTLR_EL1_E0E
    | SCTLR_EL1_UCI | SCTLR_EL1_ENTP2;

/// SPAN clear where PAN is in use, so every exception to EL1 sets `PSTATE.PAN`.
pub const fn sctlr_el1_boot(pan: bool) -> u64 {
    if pan { SCTLR_EL1_BOOT & !SCTLR_EL1_SPAN } else { SCTLR_EL1_BOOT }
}

pub const ESR_EC_DATA_ABORT_CUR: u64 = 0x25;
pub const ESR_DFSC_ALIGNMENT: u64 = 0b10_0001;

/// With `SCTLR_EL1.A` clear, a normal load does not fault. An exclusive or acquire/release off alignment does, and so does Device memory.
/// That trap goes to `azos_safety_core::txn`. Any other abort stays on the page-fault path.
pub const fn el1_alignment_fault(esr: u64) -> bool {
    (esr >> 26) & 0x3F == ESR_EC_DATA_ABORT_CUR && esr & 0x3F == ESR_DFSC_ALIGNMENT
}

/// How an EL0 Data or Instruction Abort is resolved, from the fault status code (ESR ISS[5:0]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum El0Abort {
    /// Translation, access-flag or permission fault, at any level: the page tables can resolve it.
    Paged,
    /// Alignment fault.
    Alignment,
    /// Tag check fault (FEAT_MTE).
    TagCheck,
    /// External abort, parity or ECC error. `walk`: on a translation table, not on what the task accessed.
    Hardware { walk: bool },
    /// Anything else (TLB conflict, address size, lockdown): no page-table update changes it.
    Other,
}

/// `fsc` is ESR bits [5:0]. 0b0001xx..0b0011xx are translation, access flag and permission at levels 0 to 3, and 0b101011 is translation at level -1 (FEAT_LPA2).
pub const fn el0_abort(esr: u64) -> El0Abort {
    match esr & 0x3F {
        0x04..=0x0F | 0x2B => El0Abort::Paged,
        ESR_DFSC_ALIGNMENT => El0Abort::Alignment,
        0x11 => El0Abort::TagCheck,
        0x10 | 0x18 => El0Abort::Hardware { walk: false },
        0x12..=0x17 | 0x1B..=0x1F => El0Abort::Hardware { walk: true },
        _ => El0Abort::Other,
    }
}

pub const ESR_EC_SERROR: u64 = 0x2F;
/// `SCTLR_EL1.IESB` (FEAT_IESB): an implicit error synchronization event on every exception entry to EL1 and every `eret` from it.
pub const SCTLR_EL1_IESB: u64 = 1 << 21;

const ESR_SERROR_IDS: u64 = 1 << 24;
const ESR_SERROR_AET_SHIFT: u64 = 10;
const ESR_SERROR_DFSC_ASYNC: u64 = 0b01_0001;
const AET_UER: u64 = 0b011;
const AET_UEO: u64 = 0b010;
const AET_CE: u64 = 0b110;

/// What the kernel does with an SError.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SerrorVerdict {
    /// Report and halt: the error is the kernel's, or its extent is unknown.
    Fatal,
    /// Report and resume: nothing the interrupted context holds is lost.
    Log,
    /// The error is in the state of the EL0 task that was running: end that task only.
    KillTask,
}

/// `ras`: FEAT_RAS is implemented, so ESR.AET is defined (RES0 otherwise, which reads as uncontainable).
/// `iesb`: `SCTLR_EL1.IESB` is set. With it, an implicit error synchronization event runs before each `eret` from EL1, while the kernel has `PSTATE.A` masked, so errors the kernel caused are settled before EL0 runs and an SError taken at EL0 was raised at EL0.
/// Without it nothing separates the kernel's errors from the task's, and an SError from EL0 stays fatal.
/// `from_el0`: the exception was taken from EL0.
pub const fn serror_verdict(esr: u64, ras: bool, iesb: bool, from_el0: bool) -> SerrorVerdict {
    if (esr >> 26) & 0x3F != ESR_EC_SERROR || esr & ESR_SERROR_IDS != 0 || !ras || esr & 0x3F != ESR_SERROR_DFSC_ASYNC {
        return SerrorVerdict::Fatal;
    }
    match (esr >> ESR_SERROR_AET_SHIFT) & 0b111 {
        AET_CE | AET_UEO => SerrorVerdict::Log,
        AET_UER if from_el0 && iesb => SerrorVerdict::KillTask,
        _ => SerrorVerdict::Fatal,
    }
}

/// Clears `PSTATE.PAN` for its lifetime. `msr PAN, #imm` is FEAT_PAN and UNDEFINED on Armv8.0.
/// With [`WINDOW_TCO`] it also sets `PSTATE.TCO`.
pub struct UserAccess;

/// The kernel heap's tags are on (`mmu::mte`): a window sets `PSTATE.TCO`, since a user frame keeps whatever tags the
/// heap left on it and the kernel reaches it through a pointer of tag 0. Set once, by the boot CPU, before any task.
pub static WINDOW_TCO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn window_tco(set: bool) {
    #[cfg(target_os = "none")]
    if WINDOW_TCO.load(core::sync::atomic::Ordering::Relaxed) {
        // SAFETY: set only on a boot whose CPUs all have FEAT_MTE2. No `nomem`: the window's accesses stay inside it.
        unsafe {
            if set {
                core::arch::asm!(".arch_extension memtag", "msr TCO, #1", options(nostack, preserves_flags));
            } else {
                core::arch::asm!(".arch_extension memtag", "msr TCO, #0", options(nostack, preserves_flags));
            }
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = set;
}

/// Probe answer, stored once on the boot CPU. `require` and `n` never read it.
static PAN_PRESENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Once, before the first [`UserAccess`]. boot.S reads the same register for the initial `PSTATE.PAN`.
pub fn pan_init(present: bool) {
    PAN_PRESENT.store(present, core::sync::atomic::Ordering::Relaxed);
}

/// A constant under `require` and `n`. The probe's answer otherwise.
#[inline(always)]
pub fn pan_in_use() -> bool {
    use azos_arch_api::isa::{aarch64::PAN, ExtPolicy};
    match PAN {
        ExtPolicy::Require => true,
        ExtPolicy::Never => false,
        ExtPolicy::Probe => PAN_PRESENT.load(core::sync::atomic::Ordering::Relaxed),
    }
}

/// `PSTATE.PAN`, by its number: the name needs `.arch_extension pan`. Undefined without FEAT_PAN, so [`pan_in_use`] first.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn pan_set() -> bool {
    let v: u64;
    // SAFETY: reads PSTATE. No `nomem`: the read stays on its side of a window's edges.
    unsafe { core::arch::asm!("mrs {0}, S3_0_C4_C2_3", out(reg) v, options(nostack, preserves_flags)) };
    v & (1 << 22) != 0
}

#[cfg(not(target_arch = "aarch64"))]
pub fn pan_set() -> bool { true }

/// Mirrored from `azos_trace::jump`. This crate only sees `azos_arch_api`, and the kernel asserts they agree.
pub const PAN_SITE_KEY: u32 = 64;
/// The window's `msr PAN, #0`.
pub const PAN_SITE_KIND_CLR: u32 = 3;
/// The window's closing `msr PAN, #1`.
pub const PAN_SITE_KIND_SET: u32 = 4;

/// Rewritten once, on the boot CPU before any secondary, to `msr PAN` or `nop`. A kernel that cannot patch keeps the branch.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
macro_rules! pan_site {
    ($kind:expr, $imm:literal) => {
        // SAFETY: one instruction and a table entry; the slow path is the
        // runtime test, correct whichever word the site holds. No `nomem`:
        // the window's user access must not move across the site.
        unsafe {
            core::arch::asm!(
                "2: b {slow}",
                ".pushsection .azos_keys, \"a\"",
                ".balign 8",
                ".8byte 2b",
                ".8byte {slow}",
                ".4byte {key}",
                ".4byte {kind}",
                ".popsection",
                slow = label {
                    if PAN_PRESENT.load(core::sync::atomic::Ordering::Relaxed) {
                        // SAFETY: FEAT_PAN is present (the boot probe).
                        unsafe {
                            core::arch::asm!(
                                ".arch_extension pan",
                                concat!("msr PAN, #", $imm),
                                options(nostack, preserves_flags),
                            );
                        }
                    }
                },
                key = const PAN_SITE_KEY,
                kind = const $kind,
                options(nostack, preserves_flags),
            );
        }
    };
}

#[cfg(target_arch = "aarch64")]
impl UserAccess {
    #[inline(always)]
    pub fn enable() -> Self {
        use azos_arch_api::isa::{aarch64::PAN, ExtPolicy};
        match PAN {
            ExtPolicy::Require => unsafe {
                core::arch::asm!(
                    ".arch_extension pan",
                    "msr PAN, #0",
                    options(nostack, preserves_flags),
                );
            },
            ExtPolicy::Never => {}
            #[cfg(target_os = "none")]
            ExtPolicy::Probe => pan_site!(PAN_SITE_KIND_CLR, "0"),
            #[cfg(not(target_os = "none"))]
            ExtPolicy::Probe => {
                if pan_in_use() {
                    unsafe { core::arch::asm!(".arch_extension pan", "msr PAN, #0", options(nostack, preserves_flags)) };
                }
            }
        }
        window_tco(true);
        UserAccess
    }
}

#[cfg(not(target_arch = "aarch64"))]
impl UserAccess {
    #[inline(always)]
    pub fn enable() -> Self { UserAccess }
}

#[cfg(target_arch = "aarch64")]
impl Drop for UserAccess {
    #[inline(always)]
    fn drop(&mut self) {
        use azos_arch_api::isa::{aarch64::PAN, ExtPolicy};
        window_tco(false);
        match PAN {
            ExtPolicy::Require => unsafe {
                core::arch::asm!(
                    ".arch_extension pan",
                    "msr PAN, #1",
                    options(nostack, preserves_flags),
                );
            },
            ExtPolicy::Never => {}
            #[cfg(target_os = "none")]
            ExtPolicy::Probe => pan_site!(PAN_SITE_KIND_SET, "1"),
            #[cfg(not(target_os = "none"))]
            ExtPolicy::Probe => {
                if pan_in_use() {
                    unsafe { core::arch::asm!(".arch_extension pan", "msr PAN, #1", options(nostack, preserves_flags)) };
                }
            }
        }
    }
}
