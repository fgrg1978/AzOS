// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARMv8-A system-register helpers for the arch-api impls.

/// `DAIF` mask bits. Set means masked, the opposite of x86 and RISC-V.
pub const DAIF_D: u64 = 1 << 9; // Debug
pub const DAIF_A: u64 = 1 << 8; // SError
pub const DAIF_I: u64 = 1 << 7; // IRQ
pub const DAIF_F: u64 = 1 << 6; // FIQ

/// All four `DAIF` classes masked.
pub const DAIF_MASK_ALL: u64 = DAIF_D | DAIF_A | DAIF_I | DAIF_F;

/// `DAIF`. The masks are bits [9:6].
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_daif() -> u64 {
    let v: u64;
    // Not `nomem`: every DAIF access is a compiler barrier, so no
    // memory access moves across a mask change. `irq-nomem-canary` puts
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

/// Write `DAIF`. Only bits [9:6] are architecturally defined.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_daif(val: u64) {
    // A compiler barrier (no `nomem`): with `nomem`, LLVM could move plain
    // loads and stores across the mask change, out of the window the caller
    // masked interrupts for (`kheap.rs` had to fence).
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe {
        core::arch::asm!("msr DAIF, {0}", in(reg) val, options(nostack, preserves_flags));
    }
    #[cfg(feature = "irq-nomem-canary")]
    unsafe {
        core::arch::asm!("msr DAIF, {0}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

/// Mask IRQ and FIQ. Returns the previous `DAIF` for [`write_daif`].
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn disable_irq_fiq() -> u64 {
    let prev = read_daif();
    write_daif(prev | DAIF_I | DAIF_F);
    prev
}

/// Unmask IRQ (clear DAIF.I). Equivalent to `MSR DAIFClr, #2`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn enable_irq() {
    unsafe {
        // A compiler barrier like `write_daif`: nothing the masked window
        // wrote may sink below the unmask.
        core::arch::asm!(
            "msr DAIFClr, #2",
            options(nostack),
        );
    }
}

/// `CNTFRQ_EL0`: generic-timer frequency in Hz, set by firmware.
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

/// `CNTVCT_EL0`, the kernel's one clock (`CNTPCT - CNTVOFF_EL2`).
/// Ring 3's vDSO reads the same register; a physical stamp would disagree
/// by whatever offset firmware left in `CNTVOFF_EL2`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn read_cntvct_el0() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, CNTVCT_EL0",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// `CNTKCTL_EL1.EL0PCTEN`: EL0 reads the physical counter.
pub const CNTKCTL_EL0PCTEN: u64 = 1 << 0;
/// `CNTKCTL_EL1.EL0VCTEN`: EL0 reads the virtual counter.
pub const CNTKCTL_EL0VCTEN: u64 = 1 << 1;
/// `CNTKCTL_EL1.EL0VTEN`: EL0 reads and writes the virtual timer.
pub const CNTKCTL_EL0VTEN: u64 = 1 << 8;
/// `CNTKCTL_EL1.EL0PTEN`: EL0 reads and writes the physical timer.
pub const CNTKCTL_EL0PTEN: u64 = 1 << 9;

/// The `CNTKCTL_EL1` this kernel runs with, from the value `v` the PE holds:
/// EL0 reads the virtual counter and nothing else. Those EL0 bits reset to
/// UNKNOWN; `EL0VTEN` would let ring 3 rewrite the kernel's tick. Event-stream
/// bits 7:2 are left as they are.
pub const fn cntkctl_el0_access(v: u64) -> u64 {
    if cfg!(feature = "el0-state-canary") {
        // Gate canary: the old read-OR-write, which kept the reset value.
        return v | CNTKCTL_EL0VCTEN;
    }
    (v & !(CNTKCTL_EL0PCTEN | CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN)) | CNTKCTL_EL0VCTEN
}

/// EL0-visible state no task owns, set on each PE before ring 3 runs there.
/// The values reset to UNKNOWN (QEMU writes 0):
/// - `CNTKCTL_EL1`: `CNTVCT_EL0` must not trap (ring 3's `mrs` took EC=0x18),
///   and no other EL0 timer access.
/// - `TPIDRRO_EL0` = 0: EL0 reads it and this kernel never writes it, so it
///   held firmware's value. `TPIDR_EL0` is per task.
/// - `MDSCR_EL1` = [`MDSCR_EL1_BOOT`]: EL0's debug channel traps; single-step
///   and debug exceptions stay off. QEMU resets the register to 0 (EL0 open).
/// - `AMUSERENR_EL0` = 0 where FEAT_AMUv1 is ([`amu_present`]; UNDEFINED
///   otherwise). The write needs `CPTR_EL2.TAM` clear, which the EL2 drop leaves.
///
/// Gate canary `el0-state-canary`: the reset values are kept, and a non-zero
/// `TPIDRRO_EL0` and the EL0 timer bits stand for firmware's; `MDSCR_EL1`
/// keeps its reset value (ktest `user_visible_state_is_set_on_every_cpu`
/// is `not ok`, with each register named).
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
            // AMUSERENR_EL0 by its encoding (an Armv8.4 name).
            core::arch::asm!("msr S3_3_C13_C2_3, xzr", options(nomem, nostack, preserves_flags));
        }
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
}

/// `MDSCR_EL1.SS` (bit 0): software step.
pub const MDSCR_EL1_SS: u64 = 1 << 0;
/// `MDSCR_EL1.TDCC` (bit 12): EL0 access to the debug communications
/// channel traps (to EL1).
pub const MDSCR_EL1_TDCC: u64 = 1 << 12;
/// `MDSCR_EL1.KDE` (bit 13): debug exceptions taken at the EL they target.
pub const MDSCR_EL1_KDE: u64 = 1 << 13;
/// `MDSCR_EL1.MDE` (bit 15): breakpoint and watchpoint debug exceptions.
pub const MDSCR_EL1_MDE: u64 = 1 << 15;
/// The `MDSCR_EL1` every PE runs with ([`init_el0_state`]): the channel
/// closed to EL0, no debug event enabled (nothing in this kernel uses
/// hardware breakpoints or software step).
pub const MDSCR_EL1_BOOT: u64 = MDSCR_EL1_TDCC;

/// FEAT_AMUv1 from `ID_AA64PFR0_EL1` (AMU, bits 47:44, non-zero).
pub const fn amu_present(pfr0: u64) -> bool {
    (pfr0 >> 44) & 0xF != 0
}

/// Write `CNTV_CVAL_EL0` — set the next virtual-timer comparator value.
/// The interrupt (PPI 27, [`crate::gic::PPI_VIRT_TIMER`]) fires when
/// `CNTVCT_EL0 >= CNTV_CVAL_EL0` AND the timer is enabled in `CNTV_CTL_EL0`.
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

/// Enable the virtual timer + unmask its interrupt
/// (`CNTV_CTL_EL0.ENABLE = 1`, `IMASK = 0`).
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

/// `TTBR0_EL1`: ASID in [63:48] when `TCR_EL1.AS = 1`, root PA below.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_ttbr0_el1(root_phys: usize, asid: u16) {
    let val = ((asid as u64) << 48) | (root_phys as u64);
    unsafe {
        core::arch::asm!(
            "msr TTBR0_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// Install `root_phys` (ASID 0) and drop this PE's cached translations
/// (`msr`, `isb`, `tlbi vmalle1`, `dsb ish`, `isb`), the sequence
/// `context_switch.S` uses. Local `tlbi`: other PEs may still hold the
/// ASID (`TLB_RETAIN`) until the next ASID generation flushes it.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn install_ttbr0_flush_local(root_phys: usize) {
    unsafe {
        core::arch::asm!(
            "msr TTBR0_EL1, {0}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            in(reg) root_phys as u64,
            options(nostack, preserves_flags),
        );
    }
}

/// `TTBR0_EL1`. The device-only install returns a page count, not the PA,
/// so the boot reads the register back to republish it.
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

/// Invalidate the entire TLB at EL1 + inner-shareable DSB.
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

/// By-VA `TLBI` operand: `VA[55:12]` in bits 43:0. Bits 47:44 are the TTL
/// hint (a wrong one lets a core skip the invalidation) and 63:48 an ASID;
/// an unmasked kernel VA plants ones in both.
pub const fn tlbi_va_operand(va: u64) -> u64 {
    (va >> 12) & ((1 << 44) - 1)
}

/// `TLBI VAAE1IS` for `va`, all ASIDs. Operand is the page number
/// ([`tlbi_va_operand`]). Not `nomem`: the asm keeps the page-table store
/// before the invalidation.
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

/// `MAIR_EL1`. Each 8-bit slot is a memory type a descriptor's AttrIndx names.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_mair_el1(val: u64) {
    unsafe {
        core::arch::asm!(
            "msr MAIR_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// Write `TCR_EL1` (Translation Control Register).
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_tcr_el1(val: u64) {
    unsafe {
        core::arch::asm!(
            "msr TCR_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// `ID_AA64MMFR0_EL1`. `TCR_EL1.IPS` must come from `PARange` (bits [3:0]);
/// a larger write is CONSTRAINED UNPREDICTABLE. `target_os = "none"`: the
/// host Mac is aarch64 at EL0, where this register is illegal.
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

/// Host stub so callers outside `target_os = "none"` still link.
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
#[inline]
pub fn read_id_aa64mmfr0_el1() -> u64 { 0 }

/// `TCR_EL1`, read back so a boot check sees what the hardware latched.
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

/// `TTBR1_EL1`, the upper-half root. Same layout as [`write_ttbr0_el1`].
/// Every high-VA kernel access resolves through whatever this PE has latched.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_ttbr1_el1(root_phys: usize, asid: u16) {
    let val = ((asid as u64) << 48) | (root_phys as u64);
    unsafe {
        core::arch::asm!(
            "msr TTBR1_EL1, {0}",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// `TTBR1_EL1` as the hardware latched it.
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

/// Read `SCTLR_EL1`.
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

/// `SCTLR_EL1`, with the `isb` that makes the write visible to the next instruction.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_sctlr_el1(val: u64) {
    unsafe {
        core::arch::asm!(
            "msr SCTLR_EL1, {0}",
            "isb",
            in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

/// `SCTLR_EL1.M` (bit 0) — global MMU enable for EL1&0 stage 1.
pub const SCTLR_EL1_M: u64 = 1 << 0;
/// `SCTLR_EL1.C` (bit 2) — global data-cache enable.
pub const SCTLR_EL1_C: u64 = 1 << 2;
/// `SCTLR_EL1.I` (bit 12) — global instruction-cache enable.
pub const SCTLR_EL1_I: u64 = 1 << 12;
/// `SCTLR_EL1.EnIA` (bit 31) — EL0/EL1 instruction-address key A enabled
/// (FEAT_PAuth); clear, `pacia`/`autia` are no-ops. Gates `HWCAP_A64_PAUTH`.
pub const SCTLR_EL1_ENIA: u64 = 1 << 31;
/// `SCTLR_EL1.BT1` (bit 36): at EL1, `PACIASP`/`PACIBSP` are not valid targets of a `br` through a
/// register other than x16/x17 (`BT0` is bit 35, EL0's). The branch-target check itself is the GP bit of the leaf.
pub const SCTLR_EL1_BT1: u64 = 1 << 36;
/// `SCTLR_EL1.ATA0` (bit 42) — EL0 allocation-tag access (FEAT_MTE2);
/// clear, EL0 tag loads read 0 and tag stores are ignored. Gates
/// `HWCAP_A64_MTE`.
pub const SCTLR_EL1_ATA0: u64 = 1 << 42;
/// `SCTLR_EL1.SPAN` (bit 23). Set: an exception to EL1 leaves `PSTATE.PAN`
/// alone (reset 0, so PAN stays off). Clear: every EL0→EL1 exception sets
/// PAN, and an EL0-tagged access faults outside [`UserAccess`].
pub const SCTLR_EL1_SPAN: u64 = 1 << 23;
/// `SCTLR_EL1.UMA` (bit 9): EL0 may read and write `DAIF`.
pub const SCTLR_EL1_UMA: u64 = 1 << 9;
/// `SCTLR_EL1.EnRCTX` (bit 10, FEAT_SPECRES): EL0 may run the
/// prediction-restriction instructions (`cfp`/`dvp`/`cpp RCTX`).
pub const SCTLR_EL1_ENRCTX: u64 = 1 << 10;
/// `SCTLR_EL1.DZE` (bit 14): EL0 may run `DC ZVA` (and `DCZID_EL0.DZP` says so).
pub const SCTLR_EL1_DZE: u64 = 1 << 14;
/// `SCTLR_EL1.UCT` (bit 15): EL0 may read `CTR_EL0`.
pub const SCTLR_EL1_UCT: u64 = 1 << 15;
/// `SCTLR_EL1.nTWI` (bit 16): EL0's `WFI` does not trap.
pub const SCTLR_EL1_NTWI: u64 = 1 << 16;
/// `SCTLR_EL1.nTWE` (bit 18): EL0's `WFE` does not trap.
pub const SCTLR_EL1_NTWE: u64 = 1 << 18;
/// `SCTLR_EL1.TSCXT` (bit 20): EL0's access to `SCXTNUM_EL0` traps
/// (FEAT_CSV2_2 / CSV2_1p2; RES1 on a core without it).
pub const SCTLR_EL1_TSCXT: u64 = 1 << 20;
/// `SCTLR_EL1.E0E` (bit 24): EL0's data accesses are big-endian.
pub const SCTLR_EL1_E0E: u64 = 1 << 24;
/// `SCTLR_EL1.UCI` (bit 26): EL0 may run the cache maintenance
/// instructions (`DC CVAU/CVAC/CVAP/CIVAC`, `IC IVAU`).
pub const SCTLR_EL1_UCI: u64 = 1 << 26;
/// `SCTLR_EL1.EnTP2` (bit 60, FEAT_SME): EL0 may use `TPIDR2_EL0`.
pub const SCTLR_EL1_ENTP2: u64 = 1 << 60;

/// The `SCTLR_EL1` every PE starts from (boot.S and `_azos_drop_to_el1`):
/// MMU, caches and alignment checks off; little-endian; stack-alignment
/// checks on; exception entry and return synchronising; Armv8.0 RES1 bits
/// (11, 20, 22, 23, 28, 29) set. Of [`SCTLR_EL1_EL0`], only `WFI`/`WFE` are
/// open: no `DAIF`, `CTR_EL0`, `DC ZVA`, cache ops, `SCXTNUM_EL0` or
/// `TPIDR2_EL0`. SPAN is 1; boot.S clears it where PAN is in use
/// ([`sctlr_el1_boot`]). A firmware word with SPAN 1 keeps EL0's PAN (0)
/// across the exception, and TSCXT 0 lets ring 3 write `SCXTNUM_EL0`.
pub const SCTLR_EL1_BOOT: u64 = 0x30D5_0838;
const _: () = assert!(SCTLR_EL1_BOOT >> 32 == 0, "boot.S builds the word with movz/movk of two halves");
#[cfg(target_os = "none")]
const _: () = assert!(crate::ext::hv::world::SCTLR_EL1_RESET == SCTLR_EL1_BOOT, "a guest starts from the host's word");

/// The `SCTLR_EL1` bits that decide what EL0 may do, and SPAN, which decides
/// the PSTATE.PAN the kernel runs with after an exception from EL0: the
/// ktest `user_visible_state_is_set_on_every_cpu` reads them on every PE.
pub const SCTLR_EL1_EL0: u64 = SCTLR_EL1_UMA | SCTLR_EL1_ENRCTX | SCTLR_EL1_DZE | SCTLR_EL1_UCT
    | SCTLR_EL1_NTWI | SCTLR_EL1_NTWE | SCTLR_EL1_TSCXT | SCTLR_EL1_SPAN | SCTLR_EL1_E0E
    | SCTLR_EL1_UCI | SCTLR_EL1_ENTP2;

/// [`SCTLR_EL1_BOOT`] on a PE where PAN is in use (`pan`): SPAN clear, so
/// every exception to EL1 sets PSTATE.PAN.
pub const fn sctlr_el1_boot(pan: bool) -> u64 {
    if pan { SCTLR_EL1_BOOT & !SCTLR_EL1_SPAN } else { SCTLR_EL1_BOOT }
}

/// `ESR_EL1.EC` of a Data Abort taken without a change in Exception level:
/// an EL1 access faulted.
pub const ESR_EC_DATA_ABORT_CUR: u64 = 0x25;
/// `ESR_EL1.ISS.DFSC` (bits [5:0]) of a Data Abort: Alignment fault.
pub const ESR_DFSC_ALIGNMENT: u64 = 0b10_0001;

/// Is the live syndrome `esr` an EL1 data access that took an Alignment
/// fault? With `SCTLR_EL1.A` clear (boot value, `mmu/boot.rs`) a Normal
/// memory load or store at any address takes none; an exclusive or
/// acquire/release access off its natural alignment does (`ldxr`, `ldar`,
/// an LSE atomic across 16 bytes), and so does any Device memory access.
/// The trap entry sends this fault to I-13's rollback
/// (`azos_safety_core::txn`); every other abort keeps the page-fault path.
pub const fn el1_alignment_fault(esr: u64) -> bool {
    (esr >> 26) & 0x3F == ESR_EC_DATA_ABORT_CUR && esr & 0x3F == ESR_DFSC_ALIGNMENT
}

/// Clears `PSTATE.PAN` for its lifetime. Outside it, an EL0-tagged access
/// faults. `msr PAN, #imm` is FEAT_PAN and UNDEFINED on Armv8.0, so it runs
/// only as Kconfig `A64_PAN` allows: `require` always, `probe` after
/// [`pan_init`], `n` never.
pub struct UserAccess;

/// `A64_PAN=probe` only: the boot's answer (ID_AA64MMFR1_EL1.PAN), stored
/// once by [`pan_init`] on the boot CPU before any task exists. Never read
/// under `require` or `n`: [`pan_in_use`] folds to a constant there.
static PAN_PRESENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record whether this CPU implements FEAT_PAN (`IdRegs::pan`). Called once,
/// before the first [`UserAccess`]; boot.S makes the same decision for the
/// initial `PSTATE.PAN` from the same register.
pub fn pan_init(present: bool) {
    PAN_PRESENT.store(present, core::sync::atomic::Ordering::Relaxed);
}

/// Is `PSTATE.PAN` in use on this boot: a constant under `require`/`n`,
/// the boot probe's answer under `probe`.
#[inline(always)]
pub fn pan_in_use() -> bool {
    use azos_arch_api::isa::{aarch64::PAN, ExtPolicy};
    match PAN {
        ExtPolicy::Require => true,
        ExtPolicy::Never => false,
        ExtPolicy::Probe => PAN_PRESENT.load(core::sync::atomic::Ordering::Relaxed),
    }
}

/// `A64_PAN=probe`: the key and kinds of a PAN boot-once site in
/// `.azos_keys` (`azos_trace::jump::{KEY_A64_PAN, KIND_A64_PAN_CLR,
/// KIND_A64_PAN_SET}`; the kernel asserts they agree). This crate sees only
/// `azos_arch_api`, so the numbers are mirrored here.
pub const PAN_SITE_KEY: u32 = 64;
/// See [`PAN_SITE_KEY`]: the window's `msr PAN, #0`.
pub const PAN_SITE_KIND_CLR: u32 = 3;
/// See [`PAN_SITE_KEY`]: the window's closing `msr PAN, #1`.
pub const PAN_SITE_KIND_SET: u32 = 4;

/// `A64_PAN=probe`, one boot-once site: an aligned 32-bit instruction linked
/// as `b` to a slow path that tests [`PAN_PRESENT`] and runs the `msr` when
/// it is set, and recorded in `.azos_keys`. The boot rewrites the site ONCE,
/// on the boot CPU before any secondary starts, to the `msr` itself (the
/// CPU has FEAT_PAN) or to a `nop` (an Armv8.0 core), so after boot the
/// window costs what `require` or `n` costs: no load, no branch. A kernel
/// that cannot patch keeps the branch and stays correct.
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
