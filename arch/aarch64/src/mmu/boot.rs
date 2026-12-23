// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`drop_to_el1`]: EL2 to EL1 before GICv3, the timer, or the MMU.
//! QEMU virt enters at EL2.

#[cfg(target_arch = "aarch64")]
use core::arch::global_asm;

// `bl _azos_drop_to_el1` from EL2. Preserves LR, ERETs to it at EL1h.
// Clobbers x10-x12.
//
// Feature `hv`: EL2 stays. `VBAR_EL2` points at the stub. `SP_EL2` is 0, which
// is how the stub tells a host HVC from a guest trap. `azos_hv_state` records
// that EL2 was kept. Every PE that enters at EL2 takes this path. Without
// `hv`, EL2 is dropped and the stub is not in the image.
//
// Order: VBAR_EL2 and SP_EL2 (hv only); HCR_EL2.RW plus API/APK and EnSCXT,
// and ATA for the tagged heap, other bits 0 (a stale TGE/E2H); CPTR_EL2 = 0x22FF (RES1, FP/SVE/SME not trapped);
// HCRX_EL2 GCSEn 0 and TCR2En where FEAT_HCX (boot.S zeroes TCR2_EL1 under
// the stub); CNTHCTL_EL2 physical timer for a foreign EL1 (this kernel uses
// the virtual timer, which needs no grant); CNTVOFF_EL2 = CNTVOFF_INIT
// (`cntvoff-canary` is the only nonzero); MDCR_EL2 = HPMN (EL1 sees every
// PMU counter); ICC_SRE_EL2 where the GIC sysregs exist; SCTLR_EL1_BOOT
// (boot.S writes SPAN again); CPACR_EL1.FPEN = 0b11; SPSR_EL2 = 0x3C5
// (EL1h, DAIF masked; boot.S sets PAN); ELR_EL2 = LR; eret.
/// `CNTVOFF_EL2` as `_azos_drop_to_el1` leaves it: 0 — and a large nonzero
/// offset under `cntvoff-canary`, the stand-in for firmware or a hypervisor
/// that set one. A stamp from the physical count then disagrees with the
/// vDSO's virtual count by this offset.
#[cfg(target_arch = "aarch64")]
const CNTVOFF_INIT: u64 = if cfg!(feature = "cntvoff-canary") { 2_000_000 } else { 0 };

#[cfg(target_arch = "aarch64")]
global_asm!(r#"
.section .text.azos_boot, "ax"
.globl _azos_drop_to_el1
_azos_drop_to_el1:
    // HCR_EL2 = RW | API | APK, plus the conditional EnSCXT and ATA below. API and APK (bits 41, 40)
    // stop EL1's pointer-authentication key writes and PAC instructions from
    // trapping to EL2: with them clear, `azos_cfi_prepare`'s first
    // `msr APIAKeyLo_EL1` took EC=0x18 into the stub and the kernel never
    // printed (QEMU `-cpu max,pauth=on` at EL2). Linux sets the same two bits
    // unconditionally (HCR_HOST_NVHE_FLAGS); both are RES0 without FEAT_PAuth,
    // where the write is ignored.
    movz    x10, #0x300, lsl #32
    movk    x10, #0x8000, lsl #16
    // EnSCXT (bit 53) where CSV2 >= 2: with it clear, EL1's SCXTNUM_EL0 access can trap here.
    mrs     x11, ID_AA64PFR0_EL1
    ubfx    x11, x11, #56, #4
    cmp     x11, #2
    b.lo    1f
    orr     x10, x10, #(1 << 53)
1:
    // ATA (bit 56, RES0 without FEAT_MTE): with it clear EL1's tag instructions and GCR_EL1 trap to EL2. Only an image whose kernel heap asks for tags.
.if {mte}
    orr     x10, x10, #(1 << 56)
.endif
    msr     HCR_EL2, x10

.if {hyp_mon}
    // Split image: hand the PE to the resident monitor (the start of the
    // `.hyp` blob, `_azos_monitor_enter`). It owns EL2 — MMU, host stage-2,
    // the PSCI filter and the EL1 grants — and `eret`s back into our caller
    // at EL1. We branch (not call): LR still holds the EL1 return the monitor
    // reads, and nothing below this runs on the split path.
    adrp    x10, _hyp_blob_start
    add     x10, x10, :lo12:_hyp_blob_start
    br      x10
.endif

.if {hv}
    // Keep EL2: vectors first, so no later instruction here can trap into the
    // void; then the record. MMU off, so a plain byte store (no exclusives).
    adrp    x10, _azos_hv_vectors
    add     x10, x10, :lo12:_azos_hv_vectors
    msr     VBAR_EL2, x10
    adrp    x10, azos_hv_state
    add     x10, x10, :lo12:azos_hv_state
    mov     w11, #1
    strb    w11, [x10]
    // SP_EL2 is "no guest runs" (reset leaves it undefined, and the stub tells
    // a guest's trap from the host's HVC by whether it is zero). The caller
    // returns to EL1 below and sets the SP_EL1 it runs on itself, so this
    // loses nothing. SPSel first: a PE that enters EL2 with SPSel=0 (EL2t,
    // e.g. a PSCI CPU_ON secondary) would otherwise have the write below land
    // in SP_EL0 and leave SP_EL2 undefined, so the host's first HVC would take
    // the guest-exit path through a garbage stack. Nothing below uses the
    // stack, and the eret returns to EL1h.
    msr     SPSel, #1
    mov     x10, #0
    mov     sp, x10
.endif

    // CPTR_EL2. This target is hard-float
    // (aarch64-unknown-none: NEON is mandatory
    // at the ARMv8.5 baseline), so the compiler emits FP/SIMD
    // instructions anywhere — memcpy included. CPTR_EL2 resets with
    // TFP=1 on some implementations; if it did, the very first FP
    // instruction at EL1 would trap straight back into an EL2 that
    // has no VBAR_EL2 set, and hang exactly like the HVC-from-EL1 case
    // (VBAR_EL2 is set above since step H1, so such a trap would now park
    // with its syndrome recorded instead; still not what we want).
    //
    // 0x22FF is exactly Linux's RES1 mask for non-VHE (HCR_EL2.E2H=0,
    // our case), quoted from arch/arm64/include/asm/kvm_arm.h:
    //
    //     #define CPTR_NVHE_EL2_RES1  (BIT(13) | BIT(9) | GENMASK(7, 0))
    //
    // i.e. bits 13, 9 and 7:0 are RES1 and must be written as 1. Every
    // trap bit is outside that mask and therefore written 0:
    // TCPAC[31], TAM[30], TTA[20], TSM[12] (SME), TFP[10], TZ[8] (SVE).
    // SVE and SME are then governed at EL1 by CPACR_EL1.ZEN/SMEN, which
    // the write below leaves at 0b00 — so a stray SVE or SME instruction
    // traps to OUR EL1 vector, where it can be reported, not to an EL2
    // with no vector, where it would hang.
    //
    // **This was 0x30FF for one revision and it was wrong
    // twice:** bit 9 is RES1 and was written 0, and bit 12 is TSM, so
    // SME WAS trapped to EL2 — the opposite of what the comment then
    // claimed. The comment also misquoted the Linux line above (BIT(12)
    // in place of BIT(9)) and cited a `CPTR_EL2_DEFAULT` that does not
    // exist in current Linux. QEMU passed it anyway: it neither enforces
    // RES1 bits nor, with `-cpu max`, reaches an SME instruction here.
    //
    // QEMU resets CPTR_EL2 benignly, so no QEMU run can make this fix
    // fail without it. The evidence is the architectural mask above.
    movz    x10, #0x22FF
    msr     CPTR_EL2, x10

    // FEAT_HCX: HCRX_EL2 is UNKNOWN out of reset, and among its fields are
    // GCSEn (bit 22: guarded control stacks at EL1 and EL0) and TCR2En (bit
    // 14: TCR2_EL1, itself UNKNOWN out of reset, takes effect). So it is
    // written whole on every core that has it, as Linux's `__init_el2_hcrx`
    // does: 0, plus TCR2En on a core with FEAT_TCR2 (MMFR3.TCRX), so EL1 can
    // zero TCR2_EL1 before its MMU-on (boot.S `azos_tcr2_zero`) and compose
    // it later (`mmu::pie`; POR_EL1's and the PIR registers' grants are the
    // FGT block below). Not with the hypervisor stub, whose world switch does
    // not save TCR2_EL1: TCR2En stays 0 there and the register has no effect.
    // GCSEn stays 0: the kernel runs no GCS (cpu/cfi.rs, "GCS"), so a
    // GCSCR_EL1 left set by reset or firmware never takes effect. SCR_EL3.HXEn,
    // TCR2En and PIEn are the firmware's.
    mrs     x10, ID_AA64MMFR1_EL1
    ubfx    x10, x10, #40, #4       // HCX
    cbz     x10, 8f
    mov     x11, #0
.if !{hv}
    mrs     x10, S3_0_C0_C7_3       // ID_AA64MMFR3_EL1
    ubfx    x10, x10, #0, #4        // TCRX
    cbz     x10, 7f
    mov     x11, #{tcr2en}
7:
.endif
    msr     S3_4_C1_C2_2, x11       // HCRX_EL2
8:

    // The SCXTNUM probe also saves/restores VBAR_EL1 and DAIF and writes ELR_EL1.
    // NV is clear. VBAR_EL1 and SCXTNUM_EL0 are positive FGT bits (38 and 31).
    // The heap writes GCR_EL1/TFSR_EL1 under ATA and its stage-1 registers
    // with TVM/TRVM clear. Reading CNTKCTL_EL1 needs no FP or debug grant.
    // FEAT_FGT: HFGRTR_EL2, HFGWTR_EL2, HFGITR_EL2, HDFGRTR_EL2 and
    // HDFGWTR_EL2 are UNKNOWN out of reset, and a plain trap bit left set
    // traps a register or instruction EL1 uses (SCTLR_EL1, TCR_EL1, TTBRx_EL1,
    // TLBI, ...) to an EL2 with no handler for it. So, as Linux's
    // `__init_el2_fgt`, they are written whole: 0 (no plain trap; every n-bit
    // traps a register the kernel never touches) plus the n-bits the kernel
    // does use, `ptwin`'s HFGXTR_NPOR_EL1 (nPOR_EL1, bit 60) with A64_POE on a
    // core with S1POE and `pie`'s nPIR_EL1 (58) and nPIRE0_EL1 (57) with
    // A64_S1PIE on a core with S1PIE. SCR_EL3.FGTEn is the firmware's.
    mrs     x10, ID_AA64MMFR0_EL1
    ubfx    x10, x10, #56, #4       // FGT
    cbz     x10, 9f
    mov     x11, #0
.if {poe}
    mrs     x10, S3_0_C0_C7_3       // ID_AA64MMFR3_EL1
    ubfx    x10, x10, #16, #4       // S1POE
    cbz     x10, 6f
    movz    x11, #{npor_hw}, lsl #48 // nPOR_EL1
6:
.endif
.if {pie}
    mrs     x10, S3_0_C0_C7_3       // ID_AA64MMFR3_EL1
    ubfx    x10, x10, #8, #4        // S1PIE
    cbz     x10, 3f
    orr     x11, x11, #{npir}       // nPIR_EL1 | nPIRE0_EL1
3:
.endif
    msr     S3_4_C1_C1_4, x11       // HFGRTR_EL2
    msr     S3_4_C1_C1_5, x11       // HFGWTR_EL2
    msr     S3_4_C1_C1_6, xzr       // HFGITR_EL2
    msr     S3_4_C3_C1_4, xzr       // HDFGRTR_EL2
    msr     S3_4_C3_C1_5, xzr       // HDFGWTR_EL2
9:

    // MDCR_EL2 resets UNKNOWN but for HPMN: TDE would route EL1's debug
    // exceptions to an EL2 with no handler for them, TDA/TDOSA trap the
    // debug registers (`MDSCR_EL1`, written per PE by `init_el0_state`), TPM
    // and TPMCR the PMU (`pmu::start_this_cpu`), and a small HPMN hides
    // counters from EL1. So, as Linux's `__init_el2_debug`: HPMN =
    // PMCR_EL0.N, every trap and every other field 0. PMCR_EL0 exists only
    // with PMUv3: ID_AA64DFR0_EL1.PMUVer [11:8] read signed, so 0 (none)
    // and 0xF (IMPLEMENTATION DEFINED) both skip the read and leave HPMN 0.
    mov     x10, #0
    mrs     x11, ID_AA64DFR0_EL1
    sbfx    x11, x11, #8, #4
    cmp     x11, #0
    b.le    2f
    mrs     x10, PMCR_EL0
    ubfx    x10, x10, #11, #5       // PMCR_EL0.N
2:  msr     MDCR_EL2, x10

    mrs     x10, CNTHCTL_EL2
    orr     x10, x10, #3            // EL1PCTEN | EL1PCEN
    msr     CNTHCTL_EL2, x10
    movz    x10, #{off2}, lsl #32
    movk    x10, #{off1}, lsl #16
    movk    x10, #{off0}
    msr     CNTVOFF_EL2, x10

    // Only where the GICv3 system-register interface exists
    // (ID_AA64PFR0_EL1.GIC [27:24] non-zero): without it ICC_SRE_EL2 is
    // UNDEFINED, and with VBAR_EL2 unset that is a silent hang at EL2. A
    // GICv2 machine or one with no GIC at all (the Raspberry Pi 3's BCM2836
    // local controller) has none; QEMU raspi3b enters here at EL2.
    mrs     x10, ID_AA64PFR0_EL1
    ubfx    x10, x10, #24, #4
    cbz     x10, 1f
    mov     x10, #1                 // ICC_SRE_EL2.SRE
    orr     x10, x10, #(1 << 3)     // ICC_SRE_EL2.Enable
    msr     S3_4_C12_C9_5, x10      // ICC_SRE_EL2
    isb
1:

    // SCTLR_EL1 before the eret: its reset value is UNKNOWN, and an M or A
    // bit set in it would fault the first instruction at EL1. The boot word
    // (sysregs::SCTLR_EL1_BOOT, SPAN 1); boot.S writes it again on both entry
    // paths, with SPAN cleared where PAN is in use, before any compiled code.
    movz    x10, #{sctlr_lo}
    movk    x10, #{sctlr_hi}, lsl #16
    msr     SCTLR_EL1, x10

    // CPACR_EL1.FPEN = 0b11 (bits [21:20]). Explicit movz with
    // `lsl #16` because `mov #(0b11 << 20)` has no single-immediate
    // encoding and assemblers can silently emit the wrong value.
    movz    x10, #0x30, lsl #16     // 0x30 << 16 = 0x300000 = 0b11 << 20
    msr     CPACR_EL1, x10

    // PSTATE.PAN is set by boot.S after the eret, on both entry paths, under
    // the same probe as SPAN.
    mov     x10, #0x3C5             // SPSR_EL2 = EL1h, DAIF masked
    msr     SPSR_EL2, x10

    msr     ELR_EL2, lr
    eret
"#,
    off0 = const (CNTVOFF_INIT & 0xFFFF) as u16,
    off1 = const ((CNTVOFF_INIT >> 16) & 0xFFFF) as u16,
    off2 = const ((CNTVOFF_INIT >> 32) & 0xFFFF) as u16,
    sctlr_lo = const (crate::sysregs::SCTLR_EL1_BOOT & 0xFFFF) as u16,
    sctlr_hi = const ((crate::sysregs::SCTLR_EL1_BOOT >> 16) & 0xFFFF) as u16,
    hv = const cfg!(all(feature = "hv", target_os = "none")) as u8,
    hyp_mon = const cfg!(all(feature = "hyp-monitor", target_os = "none")) as u8,
    mte = const (azos_limits::KHEAP_MTE_SYNC || azos_limits::KHEAP_MTE_ASYNC) as u8,
    poe = const (!azos_limits::A64_POE_NEVER) as u8,
    pie = const (!azos_limits::A64_S1PIE_NEVER) as u8,
    npir = const crate::mmu::pie::HFGXTR_NPIR_EL1 | crate::mmu::pie::HFGXTR_NPIRE0_EL1,
    npor_hw = const (crate::mmu::ptwin::HFGXTR_NPOR_EL1 >> 48) as u16,
    tcr2en = const crate::mmu::ptwin::HCRX_TCR2EN,
);

// `npor_hw` is only the top halfword. Any other bit in the constant would be lost.
#[cfg(target_arch = "aarch64")]
const _: () = assert!(crate::mmu::ptwin::HFGXTR_NPOR_EL1 & !(0xFFFF << 48) == 0);

// The stub (hosted) and the monitor (split) are never in one image.
#[cfg(target_arch = "aarch64")]
const _: () = assert!(!(cfg!(feature = "hv") && cfg!(feature = "hyp-monitor")));

// The stub's world switch does not save TCR2_EL1 and POR_EL1, so A64_POE is
// never in an image with it (Kconfig: A64_POE_PROBE / _REQUIRE depend on !HV).
#[cfg(target_arch = "aarch64")]
const _: () = assert!(!(cfg!(all(feature = "hv", target_os = "none")) && !azos_limits::A64_POE_NEVER));

// The stub does not save the PIR registers either, and the split monitor
// zeroes TCR2_EL1. A64_S1PIE is in neither image (Kconfig: depends on !HV && !HYP_MONITOR).
#[cfg(target_arch = "aarch64")]
const _: () = assert!(
    !((cfg!(feature = "hv") || cfg!(feature = "hyp-monitor")) && cfg!(target_os = "none") && !azos_limits::A64_S1PIE_NEVER)
);

/// Drop from EL2 to EL1h, DAIF masked, MMU still off. GICv3 sysregs and the
/// physical timer are reachable; the FP trap is clear. From EL1 the `mrs`/`msr`
/// of EL2 registers is undefined.
///
/// # Safety
///
/// Caller is at EL2. The trampoline returns to the LR it reads on entry, so
/// call it with an ordinary `bl`, not after inline asm that has moved LR.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn drop_to_el1() {
    extern "C" {
        fn _azos_drop_to_el1();
    }
    unsafe { _azos_drop_to_el1() }
}

/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn drop_to_el1() {
    unreachable!("drop_to_el1() is aarch64-only")
}
