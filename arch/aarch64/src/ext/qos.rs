// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An EL2 trap of the MPAM registers reads as absent. A trap to EL3 does not return.
//! Set/way cache maintenance is not an L1D flush the architecture promises, so none is claimed.

use core::sync::atomic::{AtomicU16, AtomicU8, Ordering};

use azos_arch_api::qos::{self, Regs};

pub const MPAMF_IDR: usize = 0x0000;
pub const MPAMF_CPOR_IDR: usize = 0x0030;
pub const MPAMF_MBW_IDR: usize = 0x0040;
pub const MPAMCFG_PART_SEL: usize = 0x0100;
pub const MPAMCFG_MBW_MAX: usize = 0x0208;
pub const MPAMCFG_CPBM: usize = 0x1000;

const IDR_HAS_CPOR_PART: u64 = 1 << 25;
const IDR_HAS_MBW_PART: u64 = 1 << 26;
const MBW_IDR_HAS_MAX: u32 = 1 << 11;
const MPAM1_MPAMEN: u64 = 1 << 63;

/// `ID_AA64PFR0_EL1.MPAM` (43:40) or `ID_AA64PFR1_EL1.MPAM_frac` (19:16).
pub const fn mpam_present(pfr0: u64, pfr1: u64) -> bool {
    (pfr0 >> 40) & 0xF != 0 || (pfr1 >> 16) & 0xF != 0
}

/// `ID_AA64ISAR1_EL1.SPECRES`: 0 none, 1 CFP/DVP/CPP, 2 also COSP.
pub const fn specres(isar1: u64) -> u8 {
    ((isar1 >> 40) & 0xF) as u8
}

/// PARTID_MAX of `MPAMIDR_EL1`.
pub const fn partid_max(mpamidr: u64) -> u16 {
    (mpamidr & 0xFFFF) as u16
}

/// The `MPAM0_EL1` word of `partid` (both PARTIDs, PMG 0).
pub const fn tag_word(partid: u16) -> u64 {
    (partid as u64) << 16 | partid as u64
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Msc {
    pub partid_max: u16,
    /// Cache-portion bitmap width; 0: no cache-portion partitioning.
    pub cpbm_wd: u16,
    pub mbw_max: bool,
}

pub const fn msc_decode(idr: u64, cpor_idr: u32, mbw_idr: u32) -> Msc {
    Msc {
        partid_max: (idr & 0xFFFF) as u16,
        cpbm_wd: if idr & IDR_HAS_CPOR_PART != 0 { (cpor_idr & 0xFFFF) as u16 } else { 0 },
        mbw_max: idr & IDR_HAS_MBW_PART != 0 && mbw_idr & MBW_IDR_HAS_MAX != 0,
    }
}

pub fn msc_read(r: &impl Regs) -> Msc {
    let idr = r.read32(MPAMF_IDR) as u64 | (r.read32(MPAMF_IDR + 4) as u64) << 32;
    msc_decode(idr, r.read32(MPAMF_CPOR_IDR), r.read32(MPAMF_MBW_IDR))
}

/// `MBW_MAX` for a `pct` percent cap: the fraction of 2^16, at least one step.
pub const fn mbw_max_word(pct: u32) -> u32 {
    let v = pct as u64 * 0x1_0000 / 100;
    if v == 0 { 1 } else if v > 0xFFFF { 0xFFFF } else { v as u32 }
}

/// The end of the `MPAMCFG_CPBM` words of `m`.
pub const fn cpbm_end(m: Msc) -> usize {
    MPAMCFG_CPBM + 4 * (m.cpbm_wd as usize).div_ceil(32)
}

pub fn msc_configure(r: &impl Regs, m: Msc, partid: u16, mask: u64, bw_pct: u32) {
    r.write32(MPAMCFG_PART_SEL, partid as u32);
    let wd = m.cpbm_wd as usize;
    for w in 0..wd.div_ceil(32) {
        let v = if w < 2 { (mask >> (32 * w)) as u32 } else { 0 };
        let bits = (wd - 32 * w).min(32);
        r.write32(MPAMCFG_CPBM + 4 * w, v & (u32::MAX >> (32 - bits)));
    }
    if m.mbw_max && partid != 0 && bw_pct != 0 && bw_pct < 100 {
        r.write32(MPAMCFG_MBW_MAX, mbw_max_word(bw_pct));
    }
}

pub fn apply_plan(ctl: &qos::MmioControllers, plan: &qos::Plan) {
    if plan.is_empty() {
        return;
    }
    ctl.for_each(|base, size, _, _| {
        // SAFETY: the boot recorded `base..base + size` after mapping the node's window.
        let r = unsafe { qos::Mapped::new(base, size) };
        let m = msc_read(&r);
        let w = m.cpbm_wd.min(64) as u8;
        plan.for_each(|id, rank, count| {
            if id > m.partid_max {
                return;
            }
            if let Some(mask) = qos::cbm(w, rank, count) {
                msc_configure(&r, m, id, mask, qos::BW_MAX_PCT);
            }
        });
    });
}

/// `arm,mpam-msc` nodes to read. `CONFIG_A64_MPAM_NEVER` skips discovery.
/// `require` follows `CONFIG_A64_MPAM_REQUIRE`.
pub fn dt_spec() -> Option<qos::DtSpec> {
    use azos_arch_api::isa::{aarch64::MPAM, ExtPolicy};
    MPAM.allowed().then_some(qos::DtSpec {
        compat: "arm,mpam-msc",
        into: &CONTROLLERS,
        read: dt_read,
        tags: max_partition() != 0,
        require: MPAM == ExtPolicy::Require,
    })
}

fn dt_read(base: usize, size: usize, _ids: Option<u32>) -> Option<(u16, u16)> {
    if size < MPAMF_MBW_IDR + 4 {
        return None;
    }
    // SAFETY: the boot mapped the node's window `base..base + size` before asking.
    let m = msc_read(&unsafe { qos::Mapped::new(base, size) });
    (m.cpbm_wd != 0 && cpbm_end(m) <= size).then_some((m.cpbm_wd, m.partid_max))
}

pub static CONTROLLERS: qos::MmioControllers = qos::MmioControllers::new();

static PARTID_MAX: AtomicU16 = AtomicU16::new(0);
static CAPS: AtomicU8 = AtomicU8::new(0);
static SPECRES2: AtomicU8 = AtomicU8::new(0);

/// `None` from `probe` means the access trapped. `CONFIG_A64_MPAM_NEVER` skips the probe.
/// Prediction restriction needs `specres_level` >= 1. `CONFIG_A64_SPECRES_NEVER` leaves it off.
pub fn select(mpam_allowed: bool, mpam_id: bool, probe: impl FnOnce() -> Option<u64>, specres_allowed: bool, specres_level: u8) {
    let trapped = if cfg!(feature = "mpam-probe-trap-ignored-canary") { u16::MAX } else { 0 };
    let max = if mpam_allowed && mpam_id { probe().map_or(trapped, partid_max) } else { 0 };
    PARTID_MAX.store(max, Ordering::Relaxed);
    let on = specres_allowed && specres_level >= 1;
    CAPS.store(if on { qos::mech::BRANCH } else { 0 }, Ordering::Relaxed);
    SPECRES2.store((on && specres_level >= 2) as u8, Ordering::Relaxed);
}

#[inline(always)]
pub fn max_partition() -> u16 {
    PARTID_MAX.load(Ordering::Relaxed)
}

pub fn controller() -> qos::Controller {
    let tag_max = max_partition();
    let (cbm_width, ids) = if tag_max != 0 { CONTROLLERS.common() } else { (0, 0) };
    qos::Controller {
        kind: if cbm_width != 0 { qos::Kind::Mpam } else { qos::Kind::None },
        tag_max,
        alloc_max: ids.min(tag_max),
        cbm_width,
    }
}

pub fn caps() -> u8 {
    CAPS.load(Ordering::Relaxed)
}

/// Tag EL0 and EL1 with `partid`. `false`, and nothing written, past PARTID_MAX.
pub fn set_tag(partid: u16) -> bool {
    let max = max_partition();
    if max == 0 || partid > max {
        return false;
    }
    write_tag(tag_word(partid));
    true
}

/// Prediction restriction for every ASID at EL0 and EL1, when `select` enabled it.
/// `BRANCH` means the RCTX sequence ran through its barriers. Predictor state can remain.
#[inline]
pub fn flush(mask: u8) -> u8 {
    let run = mask & caps();
    if run & qos::mech::BRANCH != 0 {
        restrict_predictions(SPECRES2.load(Ordering::Relaxed) != 0);
    }
    run
}

/// The RCTX operand: GASID (16), EL (25:24), NS (26).
pub const fn rctx_operand(el: u64) -> u64 {
    1 << 16 | (el & 3) << 24 | 1 << 26
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn write_tag(w: u64) {
    // SAFETY: reached only after `probe` touched both registers without a trap. The write changes which partition later accesses are charged to.
    unsafe {
        core::arch::asm!(
            "msr S3_0_C10_C5_1, {w}",
            "msr S3_0_C10_C5_0, {w1}",
            "isb",
            w = in(reg) w,
            w1 = in(reg) w | MPAM1_MPAMEN,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn write_tag(w: u64) {
    let _ = w | MPAM1_MPAMEN;
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn restrict_predictions(cosp: bool) {
    for el in [0, 1] {
        let x = rctx_operand(el);
        // SAFETY: `caps` gates RCTX on FEAT_SPECRES, and `cosp` gates COSP on FEAT_SPECRES2.
        unsafe {
            core::arch::asm!(
                "sys #3, c7, c3, #4, {x}",
                "sys #3, c7, c3, #5, {x}",
                "sys #3, c7, c3, #7, {x}",
                x = in(reg) x,
                options(nostack, preserves_flags),
            );
            if cosp {
                core::arch::asm!("sys #3, c7, c3, #6, {x}", x = in(reg) x, options(nostack, preserves_flags));
            }
        }
    }
    // SAFETY: barriers only.
    unsafe { core::arch::asm!("dsb nsh", "isb", options(nostack, preserves_flags)) };
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn restrict_predictions(_cosp: bool) {}

/// Trap-safe read of `MPAMIDR_EL1` and read-and-write-back of both tag registers. `None` when one trapped.
pub fn probe() -> Option<u64> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        // SAFETY: the routine masks DAIF, installs its own vector table, restores VBAR_EL1 and DAIF, and writes the tag registers back unchanged.
        let r = unsafe { azos_mpam_probe() };
        (r.ok != 0).then_some(r.value)
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C)]
struct ProbeRead {
    ok: u64,
    value: u64,
}

// x0 is 1 after a completed read, 0 if it trapped. x1 is `MPAMIDR_EL1`.
// Sync vectors at 0x000 (SP_EL0) and 0x200 (SP_ELx) zero x0 and resume at `azos_mpam_probe_done`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
core::arch::global_asm!(
    ".pushsection .text.azos_mpam_probe, \"ax\"",
    ".globl azos_mpam_probe",
    ".p2align 2",
    "azos_mpam_probe:",
    "    mrs  x9, daif",
    "    msr  daifset, #0xf",
    "    mrs  x10, vbar_el1",
    "    adrp x11, azos_mpam_probe_vectors",
    "    add  x11, x11, :lo12:azos_mpam_probe_vectors",
    "    msr  vbar_el1, x11",
    "    isb",
    "    mov  x0, #1",
    "    mov  x1, #0",
    "    mrs  x1, S3_0_C10_C4_4",
    "    mrs  x12, S3_0_C10_C5_0",
    "    msr  S3_0_C10_C5_0, x12",
    "    mrs  x13, S3_0_C10_C5_1",
    "    msr  S3_0_C10_C5_1, x13",
    ".globl azos_mpam_probe_done",
    "azos_mpam_probe_done:",
    "    msr  vbar_el1, x10",
    "    isb",
    "    msr  daif, x9",
    "    ret",
    ".macro azos_mpam_probe_trapped",
    "    mov  x0, #0",
    "    adrp x12, azos_mpam_probe_done",
    "    add  x12, x12, :lo12:azos_mpam_probe_done",
    "    msr  elr_el1, x12",
    "    eret",
    "    .p2align 7",
    ".endm",
    ".p2align 11",
    "azos_mpam_probe_vectors:",
    "    azos_mpam_probe_trapped",
    "    .rept 3",
    "    b .",
    "    .p2align 7",
    "    .endr",
    "    azos_mpam_probe_trapped",
    "    .rept 11",
    "    b .",
    "    .p2align 7",
    "    .endr",
    ".popsection",
);

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe extern "C" {
    fn azos_mpam_probe() -> ProbeRead;
}
