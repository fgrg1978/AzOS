// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition allocation and time protection on x86_64 (`azos_arch_api::qos`).
//!
//! RDT allocation (Kconfig `X86_RDT`; Intel SDM Vol. 3B ch. 18.19, AMD PQoS
//! on the same leaf): the tag is the CLOS of `IA32_PQR_ASSOC` (0xC8F, 63:32;
//! RMID 9:0 stays 0), the controller the L3 masks `IA32_L3_QOS_MASK_n`
//! (0xC90 + n), and, with Kconfig `QOS_BW_MAX_PCT`, Intel MBA's delay
//! `IA32_L2_QoS_Ext_BW_Thrtl_n` (0xD50 + n). The masks live in each L3
//! domain, not in one place, so each hart writes the plan's masks before its
//! first tag after the plan changed ([`set_tag`]): every hart that tags has
//! its own domain programmed, whichever package it is in.
//!
//! Time protection: IBPB (`IA32_PRED_CMD` 0x49 bit 0, Kconfig `X86_IBPB`)
//! and the L1D flush (`IA32_FLUSH_CMD` 0x10B bit 0, Kconfig `X86_L1D_FLUSH`).
//! An MSR is written only when CPUID says it exists: there is no MSR fault
//! fixup in this kernel.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU8, Ordering};

use azos_arch_api::qos;

pub const MSR_IA32_PQR_ASSOC: u32 = 0xC8F;
pub const MSR_IA32_L3_QOS_MASK_0: u32 = 0xC90;
pub const MSR_IA32_MBA_THRTL_0: u32 = 0xD50;
pub const MSR_IA32_PRED_CMD: u32 = 0x49;
pub const PRED_CMD_IBPB: u64 = 1;
pub const MSR_IA32_FLUSH_CMD: u32 = 0x10B;
pub const FLUSH_CMD_L1D: u64 = 1;

/// What the CPU reports of RDT allocation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rdt {
    /// L3 capacity bitmask length; 0: no L3 CAT.
    pub cbm_len: u8,
    /// Highest L3 CLOS.
    pub cos_max: u16,
    /// MBA's highest delay value; 0: no MBA (or a non-linear one, whose
    /// values this kernel does not interpret).
    pub mba_max_delay: u8,
    /// Highest MBA CLOS.
    pub mba_cos_max: u16,
}

impl Rdt {
    pub const NONE: Self = Self { cbm_len: 0, cos_max: 0, mba_max_delay: 0, mba_cos_max: 0 };
}

/// The CPUID words RDT allocation is read from.
#[derive(Clone, Copy, Default, Debug)]
pub struct RdtLeaves {
    /// CPUID.(7,0):EBX (bit 15 PQE).
    pub l7_ebx: u32,
    /// CPUID.(0x10,0):EBX (bit 1 L3 CAT, bit 3 MBA).
    pub l10_ebx: u32,
    /// CPUID.(0x10,1):EAX (4:0 CBM length - 1) and EDX (15:0 highest COS).
    pub l10_1_eax: u32,
    pub l10_1_edx: u32,
    /// CPUID.(0x10,3):EAX (11:0 highest delay - 1), ECX (bit 2 linear), EDX (15:0 highest COS).
    pub l10_3_eax: u32,
    pub l10_3_ecx: u32,
    pub l10_3_edx: u32,
}

pub const fn decode(l: &RdtLeaves) -> Rdt {
    if l.l7_ebx & (1 << 15) == 0 || l.l10_ebx & (1 << 1) == 0 {
        return Rdt::NONE;
    }
    let (mba_max_delay, mba_cos_max) = if l.l10_ebx & (1 << 3) != 0 && l.l10_3_ecx & (1 << 2) != 0 {
        let d = (l.l10_3_eax & 0xFFF) + 1;
        (if d > 100 { 100 } else { d as u8 }, (l.l10_3_edx & 0xFFFF) as u16)
    } else {
        (0, 0)
    };
    Rdt {
        cbm_len: ((l.l10_1_eax & 0x1F) + 1) as u8,
        cos_max: (l.l10_1_edx & 0xFFFF) as u16,
        mba_max_delay,
        mba_cos_max,
    }
}

/// The `IA32_PQR_ASSOC` word of `clos` (RMID 0).
pub const fn pqr_word(clos: u16) -> u64 {
    (clos as u64) << 32
}

/// The MBA delay that caps a CLOS at `pct` percent on a CPU whose highest
/// delay is `max_delay`: `100 - pct` rounded up to the step (`100 -
/// max_delay`, as the SDM's linear scale has it), at most `max_delay`.
/// `None` for no cap (`pct` 0 or 100) or no MBA.
pub const fn mba_delay(pct: u32, max_delay: u8) -> Option<u32> {
    if pct == 0 || pct >= 100 || max_delay == 0 || max_delay >= 100 {
        return None;
    }
    let step = 100 - max_delay as u32;
    let want = 100 - pct;
    let d = want.div_ceil(step) * step;
    Some(if d > max_delay as u32 { max_delay as u32 } else { d })
}

/// The flush bits a CPU has from its CPUID words (CPUID.(7,0):EDX and
/// CPUID.80000008H:EBX), under the Kconfig policies.
pub const fn flush_caps(l7_edx: u32, e8_ebx: u32, ibpb_allowed: bool, l1d_allowed: bool) -> u8 {
    let mut m = 0;
    if ibpb_allowed && (l7_edx & (1 << 26) != 0 || e8_ebx & (1 << 12) != 0) {
        m |= qos::mech::BRANCH;
    }
    if l1d_allowed && l7_edx & (1 << 28) != 0 {
        m |= qos::mech::L1D;
    }
    m
}

static CBM_LEN: AtomicU8 = AtomicU8::new(0);
static COS_MAX: AtomicU16 = AtomicU16::new(0);
static MBA_MAX_DELAY: AtomicU8 = AtomicU8::new(0);
static MBA_COS_MAX: AtomicU16 = AtomicU16::new(0);
static CAPS: AtomicU8 = AtomicU8::new(0);
/// The plan generation each CPU last wrote its cache domain's masks for.
static PROGRAMMED: [AtomicU32; azos_limits::NR_CPUS] = [const { AtomicU32::new(0) }; azos_limits::NR_CPUS];

/// Decide RDT and the flushes on the boot CPU. `rdt` is `None` when the
/// Kconfig policy forbids reading it.
pub fn select(rdt: Option<Rdt>, caps: u8) -> Rdt {
    let r = rdt.unwrap_or(Rdt::NONE);
    CBM_LEN.store(r.cbm_len, Ordering::Relaxed);
    COS_MAX.store(if r.cbm_len != 0 { r.cos_max } else { 0 }, Ordering::Relaxed);
    MBA_MAX_DELAY.store(r.mba_max_delay, Ordering::Relaxed);
    MBA_COS_MAX.store(r.mba_cos_max, Ordering::Relaxed);
    CAPS.store(caps, Ordering::Relaxed);
    r
}

/// The highest CLOS this boot tags with; 0: none.
#[inline(always)]
pub fn max_partition() -> u16 {
    COS_MAX.load(Ordering::Relaxed)
}

pub fn controller() -> qos::Controller {
    let cos = max_partition();
    qos::Controller {
        kind: if cos != 0 { qos::Kind::Rdt } else { qos::Kind::None },
        tag_max: cos,
        alloc_max: cos,
        cbm_width: if cos != 0 { CBM_LEN.load(Ordering::Relaxed) } else { 0 },
    }
}

pub fn caps() -> u8 {
    CAPS.load(Ordering::Relaxed)
}

/// The MSR writes that put `plan` in one cache domain, through `wr`. An id
/// past `cos_max` has no MSR (a write would fault) and is left out; admission
/// already said it is not isolated.
pub fn plan_writes(plan: &qos::Plan, cbm_len: u8, cos_max: u16, mba: (u8, u16), mut wr: impl FnMut(u32, u64)) {
    if plan.is_empty() {
        return;
    }
    plan.for_each(|id, rank, count| {
        if id > cos_max {
            return;
        }
        if let Some(m) = qos::cbm(cbm_len, rank, count) {
            wr(MSR_IA32_L3_QOS_MASK_0 + id as u32, m);
        }
        if id != 0 && id <= mba.1 {
            if let Some(d) = mba_delay(qos::BW_MAX_PCT, mba.0) {
                wr(MSR_IA32_MBA_THRTL_0 + id as u32, d as u64);
            }
        }
    });
}

/// Tag this CPU's requests with `clos`, writing its cache domain's masks
/// first when the plan moved since. `false`, nothing written, past the
/// highest CLOS.
pub fn set_tag(cpu: usize, clos: u16) -> bool {
    let max = max_partition();
    if max == 0 || (clos > max && !cfg!(feature = "rdt-clos-unchecked-canary")) {
        return false;
    }
    let gen = qos::PLAN.gen();
    if let Some(slot) = PROGRAMMED.get(cpu) {
        if slot.load(Ordering::Relaxed) != gen {
            let mba = (MBA_MAX_DELAY.load(Ordering::Relaxed), MBA_COS_MAX.load(Ordering::Relaxed));
            plan_writes(&qos::PLAN, CBM_LEN.load(Ordering::Relaxed), max, mba, wrmsr);
            slot.store(gen, Ordering::Relaxed);
        }
    }
    wrmsr(MSR_IA32_PQR_ASSOC, pqr_word(clos));
    true
}

/// Run the flushes of `mask` this CPU has; the bits that ran.
#[inline]
pub fn flush(mask: u8) -> u8 {
    let run = mask & caps();
    if run & qos::mech::BRANCH != 0 {
        wrmsr(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);
    }
    if run & qos::mech::L1D != 0 {
        wrmsr(MSR_IA32_FLUSH_CMD, FLUSH_CMD_L1D);
    }
    run
}

/// The RDT leaves of this CPU (`None` past the highest basic leaf).
#[cfg(target_arch = "x86_64")]
pub fn read_leaves() -> RdtLeaves {
    use crate::firmware::platform::{cpuid, cpuid_max};
    let max = cpuid_max();
    let mut l = RdtLeaves::default();
    if max >= 7 {
        l.l7_ebx = cpuid(7, 0).1;
    }
    if max >= 0x10 && l.l7_ebx & (1 << 15) != 0 {
        l.l10_ebx = cpuid(0x10, 0).1;
        let (a, _, _, d) = cpuid(0x10, 1);
        (l.l10_1_eax, l.l10_1_edx) = (a, d);
        let (a, _, c, d) = cpuid(0x10, 3);
        (l.l10_3_eax, l.l10_3_ecx, l.l10_3_edx) = (a, c, d);
    }
    l
}

/// CPUID.(7,0):EDX and CPUID.80000008H:EBX, the words [`flush_caps`] reads
/// (0 past the highest leaf).
#[cfg(target_arch = "x86_64")]
pub fn read_flush_words() -> (u32, u32) {
    use crate::firmware::platform::{cpuid, cpuid_max};
    let l7_edx = if cpuid_max() >= 7 { cpuid(7, 0).3 } else { 0 };
    let e8_ebx = if cpuid(0x8000_0000, 0).0 >= 0x8000_0008 { cpuid(0x8000_0008, 0).1 } else { 0 };
    (l7_edx, e8_ebx)
}

#[cfg(target_arch = "x86_64")]
fn wrmsr(msr: u32, v: u64) {
    crate::cpu::wrmsr(msr, v)
}

#[cfg(not(target_arch = "x86_64"))]
fn wrmsr(_msr: u32, _v: u64) {}
