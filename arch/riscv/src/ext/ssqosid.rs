// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `srmcfg` (0x181). RCID is bits 11:0, MCID is bits 27:16. Both are WARL,
//! at most 12 bits. An id that does not fit RCID is refused: masking it
//! would alias another partition.

use core::sync::atomic::{AtomicU16, Ordering};

pub const SRMCFG: u16 = 0x181;

/// RCID bits 11:0 and MCID bits 27:16, at most 12 bits each.
const FIELD_MASK: usize = 0xFFF;
const MCID_SHIFT: usize = 16;

/// 0: not in use. The boot did not select it, or only RCID 0 exists.
static RCID_MAX: AtomicU16 = AtomicU16::new(0);
static MCID_MAX: AtomicU16 = AtomicU16::new(0);

/// `(rcid_max, mcid_max)` from a read-back of ones.
/// A field that is not a run of ones from bit 0 comes back as 0.
pub const fn widths_from_readback(readback: usize) -> (u16, u16) {
    (run_from_zero(readback & FIELD_MASK), run_from_zero((readback >> MCID_SHIFT) & FIELD_MASK))
}

/// `m` when it is `2^k - 1`, else 0.
const fn run_from_zero(m: usize) -> u16 {
    if m & (m + 1) == 0 { m as u16 } else { 0 }
}

/// `None` when `partition` does not fit RCID.
/// When that id does not fit MCID, the MCID field is 0.
pub const fn word(partition: u16, rcid_max: u16, mcid_max: u16) -> Option<usize> {
    if partition > rcid_max {
        return None;
    }
    let mcid = if partition <= mcid_max { partition } else { 0 };
    Some(((mcid as usize) << MCID_SHIFT) | partition as usize)
}

/// Boot hart only. Probe only when policy and cpu@0 both allow it, so `n`
/// and an undeclared token execute nothing. `probe` returns the read-back
/// after ones, or `None` if the access trapped.
pub fn select(policy_allows: bool, dt_declares: bool, probe: impl FnOnce() -> Option<usize>) -> bool {
    let (rcid, mcid) = if policy_allows && dt_declares {
        probe().map_or((0, 0), widths_from_readback)
    } else {
        (0, 0)
    };
    RCID_MAX.store(rcid, Ordering::Release);
    MCID_MAX.store(mcid, Ordering::Release);
    available()
}


#[inline]
pub fn available() -> bool {
    max_partition() != 0
}

/// Highest id [`set_tag`] accepts. 0 means Ssqosid is not in use.
#[inline(always)]
pub fn max_partition() -> u16 {
    RCID_MAX.load(Ordering::Relaxed)
}

/// Writes nothing and returns `false` when the id does not fit RCID, or Ssqosid is off.
#[inline]
pub fn set_tag(partition: u16) -> bool {
    let rcid_max = RCID_MAX.load(Ordering::Relaxed);
    if rcid_max == 0 {
        return false;
    }
    match word(partition, rcid_max, MCID_MAX.load(Ordering::Relaxed)) {
        Some(w) => {
            write(w);
            true
        }
        None => false,
    }
}

#[inline(always)]
fn write(w: usize) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: only reached after the boot probe accessed `srmcfg` without a trap; the CSR touches no memory and no other CSR.
    unsafe {
        core::arch::asm!("csrw {csr}, {w}", csr = const SRMCFG, w = in(reg) w, options(nomem, nostack));
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = w;
}

/// `None` when the access traps. The old `srmcfg` is written back.
pub fn trap_probe() -> Option<usize> {
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: the routine installs its own stvec with interrupts off and restores both; `srmcfg` is written back unchanged; no memory.
        let r = unsafe { azos_ssqosid_probe() };
        (r.ok != 0).then_some(r.value)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        None
    }
}

/// `a0` then `a1`, the two registers `azos_ssqosid_probe` returns.
#[cfg(target_arch = "riscv64")]
#[repr(C)]
struct ProbeRead {
    ok: usize,
    value: usize,
}

// a0 is 1 when the read completes, 0 if it trapped. a1 is `srmcfg` after
// ones; the second `csrrw` puts the previous value back. SIE is cleared,
// a private stvec zeroes a0 and resumes after the access, then stvec and
// SIE are restored.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".pushsection .text.azos_ssqosid_probe, \"ax\"",
    ".globl azos_ssqosid_probe",
    ".p2align 2",
    "azos_ssqosid_probe:",
    "    csrrci t3, sstatus, 2",
    "    csrr   t1, stvec",
    "    la     t0, 1f",
    "    csrw   stvec, t0",
    "    li     a0, 1",
    "    li     a1, 0",
    "    li     t2, 0x0FFF0FFF",
    "    csrrw  t4, {csr}, t2",
    "    csrrw  a1, {csr}, t4",
    "2:",
    "    csrw   stvec, t1",
    "    andi   t3, t3, 2",
    "    csrs   sstatus, t3",
    "    ret",
    ".p2align 2",
    "1:",
    "    li     a0, 0",
    "    la     t0, 2b",
    "    csrw   sepc, t0",
    "    sret",
    ".popsection",
    csr = const SRMCFG,
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn azos_ssqosid_probe() -> ProbeRead;
}
