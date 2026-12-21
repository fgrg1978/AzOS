// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `VSEIP` and `VSTIP` are levels the guest cannot write, so they are recomputed. `VSSIP` is an edge and is left alone.
//! A guest file stays on the hart that owns it. With Sstc, a deadline that passes while the vCPU is off this hart is invisible to the host, so the monitor arms its own timer.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use super::csr::{self, VSEIP, VSSIP, VSTIP};
use super::vscsr::{Caps, VsCsrs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsIrq {
    Software,
    /// Used when Sstc is absent. With Sstc the hart owns this bit.
    Timer,
    External,
}

pub const fn hvip_bit(irq: VsIrq) -> u64 {
    match irq {
        VsIrq::Software => VSSIP,
        VsIrq::Timer => VSTIP,
        VsIrq::External => VSEIP,
    }
}

pub const fn hvip_with(hvip: u64, irq: VsIrq) -> u64 {
    hvip | hvip_bit(irq)
}

pub const fn hvip_without(hvip: u64, irq: VsIrq) -> u64 {
    hvip & !hvip_bit(irq)
}

/// Level interrupts only. Every other `hvip` bit stays as it is.
pub const fn hvip_level(hvip: u64, irq: VsIrq, asserted: bool) -> u64 {
    if asserted { hvip_with(hvip, irq) } else { hvip_without(hvip, irq) }
}

/// Compare value that never comes due.
pub const VSTIMECMP_NEVER: u64 = u64::MAX;

/// Guest time is `time + htimedelta`, so the compare shifts by the same amount. [`VSTIMECMP_NEVER`] stays never.
pub const fn guest_deadline(host_deadline: u64, htimedelta: u64) -> u64 {
    if host_deadline == VSTIMECMP_NEVER {
        VSTIMECMP_NEVER
    } else {
        host_deadline.wrapping_add(htimedelta)
    }
}

/// Host `time` when a saved `vstimecmp` comes due.
pub const fn host_deadline(vstimecmp: u64, htimedelta: u64) -> u64 {
    if vstimecmp == VSTIMECMP_NEVER {
        VSTIMECMP_NEVER
    } else {
        vstimecmp.wrapping_sub(htimedelta)
    }
}

/// # Safety
/// H is available, `irq` is delegated by `hideleg`, and `Timer` is not used when `henvcfg.STCE` is set.
#[cfg(target_arch = "riscv64")]
pub unsafe fn inject(irq: VsIrq) {
    // SAFETY: a CSR set; the caller guarantees H.
    unsafe {
        core::arch::asm!("csrs {a}, {v}", a = const super::csr::HVIP, v = in(reg) hvip_bit(irq),
            options(nomem, nostack));
    }
}

/// # Safety
/// As [`inject`].
#[cfg(target_arch = "riscv64")]
pub unsafe fn clear(irq: VsIrq) {
    // SAFETY: a CSR clear; the caller guarantees H.
    unsafe {
        core::arch::asm!("csrc {a}, {v}", a = const super::csr::HVIP, v = in(reg) hvip_bit(irq),
            options(nomem, nostack));
    }
}

/// # Safety
/// H and Sstc are present (`henvcfg.STCE` set for this VM).
#[cfg(target_arch = "riscv64")]
pub unsafe fn set_guest_timer(host_deadline: u64, htimedelta: u64) {
    // SAFETY: a CSR write; the caller guarantees H and Sstc.
    unsafe {
        core::arch::asm!("csrw {a}, {v}", a = const super::csr::VSTIMECMP,
            v = in(reg) guest_deadline(host_deadline, htimedelta), options(nomem, nostack));
    }
}


/// All off until [`wire`]: no Sstc guest timer, no `hstateen0`, no guest file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wiring {
    /// Every VM runs with `henvcfg.STCE`. Follows whatever the host timer itself selected.
    pub sstc: bool,
    /// `hstateen0` is present. A guest may touch only the bits this grants.
    pub smstateen: bool,
    /// IMSIC identities in a guest file. 0 means no file is handed out.
    pub guest_ids: u32,
}

impl Wiring {
    /// Without H everything stays off. Guest files also need `imsic_guest_files` > 0.
    pub const fn resolve(
        h: bool,
        host_sstc: bool,
        smstateen: bool,
        imsic_ids: u32,
        imsic_guest_files: u32,
    ) -> Wiring {
        if !h {
            return Wiring { sstc: false, smstateen: false, guest_ids: 0 };
        }
        Wiring {
            sstc: host_sstc,
            smstateen,
            guest_ids: if imsic_guest_files > 0 { imsic_ids } else { 0 },
        }
    }
}

static SSTC: AtomicBool = AtomicBool::new(false);
static SMSTATEEN: AtomicBool = AtomicBool::new(false);
static GUEST_IDS: AtomicU32 = AtomicU32::new(0);

/// Call once. Harts of one machine are taken to match.
pub fn wire(w: Wiring) {
    SSTC.store(w.sstc, Ordering::Relaxed);
    SMSTATEEN.store(w.smstateen, Ordering::Relaxed);
    GUEST_IDS.store(w.guest_ids, Ordering::Release);
}


pub fn wiring() -> Wiring {
    Wiring {
        sstc: SSTC.load(Ordering::Relaxed),
        smstateen: SMSTATEEN.load(Ordering::Relaxed),
        guest_ids: GUEST_IDS.load(Ordering::Acquire),
    }
}


pub fn caps(guest_file: bool) -> Caps {
    let w = wiring();
    Caps { sstc: w.sstc, smstateen: w.smstateen, aia: w.guest_ids != 0, guest_file }
}

/// `deadline` is guest time, the value a `stimecmp` write would store. Also drops the timer interrupt.
pub fn set_timer_sstc(vs: &mut VsCsrs, deadline: u64) {
    vs.vstimecmp = deadline;
    vs.hvip = hvip_without(vs.hvip, VsIrq::Timer);
}


/// Lowest `GuestCtx::irqs` bit that carries an IMSIC identity. Lower bits are `hvip`.
pub const MSI_LINE_BASE: u32 = 16;
/// Identity 0 is not a real interrupt, so valid ids are `1..=MSI_IDS`.
pub const MSI_IDS: u32 = u64::BITS - MSI_LINE_BASE;
pub const fn msi_line(id: u32) -> Option<u32> {
    if id >= 1 && id <= MSI_IDS { Some(id + MSI_LINE_BASE - 1) } else { None }
}

/// Bit `id` of `eip0`. Shifted by one because identity 0 does not exist.
pub const fn msi_bits(irqs: u64) -> u64 {
    (irqs >> MSI_LINE_BASE) << 1
}


/// Puts `gei` into `VGEIN`. 0 selects no file. Other `hstatus` fields stay.
pub const fn hstatus_with_vgein(hstatus: u64, gei: u32) -> u64 {
    (hstatus & !csr::HSTATUS_VGEIN) | (((gei as u64) << csr::HSTATUS_VGEIN_SHIFT) & csr::HSTATUS_VGEIN)
}


pub const fn vgein_of(hstatus: u64) -> u32 {
    ((hstatus & csr::HSTATUS_VGEIN) >> csr::HSTATUS_VGEIN_SHIFT) as u32
}


/// `siselect`, `sireg`, `stopei`, `stopi`. While V=1 these are the `vs*` CSRs.
const AIA_CSRS: [u64; 4] = [0x150, 0x151, 0x15C, 0xDB0];

/// True when `stval` from a virtual-instruction trap names an S-level AIA CSR.
pub const fn is_aia_csr_access(insn: u64) -> bool {
    let i = insn & 0xFFFF_FFFF;
    if i & 3 != 3 || i & 0x7F != 0x73 {
        return false;
    }
    let f3 = (i >> 12) & 7;
    // funct3 0 is ecall, ebreak, sret, and the rest. funct3 4 is reserved.
    if f3 == 0 || f3 == 4 {
        return false;
    }
    let c = i >> 20;
    let mut k = 0;
    while k < AIA_CSRS.len() {
        if AIA_CSRS[k] == c {
            return true;
        }
        k += 1;
    }
    false
}

/// A zero `stval` counts as a file access once. Hardware may leave `stval` clear. The next trap is a fault.
pub const fn adoptable(stval: u64) -> bool {
    stval == 0 || is_aia_csr_access(stval)
}


/// `VGEIN` is 6 bits, and `hgeie` has one bit per file, so 63 is the top.
pub const GEI_MAX: u32 = 63;

/// Capped by both what `VGEIN` can name and how many vCPUs can hold a file.
pub const POOL_FILES: usize = if (azos_limits::HV_MAX_VCPUS as usize) < GEI_MAX as usize {
    azos_limits::HV_MAX_VCPUS as usize
} else {
    GEI_MAX as usize
};

/// Bit 0 of `hgeie` is hardwired zero. After writing ones, the index of the highest bit left is the file count.
pub const fn geilen_from_readback(hgeie: u64) -> u32 {
    let n = (u64::BITS - hgeie.leading_zeros()).saturating_sub(1);
    if n > GEI_MAX { GEI_MAX } else { n }
}

const USED: u64 = 1 << 63;
const ROOT_MASK: u64 = (1 << 48) - 1;


const fn key(root: u64, vcpu: u8) -> u64 {
    USED | (vcpu as u64) << 48 | (root & ROOT_MASK)
}

/// Named by the VM's stage-2 root, which lives as long as the VM does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub root: u64,
    pub vcpu: u8,
}

impl Owner {
    /// Never 0. The high bit keeps a free slot (0) from matching a holder.
    pub const fn key(self) -> u64 {
        key(self.root, self.vcpu)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    /// Nothing to bind: no IMSIC guest files, GEILEN is 0, or this hart has not been probed.
    NoFiles,
    Full,
    /// Hart index does not fit the pool.
    BadHart,
}

/// 0 is a free slot. A vCPU brought back with `CPU_ON` after `CPU_OFF` keeps the same file, cleared again at entry.
pub struct FilePool<const HARTS: usize, const FILES: usize> {
    slots: [[AtomicU64; FILES]; HARTS],
    /// Stays [`UNPROBED`] until the first entry samples it.
    geilen: [AtomicU8; HARTS],
}

const UNPROBED: u8 = u8::MAX;

impl<const HARTS: usize, const FILES: usize> FilePool<HARTS, FILES> {
    pub const fn new() -> Self {
        FilePool {
            slots: [const { [const { AtomicU64::new(0) }; FILES] }; HARTS],
            geilen: [const { AtomicU8::new(UNPROBED) }; HARTS],
        }
    }


    pub fn set_geilen(&self, hart: usize, n: u32) {
        if let Some(g) = self.geilen.get(hart) {
            g.store(n.min(FILES as u32).min(GEI_MAX) as u8, Ordering::Release);
        }
    }

    /// `None` until [`Self::set_geilen`] has run for this hart.
    pub fn geilen(&self, hart: usize) -> Option<u32> {
        match self.geilen.get(hart)?.load(Ordering::Acquire) {
            UNPROBED => None,
            n => Some(n as u32),
        }
    }

    /// File numbers start at 1. A file this vCPU still holds on another hart is freed.
    pub fn bind(&self, hart: usize, root: u64, vcpu: u8) -> Result<u32, BindError> {
        let row = self.slots.get(hart).ok_or(BindError::BadHart)?;
        let n = match self.geilen(hart) {
            Some(n) if n > 0 => n as usize,
            _ => return Err(BindError::NoFiles),
        };
        let k = key(root, vcpu);
        let mut mine = None;
        for (h, r) in self.slots.iter().enumerate() {
            for (i, s) in r.iter().enumerate() {
                if s.load(Ordering::Acquire) != k {
                    continue;
                }
                if h == hart && i < n && mine.is_none() {
                    mine = Some(i as u32 + 1);
                } else {
                    s.store(0, Ordering::Release);
                }
            }
        }
        if let Some(g) = mine {
            return Ok(g);
        }
        for (i, s) in row.iter().take(n).enumerate() {
            if s.compare_exchange(0, k, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                return Ok(i as u32 + 1);
            }
        }
        Err(BindError::Full)
    }


    pub fn release(&self, root: u64) {
        for r in &self.slots {
            for s in r {
                let k = s.load(Ordering::Acquire);
                if k != 0 && k & ROOT_MASK == root & ROOT_MASK {
                    s.store(0, Ordering::Release);
                }
            }
        }
    }


    pub fn owner(&self, hart: usize, gei: u32) -> Option<Owner> {
        let k = self.slots.get(hart)?.get((gei as usize).checked_sub(1)?)?.load(Ordering::Acquire);
        (k != 0).then_some(Owner { root: k & ROOT_MASK, vcpu: (k >> 48) as u8 })
    }

    /// Armed files that were pending, so the caller can disarm them.
    pub fn wake(&self, hart: usize, hgeip: u64, hgeie: u64, mut f: impl FnMut(Owner)) -> u64 {
        let mask = hgeip & hgeie & !1;
        let mut m = mask;
        while m != 0 {
            let gei = m.trailing_zeros();
            m &= m - 1;
            if let Some(o) = self.owner(hart, gei) {
                f(o);
            }
        }
        mask
    }
}


pub static FILES: FilePool<{ azos_limits::NR_CPUS }, POOL_FILES> = FilePool::new();

/// # Safety
/// H is available. Interrupts are off, so the SGEI handler does not see the transient bits.
#[cfg(target_arch = "riscv64")]
pub unsafe fn geilen_probe() -> u32 {
    let back: u64;
    // SAFETY: only `hgeie` is touched, and it is cleared again.
    unsafe {
        core::arch::asm!(
            "csrw {a}, {ones}",
            "csrr {b}, {a}",
            "csrw {a}, zero",
            a = const csr::HGEIE, ones = in(reg) u64::MAX, b = out(reg) back,
            options(nomem, nostack));
    }
    geilen_from_readback(back)
}

/// # Safety
/// As [`geilen_probe`]. An enabled pending identity raises the guest-external interrupt only after [`sgei_enable`].
#[cfg(target_arch = "riscv64")]
pub unsafe fn file_arm(gei: u32) {
    // SAFETY: a CSR set; the caller guarantees H.
    unsafe {
        core::arch::asm!("csrs {a}, {v}", a = const csr::HGEIE, v = in(reg) 1u64 << gei, options(nomem, nostack));
    }
}

/// # Safety
/// As [`geilen_probe`].
#[cfg(target_arch = "riscv64")]
pub unsafe fn file_disarm(gei: u32) {
    // SAFETY: a CSR clear; the caller guarantees H.
    unsafe {
        core::arch::asm!("csrc {a}, {v}", a = const csr::HGEIE, v = in(reg) 1u64 << gei, options(nomem, nostack));
    }
}

/// # Safety
/// As [`geilen_probe`]. Cause 12 stays pending forever on a hart whose trap vector does not call [`sgei_take`].
#[cfg(target_arch = "riscv64")]
pub unsafe fn sgei_enable() {
    // SAFETY: a CSR set; the caller guarantees H and the handler.
    unsafe {
        core::arch::asm!("csrs {a}, {v}", a = const csr::HIE, v = in(reg) csr::SGEIP, options(nomem, nostack));
    }
}

/// # Safety
/// As [`geilen_probe`]. Disarmed files stay disarmed until the vCPU waits again.
#[cfg(target_arch = "riscv64")]
pub unsafe fn sgei_take(hart: usize, wake: impl FnMut(Owner)) {
    let (ip, ie): (u64, u64);
    // SAFETY: CSR reads, then a clear of the bits just read.
    unsafe {
        core::arch::asm!("csrr {i}, {p}", "csrr {e}, {q}",
            i = out(reg) ip, e = out(reg) ie, p = const csr::HGEIP, q = const csr::HGEIE,
            options(nomem, nostack));
    }
    let done = FILES.wake(hart, ip, ie, wake);
    // SAFETY: as above.
    unsafe {
        core::arch::asm!("csrc {a}, {v}", a = const csr::HGEIE, v = in(reg) done, options(nomem, nostack));
    }
}
