// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One interrupt file per hart, reached through CSRs; another hart's through its page, for IPIs only (`crate::ipi`).
//! Guest files sit after the supervisor file and are reached through `hstatus.VGEIN`.

#[cfg(target_arch = "riscv64")]
use crate::cpu;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const SEL_EIDELIVERY: usize = 0x70;
const SEL_EITHRESHOLD: usize = 0x72;
const SEL_EIP0: usize = 0x80;
const SEL_EIE0: usize = 0xc0;

/// One interrupt file is one 4 KiB page.
pub const IMSIC_MMIO_PAGE_SHIFT: u32 = 12;
/// The most `riscv,guest-index-bits` may say.
pub const GUEST_INDEX_BITS_MAX: u32 = 7;

/// S-level files of one IMSIC group. The node is the `riscv,imsics` whose
/// `interrupts-extended` names cause 9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupLayout {
    pub base: usize,
    /// `riscv,num-ids`: the highest identity the files implement.
    pub num_ids: u32,
    /// `1 << (IMSIC_MMIO_PAGE_SHIFT + riscv,guest-index-bits)`.
    pub hart_stride: usize,
}

impl GroupLayout {
    /// `None`: the binding stops at [`GUEST_INDEX_BITS_MAX`], and the word is the device tree's.
    pub const fn stride_for_guest_bits(guest_index_bits: u32) -> Option<usize> {
        if guest_index_bits > GUEST_INDEX_BITS_MAX {
            return None;
        }
        Some(1usize << (IMSIC_MMIO_PAGE_SHIFT + guest_index_bits))
    }

    /// Guest files that follow the supervisor file in this hart's block.
    pub const fn guest_files(&self) -> u32 {
        ((self.hart_stride >> IMSIC_MMIO_PAGE_SHIFT) as u32).saturating_sub(1)
    }
}

/// The binding's default `riscv,group-index-shift`.
pub const GROUP_SHIFT_MIN: u32 = 2 * IMSIC_MMIO_PAGE_SHIFT;
/// Width of the hart index in an APLIC MSI `target`.
const APLIC_HART_INDEX_BITS: u32 = 14;

/// How a supervisor file address splits: group, hart index, guest index, page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub guest_index_bits: u32,
    pub hart_index_bits: u32,
    pub group_index_bits: u32,
    pub group_index_shift: u32,
}

const fn low_mask(bits: u32) -> u64 {
    if bits == 0 { 0 } else { u64::MAX >> (64 - bits) }
}

impl Geometry {
    /// The binding's defaults: hart index bits that cover `entries` files,
    /// one group at [`GROUP_SHIFT_MIN`]. `None` when the fields overlap, run
    /// past 64 bits, or name more harts than an APLIC `target` holds.
    pub fn from_dt(guest: u32, hart_bits: Option<u32>, group_bits: u32, group_shift: Option<u32>, entries: usize) -> Option<Self> {
        let hart = hart_bits.unwrap_or_else(|| usize::BITS - entries.saturating_sub(1).leading_zeros());
        let shift = group_shift.unwrap_or(GROUP_SHIFT_MIN);
        let low = IMSIC_MMIO_PAGE_SHIFT.checked_add(guest)?.checked_add(hart)?;
        let fits = low < 64
            && (GROUP_SHIFT_MIN..64).contains(&shift)
            && shift.checked_add(group_bits)? <= 64
            && (group_bits == 0 || low <= shift)
            && hart + group_bits <= APLIC_HART_INDEX_BITS;
        fits.then_some(Self { guest_index_bits: guest, hart_index_bits: hart, group_index_bits: group_bits, group_index_shift: shift })
    }

    const fn hart_shift(&self) -> u32 {
        IMSIC_MMIO_PAGE_SHIFT + self.guest_index_bits
    }

    pub const fn stride(&self) -> u64 {
        1 << self.hart_shift()
    }

    /// `addr` with the hart, guest, page and group fields cleared.
    pub const fn base_of(&self, addr: u64) -> u64 {
        addr & !low_mask(self.hart_shift() + self.hart_index_bits)
            & !(low_mask(self.group_index_bits) << self.group_index_shift)
    }

    /// The APLIC `target` hart index of the supervisor file at `addr`:
    /// group, then hart index. `None` when `addr` is not one.
    pub const fn hart_index(&self, addr: u64) -> Option<u32> {
        let hart = (addr >> self.hart_shift()) & low_mask(self.hart_index_bits);
        let group = if self.group_index_bits == 0 { 0 } else { (addr >> self.group_index_shift) & low_mask(self.group_index_bits) };
        let rebuilt = self.base_of(addr) | (group << self.group_index_shift) | (hart << self.hart_shift());
        if rebuilt == addr { Some(((group << self.hart_index_bits) | hart) as u32) } else { None }
    }

    /// The supervisor file of `interrupts-extended` entry `index`. Files are
    /// packed in entry order through the `reg` regions, as Linux reads the
    /// binding. `None` when the regions disagree on the base, run out, or
    /// the address does not decode back.
    pub fn file_addr(&self, regions: &[(u64, u64)], index: usize) -> Option<u64> {
        let base = self.base_of(regions.first()?.0);
        if regions.iter().any(|r| self.base_of(r.0) != base) {
            return None;
        }
        let mut off = (index as u64).checked_mul(self.stride())?;
        for &(start, size) in regions {
            if off < size {
                let addr = start.checked_add(off)?;
                return self.hart_index(addr).map(|_| addr);
            }
            off -= size;
        }
        None
    }
}

/// One hart's supervisor file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    /// Hardware hart id.
    pub hart: u32,
    pub addr: u64,
    /// APLIC `target` hart index.
    pub index: u32,
}

impl File {
    pub const NONE: Self = File { hart: u32::MAX, addr: 0, index: 0 };
}

/// The file of each `(entry index, hart)`, in order. Entries whose file
/// does not resolve are left out.
pub fn resolve<'a>(g: &'a Geometry, regions: &'a [(u64, u64)], entries: impl Iterator<Item = (usize, u32)> + 'a)
    -> impl Iterator<Item = File> + 'a {
    entries.filter_map(move |(i, hart)| {
        let addr = g.file_addr(regions, i)?;
        Some(File { hart, addr, index: g.hart_index(addr)? })
    })
}

const NR: usize = azos_limits::NR_CPUS;
static FILE_HART: [AtomicU32; NR] = [const { AtomicU32::new(u32::MAX) }; NR];
static FILE_ADDR: [AtomicU64; NR] = [const { AtomicU64::new(0) }; NR];
static FILE_INDEX: [AtomicU32; NR] = [const { AtomicU32::new(0) }; NR];
static GROUP: [(AtomicU64, AtomicU64); GROUPS] = [const { (AtomicU64::new(0), AtomicU64::new(0)) }; GROUPS];

/// Regions [`publish`] keeps.
pub const GROUPS: usize = 8;

/// The boot hart, before interrupts and before the secondaries start. Files
/// past `NR_CPUS` and regions past [`GROUPS`] are dropped. Returns how many
/// files were kept.
pub fn publish(files: impl Iterator<Item = File>, regions: &[(u64, u64)]) -> usize {
    let mut n = 0;
    for (i, f) in files.chain(core::iter::repeat(File::NONE)).take(NR).enumerate() {
        FILE_ADDR[i].store(f.addr, Ordering::Relaxed);
        FILE_INDEX[i].store(f.index, Ordering::Relaxed);
        FILE_HART[i].store(f.hart, Ordering::Release);
        n += usize::from(f != File::NONE);
    }
    for (i, r) in regions.iter().copied().chain(core::iter::repeat((0, 0))).take(GROUPS).enumerate() {
        GROUP[i].0.store(r.0, Ordering::Relaxed);
        GROUP[i].1.store(r.1, Ordering::Relaxed);
    }
    n
}

/// The supervisor file of hardware hart `hart`.
pub fn file_of_hart(hart: u32) -> Option<File> {
    let i = FILE_HART.iter().position(|h| h.load(Ordering::Acquire) == hart && hart != u32::MAX)?;
    Some(File { hart, addr: FILE_ADDR[i].load(Ordering::Relaxed), index: FILE_INDEX[i].load(Ordering::Relaxed) })
}

/// The published regions, `(base, bytes)`.
pub fn regions() -> impl Iterator<Item = (usize, usize)> {
    GROUP.iter().map(|(b, s)| (b.load(Ordering::Relaxed) as usize, s.load(Ordering::Relaxed) as usize)).filter(|r| r.1 != 0)
}

/// Whether a whole supervisor file at `addr` lies in a published region.
pub fn in_group(addr: u64, stride: u64) -> bool {
    GROUP.iter().any(|(b, s)| {
        let (b, s) = (b.load(Ordering::Relaxed), s.load(Ordering::Relaxed));
        s != 0 && addr >= b && addr.checked_add(stride).is_some_and(|e| e <= b.saturating_add(s))
    })
}

/// Even `eie` selector for `id`. RV64 has no odd selectors.
pub const fn eie_selector(id: u32) -> usize {
    SEL_EIE0 + 2 * (id / 64) as usize
}

pub const fn eie_bit(id: u32) -> u64 {
    1u64 << (id % 64)
}

pub const fn eip_selector(id: u32) -> usize {
    SEL_EIP0 + 2 * (id / 64) as usize
}

/// `riscv,num-ids` is one less than a multiple of 64, so `0..=num_ids`
/// fills whole 64-identity words.
pub const fn file_words(num_ids: u32) -> u32 {
    (num_ids + 1).div_ceil(64)
}

/// Identity field of a `stopei` value (bits 26:16). 0 means nothing pending.
#[cfg(target_arch = "riscv64")]
pub const fn topei_identity(raw: u32) -> u32 {
    (raw >> cpu::TOPEI_ID_SHIFT) & cpu::TOPEI_ID_MASK
}

#[cfg(target_arch = "riscv64")]
pub use crate::ipi::reserve as reserve_ipi;

/// Threshold 0, so every enabled identity is delivered. The IPI identity, if one is reserved, is enabled here.
#[cfg(target_arch = "riscv64")]
pub fn init() {
    cpu::write_siselect(SEL_EIDELIVERY);
    cpu::write_sireg(1);
    cpu::write_siselect(SEL_EITHRESHOLD);
    cpu::write_sireg(0);
    crate::ipi::hart_init();
}

/// Identity 0 does not exist.
#[cfg(target_arch = "riscv64")]
pub fn enable(id: u32) {
    if id == 0 {
        return;
    }
    cpu::write_siselect(eie_selector(id));
    let cur = cpu::read_sireg() as u64;
    cpu::write_sireg((cur | eie_bit(id)) as usize);
}

#[cfg(target_arch = "riscv64")]
pub fn disable(id: u32) {
    if id == 0 {
        return;
    }
    cpu::write_siselect(eie_selector(id));
    let cur = cpu::read_sireg() as u64;
    cpu::write_sireg((cur & !eie_bit(id)) as usize);
}

/// Writing `stopei` clears that identity's pending bit. There is no separate
/// completion. 0 means nothing pending.
#[cfg(target_arch = "riscv64")]
pub fn claim() -> u32 {
    topei_identity(cpu::swap_stopei_zero() as u32)
}

/// `clear_ids` zeroes delivery, threshold, enables, and pending. `pend`
/// sets bits in `eip0`.
///
/// # Safety
/// H and the AIA must be present, `gei` at most the hart's GEILEN, and the
/// interrupts off; the caller owns `vsiselect` for the duration.
#[cfg(target_arch = "riscv64")]
pub unsafe fn vs_prepare(gei: u32, clear_ids: Option<u32>, pend: u64) {
    use crate::ext::hv::csr;
    let old: u64;
    // SAFETY: the caller guarantees H; `hstatus` is put back below.
    unsafe {
        core::arch::asm!("csrr {o}, {h}", o = out(reg) old, h = const csr::HSTATUS, options(nomem, nostack));
        core::arch::asm!("csrw {h}, {v}", v = in(reg) crate::ext::hv::inject::hstatus_with_vgein(old, gei),
            h = const csr::HSTATUS, options(nomem, nostack));
    }
    if let Some(ids) = clear_ids {
        vs_write(SEL_EIDELIVERY, 0);
        vs_write(SEL_EITHRESHOLD, 0);
        for w in 0..file_words(ids) {
            vs_write(eie_selector(w * 64), 0);
            vs_write(eip_selector(w * 64), 0);
        }
    }
    if pend != 0 {
        let sel = eip_selector(0);
        // SAFETY: the file selected above implements `eip0`.
        let cur = unsafe { vs_read(sel) };
        vs_write(sel, cur | pend);
    }
    // SAFETY: restoring what was read.
    unsafe {
        core::arch::asm!("csrw {h}, {v}", v = in(reg) old, h = const csr::HSTATUS, options(nomem, nostack));
    }
}

#[cfg(target_arch = "riscv64")]
fn vs_write(sel: usize, v: u64) {
    use crate::ext::hv::csr;
    // SAFETY: the pair addresses the guest file `vs_prepare` selected.
    unsafe {
        core::arch::asm!("csrw {s}, {sel}", "csrw {r}, {v}", sel = in(reg) sel, v = in(reg) v,
            s = const csr::VSISELECT, r = const csr::VSIREG, options(nomem, nostack));
    }
}

/// # Safety
/// `hstatus.VGEIN` names a guest file, and that file implements `sel`.
#[cfg(target_arch = "riscv64")]
unsafe fn vs_read(sel: usize) -> u64 {
    use crate::ext::hv::csr;
    let v: u64;
    // SAFETY: as `vs_write`.
    unsafe {
        core::arch::asm!("csrw {s}, {sel}", "csrr {v}, {r}", sel = in(reg) sel, v = out(reg) v,
            s = const csr::VSISELECT, r = const csr::VSIREG, options(nomem, nostack));
    }
    v
}
