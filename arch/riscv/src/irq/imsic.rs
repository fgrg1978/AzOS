// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One interrupt file per hart. The kernel never maps it. Guest files sit
//! after the supervisor file and are reached through `hstatus.VGEIN`.

#[cfg(target_arch = "riscv64")]
use crate::cpu;

const SEL_EIDELIVERY: usize = 0x70;
const SEL_EITHRESHOLD: usize = 0x72;
const SEL_EIP0: usize = 0x80;
const SEL_EIE0: usize = 0xc0;

/// One interrupt file is one 4 KiB page.
pub const IMSIC_MMIO_PAGE_SHIFT: u32 = 12;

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
    pub const fn stride_for_guest_bits(guest_index_bits: u32) -> usize {
        1usize << (IMSIC_MMIO_PAGE_SHIFT + guest_index_bits)
    }

    /// MSI-X address for logical CPU `cpu`. The file index is the hart's
    /// hardware id, which is the order QEMU `virt` uses.
    #[cfg(target_arch = "riscv64")]
    pub fn msi_target_addr(&self, cpu: u32) -> usize {
        self.base + super::hw_hart(cpu) as usize * self.hart_stride
    }

    /// Guest files that follow the supervisor file in this hart's block.
    pub const fn guest_files(&self) -> u32 {
        ((self.hart_stride >> IMSIC_MMIO_PAGE_SHIFT) as u32).saturating_sub(1)
    }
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

/// Threshold 0, so every enabled identity is delivered.
#[cfg(target_arch = "riscv64")]
pub fn init() {
    cpu::write_siselect(SEL_EIDELIVERY);
    cpu::write_sireg(1);
    cpu::write_siselect(SEL_EITHRESHOLD);
    cpu::write_sireg(0);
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
