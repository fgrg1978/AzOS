// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Zicboz `cbo.zero` and Zicbom `cbo.clean` / `cbo.flush`.
//!
//! Not a target feature: RUSTFLAGS stay `+zaamo,+zalrsc`, and each `cbo.*`
//! is emitted under `.option arch` inside `asm!`. A device-tree claim is
//! not enough. `menvcfg.CBZE` / `CBCFE` (M-mode only) can hide the
//! instructions from S-mode, so [`zicboz_select`] and [`zicbom_select`]
//! execute them once under a private `stvec`. The Zicboz probe also checks
//! the block came back zero. Block size comes from the device tree (power
//! of two; Zicboz must divide `PAGE_SIZE`). `cbo.inval` is unused: a block
//! shared with a neighbour must not be dropped unwritten.

use core::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};
use crate::mmu::PAGE_SIZE;

const STATE_UNSET: u8 = 0;
const STATE_AVAILABLE: u8 = 1;
const STATE_ABSENT: u8 = 2;

/// [`zicboz_select`]'s decision. Unset or absent: scalar zero-fill.
static ZICBOZ_STATE: AtomicU8 = AtomicU8::new(STATE_UNSET);

/// Block size in bytes once available; 0 otherwise.
static ZICBOZ_BLOCK: AtomicU32 = AtomicU32::new(0);

/// Usable Zicboz block size: nonzero, power of two, divisor of `PAGE_SIZE`.
/// A size that does not divide the page would leave a tail `cbo.zero` cannot finish.
fn validated_block_size(n: u32) -> Option<u32> {
    if n == 0 || !n.is_power_of_two() {
        return None;
    }
    if PAGE_SIZE % (n as usize) != 0 {
        return None;
    }
    Some(n)
}

/// Once: device-tree claim plus one execution probe on this hart.
/// Later calls return that decision. A SoC whose harts disagree is mis-selected.
pub fn zicboz_select(dt_zicboz: bool, dt_block_size: u32) -> bool {
    let current = ZICBOZ_STATE.load(Ordering::Acquire);
    if current != STATE_UNSET {
        return current == STATE_AVAILABLE;
    }

    let block = if dt_zicboz { validated_block_size(dt_block_size) } else { None };
    let available = match block {
        Some(b) => probe::cbo_zero_verified(b),
        None => false,
    };

    let want = if available { STATE_AVAILABLE } else { STATE_ABSENT };
    let decided = match ZICBOZ_STATE.compare_exchange(
        STATE_UNSET, want, Ordering::AcqRel, Ordering::Acquire,
    ) {
        Ok(_) => {
            if let Some(b) = block {
                if available {
                    ZICBOZ_BLOCK.store(b, Ordering::Release);
                }
            }
            available
        }
        // Lost the race: the winner's decision stands.
        Err(already) => already == STATE_AVAILABLE,
    };
    decided
}

/// `cbo.zero` chosen by [`zicboz_select`].
pub fn zicboz_available() -> bool {
    ZICBOZ_STATE.load(Ordering::Acquire) == STATE_AVAILABLE
}

/// Block size in use, or 0.
pub fn zicboz_block_size() -> u32 {
    if zicboz_available() { ZICBOZ_BLOCK.load(Ordering::Acquire) } else { 0 }
}

/// Zero `len` bytes at `addr`. `cbo.zero` when the block divides both;
/// `write_bytes` otherwise.
///
/// # Safety
/// `addr` is writable for `len` bytes with no other live reference, and it
/// is cacheable RAM. On a device PMA `cbo.zero` may fault or do nothing,
/// so the two branches would disagree.
pub unsafe fn zero_memory(addr: usize, len: usize) {
    let block = zicboz_block_size() as usize;
    if block != 0 && len % block == 0 && addr % block == 0 {
        let mut off = 0usize;
        while off < len {
            unsafe { cbo_zero_block(addr + off) };
            off += block;
        }
    } else {
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
    }
}

/// One `cbo.zero` at a block-aligned `addr`.
/// `.option push`/`pop` keeps `+zicboz` from leaking into later asm.
#[inline(always)]
unsafe fn cbo_zero_block(addr: usize) {
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +zicboz",
            "cbo.zero ({0})",
            ".option pop",
            in(reg) addr,
            options(nostack, preserves_flags),
        );
    }
}

// Zicbom: clean keeps the line, flush drops it. `menvcfg.CBCFE` gates both.

static ZICBOM_STATE: AtomicU8 = AtomicU8::new(STATE_UNSET);
static ZICBOM_BLOCK: AtomicU32 = AtomicU32::new(0);

/// Power of two, at most a page. Ranges align down, so it need not divide `len`.
fn validated_cbom_block(n: u32) -> Option<u32> {
    if n == 0 || !n.is_power_of_two() || n as usize > PAGE_SIZE {
        return None;
    }
    Some(n)
}

/// Once, on this hart. `(false, 0)` finalizes absent.
pub fn zicbom_select(dt_zicbom: bool, dt_block_size: u32) -> bool {
    let current = ZICBOM_STATE.load(Ordering::Acquire);
    if current != STATE_UNSET {
        return current == STATE_AVAILABLE;
    }
    let block = if dt_zicbom { validated_cbom_block(dt_block_size) } else { None };
    let available = match block {
        Some(_) => probe::cbo_manage_runs(),
        None => false,
    };
    let want = if available { STATE_AVAILABLE } else { STATE_ABSENT };
    match ZICBOM_STATE.compare_exchange(STATE_UNSET, want, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            if let (Some(b), true) = (block, available) {
                ZICBOM_BLOCK.store(b, Ordering::Release);
            }
            available
        }
        Err(already) => already == STATE_AVAILABLE,
    }
}

/// `cbo.clean` / `cbo.flush` in use.
pub fn zicbom_available() -> bool {
    ZICBOM_STATE.load(Ordering::Acquire) == STATE_AVAILABLE
}

/// Can this CPU write back and drop a range for a non-coherent DMA master?
pub fn cmo_available() -> bool {
    zicbom_available()
}

/// Write back `[va, va + len)`; lines stay cached.
///
/// # Safety
/// `[va, va + len)` must be mapped, and [`cmo_available`] true.
pub unsafe fn cmo_clean(va: usize, len: usize) {
    let block = ZICBOM_BLOCK.load(Ordering::Acquire) as usize;
    if block == 0 || len == 0 {
        return;
    }
    let end = va.saturating_add(len);
    let mut p = va & !(block - 1);
    while p < end {
        unsafe { cbo_clean_block(p) };
        p += block;
    }
    unsafe { core::arch::asm!("fence rw, rw", options(nostack, preserves_flags)) };
}

/// Write back and drop `[va, va + len)`.
///
/// # Safety
/// As [`cmo_clean`].
pub unsafe fn cmo_flush(va: usize, len: usize) {
    let block = ZICBOM_BLOCK.load(Ordering::Acquire) as usize;
    if block == 0 || len == 0 {
        return;
    }
    let end = va.saturating_add(len);
    let mut p = va & !(block - 1);
    while p < end {
        unsafe { cbo_flush_block(p) };
        p += block;
    }
    unsafe { core::arch::asm!("fence rw, rw", options(nostack, preserves_flags)) };
}

#[inline(always)]
unsafe fn cbo_clean_block(addr: usize) {
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +zicbom",
            "cbo.clean ({0})",
            ".option pop",
            in(reg) addr,
            options(nostack, preserves_flags),
        );
    }
}

#[inline(always)]
unsafe fn cbo_flush_block(addr: usize) {
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +zicbom",
            "cbo.flush ({0})",
            ".option pop",
            in(reg) addr,
            options(nostack, preserves_flags),
        );
    }
}

// JH7110 U74 has no Zicbom. Its SiFive L2 `Flush64` takes a physical line
// address. The register is device memory, so each write is fenced both sides.

/// Virtual address of `Flush64`; 0 until selected.
static CCACHE_FLUSH64: AtomicUsize = AtomicUsize::new(0);

/// Use the controller whose `Flush64` is mapped at `flush64`.
pub fn ccache_select(flush64: usize) {
    CCACHE_FLUSH64.store(flush64, Ordering::Release);
}

/// Write back and drop the line at physical `pa`.
///
/// # Safety
/// [`ccache_select`] has run (otherwise the store hits physical 0) and `pa`
/// is line-aligned RAM.
pub unsafe fn ccache_flush_line(pa: u64) {
    let reg = CCACHE_FLUSH64.load(Ordering::Acquire);
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
        core::ptr::write_volatile(reg as *mut u64, pa);
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
    }
}

mod probe {
    use super::PAGE_SIZE;

    /// Page-aligned so any block size up to `PAGE_SIZE` is aligned at 0.
    /// A misaligned `cbo.zero` would fault for a reason other than absence.
    #[repr(align(4096))]
    struct Scratch([u8; PAGE_SIZE]);
    static mut SCRATCH: Scratch = Scratch([0u8; PAGE_SIZE]);

    // 1 if `cbo.zero` did not trap, 0 if it did. Private `stvec`: an
    // S-mode illegal instruction stops the board, so a missing extension
    // must not take that path. SIE off; scratch is page-aligned.
    core::arch::global_asm!(
        ".pushsection .text.azos_cbo_zero_probe, \"ax\"",
        ".globl azos_cbo_zero_probe",
        ".p2align 2",
        "azos_cbo_zero_probe:",
        "    csrrci t3, sstatus, 2",
        "    csrr   t1, stvec",
        "    la     t0, 1f",
        "    csrw   stvec, t0",
        "    li     a1, 1",
        ".option push",
        ".option arch, +zicboz",
        "    cbo.zero (a0)",
        ".option pop",
        "2:",
        "    csrw   stvec, t1",
        "    andi   t3, t3, 2",
        "    csrs   sstatus, t3",
        "    mv     a0, a1",
        "    ret",
        ".p2align 2",
        "1:",
        "    li     a1, 0",
        "    la     t0, 2b",
        "    csrw   sepc, t0",
        "    sret",
        ".popsection",
    );

    // 1 if `cbo.clean` and `cbo.flush` both ran, 0 if either trapped.
    core::arch::global_asm!(
        ".pushsection .text.azos_cbo_manage_probe, \"ax\"",
        ".globl azos_cbo_manage_probe",
        ".p2align 2",
        "azos_cbo_manage_probe:",
        "    csrrci t3, sstatus, 2",
        "    csrr   t1, stvec",
        "    la     t0, 1f",
        "    csrw   stvec, t0",
        "    li     a1, 1",
        ".option push",
        ".option arch, +zicbom",
        "    cbo.clean (a0)",
        "    cbo.flush (a0)",
        ".option pop",
        "2:",
        "    csrw   stvec, t1",
        "    andi   t3, t3, 2",
        "    csrs   sstatus, t3",
        "    mv     a0, a1",
        "    ret",
        ".p2align 2",
        "1:",
        "    li     a1, 0",
        "    la     t0, 2b",
        "    csrw   sepc, t0",
        "    sret",
        ".popsection",
    );

    unsafe extern "C" {
        fn azos_cbo_zero_probe(addr: usize) -> usize;
        fn azos_cbo_manage_probe(addr: usize) -> usize;
    }

    /// Both ran without trapping. A clean or flush has nothing to read back.
    pub(super) fn cbo_manage_runs() -> bool {
        // SAFETY: boot, single use; `SCRATCH` is this page, aligned at 0.
        let ptr = unsafe { core::ptr::addr_of_mut!(SCRATCH.0) } as *mut u8;
        unsafe { azos_cbo_manage_probe(ptr as usize) != 0 }
    }

    /// Ran, and zeroed `block_size` bytes. A trap-only check would accept a
    /// silent no-op. `block_size` is already a validated divisor of `PAGE_SIZE`.
    pub(super) fn cbo_zero_verified(block_size: u32) -> bool {
        let block = block_size as usize;
        // SAFETY: boot-only; nothing else names `SCRATCH`. `addr_of_mut!`
        // yields a pointer and does not silence `static_mut_refs`.
        let ptr = unsafe { core::ptr::addr_of_mut!(SCRATCH.0) } as *mut u8;
        // SAFETY: `block` is a validated divisor of `PAGE_SIZE`.
        let buf: &mut [u8] = unsafe { core::slice::from_raw_parts_mut(ptr, block) };
        // `.bss` starts zero: without poison a no-op would pass.
        buf.fill(0xAA);
        let addr = ptr as usize;
        let ran = unsafe { azos_cbo_zero_probe(addr) != 0 };
        if !ran {
            return false;
        }
        buf.iter().all(|&b| b == 0)
    }
}
