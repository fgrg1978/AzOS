// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PMP policy and the M-mode register writers.
//!
//! `pmpcfg` and `pmpaddr` are M-mode only. OpenSBI installs a permissive PMP,
//! and nothing here calls [`pmp_configure`]. The lowest matching index wins.
//! Region 0's `[0, firmware_end)` also covers the MMIO window (both start at
//! 0), so enabling this as written would deny the UART and PLIC that region 5
//! is there to allow. Region 5's TOR top (`MMIO_BASE + MMIO_SIZE`,
//! `0x2000_0000`) also falls below a large heap's top, so the range matches
//! nothing.
//! The RT/ML split keeps the ML heap non-executable. Six regions, plus the
//! catch-all [`pmp_configure`] appends.
//!
//! ```text
//! #  Range                         Perm   Purpose
//! 0  0x0000_0000 .. firmware_end   R      Firmware / OpenSBI (read-only)
//! 1  firmware_end .. kernel_end    R X    Kernel text + rodata (no write)
//! 2  kernel_end .. heap_start      R W    Kernel data + BSS
//! 3  heap_start .. rt_heap_end     R W X  RT task heap (code-in-data allowed)
//! 4  rt_heap_end .. ml_heap_end    R W    ML deliberative heap (NO execute)
//! 5  MMIO window                   R W    UART / PLIC / MMIO (no execute)
//! 6  everything else               ---    DENY (catches stray accesses)
//! ```

/// PMP address-matching mode (2-bit field `A` in pmpcfg).
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PmpMode {
    Off   = 0b00,
    Tor   = 0b01,   // pmpaddr[i-1] ≤ addr < pmpaddr[i]
    Na4   = 0b10,
    Napot = 0b11,
}

/// Access permissions for one PMP entry.
#[derive(Clone, Copy)]
pub struct PmpPerm {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

impl PmpPerm {
    pub const NONE:  Self = Self { r: false, w: false, x: false };
    pub const RO:    Self = Self { r: true,  w: false, x: false };
    pub const RW:    Self = Self { r: true,  w: true,  x: false };
    pub const RX:    Self = Self { r: true,  w: false, x: true  };
    pub const RWX:   Self = Self { r: true,  w: true,  x: true  };
    pub const MMIO:  Self = Self { r: true,  w: true,  x: false };

    /// `pmpcfg` byte: R, W, X, the `A` mode, and the lock bit.
    #[inline]
    pub fn cfg_with_mode(self, mode: PmpMode, locked: bool) -> u8 {
        let mut c = 0u8;
        if self.r { c |= 1 << 0; }
        if self.w { c |= 1 << 1; }
        if self.x { c |= 1 << 2; }
        c |= (mode as u8) << 3;
        if locked { c |= 1 << 7; }
        c
    }
}

/// One row of the policy table.
#[derive(Clone, Copy)]
pub struct PmpRegion {
    /// Diagnostic label.
    pub name:   &'static str,
    /// Physical base. On a TOR chain, the previous entry's exclusive end.
    pub base:   usize,
    /// Byte length. For TOR, the end is base + size.
    pub size:   usize,
    pub perm:   PmpPerm,
    pub mode:   PmpMode,
    /// Stays set until reset. Software cannot clear it.
    pub locked: bool,
}

impl PmpRegion {
    /// TOR `pmpaddr`: exclusive upper bound, shifted right by 2.
    #[inline]
    pub fn tor_addr(&self) -> usize {
        (self.base + self.size) >> 2
    }

    /// `size` must be a power of two ≥ 8 bytes, and `base` naturally aligned to it.
    #[inline]
    pub fn napot_addr(&self) -> usize {
        (self.base >> 2) | ((self.size / 8) - 1)
    }

    /// `pmpcfg` byte for this row: R, W, X, `A`, and L.
    pub fn cfg_byte(&self) -> u8 {
        let mut c = 0u8;
        if self.perm.r { c |= 1 << 0; }
        if self.perm.w { c |= 1 << 1; }
        if self.perm.x { c |= 1 << 2; }
        c |= (self.mode as u8) << 3;
        if self.locked { c |= 1 << 7; }
        c
    }
}

/// MMIO window common to QEMU virt / VF2 / K1 (UART, PLIC, peripherals).
const MMIO_BASE: usize = 0x0000_0000;
const MMIO_SIZE: usize = 0x2000_0000; // 512 MiB covers all peripheral ranges

/// The number of rows [`pmp_regions`] returns. [`pmp_configure`] appends a deny-all after them.
pub const N_PMP_REGIONS: usize = 6;

/// Ends are exclusive: the first byte past the region.
/// The RT heap is the first half of `heap_size`; the ML heap is the second.
pub fn pmp_regions(
    firmware_end: usize,
    kernel_end:   usize,
    heap_start:   usize,
    heap_size:    usize,
) -> [PmpRegion; N_PMP_REGIONS] {
    let half      = heap_size / 2;
    let rt_end    = heap_start + half;
    let ml_end    = heap_start + heap_size;
    let mmio_end  = MMIO_BASE  + MMIO_SIZE;

    [
        PmpRegion { name: "firmware / ROM",  base: 0,            size: firmware_end,       perm: PmpPerm::RO,   mode: PmpMode::Tor, locked: false },
        PmpRegion { name: "kernel text/ro",  base: firmware_end, size: kernel_end - firmware_end,  perm: PmpPerm::RX,   mode: PmpMode::Tor, locked: false },
        PmpRegion { name: "kernel data/bss", base: kernel_end,   size: heap_start - kernel_end,    perm: PmpPerm::RW,   mode: PmpMode::Tor, locked: false },
        PmpRegion { name: "RT task heap",    base: heap_start,   size: half,               perm: PmpPerm::RWX,  mode: PmpMode::Tor, locked: false },
        PmpRegion { name: "ML task heap",    base: rt_end,       size: ml_end - rt_end,    perm: PmpPerm::RW,   mode: PmpMode::Tor, locked: false },
        PmpRegion { name: "MMIO (deny X)",   base: MMIO_BASE,    size: mmio_end,           perm: PmpPerm::MMIO, mode: PmpMode::Tor, locked: false },
    ]
}

// Compiled only for riscv64. A host suite that `#[path]`-includes this file
// cannot assemble the `csrw`s, and a stub would look like a programmed PMP.
#[cfg(target_arch = "riscv64")]
/// `pmpaddr[idx]`, index 0 through 15. M-mode only.
///
/// # Safety
/// M-mode. From S-mode the access is illegal and the trap handler drops the write.
#[inline(always)]
pub unsafe fn write_pmpaddr(idx: usize, addr: usize) {
    // A CSR number is an immediate (`pmpaddr` is 0x3B0 + idx), so each index is its own `csrw`.
    macro_rules! wpa {
        ($n:literal) => {
            core::arch::asm!(concat!("csrw pmpaddr", $n, ", {}"), in(reg) addr)
        };
    }
    match idx {
        0  => wpa!("0"),   1  => wpa!("1"),   2  => wpa!("2"),   3  => wpa!("3"),
        4  => wpa!("4"),   5  => wpa!("5"),   6  => wpa!("6"),   7  => wpa!("7"),
        8  => wpa!("8"),   9  => wpa!("9"),   10 => wpa!("10"),  11 => wpa!("11"),
        12 => wpa!("12"),  13 => wpa!("13"),  14 => wpa!("14"),  15 => wpa!("15"),
        _  => {}
    }
}
#[cfg(target_arch = "riscv64")]

/// Packed `pmpcfg0`: entries 0-7, one byte each.
///
/// # Safety
/// Must be called from M-mode.
#[inline(always)]
pub unsafe fn write_pmpcfg0(cfg: u64) {
    core::arch::asm!("csrw pmpcfg0, {}", in(reg) cfg);
}
#[cfg(target_arch = "riscv64")]

/// Packed `pmpcfg2`: entries 8-15, one byte each.
///
/// # Safety
/// Must be called from M-mode.
#[inline(always)]
pub unsafe fn write_pmpcfg2(cfg: u64) {
    core::arch::asm!("csrw pmpcfg2, {}", in(reg) cfg);
}
#[cfg(target_arch = "riscv64")]

/// Program the policy. M-mode, once, before `mret` into S-mode.
///
/// # Safety
/// M-mode, once at boot. An S-mode call is an illegal instruction.
pub unsafe fn pmp_configure(
    firmware_end: usize,
    kernel_end:   usize,
    heap_start:   usize,
    heap_size:    usize,
) {
    let regions = pmp_regions(firmware_end, kernel_end, heap_start, heap_size);

    for (i, r) in regions.iter().enumerate() {
        write_pmpaddr(i, r.tor_addr());
    }
    // Deny the rest of the address space: TOR top at the maximum address, no R/W/X.
    write_pmpaddr(6, usize::MAX >> 2);

    // Entries 0-7, one byte each, lowest entry in the low byte of `pmpcfg0`.
    let mut cfg0 = 0u64;
    for (i, r) in regions.iter().enumerate().take(6) {
        cfg0 |= (r.cfg_byte() as u64) << (i * 8);
    }
    cfg0 |= (PmpMode::Tor as u64) << (6 * 8 + 3);

    write_pmpcfg0(cfg0);
}
