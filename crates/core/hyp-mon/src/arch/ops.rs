// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the monitor's modules ask of the CPU, the caches, a device and the RAM behind the identity map. The rest of them is
//! plain code, which the host suite (tests/host/hv-tests/tests/monitor/) builds over an `ops` of its own.

use super::sysreg::{Fgt, Reg, HCR_TVM};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

macro_rules! mrs {
    ($reg:literal) => {{
        let v: u64;
        // SAFETY: a register read.
        unsafe { asm!(concat!("mrs {}, ", $reg), out(reg) v) };
        v
    }};
}

pub fn mmfr0() -> u64 {
    mrs!("ID_AA64MMFR0_EL1")
}

pub fn mmfr1() -> u64 {
    mrs!("ID_AA64MMFR1_EL1")
}

/// `ID_AA64MMFR3_EL1`.
pub fn mmfr3() -> u64 {
    mrs!("S3_0_C0_C7_3")
}

pub fn dfr0() -> u64 {
    mrs!("ID_AA64DFR0_EL1")
}

pub fn pfr1() -> u64 {
    mrs!("ID_AA64PFR1_EL1")
}

/// HCR_EL2.ATA for this host and this PE. EL1 uses GCR_EL1 and TFSR_EL1 on MTE2.
pub fn host_ata() -> u64 {
    if cfg!(feature = "host-heap-mte") && (pfr1() >> 8) & 0xf >= 2 { 1 << 56 } else { 0 }
}

pub fn mpidr() -> u64 {
    mrs!("MPIDR_EL1")
}

/// Why this PE came up from EL1.
pub fn esr() -> u64 {
    mrs!("ESR_EL2")
}

/// Where the trapped instruction is.
pub fn elr() -> u64 {
    mrs!("ELR_EL2")
}

/// Return past the trapped instruction.
pub fn skip_insn() {
    // SAFETY: this PE's return address.
    unsafe { asm!("mrs {t}, ELR_EL2", "add {t}, {t}, #4", "msr ELR_EL2, {t}", t = out(reg) _) };
}

/// This PE's exceptions go to the monitor's vectors.
pub fn set_vectors() {
    // SAFETY: the vectors of this image, from a PC-relative address, which makes it the PA.
    unsafe {
        asm!(
            "adrp {t}, _hyp_vectors",
            "add {t}, {t}, :lo12:_hyp_vectors",
            "msr VBAR_EL2, {t}",
            "isb",
            t = out(reg) _,
        );
    }
}

/// `HCR_EL2`, whole: before stage 2 is on, or it would go off.
pub fn write_hcr(v: u64) {
    // SAFETY: this PE's register, while it is at EL2.
    unsafe { asm!("msr HCR_EL2, {v}", v = in(reg) v) };
}

/// Same grant as `_azos_drop_to_el1`. FP/SIMD, debug, and PMU stay untrapped. The physical counter is reachable, and so are the GICv3 registers when the CPU has them. `SCTLR_EL1` is left MMU-off; `boot.S` rewrites it before EL1 compiled code runs.
pub fn grant_el1() {
    // SAFETY: this PE's own registers, before EL1 runs on it.
    unsafe {
        asm!(
            "movz {t}, #0x22FF",
            "msr CPTR_EL2, {t}",
            "mov {t}, #0",
            "mrs {d}, ID_AA64DFR0_EL1",
            "sbfx {d}, {d}, #8, #4",
            "cmp {d}, #0",
            "b.le 2f",
            "mrs {t}, PMCR_EL0",
            "ubfx {t}, {t}, #11, #5",
            "2:",
            "msr MDCR_EL2, {t}",
            "mrs {t}, CNTHCTL_EL2",
            "orr {t}, {t}, #3",
            "msr CNTHCTL_EL2, {t}",
            "msr CNTVOFF_EL2, xzr",
            t = out(reg) _,
            d = out(reg) _,
        );
        asm!(
            "mrs {t}, ID_AA64PFR0_EL1",
            "ubfx {t}, {t}, #24, #4",
            "cbz {t}, 1f",
            "mov {t}, #0x9",          // ICC_SRE_EL2: SRE | Enable
            "msr S3_4_C12_C9_5, {t}",
            "isb",
            "1:",
            t = out(reg) _,
        );
        asm!(
            "movz {t}, #0x0800",
            "movk {t}, #0x30d0, lsl #16", // SCTLR_EL1: MMU off, RES1, SPAN
            "msr SCTLR_EL1, {t}",
            "movz {t}, #0x30, lsl #16",   // CPACR_EL1.FPEN = 0b11
            "msr CPACR_EL1, {t}",
            t = out(reg) _,
        );
    }
}

/// `TTBR1_EL1`, `TCR_EL1` and `SCTLR_EL1` as EL1 runs on them.
pub fn el1_walk() -> (u64, u64, u64) {
    (mrs!("TTBR1_EL1"), mrs!("TCR_EL1"), mrs!("SCTLR_EL1"))
}

/// Give EL1 its kernel half, before EL1 runs.
pub fn install_walk(ttbr1: u64, tcr: u64) {
    // SAFETY: this PE's EL1 registers, set while it is at EL2 and its MMU is off.
    unsafe { asm!("msr TTBR1_EL1, {a}", "msr TCR_EL1, {b}", "isb", a = in(reg) ttbr1, b = in(reg) tcr) };
}

/// Zero `HCRX_EL2`. Only with FEAT_HCX.
pub fn clear_hcrx() {
    // SAFETY: this PE's register, which the caller found.
    unsafe { asm!("msr S3_4_C1_C2_2, xzr", "isb") };
}

/// Zero `TCR2_EL1`. Only with FEAT_TCRX or FEAT_S1PIE.
pub fn clear_tcr2() {
    // SAFETY: as `clear_hcrx`.
    unsafe { asm!("msr S3_0_C2_C0_3, xzr", "isb") };
}

/// The fine-grained traps of this PE. Only with FEAT_FGT.
pub fn write_fgt(f: &Fgt) {
    // SAFETY: as `clear_hcrx`.
    unsafe {
        asm!(
            "msr S3_4_C1_C1_4, {r}",
            "msr S3_4_C1_C1_5, {w}",
            "msr S3_4_C1_C1_6, {i}",
            "msr S3_4_C3_C1_4, {dr}",
            "msr S3_4_C3_C1_5, {dw}",
            r = in(reg) f.hfgrtr, w = in(reg) f.hfgwtr, i = in(reg) f.hfgitr, dr = in(reg) f.hdfgrtr, dw = in(reg) f.hdfgwtr,
        );
    }
}

/// Add `bits` to `HFGWTR_EL2`. Only with FEAT_FGT.
pub fn trap_fgt(bits: u64) {
    // SAFETY: as `clear_hcrx`.
    unsafe {
        asm!(
            "mrs {t}, S3_4_C1_C1_5",
            "orr {t}, {t}, {bits}",
            "msr S3_4_C1_C1_5, {t}",
            "isb",
            t = out(reg) _, bits = in(reg) bits,
        );
    }
}

/// Trap every write of a virtual-memory register.
pub fn trap_tvm() {
    // SAFETY: this PE's `HCR_EL2`.
    unsafe {
        asm!(
            "mrs {t}, HCR_EL2",
            "orr {t}, {t}, {bits}",
            "msr HCR_EL2, {t}",
            "isb",
            t = out(reg) _, bits = in(reg) HCR_TVM,
        );
    }
}

macro_rules! msr {
    ($reg:literal, $v:expr) => {
        // SAFETY: an EL1 register, written at EL2 with the value the kernel meant.
        unsafe { asm!(concat!("msr ", $reg, ", {v}"), v = in(reg) $v) }
    };
}

/// Carry out the kernel's write of `r`.
pub fn write_el1(r: Reg, v: u64) {
    match r {
        Reg::Ttbr0 => msr!("TTBR0_EL1", v),
        Reg::Afsr0 => msr!("AFSR0_EL1", v),
        Reg::Afsr1 => msr!("AFSR1_EL1", v),
        Reg::Esr => msr!("ESR_EL1", v),
        Reg::Far => msr!("FAR_EL1", v),
        Reg::Mair => msr!("MAIR_EL1", v),
        Reg::Amair => msr!("AMAIR_EL1", v),
        Reg::ContextId => msr!("CONTEXTIDR_EL1", v),
        Reg::Sctlr => msr!("SCTLR_EL1", v),
        Reg::Tcr => msr!("TCR_EL1", v),
        Reg::Ttbr1 => msr!("TTBR1_EL1", v),
    }
}

/// The firmware below: `x` in x0..x3, x0 back. SMCCC before 1.1 lets it change x4..x17.
pub fn smc(x: [u64; 4]) -> u64 {
    let mut x0 = x[0];
    // SAFETY: a call the caller let through, its entry already the monitor's.
    unsafe {
        asm!(
            "smc #0",
            inout("x0") x0,
            inout("x1") x[1] => _,
            inout("x2") x[2] => _,
            inout("x3") x[3] => _,
            lateout("x4") _,
            lateout("x5") _,
            lateout("x6") _,
            lateout("x7") _,
            lateout("x8") _,
            lateout("x9") _,
            lateout("x10") _,
            lateout("x11") _,
            lateout("x12") _,
            lateout("x13") _,
            lateout("x14") _,
            lateout("x15") _,
            lateout("x16") _,
            lateout("x17") _,
        );
    }
    x0
}

/// Where the slot table lies. A GOT global would be the link address: this image is never relocated.
pub fn pe_slots() -> u64 {
    let pa: u64;
    // SAFETY: the address of a static of this image.
    unsafe {
        asm!(
            "adrp {t}, HYP_PE_SLOTS",
            "add {t}, {t}, :lo12:HYP_PE_SLOTS",
            t = out(reg) pa,
            options(nomem, nostack, pure),
        );
    }
    pa
}

/// Where firmware starts a PE. PIC image: a function pointer from the GOT would be the link address, not the PA.
pub fn secondary_entry() -> u64 {
    let pa: u64;
    // SAFETY: the address of a symbol of this image.
    unsafe {
        asm!(
            "adrp {t}, _hyp_secondary_entry",
            "add {t}, {t}, :lo12:_hyp_secondary_entry",
            t = out(reg) pa,
            options(nomem, nostack, pure),
        );
    }
    pa
}

/// What was stored before is seen, by a device or a walk, before what is stored after.
pub fn publish() {
    // SAFETY: a barrier.
    unsafe { asm!("dsb ishst") };
}

/// What the last abort from EL1 left.
pub struct Abort {
    pub far: u64,
    pub hpfar: u64,
    pub elr: u64,
    pub spsr: u64,
}

pub fn abort() -> Abort {
    Abort { far: mrs!("FAR_EL2"), hpfar: mrs!("HPFAR_EL2"), elr: mrs!("ELR_EL2"), spsr: mrs!("SPSR_EL2") }
}

/// Turn stage 2 on for this PE.
pub fn enable_s2(vtcr: u64, vttbr: u64) {
    // SAFETY: the tables are live and leave the monitor out.
    unsafe {
        asm!(
            "msr VTCR_EL2, {vtcr}",
            "msr VTTBR_EL2, {vttbr}",
            "isb",
            "tlbi vmalls12e1",
            "dsb nsh",
            "isb",
            "mrs {t}, HCR_EL2",
            "orr {t}, {t}, {vm}",
            "msr HCR_EL2, {t}",
            "isb",
            vtcr = in(reg) vtcr,
            vttbr = in(reg) vttbr,
            vm = in(reg) 1u64, // HCR_EL2.VM
            t = out(reg) _,
        );
    }
}

/// Take another live map. Every PE drops the old one.
pub fn switch_s2(vtcr: u64, vttbr: u64) {
    // SAFETY: as `enable_s2`.
    unsafe {
        asm!(
            "msr VTCR_EL2, {vtcr}",
            "msr VTTBR_EL2, {vttbr}",
            "isb",
            "tlbi vmalls12e1is",
            "dsb ish",
            "isb",
            vtcr = in(reg) vtcr,
            vttbr = in(reg) vttbr,
        );
    }
}

/// The tables changed: every PE drops what it cached of them.
pub fn flush_s2() {
    // SAFETY: a TLB flush.
    unsafe { asm!("dsb ishst", "tlbi vmalls12e1is", "dsb ish", "isb") };
}

pub fn park() -> ! {
    loop {
        // SAFETY: parks this PE.
        unsafe { asm!("wfe", options(nomem, nostack)) };
    }
}

/// Return to EL1 at `VBAR_EL1 + offset`, in EL1h with DAIF masked, as an exception with this syndrome does.
pub fn enter_el1_vector(offset: u64, esr: u64, a: &Abort) {
    let vector = mrs!("VBAR_EL1") + offset;
    // SAFETY: EL1's exception registers and this PE's return state.
    unsafe {
        asm!("msr FAR_EL1, {}", in(reg) a.far);
        asm!("msr ESR_EL1, {}", in(reg) esr);
        asm!("msr ELR_EL1, {}", in(reg) a.elr);
        asm!("msr SPSR_EL1, {}", in(reg) a.spsr);
        asm!("msr ELR_EL2, {}", in(reg) vector);
        asm!("msr SPSR_EL2, {}", in(reg) 0x3C5u64);
    }
}

/// The word at `pa` was rewritten: make it the one every PE fetches.
pub fn sync_code(pa: u64) {
    // SAFETY: cache maintenance by VA.
    unsafe { asm!("dc cvau, {p}", "dsb ish", "ic ivau, {p}", "dsb ish", "isb", p = in(reg) pa) };
}

/// Push `[addr, addr + len)` to a unit that does not snoop, then wait until it has landed.
pub fn clean(addr: u64, len: u64) {
    let mut a = addr & !15;
    while a < addr + len {
        // SAFETY: cache maintenance by VA on memory the monitor owns.
        unsafe { asm!("dc civac, {a}", a = in(reg) a) };
        a += 16;
    }
    // SAFETY: a barrier.
    unsafe { asm!("dsb sy") };
}

/// Drop the cached line at `addr`, which a device wrote.
pub fn drop_line(addr: u64) {
    // SAFETY: as `clean`.
    unsafe { asm!("dc ivac, {a}", "dsb sy", a = in(reg) addr) };
}

/// Zero the page at `pa`, which the host can no longer reach, for the devices too.
pub fn wipe_page(pa: u64) {
    // SAFETY: a RAM page donated to the monitor, which its identity map covers.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, 4096) };
    clean(pa, 4096);
}

/// The physical address of one of the monitor's statics: the image runs where it lies.
pub fn pa<T>(p: *const T) -> u64 {
    p as u64
}

/// A device register or a RAM word, through the identity map.
pub fn read32(pa: u64) -> u32 {
    // SAFETY: the caller checked the address: its unit's window, or RAM.
    unsafe { core::ptr::read_volatile(pa as *const u32) }
}

pub fn read64(pa: u64) -> u64 {
    // SAFETY: as `read32`.
    unsafe { core::ptr::read_volatile(pa as *const u64) }
}

pub fn write32(pa: u64, v: u32) {
    // SAFETY: as `read32`.
    unsafe { core::ptr::write_volatile(pa as *mut u32, v) }
}

pub fn write64(pa: u64, v: u64) {
    // SAFETY: as `read32`.
    unsafe { core::ptr::write_volatile(pa as *mut u64, v) }
}

/// The store of `size` bytes a trapped instruction meant.
pub fn store(pa: u64, size: u8, v: u64) {
    // SAFETY: as `read32`.
    unsafe {
        match size {
            1 => core::ptr::write_volatile(pa as *mut u8, v as u8),
            2 => core::ptr::write_volatile(pa as *mut u16, v as u16),
            4 => core::ptr::write_volatile(pa as *mut u32, v as u32),
            _ => core::ptr::write_volatile(pa as *mut u64, v),
        }
    }
}

/// Replace the RAM word at `pa` if it still holds `expected`. `Err`: the word found.
pub fn swap_word(pa: u64, expected: u64, new: u64) -> Result<u64, u64> {
    // SAFETY: an 8-aligned RAM word, as `read32`.
    let word = unsafe { &*(pa as *const AtomicU64) };
    word.compare_exchange(expected, new, Ordering::AcqRel, Ordering::Acquire)
}

/// # Safety
/// `pa` is aligned for `T`, in RAM, and any bytes make a `T`.
pub unsafe fn read_ram<T: Copy>(pa: u64) -> T {
    // SAFETY: the caller's contract.
    unsafe { core::ptr::read_volatile(pa as *const T) }
}
