// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! BCM2836 local controller and BCM2835 armctrl, no GIC. QA7 §4; BCM2835 ARM Peripherals §7.
//! Every line is level. GPU interrupts share core 0. An SGI is acknowledged in [`iar`].

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const LOCAL_PMU_ROUTE_SET: usize = 0x10;
const LOCAL_PMU_ROUTE_CLR: usize = 0x14;
/// Core `n`: bits 0..3 send CNTPS, CNTPNS, CNTHP, CNTV to the core's IRQ. QA7 §4.
const LOCAL_TIMER_INT_CTRL0: usize = 0x40;
/// Core `n`: bits 0..3 send mailboxes 0..3 to its IRQ.
const LOCAL_MAILBOX_INT_CTRL0: usize = 0x50;

const LOCAL_IRQ_PENDING0: usize = 0x60;
/// Mailbox 0 of core `n`: write-set at `0x80 + 16n`, write-one-to-clear at `0xC0 + 16n`.
const LOCAL_MAILBOX0_SET0: usize = 0x80;
const LOCAL_MAILBOX0_CLR0: usize = 0xC0;


const SRC_MAILBOX0: u32 = 1 << 4;
const SRC_GPU: u32 = 1 << 8;

const ARM_PENDING_BASIC: usize = 0x00;
const ARM_PENDING1: usize = 0x04;
const ARM_PENDING2: usize = 0x08;
/// Indexed by bank. Bank 0 is the basic register.
const ARM_ENABLE: [usize; 3] = [0x18, 0x10, 0x14];
const ARM_DISABLE: [usize; 3] = [0x24, 0x1C, 0x20];


const BANK_LINES: u32 = 32;
/// 32 + 8 would leave a gap, so the INTID space is three whole banks.
pub const ARMCTRL_LINES: u32 = 3 * BANK_LINES;
/// First INTID past the controller. Ring 3 cannot bind past it.
pub const INTID_LIMIT: u32 = 32 + ARMCTRL_LINES;

/// Local source (`brcm,bcm2836-l1-intc` cell). Mailboxes 4..7 are SGIs. GPU line 8 is the armctrl cascade.
pub const fn local_intid(hwirq: u32) -> Option<u32> {
    match hwirq {
        0 => Some(29),
        1 => Some(30),
        2 => Some(26),
        3 => Some(27),
        9 => Some(23),
        _ => None,
    }
}


pub const fn timer_bit(intid: u32) -> Option<u32> {
    match intid {
        29 => Some(0),
        30 => Some(1),
        26 => Some(2),
        27 => Some(3),
        _ => None,
    }
}


pub const fn armctrl_intid(bank: u32, n: u32) -> Option<u32> {
    if bank > 2 || n >= BANK_LINES || (bank == 0 && n >= 8) {
        return None;
    }
    Some(32 + bank * BANK_LINES + n)
}


pub const fn armctrl_line(intid: u32) -> Option<(usize, u32)> {
    if intid < 32 || intid >= INTID_LIMIT {
        return None;
    }
    let h = intid - 32;
    Some(((h / BANK_LINES) as usize, h % BANK_LINES))
}


const BASIC_ARM: u32 = 0xFF;
const BASIC_BANK1: u32 = 1 << 8;
const BASIC_BANK2: u32 = 1 << 9;
const SHORTCUT1: u32 = 0x0000_7C00;
const SHORTCUT2: u32 = 0x001F_8000;
const SHORTCUT_SHIFT: u32 = 10;
/// Shortcut bits 10..14 are bank 1 lines 7, 9, 10, 18, 19. Bits 15..20 are bank 2 lines 21..25 and 30.
const SHORTCUTS: [u32; 11] = [7, 9, 10, 18, 19, 21, 22, 23, 24, 25, 30];

/// Among lines pending together: a basic ARM line, then a shortcut, then bank 1, then bank 2.
pub const fn next_armctrl_line(basic: u32, pending1: u32, pending2: u32) -> Option<u32> {
    let valid = basic & (BASIC_ARM | BASIC_BANK1 | BASIC_BANK2 | SHORTCUT1 | SHORTCUT2);
    if valid == 0 {
        return None;
    }
    if valid & BASIC_ARM != 0 {
        return Some((valid & BASIC_ARM).trailing_zeros());
    }
    if valid & SHORTCUT1 != 0 {
        let i = ((valid & SHORTCUT1) >> SHORTCUT_SHIFT).trailing_zeros() as usize;
        return Some(BANK_LINES + SHORTCUTS[i]);
    }
    if valid & SHORTCUT2 != 0 {
        let i = ((valid & SHORTCUT2) >> SHORTCUT_SHIFT).trailing_zeros() as usize;
        return Some(2 * BANK_LINES + SHORTCUTS[i]);
    }
    if valid & BASIC_BANK1 != 0 && pending1 != 0 {
        return Some(BANK_LINES + pending1.trailing_zeros());
    }
    if valid & BASIC_BANK2 != 0 && pending2 != 0 {
        return Some(2 * BANK_LINES + pending2.trailing_zeros());
    }
    None
}

/// A mailbox SGI wins, then a local timer or the PMU, then the armctrl cascade. IPIs come before the tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Sgi(u32),
    Local(u32),
    Cascade,
    None,
}

pub const fn decode_source(src: u32, mbox: u32) -> Source {
    if src & SRC_MAILBOX0 != 0 && mbox != 0 {
        let n = mbox.trailing_zeros();
        if n < 16 {
            return Source::Sgi(n);
        }
    }
    let mut bit = 0;
    while bit < 4 {
        if src & (1 << bit) != 0 {
            if let Some(i) = local_intid(bit) {
                return Source::Local(i);
            }
        }
        bit += 1;
    }
    if src & (1 << 9) != 0 {
        return Source::Local(23);
    }
    if src & SRC_GPU != 0 {
        return Source::Cascade;
    }
    Source::None
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static LOCAL: AtomicUsize = AtomicUsize::new(0);
static LOCAL_SIZE: AtomicUsize = AtomicUsize::new(0);
static ARMCTRL: AtomicUsize = AtomicUsize::new(0);
static ARMCTRL_SIZE: AtomicUsize = AtomicUsize::new(0);

/// Once, before any `irq::gic` call and before the windows are mapped.
pub fn select(local: usize, local_size: usize, armctrl: usize, armctrl_size: usize) {
    LOCAL.store(local, Ordering::Relaxed);
    LOCAL_SIZE.store(local_size, Ordering::Relaxed);
    ARMCTRL.store(armctrl, Ordering::Relaxed);
    ARMCTRL_SIZE.store(armctrl_size, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
}


#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}


pub fn windows() -> [(usize, usize); 2] {
    [
        (LOCAL.load(Ordering::Relaxed), LOCAL_SIZE.load(Ordering::Relaxed)),
        (ARMCTRL.load(Ordering::Relaxed), ARMCTRL_SIZE.load(Ordering::Relaxed)),
    ]
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn read32(addr: usize) -> u32 {
    azos_arch_api::mmio::read32(addr)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn write32(addr: usize, val: u32) {
    azos_arch_api::mmio::write32(addr, val);
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn local() -> usize {
    LOCAL.load(Ordering::Relaxed)
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn armctrl() -> usize {
    ARMCTRL.load(Ordering::Relaxed)
}

/// MPIDR `Aff0`. A BCM2837's four Cortex-A53s are cluster 0, cores 0..3.
#[cfg(target_arch = "aarch64")]
#[inline]
fn my_core() -> usize {
    (crate::cpu::read_mpidr().affinity_key() & 0x3) as usize
}

/// The prescaler and the GPU route stay as the firmware left them. The rate is read from `CNTFRQ_EL0`.
#[cfg(target_arch = "aarch64")]
pub fn init_distributor() {
    let a = armctrl();
    unsafe {
        for off in ARM_DISABLE {
            write32(a + off, 0xFFFF_FFFF);
        }
    }
}


#[cfg(target_arch = "aarch64")]
pub fn init_cpu_interface() {
    let l = local();
    let c = my_core();
    unsafe {
        write32(l + LOCAL_TIMER_INT_CTRL0 + 4 * c, 0);
        write32(l + LOCAL_MAILBOX_INT_CTRL0 + 4 * c, 0);
        write32(l + LOCAL_MAILBOX0_CLR0 + 16 * c, 0xFFFF_FFFF);
    }
}


#[cfg(target_arch = "aarch64")]
pub fn enable_ppi(intid: u32) {
    set_ppi(intid, true);
}


#[cfg(target_arch = "aarch64")]
pub fn disable_ppi(intid: u32) {
    set_ppi(intid, false);
}

#[cfg(target_arch = "aarch64")]
fn set_ppi(intid: u32, on: bool) {
    let l = local();
    let c = my_core();
    let (reg, bit) = if intid < 16 {
        (LOCAL_MAILBOX_INT_CTRL0 + 4 * c, 0)
    } else if intid == 23 {
        unsafe { write32(l + if on { LOCAL_PMU_ROUTE_SET } else { LOCAL_PMU_ROUTE_CLR }, 1 << c) };
        return;
    } else if let Some(b) = timer_bit(intid) {
        (LOCAL_TIMER_INT_CTRL0 + 4 * c, b)
    } else {
        return;
    };
    unsafe {
        let v = read32(l + reg);
        write32(l + reg, if on { v | 1 << bit } else { v & !(1 << bit) });
    }
}


#[cfg(target_arch = "aarch64")]
pub fn enable_spi(intid: u32) {
    if let Some((bank, bit)) = armctrl_line(intid) {
        unsafe { write32(armctrl() + ARM_ENABLE[bank], 1 << bit) };
    }
}


#[cfg(target_arch = "aarch64")]
pub fn disable_spi(intid: u32) {
    if let Some((bank, bit)) = armctrl_line(intid) {
        unsafe {
            write32(armctrl() + ARM_DISABLE[bank], 1 << bit);
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }
}

/// Router is core 0, the GPU reset route. Never edge.
#[cfg(target_arch = "aarch64")]
pub fn spi_state(intid: u32) -> (u64, bool, bool) {
    let Some((bank, bit)) = armctrl_line(intid) else { return (0, false, false) };
    let en = unsafe { read32(armctrl() + ARM_ENABLE[bank]) };
    (0, false, en & (1 << bit) != 0)
}


#[cfg(target_arch = "aarch64")]
pub fn send_sgi(target_affinity: u32, intid: u8) {
    let core = (target_affinity & 0x3) as usize;
    unsafe {
        core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        write32(local() + LOCAL_MAILBOX0_SET0 + 16 * core, 1 << (intid & 0xF));
    }
}

/// 1023 when nothing is pending. An SGI is acknowledged by clearing its mailbox bit.
#[cfg(target_arch = "aarch64")]
pub fn iar() -> u32 {
    let l = local();
    let c = my_core();
    unsafe {
        let src = read32(l + LOCAL_IRQ_PENDING0 + 4 * c);
        let mbox = if src & SRC_MAILBOX0 != 0 { read32(l + LOCAL_MAILBOX0_CLR0 + 16 * c) } else { 0 };
        match decode_source(src, mbox) {
            Source::Sgi(n) => {
                write32(l + LOCAL_MAILBOX0_CLR0 + 16 * c, 1 << n);
                n
            }
            Source::Local(i) => i,
            Source::Cascade => {
                let a = armctrl();
                let (b, p1, p2) = (read32(a + ARM_PENDING_BASIC), read32(a + ARM_PENDING1), read32(a + ARM_PENDING2));
                next_armctrl_line(b, p1, p2).map_or(1023, |h| 32 + h)
            }
            Source::None => 1023,
        }
    }
}

/// The SGI was acknowledged in [`iar`]. Every other line is a level its device drops.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn eoir(_intid: u32) {}
