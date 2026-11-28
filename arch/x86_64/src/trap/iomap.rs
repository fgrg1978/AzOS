// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring 3 `in`/`out` (IOPL 0) is checked against the bitmap at `TSS + iomap_base`: one bit per port, a clear bit opens it, a bit past the TSS limit refuses it (SDM Vol. 1 19.5.2).
//! `iomap_base` past the limit faults every port. The bitmap is rewritten only when the resident key differs, and only over the bytes the old set touched.

use azos_arch_api::ioport::PortGrant;
#[cfg(target_arch = "x86_64")]
use azos_arch_api::ioport::RANGES;
use azos_arch_api::IoPorts;

#[cfg(target_arch = "x86_64")]
use super::gdt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Keep,
    /// `iomap_base` past the limit: the incoming thread has no port.
    Off,
    /// `iomap_base` at the bitmap, which already holds the thread's set.
    On,
    /// Rewrite the bitmap ([`fill`]), then [`Step::On`].
    Load,
}

/// `resident` 0 means none. `on` is whether ring 3 currently sees the bitmap.
pub const fn step(resident: u64, on: bool, next: u64) -> Step {
    match (next == 0, on) {
        (true, false) => Step::Keep,
        (true, true) => Step::Off,
        (false, _) if resident != next => Step::Load,
        (false, true) => Step::Keep,
        (false, false) => Step::On,
    }
}

/// Inclusive `(first, last)`. Bytes `0..dirty` are set again first. A port past the bitmap stays past the TSS limit. Returns the new `dirty`.
pub fn fill(bitmap: &mut [u8], dirty: usize, ranges: &[(u16, u16)]) -> usize {
    let dirty = dirty.min(bitmap.len());
    bitmap[..dirty].fill(0xFF);
    let mut touched = 0;
    for &(first, last) in ranges {
        for port in first as usize..=last as usize {
            let Some(b) = bitmap.get_mut(port / 8) else { break };
            *b &= !(1u8 << (port % 8));
            touched = touched.max(port / 8 + 1);
        }
    }
    touched
}

#[cfg(target_arch = "x86_64")]
struct Resident {
    key: core::sync::atomic::AtomicU64,
    dirty: core::sync::atomic::AtomicUsize,
    on: core::sync::atomic::AtomicBool,
    tr_short: core::sync::atomic::AtomicBool,
}

/// Indexed by CPU id; each CPU reads and writes only its own, interrupts off.
#[cfg(target_arch = "x86_64")]
static RESIDENT: [Resident; azos_limits::NR_CPUS] = [const {
    Resident {
        key: core::sync::atomic::AtomicU64::new(0),
        dirty: core::sync::atomic::AtomicUsize::new(0),
        on: core::sync::atomic::AtomicBool::new(false),
        tr_short: core::sync::atomic::AtomicBool::new(false),
    }
}; azos_limits::NR_CPUS];

/// A VM exit on the calling CPU cut `TR.limit` to `0x67`, below the bitmap: `TR` is reloaded now if the bitmap is
/// in use, else by the next load that turns it on. Interrupts off (the callers' contract): `ltr` acts on this CPU.
#[cfg(target_arch = "x86_64")]
pub fn tss_limit_lost() {
    use core::sync::atomic::Ordering::Relaxed;
    let cpu = crate::cpu::percpu_id();
    let Some(r) = RESIDENT.get(cpu) else { return };
    if r.on.load(Relaxed) {
        reload_tr(cpu);
    } else {
        r.tr_short.store(true, Relaxed);
    }
}

#[cfg(target_arch = "x86_64")]
fn reload_tr(cpu: usize) {
    // SAFETY: `cpu` is the calling CPU with interrupts off (the callers' contract); its GDT is the one `TR` came from.
    unsafe { crate::cpu::reload_tr(&raw mut (*crate::cpu::percpu_area(cpu)).gdt) };
}

#[cfg(target_arch = "x86_64")]
fn set_base(cpu: usize, base: u16) {
    let area = crate::cpu::percpu_area(cpu);
    // SAFETY: `cpu` is the calling CPU (the trait's contract), whose area is live from boot. The field is inside a packed struct, hence unaligned.
    unsafe { core::ptr::addr_of_mut!((*area).tss.iomap_base).write_unaligned(base) };
}

/// Out of line so the switch path that never sees a port does not carry it.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn apply(cpu: usize, r: &Resident, grant: &PortGrant, next: u64, on: bool) {
    use core::sync::atomic::Ordering::Relaxed;
    if next != 0 && r.tr_short.load(Relaxed) {
        r.tr_short.store(false, Relaxed);
        reload_tr(cpu);
    }
    match step(r.key.load(Relaxed), on, next) {
        Step::Keep => return,
        Step::Off => {
            set_base(cpu, gdt::IO_BITMAP_OFF);
            r.on.store(false, Relaxed);
            return;
        }
        Step::On => {}
        Step::Load => {
            let mut set = [(0u16, 0u16); RANGES];
            let n = grant.ranges(&mut set);
            let area = crate::cpu::percpu_area(cpu);
            // SAFETY: as `set_base`; `io_bitmap` is bytes (alignment 1), and the slice leaves out its closing all-ones byte.
            let bitmap = unsafe {
                core::slice::from_raw_parts_mut(
                    core::ptr::addr_of_mut!((*area).tss.io_bitmap) as *mut u8,
                    gdt::IO_BITMAP_BYTES,
                )
            };
            r.dirty.store(fill(bitmap, r.dirty.load(Relaxed), &set[..n]), Relaxed);
            r.key.store(next, Relaxed);
        }
    }
    set_base(cpu, gdt::IO_BITMAP_OFFSET);
    r.on.store(true, Relaxed);
}

impl IoPorts for crate::X86_64 {
    #[inline(always)]
    fn io_ports_load(&self, cpu: usize, grant: &PortGrant) {
        #[cfg(target_arch = "x86_64")]
        {
            use core::sync::atomic::Ordering::Relaxed;
            if gdt::IO_BITMAP_BYTES == 0 {
                return;
            }
            let Some(r) = RESIDENT.get(cpu) else { return };
            let next = grant.key();
            let on = r.on.load(Relaxed);
            // Neither the CPU nor the thread has a port: the switch every port-less task pays.
            if next == 0 && !on {
                return;
            }
            apply(cpu, r, grant, next, on)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (cpu, grant);
            todo!("x86_64: io_ports_load: the TSS I/O permission bitmap")
        }
    }
}
