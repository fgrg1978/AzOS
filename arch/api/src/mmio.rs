// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On aarch64 a bare `ldr`/`str`: a writeback or pair access traps with ISV=0 and HVF aborts the VM. No `nomem` or `readonly`: the access has device effects and must stay where it is written.

use core::sync::atomic::{AtomicBool, Ordering};

macro_rules! accessors {
    ($($t:ty, $read:ident, $write:ident, $ldr:literal, $str:literal;)*) => {$(
        /// One read of the register at `addr`.
        ///
        /// # Safety
        /// `addr` is a mapped register of this width, aligned to it, and
        /// reading it is what the caller means, side effects included.
        #[inline(always)]
        pub unsafe fn $read(addr: usize) -> $t {
            #[cfg(target_arch = "aarch64")]
            {
                let v: $t;
                // SAFETY: the caller's contract; a bare base has no writeback.
                unsafe {
                    core::arch::asm!($ldr, a = in(reg) addr, v = out(reg) v,
                        options(nostack, preserves_flags));
                }
                v
            }
            #[cfg(not(target_arch = "aarch64"))]
            // SAFETY: the caller's contract.
            unsafe {
                core::ptr::read_volatile(addr as *const $t)
            }
        }

        /// One write of the register at `addr`.
        ///
        /// # Safety
        /// `addr` is a mapped register of this width, aligned to it, and
        /// writing `v` to it is what the caller means.
        #[inline(always)]
        pub unsafe fn $write(addr: usize, v: $t) {
            #[cfg(target_arch = "aarch64")]
            // SAFETY: the caller's contract; a bare base has no writeback.
            unsafe {
                core::arch::asm!($str, a = in(reg) addr, v = in(reg) v,
                    options(nostack, preserves_flags));
            }
            #[cfg(not(target_arch = "aarch64"))]
            // SAFETY: the caller's contract.
            unsafe {
                core::ptr::write_volatile(addr as *mut $t, v)
            }
            // After the write: an interrupt in between that releases a lock would consume a mark set earlier.
            #[cfg(all(target_arch = "riscv64", target_os = "none"))]
            UNORDERED.note(this_cpu());
        }
    )*};
}

accessors! {
    u8,  read8,  write8,  "ldrb {v:w}, [{a}]", "strb {v:w}, [{a}]";
    u16, read16, write16, "ldrh {v:w}, [{a}]", "strh {v:w}, [{a}]";
    u32, read32, write32, "ldr {v:w}, [{a}]",  "str {v:w}, [{a}]";
    u64, read64, write64, "ldr {v:x}, [{a}]",  "str {v:x}, [{a}]";
}

/// Every access before it, to memory of any type or to a device, before every one after it, for all CPUs.
/// `fence(SeqCst)` is less: on riscv64 it leaves out what the hart sees as I/O (`fence rw, rw`).
#[inline(always)]
pub fn mb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier; it touches no memory or register the caller sees.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a barrier; it touches no memory or register the caller sees.
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
    }
    // x86_64: `mfence` or a locked instruction. Either empties the write-combining buffers too.
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
pub fn wmb() {
    azos_common::order_insn!("fence w, o", "dmb oshst", core::sync::atomic::compiler_fence(Ordering::SeqCst));
}

/// CPUs that wrote a device register and have not ordered it before a lock release.
/// RVWMO keeps device I/O out of `fence rw,w`: without this, the next holder's register write can reach the device first (Linux `mmiowb`).
pub struct DeviceWrites([Mark; azos_percpu::NR_CPUS]);

#[repr(align(64))]
struct Mark(AtomicBool);

impl DeviceWrites {
    pub const fn new() -> Self {
        DeviceWrites([const { Mark(AtomicBool::new(false)) }; azos_percpu::NR_CPUS])
    }

    /// `cpu` is out of range only in a ring-3 build of this crate, where the register it comes from is the thread pointer.
    #[inline(always)]
    pub fn note(&self, cpu: usize) {
        if let Some(m) = self.0.get(cpu) {
            m.0.store(true, Ordering::Relaxed);
        }
    }

    /// Before the store that frees a lock: `fence` runs if `cpu` has an unordered device write.
    /// `pinned`: the caller cannot leave `cpu`. Otherwise the mark stays, or a caller that moved would clear another task's.
    #[inline(always)]
    pub fn release(&self, cpu: usize, pinned: bool, fence: impl FnOnce()) {
        let Some(m) = self.0.get(cpu) else { return fence() };
        if m.0.load(Ordering::Relaxed) {
            // Cleared first: a write by an interrupt after the fence keeps its mark.
            if pinned {
                m.0.store(false, Ordering::Relaxed);
            }
            fence();
        }
    }
}

impl Default for DeviceWrites {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
static UNORDERED: DeviceWrites = DeviceWrites::new();

/// `tp`: the kernel keeps the logical CPU id there.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
#[inline(always)]
fn this_cpu() -> usize {
    let id: usize;
    // SAFETY: reads a register.
    unsafe { core::arch::asm!("mv {}, tp", out(reg) id, options(nomem, nostack, preserves_flags)) };
    id
}

/// `SpinWait::order_device_writes` of riscv64.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
#[inline(always)]
pub fn before_unlock(pinned: bool) {
    // SAFETY: a barrier; it touches no memory or register the caller sees.
    UNORDERED.release(this_cpu(), pinned, || unsafe {
        core::arch::asm!("fence o, w", options(nostack, preserves_flags));
    });
}
