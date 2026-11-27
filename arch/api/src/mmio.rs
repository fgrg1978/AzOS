// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On aarch64 a bare `ldr`/`str`: a writeback or pair access traps with ISV=0 and HVF aborts the VM. No `nomem` or `readonly`: the access has device effects and must stay where it is written.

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
        }
    )*};
}

accessors! {
    u8,  read8,  write8,  "ldrb {v:w}, [{a}]", "strb {v:w}, [{a}]";
    u16, read16, write16, "ldrh {v:w}, [{a}]", "strh {v:w}, [{a}]";
    u32, read32, write32, "ldr {v:w}, [{a}]",  "str {v:w}, [{a}]";
    u64, read64, write64, "ldr {v:x}, [{a}]",  "str {v:x}, [{a}]";
}

#[inline(always)]
pub fn wmb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier; it touches no memory or register the caller sees.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a barrier; it touches no memory or register the caller sees.
    unsafe {
        core::arch::asm!("fence w, o", options(nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
