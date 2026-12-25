// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Rust half of each ISA's `user_copy`, whose assembly defines the four symbols below.

/// `copy` and `recovery` over the assembly of `$arch`; on a host a plain copy that nothing interrupts.
#[macro_export]
macro_rules! user_copy_calls {
    ($arch:tt) => {
        #[cfg(all(target_arch = $arch, target_os = "none"))]
        unsafe extern "C" {
            /// 0 when all `n` bytes were copied, 1 when a load met an error.
            fn azos_user_copy(dst: *mut u8, src: *const u8, n: usize) -> usize;
            static azos_user_copy_wide: u8;
            static azos_user_copy_byte: u8;
            static azos_user_copy_lost: u8;
        }

        /// # Safety
        ///
        /// `dst` and `src` are valid for `n` bytes and do not overlap.
        #[inline]
        pub unsafe fn copy(dst: *mut u8, src: *const u8, n: usize) -> bool {
            #[cfg(all(target_arch = $arch, target_os = "none"))]
            // SAFETY: the caller's contract.
            unsafe {
                azos_user_copy(dst, src, n) == 0
            }
            #[cfg(not(all(target_arch = $arch, target_os = "none")))]
            // SAFETY: the caller's contract.
            unsafe {
                core::ptr::copy_nonoverlapping(src, dst, n);
                true
            }
        }

        /// Where the copy goes on when the load at `pc` met an error. `None`: `pc` is not one of its loads. Its stores are not: the
        /// memory they write is the kernel's.
        pub fn recovery(pc: usize) -> Option<usize> {
            #[cfg(all(target_arch = $arch, target_os = "none"))]
            {
                let loads = [(&raw const azos_user_copy_wide) as usize, (&raw const azos_user_copy_byte) as usize];
                loads.contains(&pc).then_some((&raw const azos_user_copy_lost) as usize)
            }
            #[cfg(not(all(target_arch = $arch, target_os = "none")))]
            {
                let _ = pc;
                None
            }
        }
    };
}
