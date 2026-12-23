// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `std` program that also names `azos_libsys` holds this crate and `azos_abi` twice: inside `std`, whose entry the kernel jumps to, and under its own `azos_libsys`. Each copy has its own statics, so the entry gives the vDSO base to both.

#[cfg(feature = "rustc-dep-of-std")]
extern "Rust" {
    pub(crate) fn azos_program_adopt_vdso(startup: usize);
}

/// For a program with no copy of its own. Weak: the definition of a program's copy replaces it.
#[cfg(feature = "rustc-dep-of-std")]
mod no_copy {
    #[linkage = "weak"]
    #[no_mangle]
    unsafe extern "Rust" fn azos_program_adopt_vdso(_startup: usize) {}
}

/// # Safety
/// As [`crate::startup::adopt_vdso`].
#[cfg(not(feature = "rustc-dep-of-std"))]
#[no_mangle]
unsafe extern "Rust" fn azos_program_adopt_vdso(startup: usize) {
    // SAFETY: the caller's contract.
    unsafe { crate::startup::adopt_vdso(startup) };
}
