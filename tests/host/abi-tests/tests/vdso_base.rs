// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO base is one per process, so the test that moves it has a process of its own.

use azos_abi::vdso::{base_word, set_base, syscall_entry, user_base, BASE_AT, BASE_MARK, BASE_STEP, VDSO_CODE_OFFSET, VDSO_SYSCALL_STRIDE, VDSO_USER_BASE};

/// A program finds the vDSO where the kernel wrote it: the data page and every system-call entry follow the base. The word stands
/// where the kernel looks for it.
#[test]
fn calls_follow_the_base() {
    const MOVED: usize = 0x3f_4020_0000;
    assert_eq!(user_base(), VDSO_USER_BASE, "as built");
    set_base(MOVED);
    assert_eq!(user_base(), MOVED);
    for nr in [0u64, 3, 63] {
        assert_eq!(syscall_entry(nr), MOVED + VDSO_CODE_OFFSET + nr as usize * VDSO_SYSCALL_STRIDE, "nr {nr}");
    }
    let mark = base_word() - BASE_AT;
    assert_eq!(mark % BASE_STEP, 0);
    // SAFETY: the mark stands right before the word, in one static.
    assert_eq!(unsafe { core::slice::from_raw_parts(mark as *const u8, BASE_AT) }, BASE_MARK);
}

/// In a program the word is in the pages the loader seals, and the compiler does not take its first value for the last. Mutants
/// `vdso-base-stays-writable`, `vdso-base-folded`.
#[test]
fn base_is_in_sealed_pages() {
    let src = include_str!("../../../../crates/core/abi/src/vdso.rs");
    let (attrs, _) = src.split_once("\nstatic BASE: BaseWord").expect("the word");
    let line = attrs.lines().last().expect("its section");
    assert_eq!(line, "#[cfg_attr(target_os = \"azos\", used, link_section = \".data.rel.ro.azos_vdso\")]");
}
