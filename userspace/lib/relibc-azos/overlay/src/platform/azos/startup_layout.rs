// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Size arithmetic for the pre-allocator startup stack.

/// Size of the System V startup pointer table and its writable string storage.
pub fn startup_stack_size(argc: usize, argv: &[u8], pers: &[u8]) -> Option<(usize, usize)> {
    use azos_abi::ushell::count_cstrs;
    if count_cstrs(argv)? != argc { return None; }
    let envc = count_cstrs(pers)?;
    // argc, two terminating null pointers, five auxiliary pairs.
    let words = argc.max(1).checked_add(envc)?.checked_add(13)?;
    let bytes = words.checked_mul(core::mem::size_of::<usize>())?
        .checked_add(argv.len().max(1))?.checked_add(pers.len())?;
    Some((words, bytes))
}

