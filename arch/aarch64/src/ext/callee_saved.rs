// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Words `context_switch.S` keeps between `sp` and `pc`.

#[repr(C)]
#[derive(Default)]
pub struct CalleeSaved {
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64,
    /// Dead FP words, canary only.
    #[cfg(feature = "switch-fp-words-canary")]
    pub d8_d15: [u64; 8],
}

pub const CALLEE_SAVED_BYTES: usize = 11 * 8;

#[cfg(not(feature = "switch-fp-words-canary"))]
const _: () = assert!(core::mem::size_of::<CalleeSaved>() == CALLEE_SAVED_BYTES);

// `context_switch.S` pairs these with `stp`/`ldp` at `[base, base + 8]`.
const _: () = {
    macro_rules! assert_adjacent {
        ($a:ident, $b:ident) => {
            assert!(core::mem::offset_of!(CalleeSaved, $b) - core::mem::offset_of!(CalleeSaved, $a) == 8);
        };
    }
    assert_adjacent!(x19, x20);
    assert_adjacent!(x21, x22);
    assert_adjacent!(x23, x24);
    assert_adjacent!(x25, x26);
    assert_adjacent!(x27, x28);
};
