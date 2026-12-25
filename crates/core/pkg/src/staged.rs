// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The file name of a staged package. No dependency: the `azpkg` client includes this file by path.

/// A staged package's name: eight upper-case hex digits and `.AZP`.
pub const STAGED_LEN: usize = 12;
/// Is `name` the file name of a staged package?
pub fn staged_name(name: &[u8]) -> bool {
    name.len() == STAGED_LEN
        && name[8..] == *b".AZP"
        && name[..8].iter().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
}
/// One 8.3 name: eight upper-case hex digits of `word`, then `.AZP`.
pub fn stage_filename(word: &[u8; 4]) -> [u8; STAGED_LEN] {
    let mut name = *b"00000000.AZP";
    for (digits, byte) in name[..8].chunks_exact_mut(2).zip(word) {
        digits[0] = b"0123456789ABCDEF"[(byte >> 4) as usize];
        digits[1] = b"0123456789ABCDEF"[(byte & 15) as usize];
    }
    name
}
