// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The text of a GPT GUID, which a grant target, a topology row and a loader's command line name a partition by.

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, in either case, to the bytes on the medium: the first three fields are little-endian there. `None` for any other text, and for the all-zero GUID, which names nothing.
pub const fn from_text(text: &[u8]) -> Option<[u8; 16]> {
    const AT: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    if text.len() != 36 {
        return None;
    }
    let mut g = [0u8; 16];
    let (mut i, mut digits, mut any) = (0, 0, 0);
    while i < text.len() {
        let c = text[i];
        i += 1;
        if matches!(i, 9 | 14 | 19 | 24) {
            if c != b'-' {
                return None;
            }
            continue;
        }
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        g[AT[digits / 2]] = g[AT[digits / 2]] << 4 | d;
        digits += 1;
        any |= d;
    }
    if any == 0 { None } else { Some(g) }
}
