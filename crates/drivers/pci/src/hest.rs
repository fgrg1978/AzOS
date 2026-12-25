// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which PCI Express errors the firmware takes first, by the Hardware Error Source Table (ACPI 6.5, chapter 18). Those are not the kernel's
//! to read or clear, whatever else the firmware gives it.

use crate::Bdf;

/// The table's header and its count of sources.
const HEAD: usize = 36 + 4;
const FIRMWARE_FIRST: u8 = 1 << 0;
/// For every function of the kind, whatever the entry names.
const GLOBAL: u8 = 1 << 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    RootPort = 6,
    Endpoint = 7,
    /// A bridge to conventional PCI.
    Bridge = 8,
}

/// The bytes of the source at the start of `s`. `None`: a kind nobody defined, or one cut short.
fn length(s: &[u8]) -> Option<usize> {
    const BANK: usize = 28;
    let banks = |at: usize| s.get(at).map(|&n| usize::from(n) * BANK);
    let len = match u16::from_le_bytes([*s.first()?, *s.get(1)?]) {
        0 => 40 + banks(32)?,
        1 | 11 => 48 + banks(44)?,
        2 => 20,
        6 => 48,
        7 => 44,
        8 => 56,
        9 => 64,
        10 => 92,
        _ => return None,
    };
    (len <= s.len()).then_some(len)
}

/// Does the firmware take the errors of function `bdf`, of this kind? `table` is the whole HEST. One that is not read to its end says yes: it may
/// name the function further on.
pub fn firmware_first(table: &[u8], kind: Kind, bdf: Bdf) -> bool {
    let Some(count) = table.get(HEAD - 4..HEAD).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes) else { return true };
    let mut rest = &table[HEAD..];
    for _ in 0..count {
        let Some(len) = length(rest) else { return true };
        let (s, after) = rest.split_at(len);
        rest = after;
        if u16::from_le_bytes([s[0], s[1]]) != kind as u16 || s[6] & FIRMWARE_FIRST == 0 {
            continue;
        }
        // The bus has the segment above it; the kernel drives segment 0.
        let named = (u32::from_le_bytes([s[16], s[17], s[18], s[19]]) & 0x00FF_FFFF, u16::from_le_bytes([s[20], s[21]]), u16::from_le_bytes([s[22], s[23]]));
        if s[6] & GLOBAL != 0 || named == (u32::from(bdf.bus), u16::from(bdf.device), u16::from(bdf.function)) {
            return true;
        }
    }
    false
}
