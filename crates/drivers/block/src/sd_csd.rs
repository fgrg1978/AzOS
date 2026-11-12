// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SD card's CSD register, as both SD host drivers (`dwmshc`, `mmc`) read
//! the card's size from it. Pure.

/// A field of the 128-bit CSD/CID response `v`: bits `hi..=lo`.
pub(crate) fn csd_bits(v: &[u32; 4], hi: u32, lo: u32) -> u32 {
    let w = (v[0] as u128) << 96 | (v[1] as u128) << 64 | (v[2] as u128) << 32 | v[3] as u128;
    ((w >> lo) & ((1u128 << (hi - lo + 1)) - 1)) as u32
}

/// The card's size in 512-byte sectors from its CSD (SD Physical Layer spec,
/// CSD version 1.0 and 2.0). `None` for a structure this driver does not know
/// (SDUC).
pub fn csd_sectors(csd: &[u32; 4]) -> Option<u64> {
    match csd_bits(csd, 127, 126) {
        0 => {
            let read_bl_len = csd_bits(csd, 83, 80);
            let c_size = csd_bits(csd, 73, 62) as u64;
            let mult = csd_bits(csd, 49, 47);
            if read_bl_len < 9 || read_bl_len > 11 {
                return None;
            }
            Some(((c_size + 1) << (mult + 2)) * (1u64 << read_bl_len) / 512)
        }
        1 => Some((csd_bits(csd, 69, 48) as u64 + 1) * 1024),
        _ => None,
    }
}

/// The CSD as an SDHCI controller reports it (CMD9's R2 in RESPONSE0..3 holds
/// the register's bits 127:8, the CRC byte stripped) in the layout
/// [`csd_sectors`] reads: the register's 128 bits, most significant word first.
pub fn csd_from_sdhci(resp: &[u32; 4]) -> [u32; 4] {
    let w = ((resp[3] as u128) << 96 | (resp[2] as u128) << 64 | (resp[1] as u128) << 32 | resp[0] as u128) << 8;
    [(w >> 96) as u32, (w >> 64) as u32, (w >> 32) as u32, w as u32]
}
