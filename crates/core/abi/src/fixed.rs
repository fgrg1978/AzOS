// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The fixed fields of a versioned struct with tails after them, as long as the minor in its header says: a reader that
//! went by its own size would take the start of an earlier writer's tail for a field.

/// Bytes of the fixed fields of `minor`: `fixed[m]` for minor `m`, the last for a later one.
pub fn len(fixed: &[usize], minor: u16) -> usize {
    fixed.get(minor as usize).or(fixed.last()).copied().unwrap_or(0)
}

/// The fixed fields at the start of `b`, whose first word is a `version::Header`, in the `N` bytes of the newest minor:
/// a field later than the declared minor is zero. `None` for fewer bytes than that minor has.
pub fn fields<const N: usize>(b: &[u8], fixed: &[usize]) -> Option<[u8; N]> {
    let minor = u16::from_le_bytes([*b.get(2)?, *b.get(3)?]);
    let own = len(fixed, minor);
    let mut out = [0; N];
    out.get_mut(..own)?.copy_from_slice(b.get(..own)?);
    Some(out)
}
