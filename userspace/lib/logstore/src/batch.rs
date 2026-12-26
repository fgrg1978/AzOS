// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One batch of a sink's lines, written whole or repeated.

/// What opens every batch until the volume takes one: the ring cannot replay it.
pub struct Lead {
    pub len: usize,
    /// Its last line is a seam.
    pub seam: bool,
}

/// Write the `used` bytes of `batch`. After a failure the caller reads its records again, and the volume may hold some of them
/// already: `lead` then ends with the line `seam` writes, so a reader takes the repeated ones for what they are.
pub fn flush(
    batch: &mut [u8], used: &mut usize, lead: &mut Lead, write: impl FnOnce(&[u8]) -> bool, seam: impl FnOnce(&mut [u8]) -> usize,
) -> bool {
    let ok = write(&batch[..*used]);
    if ok {
        *lead = Lead { len: 0, seam: false };
    } else if !lead.seam {
        lead.len += seam(&mut batch[lead.len..]);
        lead.seam = true;
    }
    *used = lead.len;
    ok
}
