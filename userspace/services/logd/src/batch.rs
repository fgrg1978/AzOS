// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// A failed write keeps the startup notice and seam: the ring cannot replay them.
pub(crate) fn flush(
    batch: &[u8], used: &mut usize, startup: &mut usize, write: impl FnOnce(&[u8]) -> bool,
) -> bool {
    let ok = write(&batch[..*used]);
    if ok {
        *startup = 0;
    }
    *used = *startup;
    ok
}
