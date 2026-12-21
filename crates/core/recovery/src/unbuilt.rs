// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the recovery console answers for a command its image was built without, so a missing command is not a typo.

/// `Some` when this image lacks `cmd`. `None` when it has the command, or the console does not know it.
/// Canary `unbuilt-swap-flipped-canary`: `swap` is answered as missing exactly when it is built.
pub fn answer(cmd: &[u8]) -> Option<&'static str> {
    match cmd {
        b"ota" if !cfg!(feature = "boot-slots") => {
            Some("'ota' needs the A/B boot slots (BOOT_SLOTS); this image was built without them")
        }
        b"swap" if !cfg!(feature = "driver-swap") ^ cfg!(feature = "unbuilt-swap-flipped-canary") => {
            Some("'swap' needs the live-update swap (DRIVER_SWAP); this image was built without it")
        }
        _ => None,
    }
}
