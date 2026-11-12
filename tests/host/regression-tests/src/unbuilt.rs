// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recovery console's answer for a command its image was built without
//! (`crates/core/recovery/src/unbuilt.rs`), the real source. The default
//! features are DRIVER_SWAP and BOOT_SLOTS off; `--features driver-swap` is
//! DRIVER_SWAP on.
//!
//! **Canary** `unbuilt-swap-flipped-canary`: `swap` is answered as missing
//! exactly when it is built, so the row of each setting goes red.

#[path = "../../../../crates/core/recovery/src/unbuilt.rs"]
mod unbuilt;

use unbuilt::answer;

/// DRIVER_SWAP off: `swap` is a command this image lacks, not an unknown one.
#[cfg(not(feature = "driver-swap"))]
#[test]
fn without_driver_swap_the_console_says_swap_is_not_built() {
    let why = answer(b"swap").expect("swap is answered as not built");
    assert!(why.contains("DRIVER_SWAP") && why.contains("built without it"), "{why}");
}

/// DRIVER_SWAP on: `swap` is the console's own command.
#[cfg(feature = "driver-swap")]
#[test]
fn with_driver_swap_the_console_runs_swap() {
    assert_eq!(answer(b"swap"), None);
}

#[test]
fn only_a_command_the_image_lacks_is_answered() {
    assert_eq!(answer(b"ota").is_some(), !cfg!(feature = "boot-slots"));
    assert_eq!(answer(b"swapx"), None);
    assert_eq!(answer(b"help"), None);
}
