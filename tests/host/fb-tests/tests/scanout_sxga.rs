// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A display that lists the current size at two rates. The EDID is published once per process.

use azos_devif::display::{MODE_CURRENT, MODE_PREFERRED};

mod common;

/// 640x480 at 72 Hz is listed before 60 Hz. The current refresh is the entry nearest 60 Hz. The other stays its own mode.
#[test]
fn nearest_rate_is_current() {
    let m = common::modes_with(common::SXGA_1_3);
    assert_eq!(m[0], (640, 480, 60_000, MODE_CURRENT));
    assert_eq!(m[1], (1280, 1024, 60_020, MODE_PREFERRED));
    assert!(m.contains(&(640, 480, 72_000, 0)));
    assert_eq!(m.iter().filter(|x| (x.0, x.1, x.2) == (640, 480, 60_000)).count(), 1);
}
