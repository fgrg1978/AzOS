// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A display that does not list the current size. The EDID is published once per process.

use azos_devif::display::{MODE_CURRENT, MODE_PREFERRED};

mod common;

#[test]
fn unlisted_size_takes_default_rate() {
    let m = common::modes_with(common::TV_1_3_CTA);
    assert_eq!(m[0], (640, 480, 60_000, MODE_CURRENT));
    assert_eq!(m[1], (1920, 1080, 60_000, MODE_PREFERRED));
}
