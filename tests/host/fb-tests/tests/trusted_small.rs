// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A screen the trusted plane does not fit on.

use azos_fb::pixel::PixelFormat;
use azos_fb::{trusted, FbInfo};

/// The caller must know, to show the code elsewhere or to refuse.
#[test]
fn small_screen_shows_nothing() {
    let mem: &'static mut [u32] = Box::leak(vec![0u32; 128 * 64].into_boxed_slice());
    let info = FbInfo { phys: 0x8000_0000, width: 128, height: 64, stride: 512, format: PixelFormat::XRGB8888 };
    assert!(azos_fb::register(info, mem.as_mut_ptr() as usize));
    assert!(!trusted::fits());
    assert!(trusted::show(&[b"1 2 3 4 5 6"]).is_none());
    assert!(trusted::cut().hole.is_none());
    trusted::clear(0, None, |_| panic!("nothing was shown"));
    assert!(mem.iter().all(|&p| p == 0));
}
