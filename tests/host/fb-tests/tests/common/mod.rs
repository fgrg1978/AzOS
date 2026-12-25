// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EDID blobs the `azos_fb` tests share, and the helpers that read them.
#![allow(dead_code, reason = "each integration test compiles a subset of the shared EDID fixtures")]

use azos_devif::display::Scanout;
use azos_fb::edid::BLOCK;
use azos_fb::pixel::PixelFormat;
use azos_fb::scanout::{publish_edid, SCANOUT};
use azos_fb::FbInfo;

pub const FHD_1_3: &str = concat!(
    "00ffffffffffff0007543412010101010c1f010380331d782aee91a3544c9926",
    "0f5054210800818081409500a9c0b300810001010101023a801871382d40582c",
    "4500fd1e1100001e000000fc00415a2046484432330a20202020000000fd0030",
    "4b1e5311000a202020202020000000ff00534e303030310a2020202020200007",
);

pub const SXGA_1_3: &str = concat!(
    "00ffffffffffff0007541700010101012812010380221b782aee91a3544c9926",
    "0f50542aff808180818f714f01010101010101010101302a009851002a403070",
    "1300520e1100001e000000fc00415a205331370a202020202020000000fd0030",
    "4b1e5311000a202020202020000000100000000000000000000000000000003c",
);

pub const TV_1_3_CTA: &str = concat!(
    "00ffffffffffff000754010f01010101051d0103800000782aee91a3544c9926",
    "0f505400000001010101010101010101010101010101023a801871382d40582c",
    "4500fd1e1100001e000000fc00415a2054560a20202020202020000000fd0030",
    "4b1e5311000a20202020202000000010000000000000000000000000000001ee",
    "020316c2499004051f20221314032309070783010000011d007251d01e206e28",
    "5500ba882100001e8c0ad08a20e02d10103e9600ba882100001e000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000b",
);

pub const UHD_1_4_CTA: &str = concat!(
    "00ffffffffffff0007544b4d010101011e210104b53c22782aee91a3544c9926",
    "0f5054000000d1c081c001010101010101010101010108e80030f2705a80b058",
    "8a0055502100001e000000fc00415a2055484432370a20202020000000fd0030",
    "4b1e5311000a20202020202000000010000000000000000000000000000001d2",
    "020317c24a90615f5e603f401f20222309070783010000023a801871382d4058",
    "2c4500fd1e1100001e04740030f2705a80b0588a0055502100001e0000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000000000d5",
);

pub const WUXGA_RB_1_3: &str = concat!(
    "00ffffffffffff000754002b0101010114160103803420782aee91a3544c9926",
    "0f5054210800b30095008100d1000101010101010101283c80a070b023403020",
    "360006442100001a000000fc00415a20575558474132340a2020000000fd0030",
    "4b1e5311000a2020202020200000001000000000000000000000000000000000",
);

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Width, height, refresh and flags of every mode the scanout lists.
pub fn modes(s: &dyn Scanout) -> Vec<(u32, u32, u32, u32)> {
    let n = s.connector().unwrap().modes;
    (0..n).map(|i| s.mode(i).unwrap()).map(|m| (m.width, m.height, m.refresh_mhz, m.flags)).collect()
}

/// The modes of a 640x480 screen whose display sent `edid`. Once per process, as the screen and the EDID are.
pub fn modes_with(edid: &str) -> Vec<(u32, u32, u32, u32)> {
    let mem: &'static mut [u8] = Box::leak(vec![0u8; 640 * 480 * 4].into_boxed_slice());
    let info = FbInfo { phys: 0x9000_0000, width: 640, height: 480, stride: 640 * 4, format: PixelFormat::XRGB8888 };
    assert!(azos_fb::register(info, mem.as_mut_ptr() as usize));
    assert!(publish_edid(&hex(edid)));
    modes(&SCANOUT)
}

/// Rewrite the checksum byte of the block at `block` (0 for the base block).
pub fn seal(b: &mut [u8], block: usize) {
    let blk = &mut b[block * BLOCK..(block + 1) * BLOCK];
    blk[127] = 0;
    blk[127] = 0u8.wrapping_sub(blk.iter().fold(0u8, |a, &x| a.wrapping_add(x)));
}

