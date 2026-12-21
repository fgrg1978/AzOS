// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Verisilicon DC8200. One plane, one fixed mode. VF2 only, behind `hdmi`.
//!
//! Offsets and bit fields come from the Linux device tree and from
//! `vs_crtc_regs.h` / `vs_primary_plane_regs.h`. Those headers are GPL.
//! The map lives in this file.
//!
//! QEMU has no model of this block. It has not been tried on a board.

use azos_drvkit::Mmio;

// Relative to the DC8200 main block.

/// Physical base of plane 0. The other planes stay off.
const FB_ADDRESS: usize = 0x1400;
/// Bytes, not pixels.
const FB_STRIDE: usize = 0x1408;
/// Bits [14:0] visible pixels, [30:16] htotal.
const DISP_HSIZE: usize = 0x1430;
/// Bits [14:0] hsync start, [29:15] end, bit 30 enable.
const DISP_HSYNC: usize = 0x1438;
/// Bits [14:0] visible lines, [30:16] vtotal.
const DISP_VSIZE: usize = 0x1440;
/// Bits [14:0] vsync start, [29:15] end, bit 30 enable.
const DISP_VSYNC: usize = 0x1448;
/// Format, rotation, and tiling.
const FB_CONFIG: usize = 0x1518;
/// Width and height of the plane, not the timing registers above.
const FB_SIZE: usize = 0x1810;
/// Bit 12 commits, bit 13 enables the plane.
const FB_CONFIG_EX: usize = 0x1CC0;

const DISP_HSYNC_EN: u32 = 1 << 30;
const DISP_VSYNC_EN: u32 = 1 << 30;
const FB_CONFIG_EX_COMMIT: u32 = 1 << 12;
const FB_CONFIG_EX_FB_EN: u32 = 1 << 13;

/// Pixel format, `FB_CONFIG` bits [31:26]. Unconfirmed.
///
/// Public DC8200 headers do not define this field. `0` is a placeholder,
/// not a known XRGB8888 code. Colors can come out wrong, or the picture
/// can break up, while the other registers here are still right. The
/// JH7110 TRM, or a known image on a board, would settle it.
const FB_CONFIG_FMT_UNCONFIRMED: u32 = 0;

#[inline(always)]
fn regs(base: usize) -> azos_drvkit::Window {
    // SAFETY: `base` is the DC8200 window the board maps, and every offset
    // used is one of its word registers.
    unsafe { azos_drvkit::Window::new(base) }
}

#[inline(always)]
fn reg_read(base: usize, off: usize) -> u32 {
    regs(base).read32(off)
}

#[inline(always)]
fn reg_write(base: usize, off: usize, val: u32) {
    regs(base).write32(off, val)
}

/// VESA 640x480@60, the only mode programmed. No EDID (see the crate
/// docs). Numbers are the published VESA timings.
struct Mode {
    hdisplay: u32,
    htotal: u32,
    hsync_start: u32,
    hsync_end: u32,
    vdisplay: u32,
    vtotal: u32,
    vsync_start: u32,
    vsync_end: u32,
}

const MODE_640X480_60: Mode = Mode {
    hdisplay: 640,
    htotal: 800,
    hsync_start: 656,
    hsync_end: 752,
    vdisplay: 480,
    vtotal: 525,
    vsync_start: 490,
    vsync_end: 492,
};

fn set_timing(main_base: usize, mode: &Mode) {
    reg_write(main_base, DISP_HSIZE,
        (mode.hdisplay & 0x7FFF) | ((mode.htotal & 0x7FFF) << 16));
    reg_write(main_base, DISP_VSIZE,
        (mode.vdisplay & 0x7FFF) | ((mode.vtotal & 0x7FFF) << 16));
    reg_write(main_base, DISP_HSYNC,
        (mode.hsync_start & 0x7FFF)
            | ((mode.hsync_end & 0x7FFF) << 15)
            | DISP_HSYNC_EN);
    reg_write(main_base, DISP_VSYNC,
        (mode.vsync_start & 0x7FFF)
            | ((mode.vsync_end & 0x7FFF) << 15)
            | DISP_VSYNC_EN);
}

/// `fb_addr` is physical. The buffer already holds pixels.
fn set_plane(main_base: usize, fb_addr: usize, width: u32, height: u32, stride: u32) {
    reg_write(main_base, FB_ADDRESS, fb_addr as u32);
    reg_write(main_base, FB_STRIDE, stride);
    reg_write(main_base, FB_SIZE, (width & 0x7FFF) | ((height & 0x7FFF) << 16));
    reg_write(main_base, FB_CONFIG, FB_CONFIG_FMT_UNCONFIRMED << 26);
    reg_write(main_base, FB_CONFIG_EX, FB_CONFIG_EX_FB_EN | FB_CONFIG_EX_COMMIT);
}

/// 640x480@60, plane 0 at `fb_addr`. Clocks and reset stay untouched
/// (`DC8200_NOC_BASE`). U-Boot or OpenSBI is assumed to have left the
/// display clocks running. This kernel does not own the JH7110 clock tree.
pub fn init(main_base: usize, fb_addr: usize, stride: u32) {
    azos_records::kprintln!("[DC8200] init: 640x480@60, fb={:#x} stride={}", fb_addr, stride);
    set_timing(main_base, &MODE_640X480_60);
    set_plane(main_base, fb_addr, MODE_640X480_60.hdisplay, MODE_640X480_60.vdisplay, stride);
    let _ = reg_read(main_base, DISP_HSIZE); // readback, value ignored
}
