// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Innosilicon HDMI transmitter. One fixed mode. VF2 only, behind `hdmi`.
//!
//! Offsets checked against Linux `drivers/gpu/drm/bridge/inno-hdmi.c`.
//! These registers are bytes; the DC8200 block uses words.
//!
//! PHY calibration is unconfirmed (`phy_init`). Timing can be right and
//! a monitor can still show no signal.

use azos_drvkit::Mmio;

const AV_MUTE: usize = 0x05;
/// Bit 0 (`VIDEO_BLACK`) blanks the picture.
const AV_MUTE_VIDEO_BLACK: u8 = 1 << 0;

const VIDEO_TIMING_CTL: usize = 0x08;
const VIDEO_EXT_HTOTAL_L: usize = 0x09;
const VIDEO_EXT_HTOTAL_H: usize = 0x0a;
const VIDEO_EXT_HBLANK_L: usize = 0x0b;
const VIDEO_EXT_HBLANK_H: usize = 0x0c;
const VIDEO_EXT_HDELAY_L: usize = 0x0d;
const VIDEO_EXT_HDELAY_H: usize = 0x0e;
const VIDEO_EXT_HDURATION_L: usize = 0x0f;
const VIDEO_EXT_HDURATION_H: usize = 0x10;
const VIDEO_EXT_VTOTAL_L: usize = 0x11;
const VIDEO_EXT_VTOTAL_H: usize = 0x12;
const VIDEO_EXT_VBLANK: usize = 0x13;
const VIDEO_EXT_VDELAY: usize = 0x14;
const VIDEO_EXT_VDURATION: usize = 0x15;

const PHY_SYNC: usize = 0xce;
const PHY_SYS_CTL: usize = 0xe0;
const PHY_CHG_PWR: usize = 0xe1;
const PHY_DRIVER: usize = 0xe2;
const PHY_PRE_EMPHASIS: usize = 0xe3;
const PHY_FEEDBACK_DIV_RATIO_LOW: usize = 0xe7;
const PHY_FEEDBACK_DIV_RATIO_HIGH: usize = 0xe8;
const PHY_PRE_DIV_RATIO: usize = 0xed;

#[inline(always)]
fn regs(base: usize) -> azos_drvkit::Window {
    // SAFETY: `base` is the HDMI transmitter window the board maps, and every
    // offset used is one of its byte registers.
    unsafe { azos_drvkit::Window::new(base) }
}

#[inline(always)]
fn reg_read(base: usize, off: usize) -> u8 {
    regs(base).read8(off)
}

#[inline(always)]
fn reg_write(base: usize, off: usize, val: u8) {
    regs(base).write8(off, val)
}

fn set_le16(base: usize, off_low: usize, off_high: usize, val: u16) {
    reg_write(base, off_low, (val & 0xFF) as u8);
    reg_write(base, off_high, (val >> 8) as u8);
}

/// Copies of the 640x480@60 numbers in `dc8200::MODE_640X480_60`.
/// No shared `Mode` type, so change both together.
fn set_timing(base: usize) {
    const HDISPLAY: u16 = 640;
    const HTOTAL: u16 = 800;
    const HSYNC_START: u16 = 656;
    const HBLANK: u16 = HTOTAL - HDISPLAY;
    const HDELAY: u16 = HSYNC_START - HDISPLAY;
    const HDURATION: u16 = HTOTAL;
    const VTOTAL: u16 = 525;
    const VDISPLAY: u16 = 480;
    const VSYNC_START: u16 = 490;
    const VBLANK: u8 = (VTOTAL - VDISPLAY) as u8;
    const VDELAY: u8 = (VSYNC_START - VDISPLAY) as u8;
    const VDURATION: u8 = VTOTAL as u8; // 525 does not fit this one-byte register; confirm on a board

    set_le16(base, VIDEO_EXT_HTOTAL_L, VIDEO_EXT_HTOTAL_H, HTOTAL);
    set_le16(base, VIDEO_EXT_HBLANK_L, VIDEO_EXT_HBLANK_H, HBLANK);
    set_le16(base, VIDEO_EXT_HDELAY_L, VIDEO_EXT_HDELAY_H, HDELAY);
    set_le16(base, VIDEO_EXT_HDURATION_L, VIDEO_EXT_HDURATION_H, HDURATION);
    set_le16(base, VIDEO_EXT_VTOTAL_L, VIDEO_EXT_VTOTAL_H, VTOTAL);
    reg_write(base, VIDEO_EXT_VBLANK, VBLANK);
    reg_write(base, VIDEO_EXT_VDELAY, VDELAY);
    reg_write(base, VIDEO_EXT_VDURATION, VDURATION);
    // Extended timing, outside the CEA table. 0x01 is enable alone.
    // The other bits of VIDEO_TIMING_CTL are not pinned down.
    reg_write(base, VIDEO_TIMING_CTL, 0x01);
}

/// Unconfirmed, and the link depends on it. The Innosilicon driver loads
/// `PHY_FEEDBACK_DIV_RATIO_*`, `PHY_PRE_DIV_RATIO`, and the `SYS_CTL` /
/// `CHG_PWR` / `DRIVER` / `PRE_EMPHASIS` sequence from a per-SoC table
/// keyed by pixel clock. Nothing published for the JH7110 gives that
/// table, and it is not a formula. Addresses below are real. The zeros
/// are not. Timing can be right and the monitor still will not lock.
/// Replace the zeros from the TRM, or from a board probe.
fn phy_init(base: usize) {
    azos_records::kwarn!("[HDMI] WARNING: PHY calibration is unconfirmed placeholder data — expect no signal until this is fixed with real hardware/TRM values");
    reg_write(base, PHY_PRE_DIV_RATIO, 0);
    reg_write(base, PHY_FEEDBACK_DIV_RATIO_LOW, 0);
    reg_write(base, PHY_FEEDBACK_DIV_RATIO_HIGH, 0);
    reg_write(base, PHY_PRE_EMPHASIS, 0);
    reg_write(base, PHY_DRIVER, 0);
    reg_write(base, PHY_CHG_PWR, 0);
    reg_write(base, PHY_SYS_CTL, 0);
    reg_write(base, PHY_SYNC, 0);
}

/// 640x480@60, then unmute. `dc8200::init` must already be producing
/// pixels at that timing.
pub fn init(base: usize) {
    azos_records::kprintln!("[HDMI] init: 640x480@60 (fixed, no EDID)");
    set_timing(base);
    phy_init(base);
    // Clear VIDEO_BLACK after the timing and PHY writes. Placeholder PHY
    // values unmute a clock the monitor will not lock, so the picture
    // stays dark.
    let mute = reg_read(base, AV_MUTE);
    reg_write(base, AV_MUTE, mute & !AV_MUTE_VIDEO_BLACK);
}
