// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
//! DC8200 plus the Innosilicon HDMI transmitter. VF2 only.
//!
//! Gated on `hdmi`, outside the `starfive` bundle (see `kernel/Cargo.toml`).
//! That switch also turns on this crate's `starfive` feature (`Cargo.toml`).
//! Without it the crate is empty. A workspace build still compiles every
//! member, and the body names JH7110 blocks other boards do not have.
//!
//! Fixed 640x480@60 VESA. No EDID, one plane, a solid fill.
//!
//! QEMU has no DC8200 and no HDMI transmitter, so there is no emulator
//! boot test. `hdmi::phy_init` writes placeholder PHY data. A monitor
//! stays dark until the TRM or a board supplies real values.
//!
//! Offsets come from Linux mainline, used as a datasheet. The driver
//! itself lives in this tree (Apache-2.0 OR GPL-2.0-only).

#[cfg(feature = "starfive")]
mod dc8200;
#[cfg(feature = "starfive")]
mod hdmi;

#[cfg(feature = "starfive")]
mod imp {

    /// Kconfig `HDMI_WIDTH` / `HDMI_HEIGHT`
    /// (`config/arch/Kconfig.platform`). The tables in `dc8200.rs` and
    /// `hdmi.rs` are fixed 640x480@60 VESA numbers, not a formula of these
    /// two. The assert fails the build when Kconfig changes and the tables
    /// do not.
    const FB_WIDTH: usize = azos_limits::HDMI_WIDTH;
    const FB_HEIGHT: usize = azos_limits::HDMI_HEIGHT;
    const _: () = assert!(
        FB_WIDTH == 640 && FB_HEIGHT == 480,
        "HDMI_WIDTH/HDMI_HEIGHT changed in Kconfig, but dc8200.rs/hdmi.rs \
         still hardcode the 640x480@60 VESA mode's timing constants — \
         update dc8200::MODE_640X480_60 and hdmi::set_timing() to a real, \
         valid mode matching the new resolution before changing this \
         Kconfig value."
    );

    /// Four bytes per pixel, the same 32-bit guess as
    /// `dc8200::FB_CONFIG_FMT_UNCONFIRMED`. A 16-bit format means editing
    /// this and `fill_solid_color` together.
    const BYTES_PER_PIXEL: usize = 4;
    const STRIDE: usize = FB_WIDTH * BYTES_PER_PIXEL;
    const FB_SIZE_BYTES: usize = FB_WIDTH * FB_HEIGHT * BYTES_PER_PIXEL;

    /// Plane 0 DMA buffer, in `.bss`. Too big for the stack, and there is
    /// no heap. The loader zeroes it, so the image does not grow. Kept by the
    /// first `display_init`: the controller scans it from then on.
    static FRAMEBUFFER: azos_common::cell::TryCell<[u8; FB_SIZE_BYTES]> =
        azos_common::cell::TryCell::new([0u8; FB_SIZE_BYTES]);

    /// Opaque mid-blue. A lit panel shows up before any font work.
    fn fill_solid_color(fb: &mut [u8]) {
        // XRGB8888, little-endian, word 0x004080FF (X, R, G, B). Another
        // hardware format paints the wrong pattern. See `BYTES_PER_PIXEL`.
        let pixel: [u8; 4] = [0xFF, 0x80, 0x40, 0x00];
        for chunk in fb.chunks_exact_mut(4) {
            chunk.copy_from_slice(&pixel);
        }
    }

    /// Call once, after FAT32 and UART are up. No re-entry state.
    pub fn display_init(dc8200_main: usize, hdmi_tx: usize) {
        azos_records::kprintln!(
            "[DISPLAY] init: {}x{}, {} bytes framebuffer, format UNCONFIRMED (see docs)",
            FB_WIDTH, FB_HEIGHT, FB_SIZE_BYTES
        );

        let Some(mut fb) = FRAMEBUFFER.try_lock() else {
            azos_records::kerr!("[DISPLAY] init again: the controller already scans the framebuffer");
            return;
        };
        fill_solid_color(&mut fb[..]);
        let fb_addr = fb.keep().as_ptr() as usize;

        crate::dc8200::init(dc8200_main, fb_addr, STRIDE as u32);
        crate::hdmi::init(hdmi_tx);

        azos_records::kprintln!(
            "[DISPLAY] init complete — PHY calibration is unconfirmed, real \
             hardware may still show no signal (see hdmi::phy_init doc comment)"
        );
    }
}

#[cfg(feature = "starfive")]
pub use imp::display_init;

/// Empty stand-in. Real init is compiled only with `starfive`.
#[cfg(not(feature = "starfive"))]
pub fn display_init(_dc8200_main: usize, _hdmi_tx: usize) {}

// QEMU ramfb for `azos_fb` (see `ramfb.rs`). Separate from `display_init`:
// feature `qemu`, not the VF2 device. Allocates the pixels and programs
// ramfb. The caller maps the buffer write-combining and registers it
// with `azos_fb` (`kernel/src/boot/fb.rs`).

#[cfg(feature = "qemu")]
mod ramfb;

#[cfg(feature = "qemu")]
mod qemu_imp {
    use azos_fb::{pixel::PixelFormat, FbInfo};

    const FB_WIDTH: usize = 640;
    const FB_HEIGHT: usize = 480;
    const BYTES_PER_PIXEL: usize = 4;
    const STRIDE: usize = FB_WIDTH * BYTES_PER_PIXEL;
    const FB_SIZE_BYTES: usize = FB_WIDTH * FB_HEIGHT * BYTES_PER_PIXEL;
    const _: () = assert!(FB_SIZE_BYTES % 4096 == 0, "whole pages: the kernel remaps them as write-combining");

    /// Page-aligned `.bss`. The kernel remaps these pages write-combining,
    /// so nothing else may share them. Kept by the first `qemu_display_init`.
    #[repr(C, align(4096))]
    struct Buffer([u8; FB_SIZE_BYTES]);
    static FRAMEBUFFER: azos_common::cell::TryCell<Buffer> = azos_common::cell::TryCell::new(Buffer([0u8; FB_SIZE_BYTES]));

    /// Program QEMU ramfb through `fw_cfg`. `None` if `-device ramfb` is
    /// missing (`ramfb::init` logs why). The device scans guest physical
    /// memory. With KASLR the `.bss` symbol is not that address, so the
    /// pointer goes through `virt_to_phys`.
    pub fn qemu_display_init() -> Option<FbInfo> {
        let va = FRAMEBUFFER.try_lock()?.keep().as_ptr() as usize;
        // Gate canary `ramfb-va-canary`: the virtual address again.
        let pa = if cfg!(feature = "ramfb-va-canary") { va } else { azos_mm::addr::virt_to_phys(va) };
        if !crate::ramfb::init(pa, FB_WIDTH as u32, FB_HEIGHT as u32, STRIDE as u32) {
            return None;
        }
        Some(FbInfo {
            phys: pa as u64,
            width: FB_WIDTH as u32,
            height: FB_HEIGHT as u32,
            stride: STRIDE as u32,
            format: PixelFormat::XRGB8888,
        })
    }
}

#[cfg(feature = "qemu")]
pub use qemu_imp::qemu_display_init;
