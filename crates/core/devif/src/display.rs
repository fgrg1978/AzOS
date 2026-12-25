// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Badge `n + 1` is connector `n`, below [`CONNECTORS`]. `READ` observes, `WRITE` draws, `EXEC` claims the screen. A board driver serves the same trait and the client does not know which.
//! `WRITE` is the capability's right alone, so a contained system keeps presenting. Attaching a band (a `WRITE` memory object) or a vsync port (a `WRITE` port) is refused while contained.
//! No op changes the mode. The kernel serves the call on the caller's stack. `connector` and `mode` answer `NOT_READY` with no scanout. `surface` and `band` are `at_most_once`. `present` is idempotent. The time bounds are for a full-HD frame and are not measured.

use crate::outcome::{self, Out};
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};
use core::sync::atomic::AtomicU8;

pub const DISPLAY_ID: u32 = 0x4449_5350;

pub const CONNECTORS: u32 = 4;
pub const SURFACES: usize = 4;
/// A task owns at most 128 memory objects (half of the table's 256), so no surface needs more bands.
/// One band is one MemObj slot. A 1920x1080 XRGB8888 surface is 32 bands of 64 pages on a 4 KiB granule, so double-buffered full HD needs `MAX_MEMOBJS` of at least 128.
pub const BANDS_MAX: usize = 128;
pub const DAMAGE_MAX: usize = 6;

pub const fn connector_badge(n: u32) -> u32 {
    n + 1
}

/// A read-write, physically contiguous memory object holding whole rows of a surface. A memory object is at most 64 pages, so a screen is several bands.
pub struct SurfaceBand;
/// A `WRITE` port that receives a frame event.
pub struct VsyncPort;

/// 32 bits, `0x00RRGGBB` in a little-endian word (blue in the first byte).
pub const FORMAT_XRGB8888: u32 = 1;
/// 32 bits, `0x00BBGGRR` (red in the first byte).
pub const FORMAT_XBGR8888: u32 = 2;
/// 24 bits, blue in the first byte.
pub const FORMAT_RGB888: u32 = 3;
/// 16 bits, `RRRRRGGGGGGBBBBB`.
pub const FORMAT_RGB565: u32 = 4;

pub const fn format_bytes(format: u32) -> Option<u32> {
    match format {
        FORMAT_XRGB8888 | FORMAT_XBGR8888 => Some(4),
        FORMAT_RGB888 => Some(3),
        FORMAT_RGB565 => Some(2),
        _ => None,
    }
}

pub const CONN_CONNECTED: u32 = 1 << 0;
/// The mode list comes from the display's EDID. Otherwise it is the one mode the scanout runs.
pub const CONN_EDID: u32 = 1 << 1;
pub const CONN_CLAIMED: u32 = 1 << 2;
pub const CONN_YOURS: u32 = 1 << 3;

pub const MODE_CURRENT: u32 = 1 << 0;
pub const MODE_PREFERRED: u32 = 1 << 1;

/// Millihertz reported when the scanout's source did not say.
pub const DEFAULT_REFRESH_MHZ: u32 = 60_000;

/// One word on the wire, 16 bits per field, so a mode is at most 65535 pixels on a side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    pub const fn new(x: u16, y: u16, w: u16, h: u16) -> Rect {
        Rect { x, y, w, h }
    }

    pub const fn full(width: u32, height: u32) -> Rect {
        Rect {
            x: 0,
            y: 0,
            w: if width > u16::MAX as u32 { u16::MAX } else { width as u16 },
            h: if height > u16::MAX as u32 { u16::MAX } else { height as u16 },
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    pub const fn inside(&self, width: u32, height: u32) -> bool {
        !self.is_empty() && self.x as u32 + self.w as u32 <= width && self.y as u32 + self.h as u32 <= height
    }
}

impl Wire for Rect {
    const WORDS: usize = 1;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.x as u64 | (self.y as u64) << 16 | (self.w as u64) << 32 | (self.h as u64) << 48);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let v = r.word();
        Rect { x: v as u16, y: (v >> 16) as u16, w: (v >> 32) as u16, h: (v >> 48) as u16 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectorInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    /// `FORMAT_*` of the scanout. A surface must use it.
    pub format: u32,
    /// Refresh rate of the current mode, millihertz.
    pub refresh_mhz: u32,
    pub flags: u32,
    /// Physical size of the picture in millimetres, 0 when unknown.
    pub width_mm: u32,
    pub height_mm: u32,
    pub modes: u32,
    pub surfaces: u32,
}

impl Wire for ConnectorInfo {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        for (a, b) in [
            (self.width, self.height),
            (self.stride, self.format),
            (self.refresh_mhz, self.flags),
            (self.width_mm, self.height_mm),
            (self.modes, self.surfaces),
        ] {
            w.word(a as u64 | (b as u64) << 32);
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let mut pair = || {
            let v = r.word();
            (v as u32, (v >> 32) as u32)
        };
        let (width, height) = pair();
        let (stride, format) = pair();
        let (refresh_mhz, flags) = pair();
        let (width_mm, height_mm) = pair();
        let (modes, surfaces) = pair();
        ConnectorInfo { width, height, stride, format, refresh_mhz, flags, width_mm, height_mm, modes, surfaces }
    }
}

impl ConnectorInfo {
    /// `NOT_READY` when no display is behind the connector. `BAD_ARGUMENT` when the format is not the scanout's, the row is shorter than the screen, or `stride` is past 1 MiB.
    pub fn check_surface(&self, stride: u32, format: u32) -> Result<(), u32> {
        if self.flags & CONN_CONNECTED == 0 || self.width == 0 || self.height == 0 {
            return Err(outcome::NOT_READY);
        }
        let Some(bpp) = format_bytes(format) else { return Err(outcome::BAD_ARGUMENT) };
        if format != self.format || (stride as u64) < self.width as u64 * bpp as u64 || stride > 1 << 20 {
            return Err(outcome::BAD_ARGUMENT);
        }
        Ok(())
    }
}

pub const fn band_rows(stride: u32, bytes: u64) -> u64 {
    if stride == 0 { 0 } else { bytes / stride as u64 }
}

/// Rows this band adds, or what is left of `height`. `BUSY` when the surface is already complete. `BAD_ARGUMENT` when the band holds no whole row.
pub fn band_take(height: u32, covered: u32, stride: u32, bytes: u64) -> Result<u32, u32> {
    if covered >= height {
        return Err(outcome::BUSY);
    }
    match band_rows(stride, bytes) {
        0 => Err(outcome::BAD_ARGUMENT),
        rows => Ok(rows.min((height - covered) as u64) as u32),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    /// Refresh rate in millihertz.
    pub refresh_mhz: u32,
    pub flags: u32,
}

impl Wire for Mode {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.width as u64 | (self.height as u64) << 32);
        w.word(self.refresh_mhz as u64 | (self.flags as u64) << 32);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let a = r.word();
        let b = r.word();
        Mode { width: a as u32, height: (a >> 32) as u32, refresh_mhz: b as u32, flags: (b >> 32) as u32 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Present {
    /// The surface id [`Display::surface`] answered.
    pub surface: u32,
    /// Rectangles of `rects` in use, `1..=`[`DAMAGE_MAX`].
    pub count: u32,
    pub rects: [Rect; DAMAGE_MAX],
}

impl Present {
    pub fn new(surface: u32, rects: &[Rect]) -> Option<Present> {
        if rects.is_empty() || rects.len() > DAMAGE_MAX {
            return None;
        }
        let mut p = Present { surface, count: rects.len() as u32, rects: [Rect::default(); DAMAGE_MAX] };
        p.rects[..rects.len()].copy_from_slice(rects);
        Some(p)
    }

    pub fn damage(&self) -> &[Rect] {
        &self.rects[..(self.count as usize).min(DAMAGE_MAX)]
    }

    /// `BAD_ARGUMENT` for a count of zero or past [`DAMAGE_MAX`], or for an empty rectangle or one outside the screen. A bad rectangle is the client's bug to see, not something to cut silently.
    pub fn check(&self, info: &ConnectorInfo) -> Result<(), u32> {
        if self.count == 0 || self.count as usize > DAMAGE_MAX {
            return Err(outcome::BAD_ARGUMENT);
        }
        if self.damage().iter().all(|r| r.inside(info.width, info.height)) {
            Ok(())
        } else {
            Err(outcome::BAD_ARGUMENT)
        }
    }
}

impl Wire for Present {
    const WORDS: usize = 1 + DAMAGE_MAX;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.surface as u64 | (self.count as u64) << 32);
        for r in &self.rects {
            r.put(w);
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let head = r.word();
        let mut rects = [Rect::default(); DAMAGE_MAX];
        for slot in rects.iter_mut() {
            *slot = Rect::get(r);
        }
        Present { surface: head as u32, count: (head >> 32) as u32, rects }
    }
}

/// Who holds the claim. Kept apart from the kernel so the handover rules are tested on the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Claim {
    holder: Option<u32>,
}

impl Claim {
    pub const fn new() -> Claim {
        Claim { holder: None }
    }

    pub const fn holder(&self) -> Option<u32> {
        self.holder
    }

    /// `Ok(true)` when it was free, `Ok(false)` when `tid` held it already, `BUSY` when another task does.
    pub fn claim(&mut self, tid: u32) -> Result<bool, u32> {
        match self.holder {
            None => {
                self.holder = Some(tid);
                Ok(true)
            }
            Some(h) if h == tid => Ok(false),
            Some(_) => Err(outcome::BUSY),
        }
    }

    /// `Ok(true)` when `tid` held it, `Ok(false)` when nobody did, `BUSY` when another task does.
    pub fn release(&mut self, tid: u32) -> Result<bool, u32> {
        match self.holder {
            None => Ok(false),
            Some(h) if h == tid => {
                self.holder = None;
                Ok(true)
            }
            Some(_) => Err(outcome::BUSY),
        }
    }

    /// `NOT_READY` when nobody holds the claim, `BUSY` when another task does.
    pub fn require(&self, tid: u32) -> Result<(), u32> {
        match self.holder {
            None => Err(outcome::NOT_READY),
            Some(h) if h == tid => Ok(()),
            Some(_) => Err(outcome::BUSY),
        }
    }
}

/// The screen behind connector 0. A trait so the syscall crate does not depend on the framebuffer crate.
pub trait Scanout: Sync {
    /// Geometry, stride, format, refresh, display size and mode count, with [`CONN_CONNECTED`] set (and [`CONN_EDID`] when the modes come from an EDID). `None` when no display is behind the connector. The claim flags are the server's.
    fn connector(&self) -> Option<ConnectorInfo>;
    fn mode(&self, index: u32) -> Option<Mode>;
    /// Copy `rect` of `src` (rows `stride` bytes apart, first row at screen row `top`). `false` when nothing was copied.
    /// `src` is atomics, not `&[u8]`: another party may write the surface during the call. The slice keeps it mapped.
    fn copy_rect(&self, src: &[AtomicU8], stride: u32, top: u32, rect: Rect) -> bool;
    /// `rect` was drawn. A source that scans a copy runs its flip hook. A scanout the CPU draws into directly does nothing.
    fn flip(&self, rect: Rect);
    /// One look by whoever watches the display: `Some(beat)`, the milliseconds a still picture may go before the display is asked whether it is alive (0: never). Answers the milliseconds to the next look, `None` for a display that needs none. `None`: nobody watches any more.
    fn service(&self, beat_ms: Option<u32>) -> Option<u64>;
    /// A panic owns the screen. Nothing may draw over it.
    fn panic_active(&self) -> bool;
    /// Stop drawing the kernel's text console. `false` when it was stopped already.
    fn retire_console(&self) -> bool;
    /// Let the text console draw the whole grid again. `false` when it was not stopped.
    fn resume_console(&self) -> bool;
}

#[azos_interface(id = 0x4449_5350, level = 1)]
pub trait Display {
    /// Current mode, stride, format, physical size, and the mode and surface counts. `NOT_READY` when the platform has no scanout. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    fn connector(&self) -> Out<ConnectorInfo>;
    /// Mode `index` (0 is the current one). `BAD_ARGUMENT` from [`ConnectorInfo::modes`] on. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    fn mode(&self, index: u32) -> Out<Mode>;
    /// Retire the kernel's text console and become the task that may attach surfaces and present. `BUSY` when another task holds it, `NOT_READY` without a scanout, `OK` to claim again. Needs `EXEC`.
    /// One holder. A panic owns the screen whatever a server is doing.
    #[idempotent]
    #[on_failure(degrade)]
    fn claim(&mut self) -> Out<()>;
    /// Give the screen back. Surfaces and the vsync port are let go and the text console redraws. `OK` when nobody holds the claim, `BUSY` when another task does. Needs `EXEC`.
    #[idempotent]
    #[on_failure(degrade)]
    fn release(&mut self) -> Out<()>;
    /// An image of the current mode, row stride `stride` bytes and format `format` (the scanout's), with no pixels yet. Id is 1..=[`SURFACES`].
    /// `BAD_ARGUMENT` when [`ConnectorInfo::check_surface`] refuses, `BUSY` when [`SURFACES`] exist, `NOT_READY` without the claim. Needs `WRITE`.
    #[at_most_once]
    #[on_failure(degrade)]
    fn surface(&mut self, stride: u32, format: u32) -> Out<u32>;
    /// Attach `mem` as the next band of surface `id`: the rows after the ones it has. Read-write, physically contiguous, held with `READ | WRITE`, at least one row ([`band_take`]). Pinned until [`Display::destroy_surface`] or release. Answers the rows covered now.
    /// `BAD_ARGUMENT` for a handle that is not such an object. `BUSY` when the surface is complete, has [`BANDS_MAX`] bands, or the object is a band already. `NO_RESOURCE` for an id that does not exist. `NOT_READY` without the claim. Needs `WRITE`.
    #[at_most_once]
    #[on_failure(degrade)]
    fn band(&mut self, id: u32, mem: Cap<SurfaceBand>) -> Out<u32>;
    /// Let go of surface `id` and the kernel's reference on every band. `NO_RESOURCE` for an id that does not exist. Needs `WRITE`.
    #[at_most_once]
    #[on_failure(degrade)]
    fn destroy_surface(&mut self, id: u32) -> Out<()>;
    /// Copy the damage of a complete surface and tell the display. The frame number counts from 1 at each claim. The copy runs in the call, on the caller's stack, bounded by the rectangles in the message.
    /// `BAD_ARGUMENT` when [`Present::check`] refuses the list. `NO_RESOURCE` when the surface does not exist. `NOT_READY` when bands do not cover every row. `BUSY` while a panic owns the screen. `FAULT` when a band the damage touches will not copy (a surface the checks passed is always copyable). Needs `WRITE`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 20_000_000]
    #[budget_us = 10_000]
    fn present(&mut self, request: Present) -> Out<u64>;
    /// Attach a port held with `WRITE` that gets a frame event carrying `key` for each frame put on the screen. Replaces a port attached before. `BAD_ARGUMENT` when the handle is not such a port. Needs `WRITE`.
    /// The event is `PORT_EVENT_FRAME`, `source_id` the frame number, posted when `present` has handed the frame to the scanout, not at a hardware vertical blank.
    #[idempotent]
    #[on_failure(degrade)]
    fn vsync(&mut self, events: Cap<VsyncPort>, key: u64) -> Out<()>;
}
