// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Framebuffer scanout for `azos_devif::Scanout`.
//! Current mode first, then EDID modes except that one. The platform mode cannot change, so the rest are informational.

use crate::edid::{self, Edid};
use crate::pixel::PixelFormat;
use crate::trusted;
use azos_devif::display::{
    self, ConnectorInfo, Mode, Scanout, CONN_CONNECTED, CONN_EDID, DEFAULT_REFRESH_MHZ, FORMAT_RGB565, FORMAT_RGB888,
    FORMAT_XBGR8888, FORMAT_XRGB8888, MODE_CURRENT, MODE_PREFERRED,
};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct FbScanout;

/// The one scanout of this build.
pub static SCANOUT: FbScanout = FbScanout;

struct Slot {
    lock: AtomicBool,
    edid: UnsafeCell<Option<Edid>>,
}

// SAFETY: every access holds `lock`.
unsafe impl Sync for Slot {}

static EDID: Slot = Slot { lock: AtomicBool::new(false), edid: UnsafeCell::new(None) };

/// Published EDID, copied out so the caller does not keep the lock.
fn published() -> Option<Edid> {
    while EDID.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held.
    let e = unsafe { *EDID.edid.get() };
    EDID.lock.store(false, Ordering::Release);
    e
}

/// Hand over the display's EDID. `false` when [`edid::parse`] rejects the blob, and the connector keeps its previous modes.
pub fn publish_edid(blob: &[u8]) -> bool {
    let Ok(e) = edid::parse(blob) else { return false };
    while EDID.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held.
    unsafe { *EDID.edid.get() = Some(e) };
    EDID.lock.store(false, Ordering::Release);
    true
}

/// `FORMAT_*` for this pixel format, or 0 when the interface does not name it.
fn format_code(f: &PixelFormat) -> u32 {
    if *f == PixelFormat::XRGB8888 {
        FORMAT_XRGB8888
    } else if *f == PixelFormat::XBGR8888 {
        FORMAT_XBGR8888
    } else if *f == PixelFormat::RGB888 {
        FORMAT_RGB888
    } else if *f == PixelFormat::RGB565 {
        FORMAT_RGB565
    } else {
        0
    }
}

/// Refresh for `width` x `height`. The framebuffer does not store one.
/// Use the EDID mode of that size nearest 60 Hz, else [`DEFAULT_REFRESH_MHZ`].
fn refresh_of(width: u32, height: u32, edid: Option<&Edid>) -> u32 {
    edid.and_then(|e| {
        e.modes()
            .iter()
            .filter(|m| m.width as u32 == width && m.height as u32 == height)
            .min_by_key(|m| m.refresh_mhz.abs_diff(DEFAULT_REFRESH_MHZ))
    })
    .map_or(DEFAULT_REFRESH_MHZ, |m| m.refresh_mhz)
}

/// Mode at `index` for a scanout running `cur` (width, height, millihertz). Index 0 is `cur`. Later indexes are the other EDID modes. `None` past the last.
fn mode_at(cur: (u32, u32, u32), edid: Option<&Edid>, index: u32) -> Option<Mode> {
    let preferred = edid.and_then(|e| e.preferred());
    let is_pref = |w: u32, h: u32, mhz: u32| {
        preferred.is_some_and(|p| (p.width as u32, p.height as u32, p.refresh_mhz) == (w, h, mhz))
    };
    if index == 0 {
        let flags = MODE_CURRENT | if is_pref(cur.0, cur.1, cur.2) { MODE_PREFERRED } else { 0 };
        return Some(Mode { width: cur.0, height: cur.1, refresh_mhz: cur.2, flags });
    }
    edid?
        .modes()
        .iter()
        .filter(|m| (m.width as u32, m.height as u32, m.refresh_mhz) != cur)
        .nth(index as usize - 1)
        .map(|m| {
            let (w, h) = (m.width as u32, m.height as u32);
            let flags = if is_pref(w, h, m.refresh_mhz) { MODE_PREFERRED } else { 0 };
            Mode { width: w, height: h, refresh_mhz: m.refresh_mhz, flags }
        })
}

fn mode_count(cur: (u32, u32, u32), edid: Option<&Edid>) -> u32 {
    1 + edid.map_or(0, |e| e.modes().iter().filter(|m| (m.width as u32, m.height as u32, m.refresh_mhz) != cur).count() as u32)
}

fn current(edid: Option<&Edid>) -> Option<(crate::FbInfo, (u32, u32, u32))> {
    let (fb, _) = crate::info()?;
    let cur = (fb.width, fb.height, refresh_of(fb.width, fb.height, edid));
    Some((fb, cur))
}

impl Scanout for FbScanout {
    fn connector(&self) -> Option<ConnectorInfo> {
        let e = published();
        let (fb, cur) = current(e.as_ref())?;
        let (width_mm, height_mm) = e.map_or((0, 0), |e| (e.width_mm, e.height_mm));
        Some(ConnectorInfo {
            width: fb.width,
            height: fb.height,
            stride: fb.stride,
            format: format_code(&fb.format),
            refresh_mhz: cur.2,
            flags: CONN_CONNECTED | if e.is_some() { CONN_EDID } else { 0 },
            width_mm,
            height_mm,
            modes: mode_count(cur, e.as_ref()),
            surfaces: display::SURFACES as u32,
        })
    }

    fn mode(&self, index: u32) -> Option<Mode> {
        let e = published();
        let (_, cur) = current(e.as_ref())?;
        mode_at(cur, e.as_ref(), index)
    }

    fn copy_rect(&self, src: &[core::sync::atomic::AtomicU8], stride: u32, top: u32, rect: display::Rect) -> bool {
        let Some(dst) = crate::surface() else { return false };
        let r = crate::Rect { x: rect.x as u32, y: rect.y as u32, w: rect.w as u32, h: rect.h as u32 };
        loop {
            let cut = trusted::cut();
            let copied = trusted::around(r, cut.hole).into_iter().flatten().all(|r| {
                // SAFETY: `src` is a live slice for the whole call, so its bytes stay mapped. They are atomics and may change while read, which `copy_rect_raw` allows.
                unsafe { crate::blit::copy_rect_raw(&dst, src.as_ptr().cast::<u8>(), src.len(), stride as usize, top as usize, r) }
                    .is_some()
            });
            if !copied || !trusted::moved(cut) {
                return copied;
            }
            trusted::restamp(r);
        }
    }

    fn flip(&self, rect: display::Rect) {
        crate::flip(crate::Rect { x: rect.x as u32, y: rect.y as u32, w: rect.w as u32, h: rect.h as u32 });
    }

    fn service(&self, beat_ms: Option<u32>) -> Option<u64> {
        crate::service(beat_ms)
    }

    fn panic_active(&self) -> bool {
        crate::panic_active()
    }

    fn retire_console(&self) -> bool {
        crate::retire_console()
    }

    fn resume_console(&self) -> bool {
        crate::resume_console()
    }
}
