// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
//! One framebuffer (geometry, stride, pixel format) from QEMU `ramfb`, Limine, or a device-tree `simple-framebuffer`, mapped write-combining.
//! A scroll redraws from the text grid, because reading that mapping back is slow. A panic always owns the screen.

pub mod blit;
pub mod edid;
pub mod font;
pub mod grid;
pub mod pixel;
pub mod plane;
pub mod scanout;
pub mod trusted;

#[cfg(feature = "console")]
pub mod console;
#[cfg(feature = "panic-screen")]
pub mod panic;

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use pixel::{PixelFormat, Surface};

/// A rectangle of the framebuffer, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    /// `self` cut to a `width` x `height` screen; `None` if nothing is left.
    pub fn clip(self, width: u32, height: u32) -> Option<Rect> {
        if self.x >= width || self.y >= height || self.w == 0 || self.h == 0 {
            return None;
        }
        Some(Rect { x: self.x, y: self.y, w: self.w.min(width - self.x), h: self.h.min(height - self.y) })
    }

    /// What `self` and `o` share, if anything.
    pub fn meet(self, o: Rect) -> Option<Rect> {
        let (x, y) = (self.x.max(o.x), self.y.max(o.y));
        let end = |at: u32, len: u32| at.saturating_add(len);
        let (r, b) = (end(self.x, self.w).min(end(o.x, o.w)), end(self.y, self.h).min(end(o.y, o.h)));
        (x < r && y < b).then(|| Rect { x, y, w: r - x, h: b - y })
    }
}

/// Commit a rectangle to the display. A source with its own copy of the screen provides this ([`set_flip`]).
pub type FlipFn = fn(Rect);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbInfo {
    pub phys: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per row.
    pub stride: u32,
    pub format: PixelFormat,
}

impl FbInfo {
    /// Bytes from `phys` to the end of the last row.
    pub fn size(&self) -> usize {
        self.stride as usize * self.height as usize
    }

    /// Geometry a console can use: a valid format, a row that holds the pixels, and a non-empty screen.
    pub fn usable(&self) -> bool {
        self.format.valid()
            && self.width > 0
            && self.height > 0
            && (self.stride as usize) >= self.width as usize * self.format.bytes()
    }
}

// Readable without a lock, the panic screen included. `BASE` is stored last, with Release, so a reader that sees it non-zero sees every other field.
static BASE: AtomicUsize = AtomicUsize::new(0);
static PHYS: AtomicU64 = AtomicU64::new(0);
static GEOM: AtomicU64 = AtomicU64::new(0); // width << 32 | height
static STRIDE: AtomicU64 = AtomicU64::new(0);
static FMT: AtomicU64 = AtomicU64::new(0);
static PANICKED: AtomicBool = AtomicBool::new(false);
static RETIRED: AtomicBool = AtomicBool::new(false);
static REDRAW: AtomicBool = AtomicBool::new(false);
static FLIP: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static SERVICE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

fn fmt_pack(f: PixelFormat) -> u64 {
    u64::from_le_bytes([f.bpp, f.r_shift, f.r_size, f.g_shift, f.g_size, f.b_shift, f.b_size, 0])
}

fn fmt_unpack(v: u64) -> PixelFormat {
    let b = v.to_le_bytes();
    PixelFormat::new(b[0], b[1], b[2], b[3], b[4], b[5], b[6])
}

/// Publish the framebuffer, mapped at `va`. Once. `false` when [`FbInfo::usable`] rejects the geometry, or on a repeat.
pub fn register(info: FbInfo, va: usize) -> bool {
    if !info.usable() || va == 0 || BASE.load(Ordering::Acquire) != 0 {
        return false;
    }
    PHYS.store(info.phys, Ordering::Relaxed);
    GEOM.store((info.width as u64) << 32 | info.height as u64, Ordering::Relaxed);
    STRIDE.store(info.stride as u64, Ordering::Relaxed);
    FMT.store(fmt_pack(info.format), Ordering::Relaxed);
    BASE.store(va, Ordering::Release);
    true
}

/// Commit hook (`fn(Rect)`) for a source scanning out its own copy. Any context, panic screen included. Once, after [`register`]. A second call, or no framebuffer, is refused.
/// In task context it may wait on the display, bounded. It must not wait while [`panic_active`]. A rectangle it cannot commit yet stays pending and goes out when the display has room. Only a lost display, or a refusal, drops one.
pub fn set_flip(f: FlipFn) -> bool {
    if BASE.load(Ordering::Acquire) == 0 {
        return false;
    }
    FLIP.compare_exchange(core::ptr::null_mut(), f as *mut (), Ordering::AcqRel, Ordering::Relaxed).is_ok()
}

/// One look at a display that does not show the CPU's writes by itself, by a task that watches it: `Some(beat)`, the milliseconds a still picture may go before the display is asked whether it is alive (0: never). It answers how many milliseconds from now to look again. `None`: nobody watches any more.
pub type ServiceFn = fn(Option<u32>) -> Option<u64>;

/// The [`ServiceFn`] of the source, once, after [`register`].
pub fn set_service(f: ServiceFn) -> bool {
    BASE.load(Ordering::Acquire) != 0
        && SERVICE.compare_exchange(core::ptr::null_mut(), f as *mut (), Ordering::AcqRel, Ordering::Relaxed).is_ok()
}

/// `None` when there is nothing to look after.
pub fn service(beat_ms: Option<u32>) -> Option<u64> {
    let p = SERVICE.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: only `set_service` stores here, always a `ServiceFn`.
    let f: ServiceFn = unsafe { core::mem::transmute(p) };
    f(beat_ms)
}

/// `r` was drawn. Commit it. No-op when the CPU draws the scanout directly, or `r` is off the screen. Lock-free. The hook knows which caller contexts may block.
pub fn flip(r: Rect) {
    let p = FLIP.load(Ordering::Acquire);
    if p.is_null() {
        return;
    }
    let g = GEOM.load(Ordering::Relaxed);
    if let Some(r) = r.clip((g >> 32) as u32, g as u32) {
        // SAFETY: only `set_flip` stores here, always a `FlipFn`.
        let f: FlipFn = unsafe { core::mem::transmute(p) };
        f(r);
    }
}

pub fn flip_all() {
    let g = GEOM.load(Ordering::Relaxed);
    flip(Rect { x: 0, y: 0, w: (g >> 32) as u32, h: g as u32 });
}

/// The registered framebuffer's description and its virtual base.
pub fn info() -> Option<(FbInfo, usize)> {
    let va = BASE.load(Ordering::Acquire);
    if va == 0 {
        return None;
    }
    let g = GEOM.load(Ordering::Relaxed);
    Some((
        FbInfo {
            phys: PHYS.load(Ordering::Relaxed),
            width: (g >> 32) as u32,
            height: g as u32,
            stride: STRIDE.load(Ordering::Relaxed) as u32,
            format: fmt_unpack(FMT.load(Ordering::Relaxed)),
        },
        va,
    ))
}

/// The drawing surface over the registered framebuffer. Lock-free.
pub fn surface() -> Option<Surface> {
    let (i, va) = info()?;
    Some(Surface {
        base: va as *mut u8,
        width: i.width as usize,
        height: i.height as usize,
        stride: i.stride as usize,
        fmt: i.format,
        hole: None,
    })
}

/// A display server owns the screen: the text console stops drawing, and its grid keeps the kernel's output. `false` if already retired, or there is no framebuffer.
pub fn retire_console() -> bool {
    BASE.load(Ordering::Acquire) != 0 && !RETIRED.swap(true, Ordering::AcqRel)
}

/// The display server let go. The text console draws the whole grid from the next line it prints. `false` if it was not retired.
pub fn resume_console() -> bool {
    if !RETIRED.swap(false, Ordering::AcqRel) {
        return false;
    }
    REDRAW.store(true, Ordering::Release);
    true
}

pub fn console_retired() -> bool {
    RETIRED.load(Ordering::Acquire)
}

/// This build and this screen have a text console.
fn has_console() -> bool {
    #[cfg(feature = "console")]
    return console::active();
    #[cfg(not(feature = "console"))]
    false
}

/// The text console draws its whole grid now, or with its next line if it is busy.
fn repaint_console() {
    #[cfg(feature = "console")]
    console::repaint();
}

#[cfg(feature = "console")]
pub(crate) fn owe_redraw() {
    REDRAW.store(true, Ordering::Release);
}

/// Whether the console owes a full redraw ([`resume_console`]). Taken once, by whoever redraws.
#[cfg_attr(not(feature = "console"), allow(dead_code, reason = "only the console build redraws"))]
pub(crate) fn take_redraw() -> bool {
    REDRAW.swap(false, Ordering::AcqRel)
}

/// A panic owns the screen: the console mirror stops drawing.
pub fn panic_active() -> bool {
    PANICKED.load(Ordering::Relaxed)
}

#[cfg(feature = "panic-screen")]
pub(crate) fn set_panic_active() {
    PANICKED.store(true, Ordering::Relaxed);
}

/// Text colours: light grey on black.
pub fn colours(f: &PixelFormat) -> (u32, u32) {
    (f.pack(0xD8, 0xD8, 0xD8), f.pack(0, 0, 0))
}
