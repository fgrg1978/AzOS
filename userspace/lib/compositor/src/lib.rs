// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How a client puts a window on screen. `COMPSRV.ELF` serves this on [`ENDPOINT`] and alone holds kernel `Display`.
//! A client never touches the screen.
//!
//! ```text
//! 0..CONTROL_BYTES control: the damage ring (WindowRing) the client posts to
//! CONTROL_BYTES.. pixels, XRGB8888, `width` pixels per row, rows packed
//! ```
//!
//! The client writes pixels into its buffer, then posts changed rectangles to the ring.
//! The compositor drains the ring on its frame timer and reads the damaged pixels from the buffer.
//! A present may tear, and the scanouts promise no vsync, so the client never learns when damage was shown.
//! A window is at most [`MAX_PAGES`] pages, control included, so anything larger is several windows.
//! Input stays with `azos_devif::input`. This object routes none.

#![no_std]

use azos_devif::display::Rect;
use azos_devif::outcome::Out;
use azos_idl::{azos_interface, Lent, Reader, Wire, Writer};
use azos_rings::region::{RingStep, SpscRing, RING_SLOTS as RING_HEADER_BYTES};

/// The interface id (ASCII "CMPS").
pub const COMPOSITOR_ID: u32 = 0x434D_5053;
/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = azos_devif::compositor::ENDPOINT;
/// The badge of a safety display's call right (`azos_devif::compositor`).
pub use azos_devif::compositor::SAFETY_BADGE;

/// Windows the compositor shows at once.
pub const WINDOWS: usize = 8;
/// Of [`WINDOWS`], only [`SAFETY_BADGE`] can take these slots, so a plain client cannot crowd out a safety display.
pub const WINDOWS_SAFETY_RESERVED: usize = 2;
const _: () = assert!(WINDOWS_SAFETY_RESERVED < WINDOWS);
/// Pages of a window's memory object at most (64, which every kernel makes).
pub const MAX_PAGES: u64 = 64;
/// Size of the control area at the start of the object. The pixels begin immediately after it.
pub const CONTROL_BYTES: usize = 4096;
/// Bytes per pixel: XRGB8888, little endian (blue in the first byte).
pub const PIXEL_BYTES: usize = 4;
/// Damage-ring slots (a power of two) so that the ring and its header fit in the control area.
pub const DAMAGE_SLOTS: u32 = 64;
/// Longest side of a window in pixels (what a damage rectangle can name).
pub const SIDE_MAX: u32 = 4096;

/// High bit of a window right. A topology badge is too small to set that bit.
/// A call with the bit set came through a right this compositor derived.
/// The low bits are the window id, so a call on that right can name only that window.
pub const WINDOW_BADGE: u32 = 1 << 31;

/// The badge of the call right bound to window `id`.
pub const fn window_badge(id: u32) -> u32 {
    WINDOW_BADGE | (id & !WINDOW_BADGE)
}

/// The window a badge names, or `None` for a row's own badge or the unbadged endpoint.
pub const fn window_of(badge: u32) -> Option<u32> {
    if badge & WINDOW_BADGE != 0 {
        Some(badge & !WINDOW_BADGE)
    } else {
        None
    }
}

/// A `Lent<WindowBuffer>` in mode DUP: a copy of the client's mappable object, not a move, so the client keeps drawing.
/// The bytes after the control area are pixels. The copy needs `READ`, `WRITE`, and `MAP`.
/// The compositor maps that copy writable so it can consume the ring.
pub struct WindowBuffer;

/// A call right on the compositor's endpoint, bound to one window, which lapses when that window goes.
pub struct WindowRight;

/// Where a window sits and how big it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// Top left on the screen, in pixels. It may be negative or past the screen when the window is half out.
    pub x: i32,
    pub y: i32,
    /// Size in pixels, each `1..=`[`SIDE_MAX`].
    pub width: u32,
    pub height: u32,
}

impl Shape {
    /// Bytes of the pixel area.
    pub const fn pixel_bytes(&self) -> u64 {
        self.width as u64 * self.height as u64 * PIXEL_BYTES as u64
    }

    /// Pages the memory object needs on a `page_bytes` granule, with the control area included.
    pub const fn pages(&self, page_bytes: usize) -> u64 {
        (CONTROL_BYTES as u64 + self.pixel_bytes()).div_ceil(page_bytes as u64)
    }

    /// Whether the compositor accepts this shape when the object has `pages` pages of `page_bytes`.
    /// `BAD_ARGUMENT` for an empty or too-large side, a window past [`MAX_PAGES`], or an object too small.
    pub fn check(&self, pages: u64, page_bytes: usize) -> Result<(), u32> {
        let ok = |side: u32| side != 0 && side <= SIDE_MAX;
        if !ok(self.width) || !ok(self.height) || page_bytes == 0 {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        let need = self.pages(page_bytes);
        if need > MAX_PAGES || pages < need || pages > MAX_PAGES {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        Ok(())
    }
}

impl Wire for Shape {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.x as u32 as u64 | (self.y as u32 as u64) << 32);
        w.word(self.width as u64 | (self.height as u64) << 32);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let a = r.word();
        let b = r.word();
        Shape { x: a as u32 as i32, y: (a >> 32) as u32 as i32, width: b as u32, height: (b >> 32) as u32 }
    }
}

/// [`Compositor::attach`]'s answer: the window id and the right to take it down, both or neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attached {
    pub window: u32,
    pub right: Lent<WindowRight>,
}

impl Default for Attached {
    fn default() -> Self {
        Attached { window: 0, right: Lent::none() }
    }
}

impl Wire for Attached {
    const WORDS: usize = 1 + <Lent<WindowRight> as Wire>::WORDS;
    const CAPS: usize = <Lent<WindowRight> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.window.put(w);
        self.right.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Attached { window: u32::get(r), right: <Lent<WindowRight> as Wire>::get(r) }
    }
}

/// [`Compositor::status`]'s answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// How many windows are shown.
    pub windows: u32,
    /// Secure Attention Key chords the compositor has seen, counted on the trusted page.
    pub chords: u32,
    /// Frames presented to the screen, and the damage rectangles they carried. For a safety display only; 0 for a plain
    /// caller, who could time another program's keys with them.
    pub presents: u64,
    pub rects: u64,
}

impl Wire for Status {
    const WORDS: usize = 3;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.windows as u64 | (self.chords as u64) << 32);
        w.word(self.presents);
        w.word(self.rects);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let a = r.word();
        Status { windows: a as u32, chords: (a >> 32) as u32, presents: r.word(), rects: r.word() }
    }
}

#[azos_interface(id = 0x434D_5053, level = 1)]
pub trait Compositor {
    /// Show `buffer` (a copy; the client keeps its mapping) at `shape`, answering with the id and bound call right.
    /// `BAD_ARGUMENT` if [`Shape::check`] fails or the compositor cannot map the buffer writable.
    /// `NOT_READY` while the compositor has no display, so nothing is shown and nothing is attached.
    /// `BUSY` if the caller has no available window slot, the scene is full, or the window right cannot be created.
    #[at_most_once]
    #[on_failure(restart)]
    fn attach(&mut self, buffer: Lent<WindowBuffer>, shape: Shape) -> Out<Attached>;
    /// The window leaves, its right is revoked, and the object is released.
    /// Only the right `attach` lent is accepted. `DENIED` for the plain call right, or for a window that is gone.
    #[at_most_once]
    #[on_failure(restart)]
    fn detach(&mut self) -> Out<()>;
    /// The compositor's counters.
    #[idempotent]
    #[on_failure(degrade)]
    fn status(&self) -> Out<Status>;
}

/// The client is the sole producer and the compositor is the sole consumer.
/// Each word describes one rectangle in window pixels. A full ring drops the rectangle and increments the overflow count.
#[derive(Clone, Copy)]
pub struct WindowRing {
    pub base: usize,
}

/// Offset of the overflow word in the control page (after the ring's slots).
const OVERFLOW_OFF: usize = RING_HEADER_BYTES + DAMAGE_SLOTS as usize * 8;
const _: () = assert!(OVERFLOW_OFF + 4 <= CONTROL_BYTES);

impl WindowRing {
    fn ring(&self) -> SpscRing {
        SpscRing { base: self.base, cap: DAMAGE_SLOTS }
    }

    fn overflow_word(&self) -> &'static core::sync::atomic::AtomicU32 {
        // SAFETY: `base` is the start of a mapping at least `CONTROL_BYTES` long
        // and page aligned (the caller's contract), and the word is inside the
        // control page, aligned for its type; any bit pattern is a valid atomic.
        unsafe { &*((self.base + OVERFLOW_OFF) as *const core::sync::atomic::AtomicU32) }
    }

    /// Initialise the client's ring before sharing the buffer. A new zero-filled object is already empty.
    pub fn init(&self) {
        self.ring().init();
        self.overflow_word().store(0, core::sync::atomic::Ordering::Relaxed);
    }

    /// Record that `rect` changed. False means the ring was full and the overflow word asks for a full repaint.
    pub fn post(&self, rect: Rect) -> bool {
        let word = rect_word(rect);
        match self.ring().try_push(word) {
            RingStep::Blocked => {
                let w = self.overflow_word();
                w.store(w.load(core::sync::atomic::Ordering::Relaxed).wrapping_add(1), core::sync::atomic::Ordering::Release);
                false
            }
            // The compositor polls; it never announces a sleep.
            _ => true,
        }
    }

    /// The oldest posted rectangle, if the ring has one.
    pub fn take(&self) -> Option<Rect> {
        match self.ring().try_pop() {
            (RingStep::Blocked, _) => None,
            (_, w) => Some(rect_of(w)),
        }
    }

    /// Rectangles lost for lack of room since the window began. The count wraps; a change means a full repaint.
    pub fn overflowed(&self) -> u32 {
        self.overflow_word().load(core::sync::atomic::Ordering::Acquire)
    }
}

/// A rectangle as the ring's one word (`Rect`'s wire form).
const fn rect_word(r: Rect) -> u64 {
    r.x as u64 | (r.y as u64) << 16 | (r.w as u64) << 32 | (r.h as u64) << 48
}

const fn rect_of(v: u64) -> Rect {
    Rect { x: v as u16, y: (v >> 16) as u16, w: (v >> 32) as u16, h: (v >> 48) as u16 }
}
