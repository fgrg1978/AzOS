// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trusted plane (Kconfig `HMI_TRUSTED_PLANE`): a few lines the kernel shows over whoever owns the screen, for a code
//! only a person may read. No program can read it (the text is in no region, no log and no mirror) or cover it: every
//! other writer of the framebuffer draws around it ([`cut`]). The panic screen is not held back.
//!
//! No lock, since the console draws from many contexts. What the plane is and what it covers is in [`crate::plane`]; here is
//! when it may be believed.
//!
//! # Order
//!
//! The plane's owner ([`show`], [`clear`]) and every other writer of the screen run on different CPUs:
//!
//! | Owner | Any other writer |
//! |-------|------------------|
//! | O1 `RECT`, then `GEN` + 1 ([`publish`]) | W1 `GEN`, then `RECT` ([`cut`]) |
//! | O2 fence | W2 its pixels, around that rectangle |
//! | O3 the plane's pixels, or what was under it | W3 fence |
//! | | W4 `GEN` again ([`moved`]) |
//!
//! Needed: after both, the pixels of the rectangle are O3's, or the writer knows they may not be.
//!
//! - **W2 before W4, O1 before O3** (each a store the other side reads across a load or a store of its own): the store
//!   buffer case, so both fences are full ones. One of the two is first. If W3 is before O2, W2 is seen before O3 and O3
//!   stays. If O2 is before W3, W4 sees O1: the writer draws the plane again ([`restamp`]) and starts over.
//! - **`GEN` before `RECT` in W1, `RECT` before `GEN` in O1**: a new rectangle with an old number is caught by W4. The
//!   opposite, an old rectangle with a new number, would not be, and this order excludes it.
//! - **The text before `RECT`** in [`show`], and `RECT` cleared before the text changes: a [`restamp`] that mixes two texts
//!   read `GEN` before the second one, so it sees it move and draws again.
//!
//! The numbers are atomics in cached RAM. The pixels are plain stores to the framebuffer: cached RAM (virtio-gpu, ramfb),
//! or a mapping of `MemType::WC`. So the fence is not `fence(SeqCst)` but `azos_arch_api::mmio::mb`:
//!
//! | `MemType::WC` on | is | and the fence |
//! |------------------|----|---------------|
//! | x86_64 | write combining | empties this CPU's combining buffers (`mfence`) |
//! | aarch64 | Normal, non-cacheable | is `dmb osh`, the domain non-cacheable memory is in |
//! | riscv64, `Svpbmt` | non-cacheable main memory | is `fence iorw, iorw` |
//! | riscv64 without it | what the platform says: I/O in a device's window | the same: `fence rw, rw` would leave that out |
//!
//! The console and [`crate::blit`] race the owner on pixels by design: whole aligned words or bytes, never read back.

use crate::pixel::Surface;
use crate::plane::{Plane, Screen, Uncover};
use crate::Rect;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::SeqCst};

pub use crate::plane::{around, COLS, LINES};

const ENABLED: bool = cfg!(feature = "trusted-plane");

/// Moves when the plane appears, changes or goes.
static GEN: AtomicU32 = AtomicU32::new(0);
/// `x`, `y`, `w`, `h`, 16 bits each from the top. 0: no plane.
static RECT: AtomicU64 = AtomicU64::new(0);
static SCALE: AtomicU32 = AtomicU32::new(1);
static TEXT: [[AtomicU8; COLS]; LINES] = [const { [const { AtomicU8::new(b' ') }; COLS] }; LINES];
/// One [`show`] or [`clear`] at a time.
static WRITER: AtomicBool = AtomicBool::new(false);

fn fence() {
    #[cfg(feature = "trusted-plane")]
    azos_arch_api::mmio::mb();
}

/// Every number of a plane's rectangle fits 16 bits ([`Plane::new`]).
fn pack(r: Rect) -> u64 {
    [r.x, r.y, r.w, r.h].into_iter().fold(0, |v, n| v << 16 | u64::from(n as u16))
}

fn unpack(v: u64) -> Option<Rect> {
    let f = |at: u32| (v >> at) as u16 as u32;
    (v != 0).then(|| Rect { x: f(48), y: f(32), w: f(16), h: f(0) })
}

/// What a writer drew around.
#[derive(Clone, Copy, Debug)]
pub struct Cut {
    gen: u32,
    pub hole: Option<Rect>,
}

/// The pixels a writer must leave alone, asked before it draws.
pub fn cut() -> Cut {
    if !ENABLED {
        return Cut { gen: 0, hole: None };
    }
    let gen = GEN.load(SeqCst);
    Cut { gen, hole: unpack(RECT.load(SeqCst)) }
}

/// Asked after the writer drew: did the plane move meanwhile? It then calls [`restamp`] and draws again.
pub fn moved(was: Cut) -> bool {
    if !ENABLED {
        return false;
    }
    fence();
    GEN.load(SeqCst) != was.gen
}

/// Draw what `clip` cuts out of the plane, if there is one: `clip` was drawn over it. Again if the plane moved under
/// it, so an old text is never what stays. Nothing over a panic's screen.
pub fn restamp(clip: Rect) {
    let Some(surf) = crate::surface() else { return };
    loop {
        let was = cut();
        let Some(rect) = was.hole.filter(|_| !crate::panic_active()) else { return };
        let mut plane = Plane { rect, scale: SCALE.load(SeqCst), text: [[b' '; COLS]; LINES] };
        for (to, from) in plane.text.iter_mut().flatten().zip(TEXT.iter().flatten()) {
            *to = from.load(SeqCst);
        }
        plane.paint(&surf, clip);
        if !moved(was) {
            return;
        }
    }
}

/// The new [`GEN`].
fn publish(rect: u64) -> u32 {
    RECT.store(rect, SeqCst);
    let number = GEN.fetch_add(1, SeqCst).wrapping_add(1);
    fence();
    number
}

fn write_text(text: &[[u8; COLS]; LINES]) {
    for (to, &from) in TEXT.iter().flatten().zip(text.iter().flatten()) {
        to.store(from, SeqCst);
    }
}

/// Whether this build has a plane and the screen takes it now.
pub fn fits() -> bool {
    ENABLED && !crate::panic_active() && crate::surface().is_some_and(|s| Plane::new(s.width as u32, s.height as u32, &[]).is_some())
}

fn lay_out(lines: &[&[u8]]) -> Option<(Surface, Plane)> {
    let surf = crate::surface().filter(|_| ENABLED && !crate::panic_active())?;
    let plane = Plane::new(surf.width as u32, surf.height as u32, lines)?;
    Some((surf, plane))
}

/// Show `lines` (at most [`LINES`] of [`COLS`]), centred, in place of what the plane showed. The number is what [`clear`] takes them down by.
/// `None`: this build has no plane, the screen is missing, too small or a panic's, or another call is at it. The caller then shows nothing.
pub fn show(lines: &[&[u8]]) -> Option<u32> {
    let (surf, plane) = lay_out(lines)?;
    if WRITER.swap(true, SeqCst) {
        return None;
    }
    draw(&surf, &plane)
}

/// The caller holds [`WRITER`], which this gives back.
fn draw(surf: &Surface, plane: &Plane) -> Option<u32> {
    publish(0);
    write_text(&plane.text);
    SCALE.store(plane.scale, SeqCst);
    let number = publish(pack(plane.rect));
    // Asked again: a panic since the first look has drawn its report, and this would go over it.
    let up = !crate::panic_active();
    if up {
        plane.paint(surf, plane.rect);
    }
    WRITER.store(false, SeqCst);
    if up {
        crate::flip(plane.rect);
    }
    up.then_some(number)
}

/// Black, or the console's background.
fn blank(r: Rect) {
    let Some(surf) = crate::surface() else { return };
    surf.fill_rect(r.x as usize, r.y as usize, r.w as usize, r.h as usize, crate::colours(&surf.fmt).1);
    crate::flip(r);
}

/// Take down what [`show`] numbered `shown`, if the plane still shows it: another text on it is somebody else's. `instead` takes its place in the
/// same step. Without one, forget the text and have whoever has the screen draw what was under it: `server` draws a
/// rectangle from the display server's surface, or answers `false` when there is none to draw from.
/// No piece of the plane stays, whoever has the screen.
pub fn clear(shown: u32, instead: Option<&[&[u8]]>, server: impl Fn(Rect) -> bool) {
    if !ENABLED {
        return;
    }
    let instead = instead.and_then(lay_out);
    while WRITER.swap(true, SeqCst) {
        core::hint::spin_loop();
    }
    if GEN.load(SeqCst) != shown {
        WRITER.store(false, SeqCst);
        return;
    }
    if let Some((surf, plane)) = instead {
        draw(&surf, &plane);
        return;
    }
    let was = unpack(RECT.load(SeqCst));
    if was.is_some() {
        publish(0);
        write_text(&[[b' '; COLS]; LINES]);
    }
    WRITER.store(false, SeqCst);
    let Some(rect) = was else { return };
    let screen = Screen { panic: crate::panic_active(), server: crate::console_retired(), console: crate::has_console() };
    match screen.uncover() {
        Uncover::Nothing => {}
        Uncover::Server => {
            if !server(rect) {
                blank(rect);
                // The server's first frame may have come between the two, and is under the blank now.
                let _ = server(rect);
            }
        }
        Uncover::Console => crate::repaint_console(),
        Uncover::Blank => blank(rect),
    }
}
