// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UART console mirror (Kconfig `FB_CONSOLE`). [`mirror`] can run in an interrupt, so it try-locks and drops the line when the grid is busy (counted by [`dropped`]).

use crate::grid::Grid;
use crate::trusted;
use azos_common::cell::{TryCell, TryGuard};
use azos_input_wire::screen::Publisher;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const COLS: usize = azos_limits::FB_CONSOLE_COLS_MAX;
const ROWS: usize = azos_limits::FB_CONSOLE_ROWS_MAX;

static GRID: TryCell<Grid<COLS, ROWS>> = TryCell::new(Grid::new());
static ACTIVE: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU32 = AtomicU32::new(0);
/// See [`keep_screen`].
static KEPT: AtomicBool = AtomicBool::new(false);
/// A screen region for the next holder of the grid, touched only by [`attach_screen`] and whoever cleared `SCREEN_LEFT`.
static SCREEN: TryCell<Option<Publisher>> = TryCell::new(None);
static SCREEN_LEFT: AtomicBool = AtomicBool::new(false);

/// The grid, with the screen region that was left for it. `None` while another has it: nobody waits, since the holder may be preempted.
fn hold() -> Option<TryGuard<'static, Grid<COLS, ROWS>>> {
    let mut grid = GRID.try_lock()?;
    if SCREEN_LEFT.load(Ordering::Relaxed) && SCREEN_LEFT.swap(false, Ordering::Acquire) {
        if let Some(p) = SCREEN.try_lock().and_then(|mut left| left.take()) {
            grid.attach_screen(p);
        }
    }
    Some(grid)
}

/// Draw the dirty cells around the trusted plane. The rectangle to commit, if any.
fn flush(grid: &mut Grid<COLS, ROWS>) -> Option<crate::Rect> {
    let surf = crate::surface()?;
    let (fg, bg) = crate::colours(&surf.fmt);
    let mut drawn = grid.dirty_pixels();
    while let Some(r) = drawn {
        let cut = trusted::cut();
        grid.flush(&crate::pixel::Surface { hole: cut.hole, ..surf }, fg, bg);
        if !trusted::moved(cut) {
            break;
        }
        trusted::restamp(r);
        grid.dirty.all = true;
        drawn = grid.dirty_pixels();
    }
    drawn
}

pub(crate) fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// The whole grid is drawn again, what the trusted plane covered included.
pub(crate) fn repaint() {
    crate::owe_redraw();
    // Busy: whoever prints the next line draws it.
    if let Some(mut grid) = hold() {
        grid.dirty.all |= crate::take_redraw();
        let drawn = flush(&mut grid);
        drop(grid);
        if let Some(r) = drawn {
            crate::flip(r);
        }
    }
}

/// No display server gets the screen in this boot: it is the text console's. Before any program runs.
pub fn keep_screen() {
    KEPT.store(true, Ordering::Release);
}

pub(crate) fn kept() -> bool {
    KEPT.load(Ordering::Acquire)
}

/// Size the grid for the framebuffer and start mirroring, around the trusted plane. `None` without a framebuffer. Once: nobody has the grid before.
pub fn init() -> Option<(usize, usize)> {
    let mut surf = crate::surface()?;
    let mut grid = GRID.try_lock()?;
    let ok = grid.resize(surf.width, surf.height);
    let (fg, bg) = crate::colours(&surf.fmt);
    let cut = trusted::cut();
    surf.hole = cut.hole;
    surf.fill_rect(0, 0, surf.width, surf.height, bg);
    grid.flush(&surf, fg, bg);
    if trusted::moved(cut) {
        trusted::restamp(crate::Rect { x: 0, y: 0, w: surf.width as u32, h: surf.height as u32 });
    }
    let out = (grid.cols, grid.rows);
    drop(grid);
    crate::flip_all();
    if ok {
        ACTIVE.store(true, Ordering::Release);
        Some(out)
    } else {
        None
    }
}

/// Publish into `p` from now on, or from the next line if the grid is busy, including what is already on screen.
/// `false` when the console is not active or another call is at it, and `p` is dropped.
pub fn attach_screen(p: Publisher) -> bool {
    if !ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let Some(mut left) = SCREEN.try_lock() else { return false };
    *left = Some(p);
    drop(left);
    SCREEN_LEFT.store(true, Ordering::Release);
    if let Some(mut grid) = hold() {
        // Leave a display server's picture alone. The grid is drawn when that server lets go (`resume_console`).
        if !crate::console_retired() {
            let _ = flush(&mut grid);
        }
    }
    true
}

/// Mirror console bytes onto the screen. No-op until [`init`].
/// With `draw` false (an interrupt handler or a spinlock holder) only the grid updates. The next caller that may draw flushes it.
pub fn mirror(bytes: &[u8], draw: bool) {
    if !ACTIVE.load(Ordering::Acquire) || crate::panic_active() {
        return;
    }
    let Some(mut grid) = hold() else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if crate::surface().is_some() {
        grid.put_bytes(bytes);
        // A display server owns the pixels, so this only updates the grid. The whole grid is drawn after the server lets go.
        let draw = draw && !crate::console_retired();
        if crate::take_redraw() {
            grid.dirty.all = true;
        }
        if draw {
            let drawn = flush(&mut grid);
            // Unlock first. The flip hook may print, and that print should take the mirror instead of being counted in `dropped`.
            drop(grid);
            if let Some(r) = drawn {
                crate::flip(r);
            }
        }
    }
}

/// Lines dropped because the grid was busy.
pub fn dropped() -> u32 {
    DROPPED.load(Ordering::Relaxed)
}
