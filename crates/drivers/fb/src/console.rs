// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UART console mirror (Kconfig `FB_CONSOLE`). [`mirror`] can run in an interrupt, so it try-locks and drops the line when the grid is busy (counted by [`dropped`]).

use crate::grid::Grid;
use crate::trusted;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const COLS: usize = azos_limits::FB_CONSOLE_COLS_MAX;
const ROWS: usize = azos_limits::FB_CONSOLE_ROWS_MAX;

struct State(UnsafeCell<Grid<COLS, ROWS>>);
// SAFETY: every access holds `LOCK`.
unsafe impl Sync for State {}

static GRID: State = State(UnsafeCell::new(Grid::new()));
static LOCK: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU32 = AtomicU32::new(0);

fn try_lock() -> bool {
    LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
}

/// Draw the dirty cells around the trusted plane. The rectangle to commit, if any. LOCK held.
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
    if try_lock() {
        // SAFETY: LOCK held.
        let grid = unsafe { &mut *GRID.0.get() };
        grid.dirty.all |= crate::take_redraw();
        let drawn = flush(grid);
        LOCK.store(false, Ordering::Release);
        if let Some(r) = drawn {
            crate::flip(r);
        }
    }
}

/// Size the grid for the framebuffer and start mirroring. `None` without a framebuffer.
pub fn init() -> Option<(usize, usize)> {
    let surf = crate::surface()?;
    while !try_lock() {
        core::hint::spin_loop();
    }
    // SAFETY: LOCK held.
    let grid = unsafe { &mut *GRID.0.get() };
    let ok = grid.resize(surf.width, surf.height);
    let (fg, bg) = crate::colours(&surf.fmt);
    surf.fill_rect(0, 0, surf.width, surf.height, bg);
    grid.flush(&surf, fg, bg);
    let out = (grid.cols, grid.rows);
    LOCK.store(false, Ordering::Release);
    crate::flip_all();
    if ok {
        ACTIVE.store(true, Ordering::Release);
        Some(out)
    } else {
        None
    }
}

/// Publish into `p` from now on, including what is already on screen. `false` when the console is not active, and `p` is dropped.
pub fn attach_screen(p: azos_input_wire::screen::Publisher) -> bool {
    if !ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    while !try_lock() {
        core::hint::spin_loop();
    }
    // SAFETY: LOCK held.
    let grid = unsafe { &mut *GRID.0.get() };
    grid.attach_screen(p);
    // Leave a display server's picture alone. The grid is drawn when that server lets go (`resume_console`).
    if !crate::console_retired() {
        let _ = flush(grid);
    }
    LOCK.store(false, Ordering::Release);
    true
}

/// Mirror console bytes onto the screen. No-op until [`init`].
/// With `draw` false (an interrupt handler or a spinlock holder) only the grid updates. The next caller that may draw flushes it.
pub fn mirror(bytes: &[u8], draw: bool) {
    if !ACTIVE.load(Ordering::Acquire) || crate::panic_active() {
        return;
    }
    if !try_lock() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if crate::surface().is_some() {
        // SAFETY: LOCK held.
        let grid = unsafe { &mut *GRID.0.get() };
        grid.put_bytes(bytes);
        // A display server owns the pixels, so this only updates the grid. The whole grid is drawn after the server lets go.
        let draw = draw && !crate::console_retired();
        if crate::take_redraw() {
            grid.dirty.all = true;
        }
        if draw {
            let drawn = flush(grid);
            LOCK.store(false, Ordering::Release);
            // Unlock first. The flip hook may print, and that print should take the mirror instead of being counted in `dropped`.
            if let Some(r) = drawn {
                crate::flip(r);
            }
            return;
        }
    }
    LOCK.store(false, Ordering::Release);
}

/// Lines dropped because the grid was busy.
pub fn dropped() -> u32 {
    DROPPED.load(Ordering::Relaxed)
}
