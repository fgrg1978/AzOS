// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Panic text on the write-combining mapping. No lock and no allocation, so a panic inside the console mirror or without a heap still draws.
//! The first call claims the screen and the console mirror stops. Text past the bottom edge is dropped.

use crate::font::{CELL_H, CELL_W};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static CLAIMED: AtomicBool = AtomicBool::new(false);
static COL: AtomicUsize = AtomicUsize::new(0);
static ROW: AtomicUsize = AtomicUsize::new(0);

/// Append `s`. A newline or the right edge starts another row. Text past the bottom is dropped.
pub fn puts(s: &str) {
    let Some(surf) = crate::surface() else { return };
    let fmt = surf.fmt;
    let bg = fmt.pack(0x70, 0x00, 0x00);
    let fg = fmt.pack(0xFF, 0xFF, 0xFF);
    if !CLAIMED.swap(true, Ordering::AcqRel) {
        crate::set_panic_active();
        surf.fill_rect(0, 0, surf.width, surf.height, bg);
        COL.store(0, Ordering::Relaxed);
        ROW.store(0, Ordering::Relaxed);
        crate::flip_all();
    }
    let cols = surf.width / CELL_W;
    let rows = surf.height / CELL_H;
    let (mut col, mut row) = (COL.load(Ordering::Relaxed), ROW.load(Ordering::Relaxed));
    let first_row = row;
    for b in s.bytes() {
        match b {
            b'\n' => {
                col = 0;
                row += 1;
            }
            b'\r' => {}
            _ => {
                if col >= cols {
                    col = 0;
                    row += 1;
                }
                if row < rows {
                    surf.draw_glyph(col * CELL_W, row * CELL_H, b, fg, bg);
                }
                col += 1;
            }
        }
    }
    COL.store(col, Ordering::Relaxed);
    ROW.store(row, Ordering::Relaxed);
    // Rows this call touched, full width. A wrap or a newline can cross several.
    if first_row < rows {
        let last_row = row.min(rows - 1);
        crate::flip(crate::Rect {
            x: 0,
            y: (first_row * CELL_H) as u32,
            w: surf.width as u32,
            h: ((last_row - first_row + 1) * CELL_H) as u32,
        });
    }
}
