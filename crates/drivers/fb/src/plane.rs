// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the trusted plane is, without the screen it is on: its place, its pixels, what every other writer leaves alone, and
//! who draws what it covered. Pure functions over a [`Surface`]; the state and its protocol are in [`crate::trusted`].

use crate::font::{self, CELL_H, CELL_W};
use crate::pixel::Surface;
use crate::Rect;

pub const LINES: usize = 5;
pub const COLS: usize = 40;
const SCALE_MAX: u32 = 4;

/// Lines of text on a rectangle of the screen.
#[derive(Clone, Copy)]
pub struct Plane {
    pub rect: Rect,
    /// Screen pixels per font pixel, each way.
    pub scale: u32,
    pub text: [[u8; COLS]; LINES],
}

impl Plane {
    /// `lines`, centred, on a `width` x `height` screen. `None`: too many, too long, or the plane does not fit.
    pub fn new(width: u32, height: u32, lines: &[&[u8]]) -> Option<Plane> {
        if lines.len() > LINES || lines.iter().any(|l| l.len() > COLS) {
            return None;
        }
        let (rect, scale) = place(width, height)?;
        let mut text = [[b' '; COLS]; LINES];
        for (row, line) in text.iter_mut().zip(lines) {
            let pad = (COLS - line.len()) / 2;
            row[pad..pad + line.len()].copy_from_slice(line);
        }
        Some(Plane { rect, scale, text })
    }

    /// Draw the part of the plane inside `clip`.
    pub fn paint(&self, surf: &Surface, clip: Rect) {
        let (ink, paper) = (surf.fmt.pack(0xFF, 0xFF, 0xFF), surf.fmt.pack(0x10, 0x30, 0x80));
        let (rect, s) = (self.rect, self.scale);
        let fill = |r: Rect, px: u32| {
            if let Some(r) = r.meet(clip) {
                surf.fill_rect(r.x as usize, r.y as usize, r.w as usize, r.h as usize, px);
            }
        };
        fill(rect, paper);
        let (cw, ch) = (CELL_W as u32 * s, CELL_H as u32 * s);
        for (row, line) in self.text.iter().enumerate() {
            for (col, &c) in line.iter().enumerate() {
                let (x, y) = (rect.x + (col as u32 + 1) * cw, rect.y + row as u32 * ch + ch / 2);
                for (gy, &bits) in font::glyph(c).iter().enumerate() {
                    for gx in (0..CELL_W as u32).filter(|&gx| u32::from(bits) & (0x80 >> gx) != 0) {
                        fill(Rect { x: x + gx * s, y: y + gy as u32 * s, w: s, h: s }, ink);
                    }
                }
            }
        }
    }
}

/// The plane's rectangle, each number of which fits 16 bits, and the scale of its text.
fn place(width: u32, height: u32) -> Option<(Rect, u32)> {
    let size = |s: u32| ((COLS as u32 + 2) * CELL_W as u32 * s, (LINES as u32 + 1) * CELL_H as u32 * s);
    let s = (2..=SCALE_MAX).rev().find(|&s| size(s).0 <= width / 4 * 3 && size(s).1 <= height / 2).unwrap_or(1);
    let (w, h) = size(s);
    if w > width || h > height || width.max(height) > u16::MAX as u32 {
        return None;
    }
    Some((Rect { x: (width - w) / 2, y: (height - h) / 8, w, h }, s))
}

/// `r` less `hole`: at most four rectangles, no pixel in two of them.
pub fn around(r: Rect, hole: Option<Rect>) -> [Option<Rect>; 4] {
    let Some(h) = hole.and_then(|h| h.meet(r)) else {
        return [Some(r), None, None, None];
    };
    let (right, below) = (h.x + h.w, h.y + h.h);
    [
        Rect { h: h.y - r.y, ..r },
        Rect { y: below, h: r.y + r.h - below, ..r },
        Rect { y: h.y, h: h.h, w: h.x - r.x, ..r },
        Rect { x: right, y: h.y, h: h.h, w: r.x + r.w - right },
    ]
    .map(|p| Some(p).filter(|p| p.w != 0 && p.h != 0))
}

/// Who has the screen when the plane goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Screen {
    pub panic: bool,
    /// A display server owns it: the text console is retired.
    pub server: bool,
    /// There is a text console.
    pub console: bool,
}

/// How what the plane covered is drawn again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uncover {
    /// The panic screen drew over the plane already.
    Nothing,
    /// From the display server's surface.
    Server,
    /// From the console's grid.
    Console,
    /// Nobody can draw it. It is blanked, so that no code stays on the screen.
    Blank,
}

impl Screen {
    pub const fn uncover(self) -> Uncover {
        match self {
            Screen { panic: true, .. } => Uncover::Nothing,
            Screen { server: true, .. } => Uncover::Server,
            Screen { console: true, .. } => Uncover::Console,
            _ => Uncover::Blank,
        }
    }
}
