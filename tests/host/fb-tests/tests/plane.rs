// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trusted plane as pixels: byte buffers, no framebuffer registered.

use azos_fb::blit::copy_rect;
use azos_fb::font::{self, CELL_H, CELL_W};
use azos_fb::pixel::{PixelFormat, Surface};
use azos_fb::plane::{around, Plane, Screen, Uncover, COLS, LINES};
use azos_fb::Rect;

const FORMATS: [PixelFormat; 3] = [PixelFormat::XRGB8888, PixelFormat::RGB888, PixelFormat::RGB565];
const UNTOUCHED: u8 = 0x5A;

struct Buf {
    mem: Vec<u8>,
    s: Surface,
}

/// Rows are padded, so a stride mistaken for a width shows.
fn buf(w: usize, h: usize, fmt: PixelFormat) -> Buf {
    let stride = w * fmt.bytes() + 12;
    let mut mem = vec![UNTOUCHED; stride * h];
    let s = Surface { base: mem.as_mut_ptr(), width: w, height: h, stride, fmt, hole: None };
    Buf { mem, s }
}

impl Buf {
    /// The pixel's bytes. Past the width: the padding.
    fn px(&self, x: usize, y: usize) -> &[u8] {
        let bpp = self.s.fmt.bytes();
        let at = y * self.s.stride + x * bpp;
        &self.mem[at..at + bpp]
    }
}

fn r(x: usize, y: usize, w: usize, h: usize) -> Rect {
    Rect { x: x as u32, y: y as u32, w: w as u32, h: h as u32 }
}

fn has(r: Rect, x: usize, y: usize) -> bool {
    let (x, y) = (x as u32, y as u32);
    (r.x..r.x + r.w).contains(&x) && (r.y..r.y + r.h).contains(&y)
}

/// Every rectangle against every hole on a small grid.
#[test]
fn pieces_cover_all_but_hole() {
    let rects: Vec<Rect> = (0..5).flat_map(|x| (0..5).flat_map(move |y| (1..4).flat_map(move |w| (1..4).map(move |h| r(x, y, w, h))))).collect();
    for &a in &rects {
        assert_eq!(around(a, None), [Some(a), None, None, None]);
        for &hole in &rects {
            let pieces = around(a, Some(hole));
            for y in 0..8 {
                for x in 0..8 {
                    let n = pieces.iter().flatten().filter(|p| has(**p, x, y)).count();
                    assert_eq!(n, (has(a, x, y) && !has(hole, x, y)) as usize, "{a:?} less {hole:?} at ({x},{y})");
                }
            }
        }
    }
}

/// What the console draws: glyphs and fills at any offset from the hole. The same drawing with no hole says what each
/// pixel outside it must be.
#[test]
fn drawing_leaves_the_hole() {
    const W: usize = 40;
    const H: usize = 40;
    let hole = r(13, 11, 9, 14);
    for fmt in FORMATS {
        let (fg, bg) = (fmt.pack(0xFF, 0xFF, 0xFF), fmt.pack(0, 0, 0));
        for (x, y) in (0..=W).step_by(3).flat_map(|x| (0..=H).step_by(5).map(move |y| (x, y))) {
            let (whole, mut cut) = (buf(W, H, fmt), buf(W, H, fmt));
            cut.s.hole = Some(hole);
            for s in [&whole.s, &cut.s] {
                s.draw_glyph(x, y, b'#', fg, bg);
                s.fill_rect(y, x, 11, 3, fg);
            }
            for py in 0..H {
                for px in 0..W {
                    let want = if has(hole, px, py) { &[UNTOUCHED; 4][..fmt.bytes()] } else { whole.px(px, py) };
                    assert_eq!(cut.px(px, py), want, "{}bpp, drawn at ({x},{y}), pixel ({px},{py})", fmt.bpp);
                }
                assert!(cut.mem[py * cut.s.stride + W * fmt.bytes()..(py + 1) * cut.s.stride].iter().all(|&b| b == UNTOUCHED), "padding");
            }
        }
    }
}

/// What a frame draws: the pieces of its rectangle, copied one by one.
#[test]
fn frame_leaves_the_hole() {
    const W: usize = 24;
    const H: usize = 20;
    let hole = r(7, 5, 9, 6);
    for fmt in FORMATS {
        let stride = W * fmt.bytes() + 5;
        let image: Vec<u8> = (0..stride * H).map(|i| (i * 7 % 80) as u8).collect();
        for damage in [r(0, 0, W, H), r(7, 5, 9, 6), r(8, 6, 3, 2), r(0, 8, W, 1), r(10, 0, 1, H), r(0, 0, 8, 6), r(20, 15, 4, 5)] {
            let b = buf(W, H, fmt);
            for p in around(damage, Some(hole)).into_iter().flatten() {
                assert_eq!(copy_rect(&b.s, &image, stride, 0, p), Some(p));
            }
            for y in 0..H {
                for x in 0..W {
                    let at = y * stride + x * fmt.bytes();
                    let drawn = has(damage, x, y) && !has(hole, x, y);
                    let want = if drawn { &image[at..at + fmt.bytes()] } else { &[UNTOUCHED; 4][..fmt.bytes()] };
                    assert_eq!(b.px(x, y), want, "{damage:?}, pixel ({x},{y})");
                }
            }
        }
    }
}

/// The text is where it should be, at each scale, and a part drawn again is that part and nothing beside it.
#[test]
fn plane_draws_its_parts() {
    let lines: &[&[u8]] = &[b"left?", b"", b"1 2 3 4 5 6"];
    for (w, h, scale, fmt) in [(640, 480, 1, FORMATS[0]), (1024, 768, 2, FORMATS[1]), (1920, 1080, 4, FORMATS[2])] {
        let plane = Plane::new(w as u32, h as u32, lines).expect("it fits");
        assert_eq!(plane.scale, scale);
        assert_eq!(plane.rect.meet(r(0, 0, w, h)), Some(plane.rect), "on the screen");
        let whole = buf(w, h, fmt);
        plane.paint(&whole.s, plane.rect);
        let (ink, paper) = (fmt.pack(0xFF, 0xFF, 0xFF).to_le_bytes(), fmt.pack(0x10, 0x30, 0x80).to_le_bytes());
        let (s, x0, y0) = (scale as usize, plane.rect.x as usize, plane.rect.y as usize);
        for row in 0..LINES {
            let line = lines.get(row).copied().unwrap_or(b"");
            let pad = (COLS - line.len()) / 2;
            for col in 0..COLS {
                let c = col.checked_sub(pad).and_then(|c| line.get(c)).copied().unwrap_or(b' ');
                for (gy, bits) in font::glyph(c).iter().enumerate() {
                    for gx in 0..CELL_W {
                        let (x, y) = (x0 + ((col + 1) * CELL_W + gx) * s, y0 + (row * CELL_H + gy) * s + CELL_H * s / 2);
                        let want = if bits & (0x80 >> gx) != 0 { ink } else { paper };
                        for (dx, dy) in [(0, 0), (s - 1, s - 1)] {
                            assert_eq!(whole.px(x + dx, y + dy), &want[..fmt.bytes()], "line {row}, column {col}, dot ({gx},{gy})");
                        }
                    }
                }
            }
        }
        for clip in [r(x0 + 5, y0 + 3, 61, 37), r(0, 0, x0 + 1, y0 + 1), r(0, y0 + 40, w, 1), r(0, 0, w, y0)] {
            let part = buf(w, h, fmt);
            plane.paint(&part.s, clip);
            for y in 0..h {
                for x in 0..w {
                    let want = if has(clip, x, y) { whole.px(x, y) } else { &[UNTOUCHED; 4][..fmt.bytes()] };
                    assert_eq!(part.px(x, y), want, "{clip:?}, pixel ({x},{y})");
                }
            }
        }
    }
}

#[test]
fn plane_that_does_not_fit() {
    let fits = |w, h| Plane::new(w, h, &[b"x"]).is_some();
    let least = Plane::new(640, 480, &[]).unwrap().rect;
    assert!(fits(least.w, least.h));
    assert!(!fits(least.w - 1, least.h) && !fits(least.w, least.h - 1));
    assert!(fits(65_535, 480) && !fits(65_536, 480), "its place is kept in 16 bits a number");
    assert!(Plane::new(640, 480, &[&[b'x'; COLS]]).is_some() && Plane::new(640, 480, &[&[b'x'; COLS + 1]]).is_none());
    assert!(Plane::new(640, 480, &[&b"x"[..]; LINES]).is_some() && Plane::new(640, 480, &[&b"x"[..]; LINES + 1]).is_none());
}

/// Who draws again what the plane covered: each owner of the screen once, and the code never stays.
#[test]
fn removal_drawn_by_owner() {
    let of = |panic, server, console| Screen { panic, server, console }.uncover();
    for (server, console) in [(false, false), (false, true), (true, false), (true, true)] {
        assert_eq!(of(true, server, console), Uncover::Nothing, "the panic screen is not drawn over");
    }
    assert_eq!((of(false, true, true), of(false, true, false)), (Uncover::Server, Uncover::Server), "a retired console draws nothing");
    assert_eq!(of(false, false, true), Uncover::Console);
    assert_eq!(of(false, false, false), Uncover::Blank, "nobody else would take the code away");
}
