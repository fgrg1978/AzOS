// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trusted plane against the two writers of the screen. The framebuffer registry is process-wide: one test.

use azos_devif::display::{Rect as Area, Scanout};
use azos_fb::pixel::PixelFormat;
use azos_fb::scanout::SCANOUT;
use azos_fb::{console, panic, retire_console, trusted, FbInfo, Rect};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const W: u32 = 640;
const H: u32 = 480;
const CLIENT: u32 = 0x00AB_CDEF;
/// The plane's own two colours, which nothing else here draws.
const PAPER: u32 = 0x0010_3080;
const INK: u32 = 0x00FF_FFFF;
const CODE: &[&[u8]] = &[b"A new keyboard was plugged in.", b"Type this code on it, then Enter:", b"", b"1 2 3 4 5 6"];
const NOTICE: &[&[u8]] = &[b"STOPPED", b"Put the disk back"];

struct Fb(usize);

impl Fb {
    fn px(&self, x: u32, y: u32) -> u32 {
        // SAFETY: inside the leaked `W * H` pixel buffer; another thread may write it, as a device's scanout.
        unsafe { ((self.0 + ((y * W + x) * 4) as usize) as *const u32).read_volatile() }
    }
    fn area(&self, r: Rect) -> Vec<u32> {
        (r.y..r.y + r.h).flat_map(|y| (r.x..r.x + r.w).map(move |x| (x, y))).map(|(x, y)| self.px(x, y)).collect()
    }
}

fn is_plane(p: &u32) -> bool {
    [PAPER, INK].contains(p)
}

fn frame() -> Vec<AtomicU8> {
    CLIENT.to_le_bytes().iter().copied().cycle().take((W * H * 4) as usize).map(AtomicU8::new).collect()
}

fn present(image: &[AtomicU8], r: Rect) {
    assert!(SCANOUT.copy_rect(image, W * 4, 0, Area::new(r.x as u16, r.y as u16, r.w as u16, r.h as u16)));
}

const ALL: Rect = Rect { x: 0, y: 0, w: W, h: H };

#[test]
fn nothing_covers_the_plane() {
    assert!(!trusted::fits() && trusted::show(CODE).is_none(), "no screen");
    let mem: &'static mut [u32] = Box::leak(vec![0u32; (W * H) as usize].into_boxed_slice());
    let fb = Fb(mem.as_mut_ptr() as usize);
    assert!(azos_fb::register(FbInfo { phys: 0x8000_0000, width: W, height: H, stride: W * 4, format: PixelFormat::XRGB8888 }, fb.0));
    assert!(console::init().is_some());
    console::mirror(b"before\n", true);

    // Over the text console, which scrolls under it.
    assert!(trusted::fits());
    assert!(trusted::show(&[&[b'x'; trusted::COLS + 1]]).is_none(), "a line that does not fit is not cut");
    let shown = trusted::show(CODE).expect("a plane");
    let rect = trusted::cut().hole.expect("a plane");
    let plane = fb.area(rect);
    assert!(plane.iter().all(is_plane) && plane.contains(&INK) && plane.contains(&PAPER));
    for _ in 0..80 {
        console::mirror(b"0123456789012345678901234567890123456789012345678901234567890123456789012345\n", true);
    }
    assert_eq!(fb.area(rect), plane, "a console line covered the plane");
    let not_asked = |_| -> bool { panic!("the console has the screen") };
    trusted::clear(shown, None, not_asked);
    assert!(!fb.area(ALL).iter().any(is_plane), "a piece of the plane stayed");
    trusted::clear(shown, None, not_asked);

    // Over a display server's frames.
    assert!(retire_console());
    let image = frame();
    present(&image, ALL);
    let shown = trusted::show(CODE).unwrap();
    assert_eq!(fb.area(rect), plane);
    for r in [ALL, rect, Rect { x: rect.x + 9, y: rect.y + 9, w: 30, h: 30 }, Rect { x: 0, y: rect.y + 5, w: W, h: 3 }] {
        present(&image, r);
        assert_eq!(fb.area(rect), plane, "a frame of {r:?} covered the plane");
    }
    let outside = |p: &(u32, u32)| Rect { x: p.0, y: p.1, w: 1, h: 1 }.meet(rect).is_none();
    assert!((0..H).flat_map(|y| (0..W).map(move |x| (x, y))).filter(outside).all(|(x, y)| fb.px(x, y) == CLIENT), "and is whole around it");

    // The code leaves the screen with the plane.
    trusted::clear(shown, None, |r| {
        assert_eq!(r, rect);
        present(&image, r);
        true
    });
    assert!(fb.area(rect).iter().all(|&p| p == CLIENT));

    // A server with no picture to draw from: nothing it was asked for appears, and neither does the code.
    trusted::clear(trusted::show(CODE).unwrap(), None, |_| false);
    assert!(!fb.area(rect).iter().any(is_plane), "the code stayed on the screen");
    // Its first frame came just as it said so.
    let shown = trusted::show(CODE).unwrap();
    let asked = std::cell::Cell::new(0);
    trusted::clear(shown, None, |r| {
        asked.set(asked.get() + 1);
        present(&image, r);
        asked.get() == 2
    });
    assert_eq!(asked.get(), 2);
    assert!(fb.area(rect).iter().all(|&p| p == CLIENT), "a frame is under the blank");

    // A frame begun before the plane was there lands after it.
    let was = trusted::cut();
    let mut shown = trusted::show(CODE).unwrap();
    for (at, y) in (rect.y..rect.y + rect.h).enumerate() {
        // SAFETY: a row of `rect`, inside the buffer.
        unsafe { ((fb.0 + ((y * W + rect.x) * 4) as usize) as *mut u32).write_volatile(at as u32) };
    }
    assert!(trusted::moved(was), "the writer is not told");
    trusted::restamp(ALL);
    assert_eq!(fb.area(rect), plane);

    // The same, by chance, many times.
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                present(&image, ALL);
            }
        });
        for _ in 0..200 {
            trusted::clear(shown, None, |_| true);
            shown = trusted::show(CODE).unwrap();
            std::thread::yield_now();
        }
        stop.store(true, Ordering::SeqCst);
    });
    assert_eq!(fb.area(rect), plane, "a frame that raced the plane covered it");

    // A text on the plane is taken down by whoever put it there and by nobody else.
    let nobody = |_| -> bool { panic!("something was taken down") };
    let theirs = trusted::show(NOTICE).unwrap();
    let notice = fb.area(rect);
    assert!(notice != plane && notice.iter().all(is_plane));
    trusted::clear(shown, None, nobody);
    trusted::clear(shown, Some(CODE), nobody);
    assert_eq!(fb.area(rect), notice, "another's text was taken down");

    // What stood before a question comes back whole in its place, over whoever has the screen.
    shown = trusted::show(CODE).unwrap();
    trusted::clear(theirs, None, nobody);
    assert_eq!(fb.area(rect), plane);
    trusted::clear(shown, Some(NOTICE), nobody);
    assert_eq!(fb.area(rect), notice, "a piece of the code stayed");
    present(&image, ALL);
    trusted::restamp(ALL);
    assert_eq!(fb.area(rect), notice, "a frame or the code is over it");

    panic::puts("the machine stopped");
    trusted::restamp(ALL);
    assert!(!fb.area(rect).contains(&PAPER), "a panic owns the screen");
    assert!(trusted::show(CODE).is_none());
}
