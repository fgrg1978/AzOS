// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The text console that starts long after the boot: around what the kernel says, without what was printed before, and with the
//! screen kept from display servers. The framebuffer registry is process-wide: one test.

use azos_devif::display::Scanout;
use azos_fb::pixel::PixelFormat;
use azos_fb::scanout::SCANOUT;
use azos_fb::{console, trusted, FbInfo, Rect};

const W: u32 = 640;
const H: u32 = 480;

/// **Mutants** `held-screen-not-kept`, `held-screen-covers-plane`: red.
#[test]
fn late_console_keeps_the_screen() {
    let mem: &'static mut [u32] = Box::leak(vec![0u32; (W * H) as usize].into_boxed_slice());
    let base = mem.as_mut_ptr() as usize;
    // SAFETY: inside the leaked `W * H` pixel buffer, which only this thread writes.
    let px = |x: u32, y: u32| unsafe { ((base + ((y * W + x) * 4) as usize) as *const u32).read_volatile() };
    let area = |r: Rect| -> Vec<u32> { (r.y..r.y + r.h).flat_map(|y| (r.x..r.x + r.w).map(move |x| (x, y))).map(|(x, y)| px(x, y)).collect() };
    assert!(azos_fb::register(FbInfo { phys: 0x8000_0000, width: W, height: H, stride: W * 4, format: PixelFormat::XRGB8888 }, base));
    let (ink, _) = azos_fb::colours(&PixelFormat::XRGB8888);

    console::mirror(b"printed before the yes\n", true);
    assert!(area(Rect { x: 0, y: 0, w: W, h: H }).iter().all(|&p| p == 0), "the console drew before it was started");
    assert!(SCANOUT.connector().is_some(), "a display server may have the screen");
    console::keep_screen();
    assert!(SCANOUT.connector().is_none(), "a display server would cover the console");

    trusted::show(&[b"SAFE MODE"]).expect("a plane");
    let hole = trusted::cut().hole.expect("a plane");
    let plane = area(hole);
    assert!(console::init().is_some());
    assert_eq!(area(hole), plane, "the start of the console covered the plane");
    let first = Rect { x: 0, y: 0, w: W, h: 16 };
    assert!(!area(first).contains(&ink), "text from before the yes is on the screen");
    console::mirror(b"open\n", true);
    assert!(area(first).contains(&ink), "the console says nothing");
    assert_eq!(area(hole), plane);
}
