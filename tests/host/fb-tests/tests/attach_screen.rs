// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A screen region offered while another CPU prints is taken by whoever has the grid. Nobody waits for it.

use azos_fb::pixel::PixelFormat;
use azos_fb::{console, FbInfo};
use azos_input_wire::screen::{Layout, Publisher, Viewer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const LAYOUT: Layout = Layout { cols_max: 80, rows_max: 30, sb_cap: 4 };

/// **Canary** `fb-screen-left-behind`: the region is not left, so one offered while the grid is busy is lost.
#[test]
fn busy_grid_takes_screen_later() {
    let mem: &'static mut [u8] = Box::leak(vec![0u8; 640 * 480 * 4].into_boxed_slice());
    let info = FbInfo { phys: 0x9000_0000, width: 640, height: 480, stride: 640 * 4, format: PixelFormat::XRGB8888 };
    assert!(azos_fb::register(info, mem.as_mut_ptr() as usize));
    let size = console::init().expect("a console");
    let size = (size.0 as u32, size.1 as u32);

    let stop = AtomicBool::new(false);
    let mut seen = 0;
    std::thread::scope(|s| {
        // Every line scrolls, so the grid is held for a whole redraw almost all the time.
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                console::mirror(b"a line\n", true);
            }
        });
        for _ in 0..50 {
            let region: &'static mut [u32] = Box::leak(vec![0u32; LAYOUT.bytes().div_ceil(4)].into_boxed_slice());
            let base = region.as_mut_ptr().cast::<u8>();
            // SAFETY: leaked, so writable for good, and reached only through the two ends.
            let (p, v) = unsafe { (Publisher::format(base, LAYOUT.bytes(), LAYOUT).unwrap(), Viewer::open(base, LAYOUT.bytes()).unwrap()) };
            if !console::attach_screen(p) {
                break;
            }
            let end = Instant::now() + Duration::from_secs(10);
            while v.dims() != size && Instant::now() < end {
                std::thread::yield_now();
            }
            if v.dims() != size {
                break;
            }
            seen += 1;
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert_eq!(seen, 50, "a region was refused or never taken");
}
