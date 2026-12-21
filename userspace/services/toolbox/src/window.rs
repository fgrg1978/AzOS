// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `window` puts a window on the screen through the compositor (Kconfig
//! `COMPOSITOR`). The object is `azos_compositor`, served by `COMPSRV.ELF`.
//!
//! ```text
//! window show [-n FRAMES] [-s WxH] [-p X,Y]
//! window status
//! ```
//!
//! `show` builds the window's memory object (a control page and the pixels),
//! attaches it, and draws FRAMES frames (default 3) of colour bars that step
//! once per frame. After each frame it posts the changed rectangle into the
//! damage ring in the object's first page. There is no call per frame: the
//! compositor reads that ring from its frame timer. The last frame is held
//! long enough to be presented, then the window comes down through the call
//! right that attach lent. It prints what it did, and how many frames the
//! compositor has presented. `status` prints the compositor's counters.
//!
//! The only authority is the row's call right on `endpoint.compositor`. The
//! row also holds the input server's call right. Both are unbadged `WRITE`
//! grants on a task-hosted endpoint, so each one is asked for `status` and
//! the one that answers is the compositor.

use super::{fail, put, put_num, Role};
use azos_compositor::{CompositorCall, CompositorClient, Shape, WindowBuffer, WindowRing, CONTROL_BYTES};
use azos_devif::display::Rect;
use azos_libsys as sys;
use azos_abi::cap::CapPerms;
use azos_devif::Lent;
use azos_libsys::dev::Ep;

/// Gap between frames, in milliseconds. Long enough that the compositor's
/// frame timer (`COMPOSITOR_FRAME_MS`, 16 by default) has looked at the ring.
const FRAME_MS: u64 = 60;
/// How long the last frame stays up before the window is taken down.
const HOLD_MS: u64 = 400;
const DEFAULT_SIZE: (u32, u32) = (96, 64);
const DEFAULT_AT: (i32, i32) = (20, 20);
const USAGE: &[u8] = b"usage: window show [-n FRAMES] [-s WxH] [-p X,Y] | status";

type Client = CompositorClient<Ep>;

/// The call right that answers Compositor `status`.
fn connect() -> Option<Client> {
    (0..256u32).find_map(|i| {
        let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
        if h <= 0 {
            return None;
        }
        let info = sys::cap_info(h as u32).ok()?;
        if info.rights & CapPerms::WRITE.bits() == 0 {
            return None;
        }
        let c = CompositorClient::new(Ep(h as u32));
        matches!(c.status(), Ok(o) if o.is_ok()).then_some(c)
    })
}

fn text(to: Role, parts: &[&[u8]]) {
    for p in parts {
        let _ = put(to, p);
    }
}

fn refused(op: &[u8], code: u32) -> i32 {
    text(Role::Log, &[b"window: ", op, b" refused (outcome "]);
    put_num(Role::Log, code as u64);
    text(Role::Log, &[b")\n"]);
    1
}

fn pair(a: &[u8], sep: u8) -> Option<(u64, u64)> {
    let at = a.iter().position(|&c| c == sep)?;
    Some((super::parse_u64(&a[..at])?, super::parse_u64(&a[at + 1..])?))
}

/// Frame `f`: four vertical colours, shifted one stripe each frame, so consecutive frames differ.
fn draw(base: usize, shape: &Shape, f: u32) {
    const COLOURS: [u32; 4] = [0x00E0_3030, 0x0030_C050, 0x0030_60E0, 0x00E0_C030];
    let px = (base + CONTROL_BYTES) as *mut u32;
    for y in 0..shape.height as usize {
        for x in 0..shape.width as usize {
            let c = COLOURS[((x / 12) + f as usize) % COLOURS.len()];
            // SAFETY: the object holds `shape.pages` pages from `base`: the
            // control page and then `width * height` pixels, which this loop
            // stays inside; the compositor reads the same memory (a torn frame is
            // tolerated).
            unsafe { px.add(y * shape.width as usize + x).write_volatile(c) };
        }
    }
}

fn show(c: &mut Client) -> i32 {
    let (mut frames, mut size, mut at) = (3u64, DEFAULT_SIZE, DEFAULT_AT);
    let mut i = 2;
    while i < sys::argc() {
        let flag = sys::arg(i).unwrap_or(b"");
        i += 1;
        let val = sys::arg(i).unwrap_or(b"");
        match flag {
            b"-n" => match super::parse_u64(val) {
                Some(n) if n > 0 && n < 1000 => frames = n,
                _ => {
                    fail(b"window", USAGE);
                    return 2;
                }
            },
            b"-s" => match pair(val, b'x') {
                Some((w, h)) if w > 0 && h > 0 && w <= 4096 && h <= 4096 => size = (w as u32, h as u32),
                _ => {
                    fail(b"window", USAGE);
                    return 2;
                }
            },
            b"-p" => match pair(val, b',') {
                Some((x, y)) if x < 65536 && y < 65536 => at = (x as i32, y as i32),
                _ => {
                    fail(b"window", USAGE);
                    return 2;
                }
            },
            _ => {
                fail(b"window", USAGE);
                return 2;
            }
        }
        i += 1;
    }
    let shape = Shape { x: at.0, y: at.1, width: size.0, height: size.1 };
    let pages = shape.pages(sys::PAGE_SIZE);
    if shape.check(pages, sys::PAGE_SIZE).is_err() {
        fail(b"window", b"that window does not fit one memory object (about 250x250 pixels at most)");
        return 2;
    }
    let cap = sys::shm_create_typed(pages, sys::SHM_RW);
    if cap <= 0 {
        fail(b"window", b"no memory object for the window");
        return 1;
    }
    let va = sys::shm_map_typed(cap as u32);
    if va <= 0 {
        fail(b"window", b"the window's memory object cannot be mapped");
        return 1;
    }
    let base = va as usize;
    let ring = WindowRing { base };
    ring.init();
    draw(base, &shape, 0);
    // Lent, so this task keeps the capability and the mapping stays.
    let rights = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP).bits() as u16;
    let attached = match c.attach(Lent::<WindowBuffer>::dup(cap as u32, rights), shape) {
        Err(_) => {
            fail(b"window", b"the compositor did not answer");
            return 1;
        }
        Ok(o) if !o.is_ok() => return refused(b"attach", o.code),
        Ok(o) => o.value,
    };
    let Some(right) = attached.right.get() else {
        fail(b"window", b"the compositor lent no right to take the window down");
        return 1;
    };
    text(Role::Out, &[b"window: attached "]);
    put_num(Role::Out, attached.window as u64);
    text(Role::Out, &[b" ("]);
    put_num(Role::Out, shape.width as u64);
    text(Role::Out, &[b"x"]);
    put_num(Role::Out, shape.height as u64);
    text(Role::Out, &[b")\n"]);
    let whole = Rect::full(shape.width, shape.height);
    let mut posted = 0u64;
    for f in 0..frames {
        if f > 0 {
            draw(base, &shape, f as u32);
        }
        // The bars move across the whole window, so the posted rect covers all of it.
        if ring.post(whole) {
            posted += 1;
        }
        text(Role::Out, &[b"window: frame "]);
        put_num(Role::Out, f + 1);
        text(Role::Out, &[b" drawn\n"]);
        if sys::time::sleep_until(sys::vdso_now_ns() + FRAME_MS * 1_000_000).is_err() {
            break;
        }
    }
    let _ = sys::time::sleep_until(sys::vdso_now_ns() + HOLD_MS * 1_000_000);
    let status = c.status().ok().filter(|o| o.is_ok()).map(|o| o.value);
    // Detach uses the right attach lent. The row's own endpoint cannot take the window down.
    let mut w = CompositorClient::new(Ep(right.raw()));
    let detached = matches!(w.detach(), Ok(o) if o.is_ok());
    text(Role::Out, &[b"window: ", if detached { b"detached" } else { b"not detached" }, b", "]);
    put_num(Role::Out, posted);
    text(Role::Out, &[b" damage posts\n"]);
    if let Some(s) = status {
        text(Role::Out, &[b"window: compositor presented "]);
        put_num(Role::Out, s.presents);
        text(Role::Out, &[b" frames\n"]);
    }
    if detached { 0 } else { 1 }
}

fn status(c: &mut Client) -> i32 {
    let s = match c.status() {
        Err(_) => {
            fail(b"window", b"the compositor did not answer");
            return 1;
        }
        Ok(o) if !o.is_ok() => return refused(b"status", o.code),
        Ok(o) => o.value,
    };
    text(Role::Out, &[b"windows "]);
    put_num(Role::Out, s.windows as u64);
    text(Role::Out, &[b" chords "]);
    put_num(Role::Out, s.chords as u64);
    text(Role::Out, &[b" presents "]);
    put_num(Role::Out, s.presents);
    text(Role::Out, &[b" rects "]);
    put_num(Role::Out, s.rects);
    text(Role::Out, &[b"\n"]);
    0
}

/// `window show|status`. Returns an exit code.
pub fn run() -> i32 {
    let sub = sys::arg(1).unwrap_or(b"");
    if !matches!(sub, b"show" | b"status") {
        fail(b"window", USAGE);
        return 2;
    }
    let Some(mut c) = connect() else {
        fail(b"window", b"no compositor answered: this row holds no call right on it (Kconfig COMPOSITOR)");
        return 1;
    };
    match sub {
        b"show" => show(&mut c),
        _ => status(&mut c),
    }
}
