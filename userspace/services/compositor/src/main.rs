// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `COMPSRV.ELF`. The topology row is the whole authority (`COMPOSITOR_CAPS`
//! in `crates/core/topology/src/builder.rs`).
//!
//! `endpoint.compositor` carries `READ`+`WRITE` with `transfer`. This process
//! serves `Compositor` (`userspace/lib/compositor`) and derives each window's
//! call right from that grant. `display.0`, all three classes, is the sole
//! holder of the kernel `Display`. It claims the screen (the text console
//! stops), keeps one full-screen surface of bands, and presents client damage.
//! The call right on `endpoint.input` is `EXEC`, badged as the trusted surface.
//! After the Secure Attention Key only this caller may take focus. It takes
//! focus and gives it back once the banner has been up for
//! `COMPOSITOR_BANNER_MS`. The call right on `endpoint.decisions` feeds the
//! refusal panel, where that server runs.
//!
//! The main thread is the server. The endpoint `READ` grant is stamped with
//! the starting TID, and the kernel hands a call only to that TID. The painter
//! makes every `Display` call, because the claim belongs to the task that
//! claimed, and every `COMPOSITOR_FRAME_MS` it composes the damage rings and
//! reads the trusted page. The why thread fetches refusals. A call that nobody
//! answers waits forever, so that wait does not sit on the thread that has the
//! banner or the focus. One spin lock. The why thread calls the decision
//! server without holding it.
//!
//! With no display (no scanout, a format it cannot compose, a refused claim)
//! the trusted path still runs. It acknowledges the chord with no banner and
//! hands focus on, so focus stays obtainable. `attach` answers `NOT_READY`.
//!
//! Window calls are `windows.rs`, banner and focus `trust.rs`, the surface cut
//! `bands.rs`, the panels `panel.rs`. The host suite
//! `tests/host/compositor-tests` drives them.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod bands;
#[path = "../../../../crates/drivers/fb/src/font.rs"]
mod font;
mod lock;
mod panel;
mod trust;
mod windows;

use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
use azos_compose::{Format, Image, Source, Sources};
use azos_compositor::{CompositorIdl, PIXEL_BYTES};
use azos_decisions::{DecisionsClient, Filter};
use azos_devif::display::{connector_badge, Present, SurfaceBand};
use azos_devif::input::{TrustedPage, TRUSTED_BADGE};
use azos_devif::{DisplayCall, DisplayClient, InputCall, InputClient};
use azos_idl::MsgDesc;
use azos_libsys as sys;
use azos_libsys::dev::{Cap, Ep};
use bands::{plan, Bands, BANDS_MAX};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use lock::Lock;
use panel::{Why, BANNER_BYTES, BANNER_H, PANEL_W, WHY_BYTES, WHY_DECISIONS, WHY_H};
use trust::Trust;
use windows::{Host, Mapped, Service, BANNER_LAYER, PANEL_LAYER};

/// Rights a window cap is derived with. `transfer = true` on the grant makes
/// the call right lendable (`DUP` and `TRANSFER`).
const SOURCE_RIGHTS: azos_abi::cap::CapPerms = azos_abi::cap::CapPerms::WRITE.union(azos_abi::cap::CapPerms::DELEGATE);

/// Milliseconds the painter waits between damage and trusted-page checks.
const FRAME_MS: u64 = azos_limits::COMPOSITOR_FRAME_MS as u64;
/// Banner top margin, in pixels. The refusal panel sits just under the banner.
const BANNER_Y: i32 = 8;
const PANEL_Y: i32 = BANNER_Y + BANNER_H as i32 + 8;
/// Log every present through this count, then every `LOG_EVERY`th.
const LOG_FIRST: u64 = 16;
const LOG_EVERY: u64 = 64;

struct Sys {
    /// Call right on this server's endpoint. Window rights are derived from it.
    source: azos_abi::cap::HandleWord,
}

impl Host for Sys {
    fn page_bytes(&self) -> usize {
        sys::PAGE_SIZE
    }

    fn map_window(&mut self, cap: azos_abi::cap::HandleWord) -> Option<Mapped> {
        let Some(loan) = sys::CapRef::from_raw(cap).and_then(|c| sys::mem::borrow(c).ok()) else {
            self.close(cap);
            return None;
        };
        let rw = loan.writable();
        let (base, bytes) = loan.into_parts();
        Some(Mapped { cap, base, pages: (bytes / sys::PAGE_SIZE) as u64, rw })
    }

    fn unmap_window(&mut self, m: &Mapped) {
        self.close(m.cap);
        // SAFETY: the pair `map_window` took apart. The window left its slot, and no frame borrows it (both under the server lock).
        drop(unsafe { sys::mem::Loan::from_parts(m.base, m.pages as usize * sys::PAGE_SIZE) });
    }

    fn lent(&self, m: &Mapped) -> bool {
        sys::caps::describe(m.cap).is_ok()
    }

    fn close(&mut self, cap: azos_abi::cap::HandleWord) {
        let _ = sys::caps::close(cap);
    }

    fn pixels(&self, m: &Mapped, bytes: usize) -> &[u8] {
        let len = bytes.min(m.pages as usize * sys::PAGE_SIZE);
        // SAFETY: `map_window` mapped `m.pages` pages at `m.base` until `unmap_window`, which the caller does not call while a frame borrows this (both under the server lock).
        // The client may write pixels during the read. A torn frame is tolerated (the module doc of `azos_compositor`). That is a data race, so nothing may index, branch, or take a size from a pixel: the bytes are only copied, and a byte read twice may differ.
        unsafe { core::slice::from_raw_parts(m.base as *const u8, len) }
    }

    fn derive_right(&mut self, badge: u32) -> Option<azos_abi::cap::HandleWord> {
        sys::caps::derive_with(self.source, SOURCE_RIGHTS, badge, 0, &[]).ok().map(sys::Cap::into_raw)
    }

    fn revoke(&mut self, right: azos_abi::cap::HandleWord) {
        // Revoke drops every derivation, the client's copy included. The
        // replacement handle is discarded; dropping `r` closes it.
        if let Some(mut r) = sys::Cap::<sys::targets::Endpoint>::from_raw(right) {
            let _ = sys::caps::revoke(&mut r);
        }
    }

    fn log(&mut self, line: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, line);
    }
}

fn log(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

struct Panels {
    banner: [u8; BANNER_BYTES],
    why: [u8; WHY_BYTES],
}

struct Overlays<'a> {
    banner: Option<Image<'a>>,
    why: Option<Image<'a>>,
}

impl Sources for Overlays<'_> {
    fn source(&self, id: u32) -> Option<&dyn Source> {
        match id {
            BANNER_LAYER => self.banner.as_ref().map(|i| i as &dyn Source),
            PANEL_LAYER => self.why.as_ref().map(|i| i as &dyn Source),
            _ => None,
        }
    }
}

struct Display {
    client: DisplayClient<Ep>,
    surface: u32,
    bands: Bands,
}

/// Shared by the three threads, and only touched under [`LOCK`].
/// Panel pixels stay out of here: a static that is not all zeroes would be
/// stored in the image file.
struct State {
    svc: Service<Sys>,
    trust: Trust,
    /// The refusal panel is on screen. Set only while the banner is up.
    why_up: bool,
    display: Option<Display>,
    /// The trusted surface's call right on `endpoint.input` (0: none).
    input: azos_abi::cap::HandleWord,
    /// Where the trusted-path page is mapped (0: none).
    page: usize,
}

impl State {
    const fn new() -> State {
        State {
            svc: Service::new(Sys { source: 0 }),
            trust: Trust::new(0, azos_limits::COMPOSITOR_BANNER_MS as u32),
            why_up: false,
            display: None,
            input: 0,
            page: 0,
        }
    }
}

struct Shared<T>(UnsafeCell<T>);

// SAFETY: every access is under `LOCK` (see `with`).
unsafe impl<T> Sync for Shared<T> {}

static STATE: Shared<State> = Shared(UnsafeCell::new(State::new()));
/// All zero, so it is in `.bss`.
static PANELS: Shared<Panels> = Shared(UnsafeCell::new(Panels { banner: [0; BANNER_BYTES], why: [0; WHY_BYTES] }));
static LOCK: Lock = Lock::new();

fn with<R>(f: impl FnOnce(&mut State, &mut Panels) -> R) -> R {
    // SAFETY: the lock is held; nothing else takes a reference to either.
    LOCK.with(sys::yield_now, || f(unsafe { &mut *STATE.0.get() }, unsafe { &mut *PANELS.0.get() }))
}

/// How many chords have asked for a panel, and the last count the why thread
/// finished. It fetches when the two differ.
static WHY_WANT: AtomicU32 = AtomicU32::new(0);
static WHY_DONE: AtomicU32 = AtomicU32::new(0);
/// The decision server's call right (0: none), set before the threads start.
static DECISIONS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The row's endpoint capabilities, told apart by what they carry.
struct Found {
    /// `READ` + the lendable call right, unbadged: the grant of `endpoint.compositor`.
    source: azos_abi::cap::HandleWord,
    /// The call right with the trusted badge.
    input: azos_abi::cap::HandleWord,
    /// The plain call right on the decision server.
    decisions: azos_abi::cap::HandleWord,
}

fn find_caps() -> Found {
    use azos_abi::cap::CapPerms;
    let serve = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::DELEGATE).bits();
    let mut f = Found { source: 0, input: 0, decisions: 0 };
    for i in 0..azos_limits::IPC_ENDPOINTS as u32 {
        let Ok(h) = sys::caps::find::<sys::targets::Endpoint>(i) else { continue };
        let Ok(info) = sys::caps::info(h) else { continue };
        if info.badge == TRUSTED_BADGE {
            f.input = h.raw();
        } else if info.badge == 0 && info.rights & serve == serve {
            f.source = h.raw();
        } else if info.badge == 0 && info.rights == CapPerms::WRITE.bits() {
            f.decisions = h.raw();
        }
    }
    f
}

/// A new physically contiguous object of `pages` pages, mapped here.
fn make_band(pages: u64) -> Option<(azos_abi::cap::HandleWord, usize)> {
    let (cap, va) = sys::mem::create_mapped(pages, sys::SHM_RW | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT).ok()?;
    Some((cap.into_raw(), va.as_ptr() as usize))
}

/// Claim the screen and build its surface. On failure, `Err` is the console line.
fn bring_up_display() -> Result<(Display, u32, u32), &'static [u8]> {
    let Some(ep) = sys::dev::lookup(sys::dev::key::DISPLAY, connector_badge(0)) else {
        return Err(b"[compsrv] no display: this row holds no grant of display.0\n");
    };
    let mut client = DisplayClient::new(Ep(ep));
    let Ok(info) = sys::dev::value(client.connector()) else {
        return Err(b"[compsrv] no display: the platform has no scanout\n");
    };
    let Some(format) = Format::from_display(info.format) else {
        return Err(b"[compsrv] no display: the scanout's pixel format is not composed\n");
    };
    let stride = info.width * format.bytes() as u32;
    let Some(plan) = plan(info.height, stride, sys::PAGE_SIZE, azos_compositor::MAX_PAGES) else {
        return Err(b"[compsrv] no display: the screen does not fit the bands this server keeps\n");
    };
    // Charged against this row's frame ceiling. The budget counts 4 KiB
    // topology pages, whatever size the base page is.
    if plan.pages * plan.count as u64 * sys::PAGE_SIZE as u64 > azos_limits::COMPOSITOR_SURFACE_PAGES as u64 * 4096 {
        return Err(b"[compsrv] no display: the screen's bands exceed this row's budget (Kconfig COMPOSITOR_SURFACE_PAGES)\n");
    }
    if sys::dev::value(client.claim()).is_err() {
        return Err(b"[compsrv] no display: another task holds the screen\n");
    }
    // From here a failure gives the screen back.
    let give_back = |client: &mut DisplayClient<Ep>, why: &'static [u8]| {
        let _ = client.release();
        Err(why)
    };
    let Ok(surface) = sys::dev::value(client.surface(stride, info.format)) else {
        return give_back(&mut client, b"[compsrv] no display: the surface was refused\n");
    };
    let mut bases = [0usize; BANDS_MAX];
    for base in bases.iter_mut().take(plan.count as usize) {
        let Some((cap, va)) = make_band(plan.pages) else {
            return give_back(&mut client, b"[compsrv] no display: a band's memory object was refused (Kconfig MAX_MEMOBJS, or no contiguous run free)\n");
        };
        // The band is moved to the kernel; the mapping stays.
        if sys::dev::value(client.band(surface, Cap::<SurfaceBand>::from_raw(cap))).is_err() {
            return give_back(&mut client, b"[compsrv] no display: a band was refused\n");
        }
        *base = va;
    }
    let bands = Bands::new(bases, plan, stride, info.height, format);
    Ok((Display { client, surface, bands }, info.width, info.height))
}

/// Take focus as the trusted surface, which opens the input server's gate,
/// then give it straight back so a plain caller may take it. `true` when
/// that happened.
fn hand_on(input: azos_abi::cap::HandleWord) -> bool {
    let mut client = InputClient::new(Ep(input));
    let lease = match client.take_focus() {
        Ok(o) if o.is_ok() => o.value,
        _ => return false,
    };
    if let Some(w) = lease.warrant.get() {
        // Release through the warrant, so the plain call right is left with no holder.
        let _ = InputClient::new(Ep(w.raw())).release();
        let _ = sys::caps::close(w.raw());
    }
    if let Some(r) = lease.ring.get() {
        let _ = sys::caps::close(r.raw());
    }
    true
}

/// Is the input gate closed? Attention is pending, and only this caller may take focus.
fn gate_closed(input: azos_abi::cap::HandleWord) -> bool {
    matches!(InputClient::new(Ep(input)).status(), Ok(o) if o.is_ok() && o.value.pending != 0)
}

/// One pass over the trusted page. A new chord raises the banner. Once the
/// banner interval has elapsed, hand focus on and take the banner down.
fn trusted_path(st: &mut State, panels: &mut Panels, now: u64) {
    if st.page != 0 {
        let count = TrustedPage::count(st.page);
        if st.trust.observe(count, now) {
            st.svc.counters.chords = count;
            panel::render_banner(&mut panels.banner, count, azos_limits::COMPOSITOR_BANNER_MS as u32);
            let x = banner_x(&st.svc);
            st.svc.show_overlay(BANNER_LAYER, x, BANNER_Y, PANEL_W as u32, BANNER_H as u32);
            WHY_WANT.fetch_add(1, Ordering::Release);
            log(b"[compsrv] trusted path: banner up, focus held back\n");
        }
    }
    if st.trust.due(now) && st.input != 0 {
        if hand_on(st.input) {
            st.trust.handed_on();
            st.svc.hide_overlay(BANNER_LAYER);
            st.svc.hide_overlay(PANEL_LAYER);
            st.why_up = false;
            log(b"[compsrv] trusted path handed on: the focus may be taken again\n");
        }
        // A refused hand-on (the input server is busy) is retried next look.
        // The gate stays closed until one succeeds.
    }
}

/// Centre the banner. Pin it to the left edge when the screen is narrower.
fn banner_x(svc: &Service<Sys>) -> i32 {
    let w = svc.output().map_or(0, |o| o.0 as i32);
    ((w - PANEL_W as i32) / 2).max(0)
}

/// Stack for the painter thread. The scene is built here, cursor plane
/// included (16 KiB), before it moves into the shared state.
const PAINTER_STACK_BYTES: usize = 64 * 1024;
const WHY_STACK_BYTES: usize = 8 * 1024;

#[repr(C, align(16))]
struct Stack<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY: each is one thread's alone.
unsafe impl<const N: usize> Sync for Stack<N> {}

static PAINTER_STACK: Stack<PAINTER_STACK_BYTES> = Stack(UnsafeCell::new([0; PAINTER_STACK_BYTES]));
static WHY_STACK: Stack<WHY_STACK_BYTES> = Stack(UnsafeCell::new([0; WHY_STACK_BYTES]));

fn paint(st: &mut State, panels: &Panels) {
    let State { svc, display, .. } = st;
    let Some(d) = display else { return };
    svc.drain();
    if !svc.has_damage() {
        return;
    }
    let ov = Overlays {
        banner: Image::new(&panels.banner, PANEL_W as u32, BANNER_H as u32, PANEL_W * PIXEL_BYTES, Format::Xrgb8888),
        why: Image::new(&panels.why, PANEL_W as u32, WHY_H as u32, PANEL_W * PIXEL_BYTES, Format::Xrgb8888),
    };
    let Some(frame) = svc.frame(&ov, &mut d.bands) else { return };
    let Some(p) = Present::new(d.surface, frame.damage.rects()) else { return };
    let n = frame.damage.rects().len() as u64;
    if matches!(sys::dev::value(d.client.present(p)), Ok(_)) {
        svc.counters.presents += 1;
        svc.counters.rects += n;
        let k = svc.counters.presents;
        if k <= LOG_FIRST || k % LOG_EVERY == 0 {
            let mut line = [0u8; 80];
            let mut w = windows::put(&mut line, 0, b"[compsrv] present ");
            let mut dg = [0u8; 10];
            w = windows::put(&mut line, w, windows::dec(k as u32, &mut dg));
            w = windows::put(&mut line, w, b": damage ");
            w = windows::put(&mut line, w, windows::dec(n as u32, &mut dg));
            w = windows::put(&mut line, w, b" rects, windows ");
            w = windows::put(&mut line, w, windows::dec(svc.windows(), &mut dg));
            w = windows::put(&mut line, w, b", missing ");
            w = windows::put(&mut line, w, windows::dec(frame.missing, &mut dg));
            w = windows::put(&mut line, w, b"\n");
            log(&line[..w]);
        }
    }
}

extern "C" fn painter(_: u64, _: u64, _: u64) -> ! {
    let input = with(|st, _| st.input);
    let page = if input != 0 { map_trusted_page(input) } else { 0 };
    with(|st, _| {
        st.page = page;
        if page != 0 {
            st.trust = Trust::new(TrustedPage::count(page), azos_limits::COMPOSITOR_BANNER_MS as u32);
            st.svc.counters.chords = st.trust.chords();
        }
    });
    // A chord from before this server was up (a restart, or keys during start)
    // left the gate closed, and the count never moved where we could see it.
    // Open the gate now, or no application can take focus. If nothing is
    // pending, skip the call: it would spend a grant for nothing.
    if input != 0 && gate_closed(input) && hand_on(input) {
        log(b"[compsrv] trusted path: the gate was closed before this server started, handed on\n");
    }
    match bring_up_display() {
        Ok((d, w, h)) => {
            with(|st, _| {
                if st.svc.set_output(w, h) {
                    st.display = Some(d);
                }
            });
            let mut line = [0u8; 80];
            let mut n = windows::put(&mut line, 0, b"[compsrv] display claimed: ");
            let mut dg = [0u8; 10];
            n = windows::put(&mut line, n, windows::dec(w, &mut dg));
            n = windows::put(&mut line, n, b"x");
            n = windows::put(&mut line, n, windows::dec(h, &mut dg));
            n = windows::put(&mut line, n, b"\n");
            log(&line[..n]);
        }
        Err(why) => log(why),
    }
    loop {
        sys::sleep(FRAME_MS);
        with(|st, panels| {
            let now = sys::vdso_now_ns();
            trusted_path(st, panels, now);
            paint(st, panels);
        });
    }
}

/// Ask the input server for the trusted-path page and map the lent object read-only.
fn map_trusted_page(input: azos_abi::cap::HandleWord) -> usize {
    let mut client = InputClient::new(Ep(input));
    let page = match client.trusted() {
        Ok(o) if o.is_ok() => o.value.page.get(),
        _ => None,
    };
    let Some(page) = page else {
        log(b"[compsrv] no trusted-path page: the input server did not lend it\n");
        return 0;
    };
    let Some(loan) = sys::CapRef::from_raw(page.raw()).and_then(|p| sys::mem::borrow(p).ok()) else {
        log(b"[compsrv] the trusted-path page cannot be mapped\n");
        return 0;
    };
    // Mapped, and the handle held (nothing closes it), for the life of this server. A page the input server takes
    // back reads as count 0: one more banner.
    loan.into_parts().0
}

fn fetch_refusals(ep: azos_abi::cap::HandleWord, why: &mut Why) {
    use azos_decisions::{fetch, list};
    let client = DecisionsClient::new(Ep(ep));
    // Ids increase with decision order, and the list comes back oldest first.
    // Only the tail is needed, from `total - WINDOW`.
    const WINDOW: u64 = 256;
    let mut ids = [0u64; 24];
    let mut count = 0;
    let Ok((_, total)) = list(&client, &Filter::ANY, &mut ids[..1]) else {
        why.note("the decision server did not answer");
        return;
    };
    let after = total.saturating_sub(WINDOW);
    // Refusals and denials, oldest first within each verdict.
    let (mut refused, mut denied) = ([0u64; 12], [0u64; 12]);
    let rn = list(&client, &Filter { verdict: Some(1), after, ..Filter::ANY }, &mut refused).map_or(0, |r| r.0);
    let dn = list(&client, &Filter { verdict: Some(3), after, ..Filter::ANY }, &mut denied).map_or(0, |r| r.0);
    for &id in refused[..rn].iter().chain(denied[..dn].iter()) {
        if count < ids.len() {
            ids[count] = id;
            count += 1;
        }
    }
    let ids = &mut ids[..count];
    ids.sort_unstable();
    if ids.is_empty() {
        why.note("no refusal recorded in the last stretch");
        return;
    }
    for &id in ids.iter().rev().take(WHY_DECISIONS) {
        if let Ok(Some(rec)) = fetch(&client, id) {
            if !why.decision(&rec) {
                break;
            }
        }
    }
}

extern "C" fn why_thread(_: u64, _: u64, _: u64) -> ! {
    loop {
        sys::sleep(25);
        let want = WHY_WANT.load(Ordering::Acquire);
        if want == WHY_DONE.load(Ordering::Relaxed) {
            continue;
        }
        let mut why = Why::new();
        match DECISIONS.load(Ordering::Relaxed) {
            0 => why.note("the decision server is not in this build"),
            ep => fetch_refusals(ep, &mut why),
        }
        with(|st, panels| {
            // The banner may already be down by the time the server answers.
            // Leave the panel off then.
            if st.trust.active() {
                panel::render_why(&mut panels.why, &why);
                let x = banner_x(&st.svc);
                st.svc.show_overlay(PANEL_LAYER, x, PANEL_Y, PANEL_W as u32, WHY_H as u32);
                st.why_up = true;
            }
        });
        WHY_DONE.store(want, Ordering::Release);
    }
}

/// Accept, dispatch, and reply on `endpoint.compositor`. This is the thread
/// the endpoint grant is stamped with; the kernel delivers calls only here.
fn serve() -> ! {
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, CompositorIdl::REQ_CAPS_MAX) else {
            // Spurious wake, nothing to read. Sleep briefly instead of spinning.
            sys::sleep(10);
            continue;
        };
        let mut rep = MsgDesc::default();
        with(|st, _| {
            // Badge on the capability the call came in on. A window right carries
            // its badge; the plain call right does not, so this is 0.
            st.svc.caller = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge as u32 } else { 0 };
            if CompositorIdl::dispatch(&mut st.svc, &req, &mut rep).is_err() {
                // No method took them: a message its interface does not name leaves nothing in the table.
                for c in req.caps.iter().take(req.n_caps as usize) {
                    let _ = sys::caps::close(c.handle_word().unwrap_or(0));
                }
            }
        });
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let found = find_caps();
    if found.source == 0 {
        log(b"[compsrv] the row grants no call right to lend on endpoint.compositor\n");
        sys::exit(1);
    }
    if found.input == 0 {
        // Without this right the chord's gate can never be opened. Exit rather
        // than start and leave focus stuck after the first chord.
        log(b"[compsrv] the row grants no trusted call right on endpoint.input\n");
        sys::exit(1);
    }
    DECISIONS.store(found.decisions, Ordering::Relaxed);
    with(|st, _| {
        st.svc.host.source = found.source;
        st.input = found.input;
    });
    let painter_top = PAINTER_STACK.0.get() as usize + PAINTER_STACK_BYTES;
    if sys::thread::create(painter, painter_top, 0, core::ptr::null_mut()).is_err() {
        log(b"[compsrv] no thread for the painter\n");
        sys::exit(1);
    }
    let why_top = WHY_STACK.0.get() as usize + WHY_STACK_BYTES;
    if sys::thread::create(why_thread, why_top, 0, core::ptr::null_mut()).is_err() {
        log(b"[compsrv] no thread for the refusal panel\n");
        sys::exit(1);
    }
    log(b"[compsrv] AzOS compositor (Compositor on endpoint.compositor)\n");
    serve()
}
