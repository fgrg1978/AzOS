// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel `Display` host for connector 0: a [`Scanout`](azos_devif::Scanout) from [`set_scanout`]. Claim retires the text console; release and the holder's exit give it back.
//! Bands are pinned read-write `Contig`: one physical run, never copy-on-write, so the frames stay for the life of the surface. Whole rows are copied from the direct map. Present holds no lock across the copy. Only the claim holder reaches a surface. After the copy, one `PORT_EVENT_FRAME` on the attached port.

use azos_abi::cap::CapPerms;
use azos_abi::invoke::{op, CLASS_CTL};
use azos_devif::display::{self, band_take, ConnectorInfo, Mode, Present, Rect, Scanout, BANDS_MAX, CONN_CLAIMED, CONN_YOURS, SURFACES};
use azos_devif::{outcome, Cap as WireCap, Out};
use azos_caps::cap::{targets, Cap, CapError, CapTarget};
use azos_ipc::memobj::{
    memobj_acquire_ref, memobj_describe_ref, memobj_kernel_page_phys_ref, memobj_pin_ref, memobj_release_ref, MemKind,
    MemPerms, ATTR_NO_KERNEL_MAP, ATTR_SWAPPABLE, MEMOBJ_KERNEL_OWNER,
};
use azos_ipc::port::{port_live_epoch, port_post_bound, port_release_bound, port_reserve, PortPost, PortSourceKind};
use azos_sync::SpinLock;

use crate::caller::Caller;

/// `rows` whole screen rows, the first of them row `top`.
#[derive(Clone, Copy)]
struct Band {
    /// The MemObj, by packed reference; the kernel holds a pinned reference.
    obj: u32,
    /// Physical address of its first frame, as the contiguous run starts.
    phys: usize,
    top: u32,
    rows: u32,
}

impl Band {
    const NONE: Band = Band { obj: 0, phys: 0, top: 0, rows: 0 };
}

/// A surface the holder made: geometry and the bands covering its first `covered` rows.
struct Surf {
    /// The slot is in use. Reset in place: the band table is 4 KiB, too big for a kernel stack.
    live: bool,
    stride: u32,
    covered: u32,
    n: usize,
    bands: [Band; BANDS_MAX],
}

impl Surf {
    const FREE: Surf = Surf { live: false, stride: 0, covered: 0, n: 0, bands: [Band::NONE; BANDS_MAX] };

    fn start(&mut self, stride: u32) {
        self.live = true;
        self.stride = stride;
        self.covered = 0;
        self.n = 0;
    }

    fn band_of(&self, row: u32) -> Option<Band> {
        let bands = &self.bands[..self.n];
        let i = bands.partition_point(|b| b.top + b.rows <= row);
        bands.get(i).copied().filter(|b| b.top <= row)
    }
}

/// The port that gets frame events, by packed reference and the epoch of its slot.
#[derive(Clone, Copy)]
struct Link {
    port: u32,
    epoch: u32,
    /// The task that asked for the events: the owner of the port entry reserved for them.
    binder: u32,
}

struct State {
    claim: display::Claim,
    surfaces: [Surf; SURFACES],
    vsync: Option<Link>,
    /// Frames presented since the claim.
    frames: u64,
    /// The surface the newest present draws from; 0: none since the claim.
    front: usize,
}

static STATE: SpinLock<State> =
    SpinLock::new(State { claim: display::Claim::new(), surfaces: [Surf::FREE; SURFACES], vsync: None, frames: 0, front: 0 });

/// The screen behind connector 0; none until the kernel registers one.
static SCANOUT: SpinLock<Option<&'static dyn Scanout>> = SpinLock::new(None);

/// Register the scanout behind connector 0. Once: `false` for a second.
pub fn set_scanout(s: &'static dyn Scanout) -> bool {
    let mut slot = SCANOUT.lock();
    if slot.is_some() {
        return false;
    }
    *slot = Some(s);
    true
}

fn scanout() -> Option<&'static dyn Scanout> {
    *SCANOUT.lock()
}

/// The connector behind a badge. Only connector 0 is backed; the others name nothing.
fn connector_of(badge: u32) -> Result<(), u32> {
    if badge == display::connector_badge(0) { Ok(()) } else { Err(outcome::NO_RESOURCE) }
}

/// The connector as `tid` sees it: the scanout's, with the claim's flags. `None` without a display.
fn describe(tid: u32, st: &State) -> Option<ConnectorInfo> {
    let mut info = scanout()?.connector()?;
    if let Some(h) = st.claim.holder() {
        info.flags |= CONN_CLAIMED;
        if h == tid {
            info.flags |= CONN_YOURS;
        }
    }
    Some(info)
}

/// Capability `raw` as a `T` with `need`, resolved in place. Every refusal is recorded; a missing right answers `DENIED`, anything else `BAD_ARGUMENT`. Attaching pins, so `CTL`.
pub(crate) fn resolve<T: CapTarget>(who: &Caller, raw: azos_abi::cap::HandleWord, need: CapPerms) -> Result<u32, u32> {
    let cap: Cap<T> = Cap::from_raw(crate::caller::opened(who.tid, raw).ok_or(outcome::BAD_ARGUMENT)?);
    match azos_caps::cap_store::with_table(who.tid, |t| t.get_op(cap, need, op(T::TYPE.kind(), CLASS_CTL, 0))) {
        Some(Ok(r)) => Ok(r),
        Some(Err(e)) => {
            crate::denial::note(who.tid, T::TYPE, e);
            Err(match e {
                CapError::MissingPerms | CapError::Contained | CapError::Spent => outcome::DENIED,
                _ => outcome::BAD_ARGUMENT,
            })
        }
        None => Err(outcome::BAD_ARGUMENT),
    }
}

/// Pin `obj`: it cannot be resized, revoked or freed while the kernel holds the frames.
pub(crate) fn pin(obj: u32) -> Result<(), u32> {
    memobj_acquire_ref(MEMOBJ_KERNEL_OWNER, obj).map_err(|_| outcome::FAULT)?;
    if memobj_pin_ref(MEMOBJ_KERNEL_OWNER, obj) != Ok(true) {
        let _ = memobj_release_ref(MEMOBJ_KERNEL_OWNER, obj);
        return Err(outcome::FAULT);
    }
    Ok(())
}

pub(crate) fn unpin(obj: u32) {
    let _ = memobj_release_ref(MEMOBJ_KERNEL_OWNER, obj);
}

/// Give back the kernel's reference on every band.
fn unpin_all(s: &Surf) {
    for b in &s.bands[..s.n] {
        unpin(b.obj);
    }
}

/// A band's object: read-write `Contig` on the direct map. Page count and the first frame's address.
fn surface_object(obj: u32) -> Result<(usize, usize), u32> {
    let d = memobj_describe_ref(obj).map_err(|_| outcome::BAD_ARGUMENT)?;
    if d.perms != MemPerms::ReadWrite
        || d.kind != MemKind::Contig
        || d.attrs & (ATTR_SWAPPABLE | ATTR_NO_KERNEL_MAP) != 0
        || d.page_count == 0
    {
        return Err(outcome::BAD_ARGUMENT);
    }
    let phys = memobj_kernel_page_phys_ref(obj, 0).ok().flatten().ok_or(outcome::BAD_ARGUMENT)?;
    Ok((d.page_count, phys))
}

/// Give the screen back: drop surfaces and the port, free the claim, and let the console draw. `st` holds it.
fn teardown(st: &mut State, tid: u32) {
    for s in st.surfaces.iter_mut().filter(|s| s.live) {
        unpin_all(s);
        s.live = false;
    }
    if let Some(l) = st.vsync.take() {
        port_release_bound(l.port, l.epoch, PortSourceKind::Vsync, l.binder);
    }
    st.frames = 0;
    st.front = 0;
    let _ = st.claim.release(tid);
    let resumed = scanout().is_some_and(|s| {
        let _ = s.service(None);
        s.resume_console()
    });
    if resumed {
        // The first output after the handover redraws the whole grid.
        azos_records::kprintln!("[DISPLAY] connector 0 released by tid {}: text console resumed", tid);
    }
}

fn watch(sc: &dyn Scanout) -> Option<u64> {
    sc.service(Some(azos_limits::DISPLAY_BEAT_MS as u32))
}

/// One look at the display while a server holds it, and when the next is due. `None`: nobody holds it, or it needs none.
pub(crate) fn pump(now_ns: u64) -> Option<u64> {
    let sc = scanout()?;
    STATE.lock().claim.holder()?;
    let ms = watch(sc);
    if STATE.lock().claim.holder().is_none() {
        // Let go meanwhile: the look above must not count as somebody watching.
        return sc.service(None);
    }
    ms.map(|ms| now_ns.saturating_add(ms * 1_000_000))
}

/// If `tid` held the claim, the console returns. The kernel's pins are its own, so the order against capability release does not matter.
pub fn release_all(tid: u32) {
    let mut st = STATE.lock();
    if st.claim.holder() == Some(tid) {
        teardown(&mut st, tid);
    }
}

/// The rows of `r` from `row` to `end` that `band` holds, copied onto the scanout. The row after them.
fn copy_rows(sc: &dyn Scanout, band: Band, stride: u32, r: Rect, row: u32, end: u32) -> Option<u32> {
    let take = end.min(band.top + band.rows) - row;
    let src = azos_mm::addr::phys_to_virt(band.phys) as *const core::sync::atomic::AtomicU8;
    let len = band.rows as usize * stride as usize;
    // Rows fit 16 bits: they lie inside the screen the rectangle was checked against.
    let (y, h) = (u16::try_from(row).ok()?, u16::try_from(take).ok()?);
    // SAFETY: the kernel pins this contiguous run and the direct map covers it; `rows * stride` bytes are rows by `band_take`. The client writes, so atomics.
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    sc.copy_rect(src, stride, band.top, Rect { x: r.x, y, w: r.w, h }).then_some(row + take)
}

/// Draw `r` again from the surface the newest present drew from: the kernel had its own lines there
/// (`azos_fb::trusted`). `false` when the display server has shown nothing.
pub fn repaint(r: Rect) -> bool {
    let Some(sc) = scanout() else { return false };
    loop {
        let front = STATE.lock().front;
        let (mut row, end) = (r.y as u32, r.y as u32 + r.h as u32);
        while row < end && !sc.panic_active() {
            // This is not the holder: it may drop the surface meanwhile, so the band is held for its copy.
            let band = {
                let st = STATE.lock();
                front.checked_sub(1).and_then(|i| st.surfaces.get(i)).filter(|s| s.live).and_then(|s| {
                    let b = s.band_of(row)?;
                    memobj_acquire_ref(MEMOBJ_KERNEL_OWNER, b.obj).ok()?;
                    Some((b, s.stride))
                })
            };
            let Some((band, stride)) = band else { return false };
            let next = copy_rows(sc, band, stride, r, row, end);
            unpin(band.obj);
            let Some(next) = next else { return false };
            row = next;
        }
        sc.flip(r);
        // A present that began meanwhile may have drawn before this copy, which was of the older surface.
        if STATE.lock().front == front {
            return true;
        }
    }
}

pub struct Server(pub Caller);

impl Server {
    /// `WRITE`, with no containment: pixels are not actuation. Caps the op takes
    /// (`resolve`) are still contained, so `band` and `vsync` are refused then.
    fn draw_gate<T: Default>(&self) -> Result<(), Out<T>> {
        if self.0.holds(CapPerms::WRITE) {
            return Ok(());
        }
        self.0.deny(CapPerms::WRITE);
        Err(Out::err(outcome::DENIED))
    }
}

impl azos_devif::Display for Server {
    fn connector(&self) -> Out<ConnectorInfo> {
        if let Err(o) = self.0.gate::<ConnectorInfo>(CapPerms::READ) {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        match describe(self.0.tid, &STATE.lock()) {
            Some(info) => Out::ok(info),
            None => Out::err(outcome::NOT_READY),
        }
    }

    fn mode(&self, index: u32) -> Out<Mode> {
        if let Err(o) = self.0.gate::<Mode>(CapPerms::READ) {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let Some(sc) = scanout().filter(|s| s.connector().is_some()) else { return Out::err(outcome::NOT_READY) };
        match sc.mode(index) {
            Some(m) => Out::ok(m),
            None => Out::err(outcome::BAD_ARGUMENT),
        }
    }

    fn claim(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let Some(sc) = scanout().filter(|s| s.connector().is_some()) else { return Out::err(outcome::NOT_READY) };
        {
            let mut st = STATE.lock();
            match st.claim.claim(self.0.tid) {
                Ok(true) => {
                    st.frames = 0;
                    sc.retire_console();
                    azos_records::kprintln!("[DISPLAY] connector 0 claimed by tid {}: text console retired", self.0.tid);
                }
                Ok(false) => return Out::ok(()),
                Err(c) => return Out::err(c),
            }
        }
        // Without the pump the display is looked at by the frames alone.
        if watch(sc).is_some() {
            let _ = crate::devices::kick_pump();
        }
        Out::ok(())
    }

    fn release(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let mut st = STATE.lock();
        match st.claim.require(self.0.tid) {
            Ok(()) => {
                teardown(&mut st, self.0.tid);
                Out::ok(())
            }
            // Nobody holds it.
            Err(outcome::NOT_READY) => Out::ok(()),
            Err(c) => Out::err(c),
        }
    }

    fn surface(&mut self, stride: u32, format: u32) -> Out<u32> {
        if let Err(o) = self.draw_gate::<u32>() {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let mut st = STATE.lock();
        let Some(info) = describe(self.0.tid, &st) else { return Out::err(outcome::NOT_READY) };
        if let Err(c) = st.claim.require(self.0.tid).and_then(|()| info.check_surface(stride, format)) {
            return Out::err(c);
        }
        match st.surfaces.iter().position(|s| !s.live) {
            Some(slot) => {
                st.surfaces[slot].start(stride);
                Out::ok(slot as u32 + 1)
            }
            None => Out::err(outcome::BUSY),
        }
    }

    fn band(&mut self, id: u32, mem: WireCap<display::SurfaceBand>) -> Out<u32> {
        if let Err(o) = self.draw_gate::<u32>() {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let who = self.0;
        let Some(info) = describe(who.tid, &STATE.lock()) else { return Out::err(outcome::NOT_READY) };
        // The capability and the object first, lock free; then the claim, the rows and the pin.
        let obj = match resolve::<targets::Shm>(&who, mem.raw(), CapPerms::RW) {
            Ok(o) => o,
            Err(c) => return Out::err(c),
        };
        let (pages, phys) = match surface_object(obj) {
            Ok(v) => v,
            Err(c) => return Out::err(c),
        };
        let mut st = STATE.lock();
        if let Err(c) = st.claim.require(who.tid) {
            return Out::err(c);
        }
        if st.surfaces.iter().filter(|s| s.live).any(|s| s.bands[..s.n].iter().any(|b| b.obj == obj)) {
            return Out::err(outcome::BUSY);
        }
        let Some(surf) = (id as usize).checked_sub(1).and_then(|i| st.surfaces.get_mut(i)).filter(|s| s.live) else {
            return Out::err(outcome::NO_RESOURCE);
        };
        if surf.n >= BANDS_MAX {
            return Out::err(outcome::BUSY);
        }
        let rows = match band_take(info.height, surf.covered, surf.stride, (pages * azos_arch::PAGE_SIZE) as u64) {
            Ok(r) => r,
            Err(c) => return Out::err(c),
        };
        if let Err(c) = pin(obj) {
            return Out::err(c);
        }
        surf.bands[surf.n] = Band { obj, phys, top: surf.covered, rows };
        surf.n += 1;
        surf.covered += rows;
        Out::ok(surf.covered)
    }

    fn destroy_surface(&mut self, id: u32) -> Out<()> {
        if let Err(o) = self.draw_gate::<()>() {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let mut st = STATE.lock();
        if let Err(c) = st.claim.require(self.0.tid) {
            return Out::err(c);
        }
        match (id as usize).checked_sub(1).and_then(|i| st.surfaces.get_mut(i)).filter(|s| s.live) {
            Some(s) => {
                unpin_all(s);
                s.live = false;
                Out::ok(())
            }
            None => Out::err(outcome::NO_RESOURCE),
        }
    }

    fn present(&mut self, request: Present) -> Out<u64> {
        if let Err(o) = self.draw_gate::<u64>() {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let tid = self.0.tid;
        let id = request.surface as usize;
        let Some(sc) = scanout() else { return Out::err(outcome::NOT_READY) };
        let stride = {
            let mut st = STATE.lock();
            let Some(info) = describe(tid, &st) else { return Out::err(outcome::NOT_READY) };
            if let Err(c) = st.claim.require(tid) {
                return Out::err(c);
            }
            if let Err(c) = request.check(&info) {
                return Out::err(c);
            }
            let Some(surf) = id.checked_sub(1).and_then(|i| st.surfaces.get(i)).filter(|s| s.live) else {
                return Out::err(outcome::NO_RESOURCE);
            };
            if surf.covered < info.height {
                return Out::err(outcome::NOT_READY);
            }
            let stride = surf.stride;
            st.front = id;
            stride
        };
        // A panic owns the screen: nothing else may draw.
        if sc.panic_active() {
            return Out::err(outcome::BUSY);
        }
        for r in request.damage() {
            let end = r.y as u32 + r.h as u32;
            let mut row = r.y as u32;
            while row < end {
                // The holder is the only task that changes surfaces, so the band stays once the lock is gone.
                let band = {
                    let st = STATE.lock();
                    st.surfaces.get(id - 1).filter(|s| s.live).and_then(|s| s.band_of(row))
                };
                let Some(band) = band else { return Out::err(outcome::FAULT) };
                let Some(next) = copy_rows(sc, band, stride, *r, row, end) else {
                    // `check_surface`, `band_take` and `Present::check` made a refusal here the kernel's own bug.
                    return Out::err(outcome::FAULT);
                };
                row = next;
            }
            // The display is told once per rectangle, not once per band.
            sc.flip(*r);
        }
        let (seq, link) = {
            let mut st = STATE.lock();
            st.frames += 1;
            (st.frames, st.vsync)
        };
        if let Some(l) = link {
            if port_post_bound(l.port, l.epoch, PortSourceKind::Vsync, l.binder, seq, 0) == PortPost::Gone {
                // The server's port is gone: stop posting to it.
                let mut st = STATE.lock();
                if st.vsync.is_some_and(|c| c.port == l.port && c.epoch == l.epoch) {
                    st.vsync = None;
                }
            }
        }
        Out::ok(seq)
    }

    fn vsync(&mut self, events: WireCap<display::VsyncPort>, key: u64) -> Out<()> {
        if let Err(o) = self.draw_gate::<()>() {
            return o;
        }
        if let Err(c) = connector_of(self.0.badge) {
            return Out::err(c);
        }
        let who = self.0;
        let port = match resolve::<targets::Port>(&who, events.raw(), CapPerms::WRITE) {
            Ok(p) => p,
            Err(c) => return Out::err(c),
        };
        let Ok(epoch) = port_live_epoch(port) else { return Out::err(outcome::BAD_ARGUMENT) };
        let mut st = STATE.lock();
        if let Err(c) = st.claim.require(who.tid) {
            return Out::err(c);
        }
        if port_reserve(port, epoch, PortSourceKind::Vsync, key, who.tid).is_err() {
            return Out::err(outcome::NO_RESOURCE);
        }
        let old = st.vsync.replace(Link { port, epoch, binder: who.tid });
        if let Some(l) = old.filter(|l| (l.port, l.epoch, l.binder) != (port, epoch, who.tid)) {
            port_release_bound(l.port, l.epoch, PortSourceKind::Vsync, l.binder);
        }
        Out::ok(())
    }
}

pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::DISPLAY, azos_devif::DisplayIdl, Server);
