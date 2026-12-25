// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO GPU (device id 16), 2D only: the development display on every ISA.
//!
//! The device shows a host-side image. The driver owns a framebuffer in guest RAM, tells the device about it once
//! (`RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING`, `SET_SCANOUT`), and after that every change the CPU draws is committed with
//! a `TRANSFER_TO_HOST_2D` of the changed rectangle followed by a fenced `RESOURCE_FLUSH` of it. The mode comes from the display
//! (`GET_EDID`'s preferred timing when the device offers `VIRTIO_GPU_F_EDID`, else the size `GET_DISPLAY_INFO` reports); the
//! refresh rate comes from the EDID too, 60 Hz when it does not say.
//!
//! # Flip
//!
//! [`flip`] is the hook `azos_fb` calls for every rectangle drawn; it may run in any context, so it never waits for a lock: the
//! rectangle joins the pending damage ([`gpu_proto::Damage`], one atomic word) and whoever holds the device lock commits it (the
//! caller if the lock was free, else the holder, which looks again after unlocking). A flip that finds the lock held leaves its
//! rectangle to the holder, so a panic on the hart holding the lock shows nothing.
//!
//! A commit is a transfer and a flush queued behind one doorbell. Four fit in the queue. A flip that finds all four in flight
//! leaves its rectangle in the pending damage, and the completion that makes room commits it. Nobody waits with the lock held.
//! While the device has no interrupt, a task that may wait looks again, without the lock, until its rectangle is taken.
//!
//! # When it is shown
//!
//! Every flip has a ticket, and [`progress`] says up to which ticket the device has finished: the answer to a fenced flush comes
//! only after the flush. The interrupt that brings it is asked for only while somebody watches ([`service`]), or a rectangle
//! waits for room.
//!
//! # A display that stops answering
//!
//! With requests in flight and no answer in [`WAIT_MS`] the display is lost. While it is watched and idle a request that
//! changes nothing (`GET_DISPLAY_INFO`) is sent every beat, so a still picture on a dead display is noticed too. A lost device
//! is reset; once it confirms, it is programmed again and shown the whole framebuffer, and it counts as back when that has
//! answered. Until the reset is confirmed its buffers are its own. The tries go on, further and further apart
//! ([`RETRY_MS`]..[`RETRY_MAX_MS`]). None of it waits: every step is one look by [`service`].

// The vf2 and k1 boards carry no virtio-gpu device: `init_at` below refuses every window.
#![cfg_attr(
    any(feature = "starfive", feature = "spacemit"),
    allow(unused_imports, dead_code, reason = "starfive and spacemit skip MMIO GPU setup while pci still uses the shared driver")
)]

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, Ordering::SeqCst};

use azos_dma::Direction;
use azos_records::{kerr, kprintln};
use azos_sync::SpinLock;

use super::gpu_proto::{self as p, Damage, Rect};
use super::{
    begin, mmio_ack_irq, probe, virtq_alloc_desc, virtq_free_desc, virtq_has_used, virtq_init_sized, virtq_link, virtq_poll_with_len,
    virtq_publish, virtq_reclaim_chain, virtq_reprogram, virtq_set_avail_flags, Dma, Link, Transport, VirtioDev, Virtq,
    VIRTIO_DEV_GPU, VIRTQ_AVAIL_F_NO_INTERRUPT, VIRTQ_DESC_F_WRITE,
};

/// How long the device may take to answer anything before it is lost. Generous: a virtual-time (`-icount`) run advances the
/// guest's clock faster than the host serves the queue.
pub const WAIT_MS: u64 = 1000;
/// Before a lost device is tried again, doubled at each failure up to [`RETRY_MAX_MS`].
const RETRY_MS: u64 = 1000;
const RETRY_MAX_MS: u64 = 60_000;
/// Between two looks at a device that raises no interrupt, or that was asked for a reset.
const LOOK_MS: u64 = 4;

const RESOURCE: u32 = 1;
const SCANOUT: u32 = 0;
const CONTROLQ: u32 = 0;
const WANTED: u64 = p::F_EDID as u64;

/// One request and its answer, alone in their cache lines: a non-coherent device needs each maintained separately.
#[repr(C, align(128))]
struct Slot {
    req: [u8; 64],
    resp: [u8; 64],
}

impl Slot {
    const fn new() -> Self {
        Slot { req: [0; 64], resp: [0; 64] }
    }
}

/// The answer to the queries, the biggest the driver reads.
#[repr(C, align(128))]
struct Big([u8; p::RESP_LEN_EDID]);

pub const EDID_MAX: usize = 1024;

const _: () = assert!(p::LEN_TRANSFER <= 64 && p::LEN_ATTACH_BACKING_1 <= 64 && p::LEN_SET_SCANOUT <= 64);
const _: () = assert!(p::RESP_LEN_DISPLAY_INFO <= p::RESP_LEN_EDID);

/// Entries of the control queue: what the commits in flight fill.
const CONTROL_ENTRIES: usize = 16;
/// Commits in flight at once: a commit is two requests of two descriptors each.
const COMMITS_IN_FLIGHT: usize = CONTROL_ENTRIES / 4;
/// Slot 0 carries the start-up requests and the beat; commit `k` uses slot `1 + 2k` (transfer) and `2 + 2k` (flush).
const SLOT_INIT: usize = 0;
const SLOTS: usize = 1 + 2 * COMMITS_IN_FLIGHT;
/// The three requests a device programmed again starts with take the slots of commits 1 and 2; its first picture is commit 0.
const SLOTS_AGAIN: [usize; 3] = [3, 4, 5];
const _: () = assert!(SLOTS <= 16 && SLOTS_AGAIN[2] < SLOTS);

const fn commit_slots(k: usize) -> u16 {
    0b11 << (1 + 2 * k)
}

/// What [`Gpu::commit`] did with a rectangle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Commit {
    Sent,
    Full,
}

/// The framebuffer the driver allocated.
#[derive(Clone, Copy)]
struct Fb {
    phys: u64,
    bus: u64,
    bytes: u32,
    va: usize,
    width: u32,
    height: u32,
    stride: u32,
    hz: u32,
}

impl Fb {
    const fn whole(&self) -> Rect {
        Rect { x: 0, y: 0, w: self.width, h: self.height }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    /// It answers. `again`: programmed after a loss, and its first picture has not come back yet.
    Up { again: bool },
    /// Asked for a reset at this tick. Until status reads 0 the rings and every buffer are the device's.
    Resetting(u64),
    /// The reset or what followed it failed. Tried again at this tick.
    Down(u64),
}

struct Gpu {
    link: Option<Link>,
    vq: Virtq,
    dma: Dma,
    slots: super::DmaPages<[Slot; SLOTS]>,
    slots_bus: u64,
    busy: u16,
    slot_of: [u8; super::VIRTQ_CAPACITY],
    big: super::DmaPages<Big>,
    big_bus: u64,
    fb: Option<Fb>,
    /// The display's EDID as the device gave it (`GET_EDID`), `edid_len` bytes of it; zero when the device has none ([`edid`]
    /// hands it to the kernel).
    edid: [u8; EDID_MAX],
    edid_len: usize,
    /// Features the device was brought up with: one that comes back with others is another device.
    accepted: u64,
    health: Health,
    /// Failed tries since it was last up.
    tries: u32,
    /// Start-up gave up on it: it is never used.
    dead: bool,
    /// The tick the lock was taken at.
    now: u64,
    /// Tick of the last answer, or of the request that broke a silence.
    heard: u64,
    /// The newest ticket a commit covers, and for each commit in flight the one the commit before it covered.
    covered: u64,
    before: [u64; COMMITS_IN_FLIGHT],
    fence: u64,
    irq_on: bool,
    warned: bool,
}

// SAFETY: the raw pointers inside (the queue, the registers) are used only under `Display::gpu`'s lock.
unsafe impl Send for Gpu {}

impl Gpu {
    const fn new() -> Self {
        Gpu {
            link: None,
            vq: Virtq::zeroed(),
            dma: Dma::fallback(),
            slots: super::DmaPages::new([const { Slot::new() }; SLOTS]),
            slots_bus: 0,
            busy: 0,
            slot_of: [0; super::VIRTQ_CAPACITY],
            big: super::DmaPages::new(Big([0; p::RESP_LEN_EDID])),
            big_bus: 0,
            fb: None,
            edid: [0; EDID_MAX],
            edid_len: 0,
            accepted: 0,
            health: Health::Up { again: false },
            tries: 0,
            dead: false,
            now: 0,
            heard: 0,
            covered: 0,
            before: [0; COMMITS_IN_FLIGHT],
            fence: 0,
            irq_on: false,
            warned: false,
        }
    }
}

/// What everybody reads and leaves without the lock.
struct Shared {
    damage: Damage,
    /// Flips so far. A flip adds its rectangle, then takes the next number.
    flips: AtomicU64,
    /// The newest ticket the device has finished with, and the tick it was seen at.
    done: AtomicU64,
    done_at: AtomicU64,
    lost: AtomicBool,
    /// Somebody has something for whoever holds the lock: an interrupt came.
    poke: AtomicBool,
    /// `done` or `lost` moved since [`Display::news`] was last asked.
    news: AtomicBool,
    /// Completions raise an interrupt the kernel takes.
    irq: AtomicBool,
    watched: AtomicBool,
}

/// Another holds the lock.
struct Busy;

struct Display {
    gpu: SpinLock<Gpu>,
    s: Shared,
}

static DISPLAY: Display = Display::new();

/// The display the driver brought up: what `azos_fb` registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    pub phys: u64,
    /// The kernel's direct map of that RAM: a second, write-combining mapping would alias it with other attributes.
    pub va: usize,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub hz: u32,
}

pub fn framebuffer() -> Option<Framebuffer> {
    let g = DISPLAY.gpu.lock();
    let fb = g.fb.filter(|_| !g.dead)?;
    Some(Framebuffer { phys: fb.phys, va: fb.va, width: fb.width, height: fb.height, stride: fb.stride, hz: fb.hz })
}

/// The EDID of the display, once a device is up and gave one: the bytes and their count (published by `kernel/src/boot/fb.rs`).
pub fn edid() -> Option<([u8; EDID_MAX], usize)> {
    let g = DISPLAY.gpu.lock();
    (g.edid_len != 0 && !g.dead).then_some((g.edid, g.edid_len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuError {
    Busy,
    NotGpu,
    /// A legacy (version 1) virtio-mmio window: QEMU needs `-global virtio-mmio.force-legacy=false` for a virtio-gpu.
    Legacy,
    Features,
    Dma,
    NoMemory,
    Queue,
    Command(&'static str),
    #[cfg(all(feature = "pci", target_os = "none"))]
    Pci(super::pci::msix_selftest::SelftestError),
}

const fn ticks(ms: u64) -> u64 {
    azos_time::TIMER_FREQ * ms / 1000
}

/// Milliseconds from `now` to `at`, rounded up, at least 1.
const fn ms_until(at: u64, now: u64) -> u64 {
    let left = (at.saturating_sub(now) * 1000).div_ceil(azos_time::TIMER_FREQ);
    if left == 0 { 1 } else { left }
}

// ---- Requests ----

impl Gpu {
    /// Queue one request/answer pair for slot `slot` on the control queue; the answer lands in `resp_bus..+resp_len`. The
    /// doorbell is NOT rung. `None` when the queue has no two free descriptors.
    fn queue(&mut self, slot: usize, req_bus: u64, req_len: usize, resp_bus: u64, resp_len: usize) -> Option<()> {
        // SAFETY: the queue was initialised by the bring-up; this is the only user, under the lock.
        unsafe {
            let d0 = virtq_alloc_desc(&mut self.vq)?;
            let Some(d1) = virtq_alloc_desc(&mut self.vq) else {
                virtq_free_desc(&mut self.vq, d0);
                return None;
            };
            let a = self.vq.desc.add(d0);
            (*a).addr = req_bus;
            (*a).len = req_len as u32;
            (*a).flags = 0;
            let b = self.vq.desc.add(d1);
            (*b).addr = resp_bus;
            (*b).len = resp_len as u32;
            (*b).flags = VIRTQ_DESC_F_WRITE;
            (*b).next = 0;
            virtq_link(&mut self.vq, d0, d1);
            self.slot_of[d0] = slot as u8;
            virtq_publish(&mut self.vq, d0);
        }
        if self.busy == 0 {
            self.heard = self.now;
        }
        self.busy |= 1 << slot;
        Some(())
    }

    /// Take the answers in. `false`: one of them names no request, so nothing the device says can be believed.
    fn reap(&mut self) -> bool {
        loop {
            // SAFETY: as in `queue`.
            let Some((head, _len)) = (unsafe { virtq_poll_with_len(&mut self.vq) }) else {
                return self.vq.bad_completions == 0;
            };
            // SAFETY: as in `queue`.
            if !unsafe { virtq_reclaim_chain(&mut self.vq, head) } {
                return false;
            }
            let slot = self.slot_of[head] as usize;
            self.busy &= !(1 << slot);
            self.heard = self.now;
            // What slot 0 asks is judged by who asked. A refused commit is said once (a console that failed to show a line must not
            // print a line per failure: that line would be flipped too).
            if slot != SLOT_INIT && !self.ok(slot) {
                if self.health == (Health::Up { again: true }) {
                    return false;
                }
                if !self.warned {
                    self.warned = true;
                    kprintln!("[VIRTIO-GPU] the display refused a request (later refusals are not reported)");
                }
            }
        }
    }

    /// Start-up only, before anybody else can hold the lock: reap until `done`. `false` when the device made no progress within
    /// [`WAIT_MS`]: it is then dead.
    fn wait_until(&mut self, done: impl Fn(&Gpu) -> bool) -> bool {
        let t0 = azos_time::now();
        loop {
            if !self.reap() {
                self.dead = true;
                return false;
            }
            if done(self) {
                return true;
            }
            if azos_time::now().wrapping_sub(t0) > ticks(WAIT_MS) {
                self.dead = true;
                kprintln!("[VIRTIO-GPU] no answer in {} ms: display not used", WAIT_MS);
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn slot_bus(&self, i: usize) -> (u64, u64) {
        let base = self.slots_bus + (i * core::mem::size_of::<Slot>()) as u64;
        (base, base + core::mem::offset_of!(Slot, resp) as u64)
    }

    fn put(&mut self, i: usize, req: &[u8]) -> Option<()> {
        let (req_bus, resp_bus) = self.slot_bus(i);
        let s = &mut self.slots[i];
        s.req[..req.len()].copy_from_slice(req);
        s.resp[..p::RESP_LEN_NODATA].fill(0);
        // SAFETY: both ranges are inside the mapped slot.
        unsafe {
            self.dma.sync_for_device(s.req.as_ptr(), req.len(), Direction::ToDevice);
            self.dma.sync_for_device(s.resp.as_ptr(), p::RESP_LEN_NODATA, Direction::FromDevice);
        }
        self.queue(i, req_bus, req.len(), resp_bus, p::RESP_LEN_NODATA)
    }

    /// Done as asked, and an answer to a fenced request carries its fence: the device finished it before it answered.
    fn ok(&self, i: usize) -> bool {
        let s = &self.slots[i];
        // SAFETY: inside the mapped slot; the device wrote it.
        unsafe { self.dma.sync_for_cpu(s.resp.as_ptr(), p::RESP_LEN_NODATA, Direction::FromDevice) };
        p::resp_type(&s.resp) == Some(p::RESP_OK_NODATA) && p::fence_of(&s.resp) == p::fence_of(&s.req)
    }

    /// Queue a request whose answer is `resp_len` bytes in `big`.
    fn ask(&mut self, req: &[u8], resp_len: usize) -> Option<()> {
        let (req_bus, _) = self.slot_bus(SLOT_INIT);
        let s = &mut self.slots[SLOT_INIT];
        s.req[..req.len()].copy_from_slice(req);
        self.big.0[..resp_len].fill(0);
        // SAFETY: both ranges are inside the mapped buffers.
        unsafe {
            self.dma.sync_for_device(s.req.as_ptr(), req.len(), Direction::ToDevice);
            self.dma.sync_for_device(self.big.0.as_ptr(), resp_len, Direction::FromDevice);
        }
        self.queue(SLOT_INIT, req_bus, req.len(), self.big_bus, resp_len)?;
        self.kick();
        Some(())
    }

    /// [`Gpu::ask`] at start-up, waited for; the answer's `type`, `None` when the device did not answer.
    fn query(&mut self, req: &[u8], resp_len: usize) -> Option<u32> {
        self.ask(req, resp_len)?;
        if !self.wait_until(|g| g.busy & 1 << SLOT_INIT == 0) {
            return None;
        }
        // SAFETY: inside the mapped buffer.
        unsafe { self.dma.sync_for_cpu(self.big.0.as_ptr(), resp_len, Direction::FromDevice) };
        p::resp_type(&self.big.0)
    }

    fn command(&mut self, what: &'static str, req: &[u8]) -> Result<(), GpuError> {
        self.put(SLOT_INIT, req).ok_or(GpuError::Command(what))?;
        self.kick();
        if !self.wait_until(|g| g.busy & 1 << SLOT_INIT == 0) || !self.ok(SLOT_INIT) {
            return Err(GpuError::Command(what));
        }
        Ok(())
    }

    fn kick(&self) {
        if let Some(l) = &self.link {
            l.notify(CONTROLQ);
        }
    }

    fn free_commit(&self) -> Option<usize> {
        if self.vq.free_count < 4 {
            return None;
        }
        (0..COMMITS_IN_FLIGHT).find(|&k| self.busy & commit_slots(k) == 0)
    }

    /// Commit `r` of the framebuffer, which holds every flip up to `ticket`: queue a transfer and a flush behind one doorbell and
    /// return.
    fn commit(&mut self, r: Rect, ticket: u64) -> Commit {
        let Some(fb) = self.fb else { return Commit::Sent };
        let (x1, y1) = (r.x.saturating_add(r.w).min(fb.width), r.y.saturating_add(r.h).min(fb.height));
        if r.x >= x1 || r.y >= y1 {
            self.covered = self.covered.max(ticket);
            return Commit::Sent;
        }
        let r = Rect { x: r.x, y: r.y, w: x1 - r.x, h: y1 - r.y };
        let offset = r.y as u64 * fb.stride as u64 + r.x as u64 * p::BYTES_PER_PIXEL as u64;
        let Some(k) = self.free_commit() else { return Commit::Full };
        // A non-coherent device reads RAM: write back the rows it will copy.
        if !self.dma.coherent() {
            for row in r.y..r.y + r.h {
                let at = fb.va + row as usize * fb.stride as usize + (r.x * p::BYTES_PER_PIXEL) as usize;
                // SAFETY: inside the framebuffer.
                unsafe {
                    self.dma.sync_for_device(at as *const u8, (r.w * p::BYTES_PER_PIXEL) as usize, Direction::ToDevice)
                };
            }
        }
        self.fence += 1;
        // Both fit: `free_commit` checked four descriptors and the two slots.
        let _ = self.put(1 + 2 * k, &p::transfer_to_host_2d(RESOURCE, r, offset));
        let _ = self.put(2 + 2 * k, &p::fenced(p::resource_flush(RESOURCE, r), self.fence));
        self.before[k] = self.covered;
        self.covered = self.covered.max(ticket);
        self.kick();
        Commit::Sent
    }

    /// The newest ticket everything up to which the device has finished with.
    fn finished(&self) -> u64 {
        (0..COMMITS_IN_FLIGHT).filter(|&k| self.busy & commit_slots(k) != 0).map(|k| self.before[k]).min().unwrap_or(self.covered)
    }

    /// The requests that make a scanout of `fb`, which the device must take in this order.
    fn setup(fb: &Fb) -> (([u8; p::LEN_CREATE_2D], [u8; p::LEN_ATTACH_BACKING_1], [u8; p::LEN_SET_SCANOUT]), [&'static str; 3]) {
        (
            (
                p::resource_create_2d(RESOURCE, p::FORMAT_B8G8R8X8, fb.width, fb.height),
                p::resource_attach_backing_1(RESOURCE, fb.bus, fb.bytes),
                p::set_scanout(SCANOUT, RESOURCE, fb.whole()),
            ),
            ["create_2d", "attach_backing", "set_scanout"],
        )
    }

    /// Everything after the queue exists and the buffers are mapped: start the device, learn the mode, create the resource and
    /// show it.
    fn start(&mut self) -> Result<(), GpuError> {
        // SAFETY: the queue is set up. Nobody takes an interrupt yet.
        unsafe { virtq_set_avail_flags(&mut self.vq, VIRTQ_AVAIL_F_NO_INTERRUPT) };

        let info = if self.query(&p::get_display_info(), p::RESP_LEN_DISPLAY_INFO).is_some() {
            p::parse_display_info(&self.big.0)
        } else {
            return Err(GpuError::Command("get_display_info"));
        };
        let edid = self.accepted & WANTED != 0;
        let from_edid = if edid && self.query(&p::get_edid(SCANOUT), p::RESP_LEN_EDID).is_some() {
            if let Some(blob) = p::edid_blob(&self.big.0) {
                self.edid[..blob.len()].copy_from_slice(blob);
                self.edid_len = blob.len();
            }
            p::parse_edid(&self.big.0)
        } else if self.dead {
            return Err(GpuError::Command("get_edid"));
        } else {
            None
        };
        let mode = p::choose_mode(from_edid, info);

        let stride = mode.width * p::BYTES_PER_PIXEL;
        let bytes = stride as usize * mode.height as usize;
        let page = azos_arch::PAGE_SIZE;
        let pages = (bytes + page - 1) / page;
        let phys = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, pages * page).ok_or(GpuError::NoMemory)? as usize;
        // A refusal from here on leaves the frames with the driver, as every ring page of this crate is left on a failed bring-up
        // (once, at boot).
        let bus = self.dma.map_phys(phys as u64, pages * page, Direction::ToDevice).map_err(|_| GpuError::Dma)?;
        let fb = Fb {
            phys: phys as u64,
            bus,
            bytes: (pages * page) as u32,
            va: super::dma_page_ptr(phys),
            width: mode.width,
            height: mode.height,
            stride,
            hz: mode.hz,
        };
        // A device that refuses a step may already hold the backing.
        let ((create, attach, show), names) = Gpu::setup(&fb);
        self.command(names[0], &create)?;
        self.command(names[1], &attach)?;
        self.command(names[2], &show)?;
        self.fb = Some(fb);
        // The first frame: black, from the zeroed pages. The queue is empty.
        self.now = azos_time::now();
        self.commit(fb.whole(), 0);
        Ok(())
    }

    // ---- A lost device ----

    fn down(&mut self) {
        let wait = (RETRY_MS << self.tries.min(16)).min(RETRY_MAX_MS);
        self.tries = self.tries.saturating_add(1);
        self.health = Health::Down(self.now + ticks(wait));
    }

    /// Ask for a reset. The rings and the buffers stay the device's until it confirms.
    fn ask_reset(&mut self) {
        if let Some(l) = &self.link {
            l.write_status(0);
        }
        self.health = Health::Resetting(self.now);
    }

    /// One look at a device that is not up.
    fn mend(&mut self, ticket: u64) {
        match self.health {
            Health::Up { .. } => {}
            Health::Resetting(since) => {
                if self.link.as_ref().is_some_and(|l| l.read_status() == 0) {
                    if !self.program(ticket) {
                        self.down();
                    }
                } else if self.now.saturating_sub(since) > ticks(WAIT_MS) {
                    self.down();
                }
            }
            Health::Down(at) if self.now >= at => self.ask_reset(),
            Health::Down(_) => {}
        }
    }

    /// The device is reset: give it the queue, the resource and the whole framebuffer again, without waiting for any of it.
    fn program(&mut self, ticket: u64) -> bool {
        let (Some(link), Some(fb)) = (self.link, self.fb) else { return false };
        self.busy = 0;
        self.vq.bad_completions = 0;
        let same = begin_reset(&link, self.dma.translated()).is_some_and(|f| f == self.accepted);
        // SAFETY: the device is reset, so nothing but this reads the rings.
        if !same || unsafe { virtq_reprogram(&link, CONTROLQ, &mut self.vq) }.is_err() {
            return false;
        }
        self.set_irq(self.irq_on);
        link.driver_ok();
        let ((create, attach, show), _) = Gpu::setup(&fb);
        self.before = [self.covered; COMMITS_IN_FLIGHT];
        self.health = Health::Up { again: true };
        self.put(SLOTS_AGAIN[0], &create).is_some()
            && self.put(SLOTS_AGAIN[1], &attach).is_some()
            && self.put(SLOTS_AGAIN[2], &show).is_some()
            && self.commit(fb.whole(), ticket) == Commit::Sent
    }

    fn set_irq(&mut self, on: bool) {
        self.irq_on = on;
        // SAFETY: the queue is set up.
        unsafe { virtq_set_avail_flags(&mut self.vq, if on { 0 } else { VIRTQ_AVAIL_F_NO_INTERRUPT }) };
    }
}

/// [`begin`] of a device that has already read back status 0: the features it accepted.
fn begin_reset(link: &Link, translated: bool) -> Option<u64> {
    link.handshake(true, WANTED, translated).ok().map(|f| f.accepted)
}

// ---- The display, from any context ----

/// How far the display is, without the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The newest [`flip`] ticket the device has finished with.
    pub done: u64,
    /// The kernel's tick when that was seen.
    pub at: u64,
    pub lost: bool,
}

impl Display {
    const fn new() -> Display {
        Display {
            gpu: SpinLock::new(Gpu::new()),
            s: Shared {
                damage: Damage::new(),
                flips: AtomicU64::new(0),
                done: AtomicU64::new(0),
                done_at: AtomicU64::new(0),
                lost: AtomicBool::new(false),
                poke: AtomicBool::new(false),
                news: AtomicBool::new(false),
                irq: AtomicBool::new(false),
                watched: AtomicBool::new(false),
            },
        }
    }

    fn lose(&self, g: &mut Gpu, why: &str) {
        if !self.s.lost.swap(true, SeqCst) {
            kerr!("[VIRTIO-GPU] {}: display lost, resetting it", why);
        }
        self.s.news.store(true, SeqCst);
        // What was in flight is not shown: the picture that brings the display back covers it.
        g.covered = self.s.done.load(SeqCst);
        if g.health == (Health::Up { again: true }) {
            g.down();
        } else {
            g.ask_reset();
        }
    }

    /// With the lock: take the answers, notice a silence, mend, commit what is pending, and beat when `beat_ms` says so.
    /// Whether damage was left for want of room, and the milliseconds to the next look (`None`: nothing to look for).
    fn pass(&self, g: &mut Gpu, now: u64, beat_ms: Option<u32>) -> (bool, Option<u64>) {
        if g.fb.is_none() || g.dead {
            // An absent display drops the damage.
            let _ = self.s.damage.take();
            return (false, None);
        }
        g.now = now;
        // Read before the damage is taken: a flip numbered by now has added its rectangle.
        g.mend(self.s.flips.load(SeqCst));
        if let Health::Up { again } = g.health {
            if !g.reap() {
                self.lose(g, if again { "it refused its set-up" } else { "an answer names no request" });
            } else if g.busy != 0 && now.saturating_sub(g.heard) > ticks(WAIT_MS) {
                self.lose(g, "no answer");
            } else {
                if again && g.busy == 0 {
                    g.health = Health::Up { again: false };
                    g.tries = 0;
                    self.s.lost.store(false, SeqCst);
                    self.s.news.store(true, SeqCst);
                    kprintln!("[VIRTIO-GPU] display back");
                }
                let done = g.finished();
                if done > self.s.done.load(SeqCst) {
                    self.s.done_at.store(now, SeqCst);
                    self.s.done.store(done, SeqCst);
                    self.s.news.store(true, SeqCst);
                }
            }
        }
        let again = match g.health {
            Health::Up { again } => again,
            Health::Down(at) => return (true, Some(ms_until(at, now))),
            Health::Resetting(_) => return (true, Some(LOOK_MS)),
        };
        let mut left = false;
        while !again {
            let ticket = self.s.flips.load(SeqCst);
            let Some(r) = self.s.damage.take() else { break };
            if g.commit(r, ticket) == Commit::Full {
                // Still to show: back into the damage, merged with whatever was added meanwhile, for the next completion.
                self.s.damage.add(r);
                left = true;
                break;
            }
        }
        left |= again;
        let beat = beat_ms.filter(|&b| b != 0).map(|b| g.heard + ticks(u64::from(b)));
        if g.busy == 0 && beat.is_some_and(|at| now >= at) {
            let _ = g.ask(&p::get_display_info(), p::RESP_LEN_DISPLAY_INFO);
        }
        let irq = self.s.irq.load(SeqCst);
        let want = irq && (left || self.s.watched.load(SeqCst));
        if want != g.irq_on {
            g.set_irq(want);
            fence(SeqCst);
            // SAFETY: the queue is set up. An answer from before the interrupt was asked for raises none.
            if want && unsafe { virtq_has_used(&g.vq) } {
                self.s.poke.store(true, SeqCst);
            }
        }
        let next = if g.busy != 0 {
            let silent = ms_until(g.heard + ticks(WAIT_MS) + 1, now);
            Some(if irq { silent } else { LOOK_MS })
        } else {
            beat.map(|at| ms_until(at, now))
        };
        (left, next)
    }

    /// [`Display::pass`], if nobody else is at it ([`Busy`]: the holder does it, and may not be done yet); looks again after it lets go, so what came while the lock was held is not left
    /// behind.
    ///
    /// The two fences are the two halves of one handshake: whoever brings something leaves it and then looks at the lock; the
    /// holder releases the lock and then looks for it. Without a full fence in each pair both can look first and miss the other.
    fn work(&self, beat_ms: Option<u32>) -> Result<Option<u64>, Busy> {
        loop {
            fence(SeqCst);
            let Some(mut g) = self.gpu.try_lock() else { return Err(Busy) };
            self.s.poke.store(false, SeqCst);
            let (left, next) = self.pass(&mut g, azos_time::now(), beat_ms);
            drop(g);
            fence(SeqCst);
            if !self.s.poke.load(SeqCst) && (left || !self.s.damage.pending()) {
                return Ok(next);
            }
        }
    }

    fn flip(&self, r: Rect, may_wait: bool) -> u64 {
        self.s.damage.add(r);
        let ticket = self.s.flips.fetch_add(1, SeqCst) + 1;
        let _ = self.work(None);
        // Nothing will tell when there is room: look, with the lock free between two looks.
        if may_wait && !self.s.irq.load(SeqCst) {
            let t0 = azos_time::now();
            while self.s.damage.pending() && !self.s.lost.load(SeqCst) && azos_time::now().wrapping_sub(t0) <= ticks(WAIT_MS) + 1 {
                core::hint::spin_loop();
                let _ = self.work(None);
            }
        }
        ticket
    }

    fn service(&self, beat_ms: Option<u32>) -> Option<u64> {
        self.s.watched.store(beat_ms.is_some(), SeqCst);
        self.work(beat_ms).unwrap_or(Some(LOOK_MS)).filter(|_| beat_ms.is_some())
    }

    fn progress(&self) -> Progress {
        // `done` first: `at` is then its time or a later one's.
        let done = self.s.done.load(SeqCst);
        Progress { done, at: self.s.done_at.load(SeqCst), lost: self.s.lost.load(SeqCst) }
    }

    /// An interrupt of the device: whether [`Display::progress`] moved, or is about to by another's hand, who tells nobody.
    fn interrupt(&self) -> bool {
        self.s.poke.store(true, SeqCst);
        self.work(None).is_err() | self.s.news.swap(false, SeqCst)
    }
}

/// Show the rectangle `x, y, w, h` (pixels) of the framebuffer; the hook `azos_fb::set_flip` registers, any context. The ticket
/// [`progress`] counts by. `may_wait`: the caller is a task that can look for room (at most [`WAIT_MS`]) on a device without an
/// interrupt; the panic screen passes `false`.
pub fn flip(x: u32, y: u32, w: u32, h: u32, may_wait: bool) -> u64 {
    DISPLAY.flip(Rect { x, y, w, h }, may_wait)
}

/// One look by a task that watches the display, `Some(beat)`: the milliseconds a still display may go unasked (0: it is never
/// asked). The answer is how many milliseconds from now to look again. `None`: nobody watches any more.
pub fn service(beat_ms: Option<u32>) -> Option<u64> {
    DISPLAY.service(beat_ms)
}

pub fn progress() -> Progress {
    DISPLAY.progress()
}

// ---- Interrupts ----

static MMIO_BASE: AtomicUsize = AtomicUsize::new(0);
static IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
/// The vector's token (`MsiRoute::isr_token`), or `u32::MAX`.
static MSI_TOKEN: AtomicU32 = AtomicU32::new(u32::MAX);

/// The virtio-mmio window the device is on, once up.
pub fn mmio_window() -> Option<usize> {
    Some(MMIO_BASE.load(Ordering::Acquire)).filter(|&b| b != 0)
}

/// Take completions by interrupt on `line` from now on. Call before the interrupt controller enables it; the device's pending
/// interrupt is acknowledged here.
pub fn set_irq_line(line: u32) -> bool {
    let Some(base) = mmio_window() else { return false };
    // SAFETY: the device's mapped virtio-mmio window.
    unsafe { mmio_ack_irq(base as *mut u32) };
    IRQ_LINE.store(line, Ordering::Release);
    DISPLAY.s.irq.store(true, SeqCst);
    true
}

/// Undo [`set_irq_line`]: the interrupt controller refused to enable the line.
pub fn irq_line_off() {
    DISPLAY.s.irq.store(false, SeqCst);
    IRQ_LINE.store(u32::MAX, Ordering::Release);
}

/// The interrupt handler's arm for `line`: `None` when it is not this device's; otherwise it is acknowledged, its answers are
/// taken, and `true` says that [`progress`] moved. Never waits for a lock.
pub fn irq(line: u32) -> Option<bool> {
    if line != IRQ_LINE.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: as in `set_irq_line`.
    unsafe { mmio_ack_irq(MMIO_BASE.load(Ordering::Acquire) as *mut u32) };
    Some(DISPLAY.interrupt())
}

/// The device no longer answers for its vector: its identity goes back to the pool.
#[cfg(all(feature = "pci", target_os = "none"))]
fn disarm() {
    MSI_TOKEN.store(u32::MAX, Ordering::Release);
}

/// The vector the device's completions come on, when it has one.
pub fn msi_token() -> Option<u32> {
    Some(MSI_TOKEN.load(Ordering::Acquire)).filter(|&t| t != u32::MAX)
}

/// [`irq`] of the virtio-pci vector the interrupt controller reports as `token`.
pub fn msi_irq(token: u32) -> Option<bool> {
    (token != u32::MAX && token == MSI_TOKEN.load(Ordering::Acquire)).then(|| DISPLAY.interrupt())
}

// ---- Bring-up ----

/// Map the driver's buffers through `dma` and fill in `g.slots_bus` and `g.big_bus`.
fn map_buffers(g: &mut Gpu, dma: Dma) -> Result<(), GpuError> {
    g.dma = dma;
    g.slots_bus = dma
        .map(g.slots.as_ptr(), core::mem::size_of_val(&g.slots), Direction::Bidirectional)
        .map_err(|_| GpuError::Dma)?;
    g.big_bus = dma
        .map(&raw const g.big, core::mem::size_of::<Big>(), Direction::Bidirectional)
        .map_err(|_| GpuError::Dma)?;
    Ok(())
}

/// Negotiate, map, give the device its queue and start it, whichever transport carries it.
fn bring_up(g: &mut Gpu, link: Link, dma: Dma) -> Result<(), GpuError> {
    g.accepted = begin(&link, WANTED, dma.translated()).map_err(|_| GpuError::Features)?.accepted;
    map_buffers(g, dma)?;
    // SAFETY: queue 0 of that device; `dma` maps its rings.
    unsafe { virtq_init_sized(&link, CONTROLQ, &mut g.vq, CONTROL_ENTRIES, &dma) }.map_err(|()| GpuError::Queue)?;
    dma.enable().map_err(|_| GpuError::Dma)?;
    g.link = Some(link);
    link.driver_ok();
    g.start()
}

fn said(at: core::fmt::Arguments<'_>, g: &Gpu, r: Result<(), GpuError>) -> Result<(), GpuError> {
    match (r, g.fb) {
        (Ok(()), Some(fb)) => kprintln!("[VIRTIO-GPU] {}: {}x{} at {} Hz, 2D scanout", at, fb.width, fb.height, fb.hz),
        (Err(e), _) => kprintln!("[VIRTIO-GPU] {} not used: {:?}", at, e),
        (Ok(()), None) => {}
    }
    r
}

/// Bring up the virtio-gpu device whose virtio-mmio transport is at `base`, when the hardware bus binds `virtio-gpu` to it,
/// before the framebuffer is registered.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn init_at(_base: usize) -> Result<(), ()> {
    Err(())
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn init_at(base: usize) -> Result<(), ()> {
    let mut g = DISPLAY.gpu.lock();
    let r = init_mmio(&mut g, base);
    if r.is_ok() {
        MMIO_BASE.store(base, Ordering::Release);
    }
    said(format_args!("virtio-mmio {:#x}", base), &g, r).map_err(|_| ())
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
fn init_mmio(g: &mut Gpu, base: usize) -> Result<(), GpuError> {
    if g.link.is_some() {
        return Err(GpuError::Busy);
    }
    let mut vdev = VirtioDev::zeroed();
    // SAFETY: `base` is a populated virtio-mmio window the bus enumerated.
    if unsafe { probe(base, &mut vdev) }.is_err() || vdev.device_id != VIRTIO_DEV_GPU {
        return Err(GpuError::NotGpu);
    }
    // virtio-gpu has no legacy interface, and QEMU's virtio-mmio is legacy (version 1) unless started with `-global
    // virtio-mmio.force-legacy=false`.
    if vdev.version == 1 {
        return Err(GpuError::Legacy);
    }
    bring_up(g, Link::Mmio(vdev), Dma::mmio(base))
}

/// Bring up the virtio-gpu PCI function `info` (`1af4:1050`, modern transport): its BARs are assigned from `window` and mapped,
/// and the control queue signals the MSI-X vector `route` gives. Without one it is polled.
#[cfg(all(feature = "pci", target_os = "none"))]
pub fn init_pci<C, R>(
    cfg: &mut C,
    info: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut R,
) -> Result<(), GpuError>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{open, route_one, settle, Lease, SelftestError};
    let mut g = DISPLAY.gpu.lock();
    if g.link.is_some() {
        return said(format_args!("virtio-pci {}", info.bdf), &g, Err(GpuError::Busy));
    }
    if info.vendor != 0x1af4 || info.device != p::PCI_DEVICE {
        return Err(GpuError::NotGpu);
    }
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(&disarm);
    let r = open(cfg, info, window).map_err(GpuError::Pci).and_then(|o| {
        let (mut dev, dma) = (o.dev, Dma::pci(info.bdf.requester_id()));
        let r = dev
            .keep_doorbells(1)
            .then_some(())
            .ok_or(SelftestError::NoVirtioCaps)
            .and_then(|()| route_one(cfg, info, &o.bars, &mut *lease, &dma))
            .map_err(GpuError::Pci)
            .and_then(|token| {
                if token.is_some() {
                    dev.queue_vector = 0;
                    lease.running();
                }
                bring_up(&mut g, Link::Pci(dev), dma).map(|()| token)
            });
        if r.is_err() && !dev.give_up(cfg, info, &azos_time::Timebase) {
            kerr!("[VIRTIO-GPU] {}: the device did not confirm its reset", info.bdf);
        }
        r
    });
    settle(&mut lease, cfg, info, r.is_ok());
    if let Ok(Some(token)) = r {
        MSI_TOKEN.store(token, Ordering::Release);
        DISPLAY.s.irq.store(true, SeqCst);
    }
    said(format_args!("virtio-pci {}", info.bdf), &g, r.map(|_| ()))
}

// The driver against a device simulated in host memory: rings, buffers and the virtio-mmio registers. The interrupt, the
// bring-up and the picture are covered by the QEMU rows.
#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{DmaPages, VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem, VIRTQ_DESC_F_NEXT};
    use azos_virtio_proto::{VIRTIO_MMIO_DEVICE_FEATURES, VIRTIO_MMIO_QUEUE_NUM_MAX, VIRTIO_MMIO_STATUS};

    /// Three pages of the queue, as the driver allocates them: a reset clears them whole.
    fn queue(num: u16) -> Virtq {
        let page = || Box::leak(Box::new(DmaPages::new([0u8; azos_arch_api::PAGE_SIZE]))).as_mut_ptr();
        let mut vq = Virtq::zeroed();
        vq.desc = page().cast();
        vq.avail = page().cast();
        vq.used = page().cast();
        vq.num = num;
        super::super::init_free_list(&mut vq, num);
        vq
    }

    /// Registers that keep what is written. Both feature words read the same: EDID in the first, version 1 in the second.
    fn registers() -> *mut u32 {
        let regs = Box::leak(Box::new([0u32; 1024]));
        regs[VIRTIO_MMIO_DEVICE_FEATURES as usize / 4] = 0b11;
        regs[VIRTIO_MMIO_QUEUE_NUM_MAX as usize / 4] = 16;
        regs.as_mut_ptr()
    }

    fn display() -> Box<Display> {
        let d = Box::new(Display::new());
        {
            let mut g = d.gpu.lock();
            g.vq = queue(16);
            let px = Box::leak(vec![0u8; 64 * 32 * 4].into_boxed_slice());
            let pa = px.as_ptr() as u64;
            g.fb = Some(Fb { phys: pa, bus: pa, bytes: 64 * 32 * 4, va: pa as usize, width: 64, height: 32, stride: 256, hz: 60 });
            g.slots_bus = g.slots.as_ptr() as u64;
            g.big_bus = (&raw const g.big) as u64;
            let link = Link::Mmio(VirtioDev { base: registers(), device_id: VIRTIO_DEV_GPU, version: 2 });
            g.accepted = begin_reset(&link, false).expect("the features");
            link.driver_ok();
            g.link = Some(link);
        }
        d
    }

    fn at(x: u32) -> Rect {
        Rect { x, y: 0, w: 1, h: 1 }
    }

    /// A tick `ms` from now.
    fn after(ms: u64) -> u64 {
        azos_time::now() + ticks(ms)
    }

    fn look(d: &Display, now: u64, beat_ms: Option<u32>) -> Option<u64> {
        d.pass(&mut d.gpu.lock(), now, beat_ms).1
    }

    fn status(d: &Display) -> u32 {
        d.gpu.lock().link.unwrap().read_status()
    }

    #[derive(Clone, Copy)]
    struct Dev {
        desc: *mut VirtqDesc,
        avail: *const VirtqAvail,
        used: *mut VirtqUsed,
        num: u16,
        seen: u16,
    }
    // SAFETY: the rings are leaked host memory the test hands to one thread at a time.
    unsafe impl Send for Dev {}

    impl Dev {
        fn of(vq: &Virtq) -> Dev {
            Dev { desc: vq.desc, avail: vq.avail, used: vq.used, num: vq.num, seen: 0 }
        }

        fn published(&self) -> u16 {
            // SAFETY: the leaked avail ring.
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*self.avail).idx)) }
        }

        /// Answer everything published.
        fn step(&mut self, answer: &dyn Fn(u32) -> u32) -> Vec<Vec<u8>> {
            self.step_n(usize::MAX, answer)
        }

        /// Answer the next `most` requests: the type `answer` gives, and the request's fence.
        fn step_n(&mut self, most: usize, answer: &dyn Fn(u32) -> u32) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            // SAFETY: the pointers are the leaked rings and the slots the driver queued.
            unsafe {
                let idx = self.published();
                // The device reads ring entries and requests after the index that published them, as the driver reads the used ring.
                fence(Ordering::Acquire);
                while self.seen != idx && out.len() < most {
                    let head = core::ptr::addr_of!((*self.avail).ring[(self.seen % self.num) as usize]).read_unaligned() as usize;
                    let d0 = self.desc.add(head);
                    let (addr, len, flags, next) = (
                        core::ptr::addr_of!((*d0).addr).read_unaligned(),
                        core::ptr::addr_of!((*d0).len).read_unaligned(),
                        core::ptr::addr_of!((*d0).flags).read_unaligned(),
                        core::ptr::addr_of!((*d0).next).read_unaligned(),
                    );
                    assert_eq!(flags, VIRTQ_DESC_F_NEXT, "request: device-readable, chained");
                    let req = core::slice::from_raw_parts(addr as *const u8, len as usize).to_vec();
                    let d1 = self.desc.add(next as usize);
                    assert_eq!(core::ptr::addr_of!((*d1).flags).read_unaligned(), VIRTQ_DESC_F_WRITE, "answer: device-writable");
                    let resp = core::ptr::addr_of!((*d1).addr).read_unaligned() as *mut u8;
                    core::ptr::copy_nonoverlapping(req.as_ptr(), resp, 16);
                    let ty = answer(le32(&req, 0));
                    core::ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), resp, 4);
                    self.used(head);
                    out.push(req);
                    self.seen = self.seen.wrapping_add(1);
                }
            }
            out
        }

        fn used(&self, id: usize) {
            // SAFETY: the leaked used ring, one writer.
            unsafe {
                let u = core::ptr::addr_of_mut!((*self.used).idx);
                let at = core::ptr::read_volatile(u);
                core::ptr::addr_of_mut!((*self.used).ring[(at % self.num) as usize])
                    .write_unaligned(VirtqUsedElem { id: id as u32, len: 24 });
                // Written before the index that hands them over: a weakly ordered host could show the driver the new index over a stale entry.
                fence(Ordering::Release);
                core::ptr::write_volatile(u, at.wrapping_add(1));
            }
        }
    }

    const OK: fn(u32) -> u32 = |ty| if ty == p::CMD_GET_DISPLAY_INFO { p::RESP_OK_DISPLAY_INFO } else { p::RESP_OK_NODATA };

    fn device(d: &Display) -> Dev {
        Dev::of(&d.gpu.lock().vq)
    }

    fn le32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }

    fn kinds(reqs: &[Vec<u8>]) -> Vec<u32> {
        reqs.iter().map(|r| le32(r, 0)).collect()
    }

    fn rect(b: &[u8]) -> [u32; 4] {
        [le32(b, 24), le32(b, 28), le32(b, 32), le32(b, 36)]
    }

    #[test]
    fn commit_ends_in_fenced_flush() {
        // Canary: a swapped pair (flush before the copy), a wrong offset or a rectangle not cut to the screen shows stale or
        // garbage pixels.
        let d = display();
        let mut dev = device(&d);
        let mut g = d.gpu.lock();
        g.commit(Rect { x: 4, y: 2, w: 8, h: 3 }, 1);
        let reqs = dev.step(&OK);
        assert_eq!(kinds(&reqs), [p::CMD_TRANSFER_TO_HOST_2D, p::CMD_RESOURCE_FLUSH]);
        assert_eq!((rect(&reqs[0]), rect(&reqs[1])), ([4, 2, 8, 3], [4, 2, 8, 3]));
        assert_eq!(u64::from_le_bytes(reqs[0][40..48].try_into().unwrap()), 2 * 256 + 4 * 4, "byte offset of the first pixel");
        assert_eq!((le32(&reqs[0], 48), le32(&reqs[1], 40)), (RESOURCE, RESOURCE));
        assert_eq!((p::fence_of(&reqs[0]), p::fence_of(&reqs[1])), (None, Some(1)), "the flush answers when it is done");
        assert_eq!(g.busy, 0b110, "both slots of the first commit are out");
        assert_eq!(g.vq.free_count, 12);
        assert!(g.reap());
        assert_eq!((g.busy, g.vq.free_count, g.warned), (0, 16, false), "answered: slots and descriptors are back");
    }

    #[test]
    fn a_rectangle_is_cut_to_the_framebuffer() {
        let d = display();
        let mut dev = device(&d);
        let mut g = d.gpu.lock();
        g.commit(Rect { x: 60, y: 30, w: 100, h: 100 }, 1);
        assert_eq!(rect(&dev.step(&OK)[0]), [60, 30, 4, 2]);
        g.commit(Rect { x: 64, y: 0, w: 5, h: 5 }, 2);
        g.commit(Rect { x: 0, y: 32, w: 5, h: 5 }, 3);
        g.commit(Rect { x: 1, y: 1, w: 0, h: 5 }, 4);
        assert!(dev.step(&OK).is_empty(), "nothing on screen, nothing queued");
        assert!(g.reap());
        assert_eq!(g.finished(), 4, "and nothing to wait for");
    }

    /// The buffers the device may write sit on pages that hold no queue state (`link`, `posted`, the lock, the counters).
    ///
    /// **Canary.** Store `slots` or `big` without `DmaPages`: they share a page with the queue.
    #[test]
    fn buffers_own_their_pages() {
        let d = display();
        let g = d.gpu.lock();
        let base = &*g as *const Gpu as usize;
        let state = [
            (&g.vq as *const Virtq as usize, core::mem::size_of::<Virtq>()),
            (&g.busy as *const u16 as usize, core::mem::size_of::<u16>()),
            (&g.slot_of as *const _ as usize, core::mem::size_of_val(&g.slot_of)),
            (&g.edid as *const _ as usize, core::mem::size_of_val(&g.edid)),
            (&g.link as *const _ as usize, core::mem::size_of_val(&g.link)),
            (&g.before as *const _ as usize, core::mem::size_of_val(&g.before)),
        ];
        for (b, len) in [(g.slots.as_ptr() as usize, core::mem::size_of_val(&g.slots)), (&raw const g.big as usize, core::mem::size_of_val(&g.big))] {
            assert_eq!(b % azos_arch_api::PAGE_SIZE, 0, "a buffer starts on a page");
            assert!(b >= base && b + len <= base + core::mem::size_of::<Gpu>());
            for (a, alen) in state {
                assert!(!super::super::share_a_page(b, len, a, alen), "buffer {b:#x} shares a page with state at {a:#x}");
            }
        }
    }

    #[test]
    fn concurrent_commits_use_distinct_slots() {
        let d = display();
        let mut dev = device(&d);
        let mut g = d.gpu.lock();
        for k in 0..COMMITS_IN_FLIGHT as u32 {
            assert_eq!(g.commit(at(k), 1), Commit::Sent);
        }
        assert_eq!(g.commit(at(9), 1), Commit::Full);
        let reqs = dev.step(&OK);
        assert_eq!(reqs.len(), 2 * COMMITS_IN_FLIGHT);
        for (k, pair) in reqs.chunks(2).enumerate() {
            assert_eq!((le32(&pair[0], 24), le32(&pair[1], 24)), (k as u32, k as u32));
        }
        assert_eq!((g.busy, g.vq.free_count), (0b1_1111_1110, 0), "the queue is full");
    }

    /// The fifth flip leaves its rectangle and the lock free. The interrupt that makes room shows it, with what came after.
    #[test]
    fn full_queue_waits_unlocked() {
        let d = display();
        d.s.irq.store(true, SeqCst);
        let mut dev = device(&d);
        (0..6).for_each(|x| assert_eq!(d.flip(at(x), true), u64::from(x) + 1));
        assert_eq!(dev.published(), 8, "four commits");
        assert!(d.gpu.try_lock().is_some() && d.s.damage.pending());
        assert!(d.gpu.lock().irq_on, "room will be told");
        dev.step(&OK);
        assert!(d.interrupt(), "the first four are shown");
        assert_eq!(d.progress().done, 4);
        let reqs = dev.step(&OK);
        assert_eq!((reqs.len(), rect(&reqs[0])), (2, [4, 0, 2, 1]), "the fifth and the sixth, together");
        assert!(d.interrupt());
        assert_eq!((d.progress().done, d.s.damage.pending()), (6, false));
        assert!(!d.interrupt(), "nothing new");
    }

    /// Without an interrupt a task that may wait sees its rectangle taken.
    #[test]
    fn polled_flip_waits_for_room() {
        let d = display();
        let mut dev = device(&d);
        for x in 0..4 {
            d.flip(at(x), true);
        }
        d.flip(at(5), false);
        assert!(d.s.damage.pending(), "who may not wait leaves it");
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert_eq!(dev.step(&OK).len(), 8);
            dev
        });
        d.flip(at(6), true);
        assert!(!d.s.damage.pending());
        let mut dev = t.join().unwrap();
        assert_eq!(rect(&dev.step(&OK)[0]), [5, 0, 2, 1]);
    }

    /// Shown up to a ticket: everything before it is answered too, in whatever order the answers come.
    #[test]
    fn progress_follows_the_oldest() {
        let d = display();
        let mut dev = device(&d);
        for x in 0..3 {
            d.flip(at(x), false);
        }
        assert_eq!(d.progress(), Progress { done: 0, at: 0, lost: false });
        // SAFETY: the leaked rings.
        let heads: Vec<usize> = (0..6).map(|i| unsafe { (*dev.avail).ring[i] } as usize).collect();
        dev.step_n(1, &OK);
        look(&d, after(0), None);
        assert_eq!(d.progress().done, 0, "a transfer alone shows nothing");
        dev.used(heads[2]);
        dev.used(heads[3]);
        look(&d, after(0), None);
        assert_eq!(d.progress().done, 0, "the second is done, the first is not");
        dev.used(heads[1]);
        let now = after(3);
        look(&d, now, None);
        assert_eq!(d.progress(), Progress { done: 2, at: now, lost: false });
        dev.used(heads[4]);
        dev.used(heads[5]);
        look(&d, after(0), None);
        assert_eq!(d.progress().done, 3);
    }

    /// Whoever holds the lock does what came meanwhile.
    #[test]
    fn held_lock_loses_nothing() {
        let d = display();
        let mut dev = device(&d);
        let held = d.gpu.lock();
        assert_eq!(d.flip(at(1), false), 1);
        assert_eq!(d.service(Some(1000)), Some(LOOK_MS), "look again soon");
        assert!(d.interrupt(), "whoever waits looks for itself");
        drop(held);
        assert_eq!(dev.published(), 0);
        assert!(d.work(None).is_ok());
        assert_eq!(dev.step(&OK).len(), 2);
    }

    #[test]
    fn interrupts_only_when_watched() {
        let d = display();
        d.s.irq.store(true, SeqCst);
        // SAFETY: the leaked avail ring.
        let flags = || unsafe { (*d.gpu.lock().vq.avail).flags };
        d.gpu.lock().set_irq(false);
        d.flip(at(0), false);
        assert_eq!(flags(), VIRTQ_AVAIL_F_NO_INTERRUPT, "nobody asks when a line of text is shown");
        d.service(Some(1000));
        assert_eq!(flags(), 0);
        assert_eq!(d.service(None), None);
        assert_eq!(flags(), VIRTQ_AVAIL_F_NO_INTERRUPT);
    }

    /// A still picture on a live display costs one request a beat, and only while somebody watches.
    #[test]
    fn still_display_is_asked() {
        let d = display();
        d.s.irq.store(true, SeqCst);
        let mut dev = device(&d);
        d.gpu.lock().heard = azos_time::now();
        assert!(look(&d, after(900), Some(1000)).is_some_and(|ms| (90..=101).contains(&ms)), "a tenth of the beat left");
        look(&d, after(5000), None);
        assert_eq!(look(&d, after(5000), Some(0)), None);
        assert_eq!(dev.published(), 0);
        assert!(look(&d, after(1001), Some(1000)).is_some_and(|ms| ms > 1), "the answer is waited for");
        look(&d, after(1500), Some(1000));
        assert_eq!(kinds(&dev.step(&OK)), [p::CMD_GET_DISPLAY_INFO], "once");
        look(&d, after(0), Some(1000));
        assert!(!d.progress().lost);
        let g = d.gpu.lock();
        assert_eq!((g.busy, g.warned), (0, false));
        assert!(!d.s.news.load(SeqCst), "and wakes nobody");
    }

    /// No answer in a second: lost, and asked for a reset. Until it confirms nothing of its memory is touched.
    #[test]
    fn silent_display_is_lost() {
        let d = display();
        let dev = device(&d);
        look(&d, after(2000), Some(1000));
        assert_eq!(dev.published(), 1, "the beat");
        look(&d, after(2900), Some(1000));
        assert!(!d.progress().lost);
        look(&d, after(3100), Some(1000));
        assert!(d.progress().lost && d.s.news.load(SeqCst));
        assert_eq!(status(&d), 0, "asked for a reset");
        // It does not confirm.
        d.gpu.lock().link.unwrap().write_status(4);
        d.flip(at(1), false);
        assert_eq!(look(&d, after(4000), Some(1000)), Some(LOOK_MS));
        assert_eq!((dev.published(), d.gpu.lock().busy), (1, 1), "the rings are still the device's");
        assert!(look(&d, after(4200), Some(1000)).is_some_and(|ms| ms > RETRY_MS / 2));
        assert!(matches!(d.gpu.lock().health, Health::Down(_)));
        look(&d, after(5400), Some(1000));
        assert_eq!(status(&d), 0, "asked again");
    }

    /// Reset, programmed and shown the whole framebuffer, without a wait. It is back when that has answered, not before.
    #[test]
    fn lost_display_comes_back() {
        let d = display();
        d.flip(at(1), false);
        look(&d, after(1100), None);
        d.flip(at(2), false);
        assert!(d.progress().lost);
        let mut dev = device(&d);
        dev.seen = 0;
        look(&d, after(0), None);
        d.flip(at(3), false);
        let reqs = dev.step(&OK);
        assert_eq!(
            kinds(&reqs),
            [p::CMD_RESOURCE_CREATE_2D, p::CMD_RESOURCE_ATTACH_BACKING, p::CMD_SET_SCANOUT, p::CMD_TRANSFER_TO_HOST_2D, p::CMD_RESOURCE_FLUSH]
        );
        assert_eq!(rect(&reqs[4]), [0, 0, 64, 32]);
        assert_eq!((d.progress().lost, d.progress().done), (true, 0));
        look(&d, after(0), None);
        assert_eq!((d.progress().lost, d.progress().done), (false, 2), "the first two flips are in that picture");
        assert_eq!(rect(&dev.step(&OK)[0]), [2, 0, 2, 1], "and what was drawn meanwhile follows");
        look(&d, after(0), None);
        assert_eq!((d.progress().done, d.gpu.lock().tries), (3, 0));
    }

    /// A device that refuses its set-up is tried again later and later, not at every look.
    #[test]
    fn refused_set_up_backs_off() {
        let d = display();
        d.flip(at(1), false);
        let mut now = 1100;
        look(&d, after(now), None);
        for tries in 1..=4u32 {
            let mut dev = device(&d);
            dev.seen = 0;
            look(&d, after(now), None);
            assert_eq!(dev.step(&|ty| if ty == p::CMD_RESOURCE_ATTACH_BACKING { 0x1200 } else { p::RESP_OK_NODATA }).len(), 5, "try {tries}");
            let wait = look(&d, after(now), None).unwrap();
            assert_eq!(d.gpu.lock().tries, tries);
            assert!(d.progress().lost && (RETRY_MS << (tries - 1)).abs_diff(wait) <= 50, "try {tries} waits {wait}");
            look(&d, after(now + wait / 2), None);
            assert_ne!(status(&d), 0, "not before its time");
            now += wait + 100;
            look(&d, after(now), None);
            assert_eq!(status(&d), 0);
        }
    }

    /// A completion frees the request the driver queued, never the descriptors the device-writable `next` names.
    ///
    /// **Canary.** `virtio-chain-table-walk-canary`: the pair is walked through the table and the other request's descriptors
    /// go back with it.
    #[test]
    fn reclaim_spares_other_request() {
        let d = display();
        let dev = device(&d);
        let mut g = d.gpu.lock();
        g.commit(Rect { x: 0, y: 0, w: 2, h: 2 }, 1);
        // SAFETY: the leaked rings.
        let (h0, h1) = unsafe { ((*g.vq.avail).ring[0] as usize, (*g.vq.avail).ring[1] as usize) };
        let tail1 = unsafe { (*g.vq.desc.add(h1)).next } as usize;
        unsafe { (*g.vq.desc.add(h0)).next = h1 as u16 };
        dev.used(h0);
        g.reap();
        assert!(g.vq.desc_used[h1] && g.vq.desc_used[tail1], "the second request is still the device's");
        assert_eq!(g.vq.free_count, 14, "only the first request came back");
        assert_eq!(g.busy.count_ones(), 1, "and only its slot");
    }

    #[test]
    fn foreign_completion_stops_display() {
        for mid_chain in [true, false] {
            let d = display();
            let dev = device(&d);
            d.flip(at(1), false);
            // SAFETY: the leaked rings.
            let h0 = unsafe { (*dev.avail).ring[0] } as usize;
            let id = if mid_chain { unsafe { (*dev.desc.add(h0)).next } } else { dev.num };
            let before = {
                let g = d.gpu.lock();
                (g.busy, g.vq.free_count)
            };
            dev.used(id as usize);
            dev.used(h0);
            d.flip(at(2), false);
            assert!(d.progress().lost);
            let g = d.gpu.lock();
            assert_eq!((g.busy, g.vq.free_count), before);
            assert_eq!(g.vq.last_used_idx, 1, "stopped at the foreign completion");
        }
    }

    #[test]
    fn a_refused_commit_is_reported_once_and_frees_its_slot() {
        let d = display();
        let mut dev = device(&d);
        let mut g = d.gpu.lock();
        g.commit(at(0), 1);
        dev.step(&|ty| if ty == p::CMD_RESOURCE_FLUSH { 0x1203 } else { p::RESP_OK_NODATA });
        assert!(g.reap(), "it still answers");
        assert!(g.warned, "the flush was refused");
        assert_eq!(g.busy, 0, "a refused request still frees its slot");
    }

    #[test]
    fn a_start_up_request_is_waited_for_and_judged() {
        let d = display();
        let answering = |mut dev: Dev, ty: u32| {
            std::thread::spawn(move || {
                let give_up = std::time::Instant::now() + std::time::Duration::from_millis(2 * WAIT_MS);
                while dev.published() == dev.seen && std::time::Instant::now() < give_up {
                    core::hint::spin_loop();
                }
                (dev.step(&|_| ty), dev)
            })
        };
        let t = answering(device(&d), p::RESP_OK_NODATA);
        let mut g = d.gpu.lock();
        assert_eq!(g.command("set_scanout", &p::set_scanout(0, RESOURCE, Rect { x: 0, y: 0, w: 64, h: 32 })), Ok(()));
        let (reqs, dev) = t.join().unwrap();
        assert_eq!(kinds(&reqs), [p::CMD_SET_SCANOUT]);
        assert_eq!(g.busy, 0);
        let t = answering(dev, 0x1202);
        assert_eq!(g.command("create_2d", &p::resource_create_2d(1, 2, 64, 32)), Err(GpuError::Command("create_2d")));
        t.join().unwrap();
    }
}
