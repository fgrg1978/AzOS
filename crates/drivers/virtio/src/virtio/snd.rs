// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO sound (device id 25, virtio 1.2 section 5.14): PCM playback and capture, over the memory-object periods of the `Sound`
//! interface (`azos_devif::sound`).
//!
//! # What the device is
//!
//! One control queue (jack, PCM and channel-map information, and the PCM state machine `SET_PARAMS -> PREPARE -> START -> STOP ->
//! RELEASE`), an event queue (not used: leaving a queue unready is legal), a tx queue (playback periods) and an rx queue (capture
//! periods). The driver reads the jack, PCM and channel-map items once at bring-up ([`Device::start`]): which streams the device
//! has, in which direction, with which formats, rates and channel counts, whether a jack is plugged in.
//!
//! # A period is one descriptor chain, zero-copy
//!
//! The arena the `Sound` client made is physically contiguous (`Contig` memory object) and the kernel host pins it, so the bus
//! address of period `i` is `arena_bus + i * period_bytes`. A period posted to the device is three descriptors: the
//! `virtio_snd_pcm_xfer` header (the stream id, read by the device, one buffer per direction shared by every chain), the period's
//! bytes (read by the device for playback, written for capture) and the `virtio_snd_pcm_status` the device fills (one per
//! in-flight chain). The chains in flight are bounded by the descriptors ([`SLOTS`]); a period the queue has no room for stays in
//! the client's `ready` queue until a completion frees one ([`Device::room`]).
//!
//! # Interrupts
//!
//! A completion raises the device's interrupt: [`irq`] (virtio-mmio line) or [`msi_irq`] (virtio-pci MSI-X vector) acknowledges
//! it, wakes the task waiting for a control answer and tells the kernel whether to wake the `dev-pump` task. **The handler takes
//! no lock and reaps nothing.** The pump (task context) reaps the used rings ([`Device::reap`]) and moves the completed periods
//! to the client's `done` queue, which is a memory-object operation an interrupt may not do.
//!
//! # Waiting
//!
//! A control request (one in flight, serialised by a sleeping lock) is waited for with `DeviceWait`'s pattern: list the task,
//! re-check the used ring, and only then block (`set_hooks` supplies the kernel's block and wake), bounded by [`WAIT_MS`]. A
//! device that answers nothing within it is dead: every period in flight comes back cancelled and nothing is sent to it again.
//! Before the scheduler runs (bring-up) the wait spins.
//!
//! # Stop and drain
//!
//! `STOP` leaves queued buffers in the device. To give every period back "at once" with [`PERIOD_CANCELLED`] the driver follows
//! it with `RELEASE` (the device completes all pending I/O of the stream before it answers) and `PREPARE` (back to the state
//! `open` leaves). A capture drain does the same but keeps what the buffer being filled holds (a short period). A playback drain
//! sends nothing until the posted periods have all completed.
//!
//! # Transports
//!
//! virtio-mmio ([`init_at`], bound by the hardware bus for `virtio:25`) and virtio-pci ([`init_pci`], `1af4:1059`) differ only in
//! how the device is negotiated, its queues are registered and its doorbell is rung; everything after is shared. Behind QEMU's
//! virtio-mmio the transport must not be legacy (`-global virtio-mmio.force-legacy=false`): the sound device has no legacy
//! interface.

// The vf2 and k1 boards carry no virtio-sound device: `init_at` refuses every window.
#![cfg_attr(
    any(feature = "starfive", feature = "spacemit"),
    allow(unused_imports, dead_code, reason = "starfive and spacemit skip MMIO sound setup while pci still uses the shared driver")
)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use azos_devif::sound::{
    self as iface, Geometry, Params, Period, Posted, Status as StreamStatus, DIR_CAPTURE, DIR_PLAYBACK,
    PERIOD_CANCELLED, PERIOD_XRUN, PERIODS_MAX,
};
use azos_dma::Direction;
use azos_drv_api::block::DeviceWait;
use azos_records::kprintln;
use azos_sync::kmutex::Mutex;
use azos_sync::SpinLock;

use super::snd_proto as p;
use super::{
    DmaPages, init_with, mmio_ack_irq, mmio_read, mmio_write, probe, virtq_alloc_desc, virtq_device_wants_kick, virtq_free_desc,
    virtq_has_used, virtq_init_sized, virtq_link, virtq_notify_mmio, virtq_reclaim_chain, virtq_poll_with_len, virtq_publish, Dma, VirtioDev, Virtq,
    VIRTIO_DEV_SND, VIRTIO_MMIO_STATUS,
    VIRTIO_STATUS_DRIVER_OK, VIRTQ_CAPACITY, VIRTQ_DESC_F_WRITE,
};

/// How long the device may take to answer a control request before it is given up on. Generous on purpose: the limit is read off
/// the guest's clock, which a virtual-time (`-icount`) run advances faster than the host serves the queue.
pub const WAIT_MS: u64 = 1000;

/// Entries of the control, tx and rx queues (QEMU offers 64).
pub const QUEUE_SIZE: usize = if VIRTQ_CAPACITY < 64 { VIRTQ_CAPACITY } else { 64 };
/// Periods in flight in one direction: a chain is three descriptors.
pub const SLOTS: usize = QUEUE_SIZE / 3;
const _: () = assert!(SLOTS >= 2 && SLOTS <= 32, "the busy mask is a u32 and a stream needs two periods");
const _: () = assert!(QUEUE_SIZE.is_power_of_two());

const PLAY: usize = 0;
const REC: usize = 1;
const DIRS: usize = 2;

/// The queue index (device numbering) of direction `d`'s I/O queue.
const fn io_queue(d: usize) -> u32 {
    if d == PLAY { p::VQ_TX } else { p::VQ_RX }
}

fn dir_index(dir: u32) -> Option<usize> {
    match dir {
        DIR_PLAYBACK => Some(PLAY),
        DIR_CAPTURE => Some(REC),
        _ => None,
    }
}

/// Streams, jacks and channel maps asked about at bring-up: a device with more is read up to these.
const STREAMS_READ: u32 = 8;
const JACKS_READ: u32 = 8;
const CHMAPS_READ: u32 = 16;

// ── Errors ───────────────────────────────────────────────────────────────

/// Why a run-time call did not do what it was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No device is up, or it died.
    NoDevice,
    /// The direction has a stream open already.
    Busy,
    /// The device cannot do it: a direction it lacks, a format, rate or channel count outside what it reports (or it answered
    /// `NOT_SUPP`).
    Unsupported,
    /// The parameters are wrong (or the device answered `BAD_MSG`).
    BadArgument,
    /// The call does not apply in the stream's state.
    NotReady,
    /// The device failed the request or did not answer.
    Fault,
    /// The arena could not be taken back from the device, or its map was not confirmed: the device may still reach it. The caller
    /// keeps its pin for good.
    ArenaHeld,
}

/// Why a bring-up did not produce a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// A device is already up.
    Busy,
    /// Not a virtio-sound device, or the wrong kind of window.
    NotSound,
    /// A legacy (version 1) virtio-mmio window.
    Legacy,
    /// `FEATURES_OK` refused.
    Features,
    /// A DMA mapping was refused or the domain would not start.
    Dma,
    /// No memory for a ring.
    NoMemory,
    /// A queue could not be set up.
    Queue,
    /// The device answered a bring-up query wrongly or not at all.
    Query(&'static str),
    #[cfg(all(feature = "pci", target_os = "none"))]
    Pci(&'static str),
}

// ── DMA buffers ──────────────────────────────────────────────────────────

/// A buffer alone in its cache lines: behind a non-coherent device the CPU maintains the caches of each separately.
#[repr(C, align(128))]
struct Line<const N: usize>([u8; N]);

impl<const N: usize> Line<N> {
    const fn new() -> Self {
        Line([0; N])
    }
}

/// The sample formats the `Sound` interface defines, as the device's bit numbers.
fn wire_format(format: u32) -> Option<u8> {
    match format {
        iface::FMT_S16 => Some(p::FMT_S16),
        iface::FMT_S24 => Some(p::FMT_S24),
        iface::FMT_S32 => Some(p::FMT_S32),
        iface::FMT_F32 => Some(p::FMT_FLOAT),
        _ => None,
    }
}

/// Which `Sound` formats a device with the format map `formats` takes (`azos_devif::sound::format_bit` bits).
fn sound_formats(info: &p::PcmInfo) -> u32 {
    [iface::FMT_S16, iface::FMT_S24, iface::FMT_S32, iface::FMT_F32]
        .iter()
        .filter(|&&f| wire_format(f).is_some_and(|w| info.has_format(w)))
        .fold(0, |m, &f| m | iface::format_bit(f))
}

// ── Transport ────────────────────────────────────────────────────────────

/// How the doorbell is rung.
#[derive(Clone, Copy)]
enum Transport {
    Mmio(VirtioDev),
    /// virtio-pci: the address of each queue's notify register and of the device status register.
    #[cfg(all(feature = "pci", target_os = "none"))]
    Pci { notify: [usize; 4], status: usize },
    /// The host tests' device: the doorbell is nothing, the test steps the simulated device.
    #[cfg(test)]
    Null,
}

impl Transport {
    /// Status 0, and the device says it took it (virtio 1.x spec §2.4): it no longer touches anything it was given. `false`:
    /// within [`WAIT_MS`] it did not.
    fn reset(&self) -> bool {
        let deadline = azos_time::now().saturating_add(ticks(WAIT_MS));
        loop {
            let done = match *self {
                #[cfg(test)]
                Transport::Null => {
                    tests::RESETS.fetch_add(1, Ordering::Relaxed);
                    return !tests::RESET_STUCK.load(Ordering::Relaxed);
                }
                // SAFETY: `d` is the initialised device's mapped window.
                Transport::Mmio(d) => unsafe {
                    mmio_write(d.base, VIRTIO_MMIO_STATUS, 0);
                    mmio_read(d.base, VIRTIO_MMIO_STATUS) == 0
                },
                #[cfg(all(feature = "pci", target_os = "none"))]
                Transport::Pci { status, .. } => {
                    let bar = super::pci::msix_selftest::kernel_bar(status);
                    super::pci::Mmio::write8(&bar, 0, 0);
                    super::pci::Mmio::read8(&bar, 0) == 0
                }
            };
            if done {
                return true;
            }
            if azos_time::now() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn kick(&self, queue: u32) {
        match *self {
            #[cfg(test)]
            Transport::Null => {
                let _ = queue;
            }
            Transport::Mmio(d) => {
                // SAFETY: `d` is the initialised device's mapped window.
                unsafe { virtq_notify_mmio(&d, queue) }
            }
            #[cfg(all(feature = "pci", target_os = "none"))]
            Transport::Pci { notify, .. } => {
                // SAFETY: the notify register of a mapped BAR.
                unsafe { super::virtq_notify_pci(notify[queue as usize], queue as u16) }
            }
        }
    }
}

// ── What the device has ──────────────────────────────────────────────────

/// One direction of the device: the first stream it reports in that direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DirCaps {
    present: bool,
    stream_id: u32,
    info: p::PcmInfo,
    /// Channels of the first channel map for the direction (0: none).
    chmap_channels: u8,
}

/// What the device can do, in the terms of the `Sound` interface ([`azos_devif::sound::Info`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// `DIR_*` bits.
    pub dirs: u32,
    /// `format_bit` bits: the formats every present direction takes.
    pub formats: u32,
    /// The one rate the device is run at.
    pub rate_hz: u32,
    /// The one channel count it is run with.
    pub channels: u32,
}

/// The rate and channel count the device is run at: the preferred rate every present direction has (else the first direction's),
/// and the channel count of the first channel map, else stereo where the device has it.
fn run_point(caps: &[DirCaps; DIRS]) -> Option<(u32, u32)> {
    let present: [Option<&DirCaps>; DIRS] = [caps[PLAY].present.then_some(&caps[PLAY]), caps[REC].present.then_some(&caps[REC])];
    let first = present.iter().flatten().next()?;
    let common = present.iter().flatten().fold(u64::MAX, |m, c| m & c.info.rates);
    let rate = p::preferred_rate(common).or_else(|| p::preferred_rate(first.info.rates))?;
    let ch_ok = |n: u32| present.iter().flatten().all(|c| c.info.has_channels(n));
    let channels = match present.iter().flatten().map(|c| c.chmap_channels as u32).find(|&n| n != 0) {
        Some(n) if ch_ok(n) => n,
        _ if ch_ok(2) => 2,
        _ => first.info.channels_min.max(1) as u32,
    };
    Some((rate, channels))
}

// ── Stream state (data queues) ───────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No stream.
    Free,
    /// `open` is talking to the device.
    Opening,
    /// The device is in `PREPARE`: periods may be queued.
    Open,
    /// The device is in `START`.
    Running,
}

/// How periods that complete are accounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flush {
    None,
    /// Stop: every period completes `PERIOD_CANCELLED`.
    Cancel,
    /// Capture drain: a period holding data completes short, an empty one `PERIOD_CANCELLED`.
    Partial,
}

/// What the driver remembers of a chain in flight.
#[derive(Clone, Copy)]
struct Slot {
    period: u32,
    /// Frames queued (playback).
    frames: u32,
    /// The head descriptor of the chain.
    head: u16,
    /// The queue ran dry before this period was posted: flag it.
    xrun: bool,
}

const SLOT_NONE: Slot = Slot { period: 0, frames: 0, head: 0, xrun: false };
const PERIOD_NONE: Period = Period { index: 0, frames: 0, flags: 0, time_ns: 0 };
const GEO_NONE: Geometry = Geometry { frame_bytes: 0, period_frames: 0, period_bytes: 0, periods: 0, arena_bytes: 0, queue_slots: 0 };

/// One direction's stream.
struct Stream {
    phase: Phase,
    flush: Flush,
    draining: bool,
    geo: Geometry,
    /// The arena as the device sees it, and the CPU's address of the same bytes (cache maintenance behind a non-coherent device).
    arena_bus: u64,
    arena_va: usize,
    posted: Posted,
    /// Bit `i`: slot `i` has a chain the device has not completed.
    busy: u32,
    slots: [Slot; SLOTS],
    /// Which slot the chain headed by descriptor `d` is.
    head_slot: [u8; VIRTQ_CAPACITY],
    /// The queue ran dry while running: the next period posted follows a gap.
    dry: bool,
    xruns: u32,
    frames: u64,
    /// Completions the device got wrong (an id nobody posted).
    bad: u32,
    /// Periods completed and not yet taken by the host, oldest first.
    done: [Period; PERIODS_MAX as usize],
    done_at: usize,
    done_n: usize,
}

impl Stream {
    const fn new() -> Self {
        Stream {
            phase: Phase::Free,
            flush: Flush::None,
            draining: false,
            geo: GEO_NONE,
            arena_bus: 0,
            arena_va: 0,
            posted: Posted::new(),
            busy: 0,
            slots: [SLOT_NONE; SLOTS],
            head_slot: [0; VIRTQ_CAPACITY],
            dry: false,
            xruns: 0,
            frames: 0,
            bad: 0,
            done: [PERIOD_NONE; PERIODS_MAX as usize],
            done_at: 0,
            done_n: 0,
        }
    }

    /// Forget the stream (the arena's mapping is the caller's to undo).
    fn clear(&mut self) {
        *self = Stream::new();
    }

    fn push_done(&mut self, p: Period) {
        // At most `PERIODS_MAX` periods are ever outstanding, so this has room; a full ring means the host never took them: the
        // oldest is lost.
        if self.done_n == self.done.len() {
            self.done_at = (self.done_at + 1) % self.done.len();
            self.done_n -= 1;
            self.bad = self.bad.wrapping_add(1);
        }
        let at = (self.done_at + self.done_n) % self.done.len();
        self.done[at] = p;
        self.done_n += 1;
    }

    fn pop_done(&mut self) -> Option<Period> {
        if self.done_n == 0 {
            return None;
        }
        let p = self.done[self.done_at];
        self.done_at = (self.done_at + 1) % self.done.len();
        self.done_n -= 1;
        Some(p)
    }
}

/// What [`Device::submit`] did with a period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submit {
    /// Queued for the device.
    Queued,
    /// The queue has no room: leave the period where it is and look again after a completion.
    Full,
    /// The period is held already (or its slot is): the client lied about what it owns; drop the slot.
    Dup,
    /// Not a period this stream has, or the wrong number of frames.
    Bad,
    /// No stream is open in that state (or the device is gone).
    NotOpen,
}

/// The data side: the tx and rx queues, the buffers the device reads and writes with them, and the two streams.
struct Data {
    t: Option<Transport>,
    dma: Dma,
    vq: [Virtq; DIRS],
    /// `virtio_snd_pcm_xfer` (the stream id) of each direction: device-read, shared by every chain of the direction.
    xfer: [DmaPages<Line<{ p::LEN_XFER }>>; DIRS],
    /// `virtio_snd_pcm_status` of each chain in flight.
    status: [DmaPages<[Line<{ p::LEN_PCM_STATUS }>; SLOTS]>; DIRS],
    xfer_bus: [u64; DIRS],
    status_bus: [u64; DIRS],
    caps: [DirCaps; DIRS],
    s: [Stream; DIRS],
    dead: bool,
    /// The device was reset and said so: nothing it was given is touched any more.
    stopped: bool,
}

// SAFETY: the raw pointers inside (the queues, the doorbell) are used only under `Device::data`'s lock.
unsafe impl Send for Data {}

impl Data {
    const fn new() -> Self {
        Data {
            t: None,
            dma: Dma::fallback(),
            vq: [Virtq::zeroed(), Virtq::zeroed()],
            xfer: [const { DmaPages::new(Line::new()) }; DIRS],
            status: [const { DmaPages::new([const { Line::new() }; SLOTS]) }; DIRS],
            xfer_bus: [0; DIRS],
            status_bus: [0; DIRS],
            caps: [DirCaps { present: false, stream_id: 0, info: p::PcmInfo { formats: 0, rates: 0, direction: 0, channels_min: 0, channels_max: 0 }, chmap_channels: 0 }; DIRS],
            s: [Stream::new(), Stream::new()],
            dead: false,
            stopped: false,
        }
    }

    fn kick(&self, d: usize) {
        if let Some(t) = &self.t {
            t.kick(io_queue(d));
        }
    }

    /// The status buffer of slot `slot` of direction `d`: the pointer the CPU reads and the bus address the device writes.
    fn status_ptr(&self, d: usize, slot: usize) -> *const u8 {
        self.status[d][slot].0.as_ptr()
    }

    fn status_bus_of(&self, d: usize, slot: usize) -> u64 {
        self.status_bus[d] + (slot * core::mem::size_of::<Line<{ p::LEN_PCM_STATUS }>>()) as u64
    }

    /// May [`submit`](Self::submit) take another period now?
    fn room(&self, d: usize) -> bool {
        let s = &self.s[d];
        !self.dead
            && matches!(s.phase, Phase::Open | Phase::Running)
            && s.flush == Flush::None
            && s.busy.count_ones() < SLOTS as u32
            && self.vq[d].free_count >= 3
    }

    /// Queue period `index` of direction `d` as a chain: the transfer header, the period's bytes at `frames` frames (playback:
    /// `1..=period_frames`; capture: the whole period) and the status the device fills. The doorbell is rung unless the device
    /// said it needs none.
    fn submit(&mut self, d: usize, index: u32, frames: u32) -> Submit {
        if self.dead || !matches!(self.s[d].phase, Phase::Open | Phase::Running) || self.s[d].flush != Flush::None {
            return Submit::NotOpen;
        }
        let geo = self.s[d].geo;
        let Some(off) = geo.period_offset(index) else { return Submit::Bad };
        let frames_ok = if d == REC { frames == geo.period_frames } else { (1..=geo.period_frames).contains(&frames) };
        if !frames_ok {
            return Submit::Bad;
        }
        if !self.s[d].posted.post(index) {
            return Submit::Dup;
        }
        let slot = (!self.s[d].busy).trailing_zeros() as usize;
        if slot >= SLOTS || self.vq[d].free_count < 3 {
            self.s[d].posted.give_back(index);
            return Submit::Full;
        }
        let len = if d == REC { geo.period_bytes } else { frames * geo.frame_bytes };
        let data_bus = self.s[d].arena_bus + off;
        let (xfer_bus, status_bus) = (self.xfer_bus[d], self.status_bus_of(d, slot));
        let flags_data = if d == REC { VIRTQ_DESC_F_WRITE } else { 0 };
        // The status is the device's to write; the capture bytes too: drop the CPU's cached copies first, the period's for
        // playback is written back.
        self.status[d][slot].0 = [0; p::LEN_PCM_STATUS];
        let (sp, ap) = (self.status_ptr(d, slot), (self.s[d].arena_va + off as usize) as *const u8);
        // SAFETY: the status buffer is this driver's mapped storage; the period lies inside the arena the host pinned and the
        // driver mapped (`index < periods`, `frames <= period_frames`, checked above).
        unsafe {
            self.dma.sync_for_device(sp, p::LEN_PCM_STATUS, Direction::FromDevice);
            self.dma.sync_for_device(ap, len as usize, if d == REC { Direction::FromDevice } else { Direction::ToDevice });
        }
        let vq = &mut self.vq[d];
        // SAFETY: the queue was initialised by the bring-up and is used only under the lock; the three descriptors are ours until
        // the device returns the chain.
        let head = unsafe {
            let Some(d0) = virtq_alloc_desc(vq) else {
                self.s[d].posted.give_back(index);
                return Submit::Full;
            };
            let Some(d1) = virtq_alloc_desc(vq) else {
                virtq_free_desc(vq, d0);
                self.s[d].posted.give_back(index);
                return Submit::Full;
            };
            let Some(d2) = virtq_alloc_desc(vq) else {
                virtq_free_desc(vq, d0);
                virtq_free_desc(vq, d1);
                self.s[d].posted.give_back(index);
                return Submit::Full;
            };
            let a = vq.desc.add(d0);
            (*a).addr = xfer_bus;
            (*a).len = p::LEN_XFER as u32;
            (*a).flags = 0;
            let b = vq.desc.add(d1);
            (*b).addr = data_bus;
            (*b).len = len;
            (*b).flags = flags_data;
            let c = vq.desc.add(d2);
            (*c).addr = status_bus;
            (*c).len = p::LEN_PCM_STATUS as u32;
            (*c).flags = VIRTQ_DESC_F_WRITE;
            (*c).next = 0;
            virtq_link(vq, d0, d1);
            virtq_link(vq, d1, d2);
            virtq_publish(vq, d0);
            d0
        };
        let s = &mut self.s[d];
        s.slots[slot] = Slot { period: index, frames, head: head as u16, xrun: s.dry };
        s.dry = false;
        s.head_slot[head] = slot as u8;
        s.busy |= 1 << slot;
        // SAFETY: as above.
        if unsafe { virtq_device_wants_kick(&self.vq[d]) } {
            self.kick(d);
        }
        Submit::Queued
    }

    /// Take every completion the device has written to direction `d`'s queue: free the chains, account the periods, queue them
    /// for the host. The number reaped.
    fn reap(&mut self, d: usize) -> usize {
        let mut n = 0;
        // SAFETY: as in `submit`.
        while unsafe { virtq_has_used(&self.vq[d]) } {
            n += 1;
            // `None` for an entry whose id is outside the table: consumed and counted by the poll (`bad_completions`), and the
            // ones behind it still to be read.
            if let Some((head, used)) = unsafe { virtq_poll_with_len(&mut self.vq[d]) } {
                self.complete(d, head, used);
            }
        }
        let s = &mut self.s[d];
        if n != 0 && s.phase == Phase::Running && s.flush == Flush::None && !s.draining && s.posted.held() == 0 {
            // Everything the device was given is played or filled and nothing is behind it: it runs dry (playback goes silent,
            // capture loses frames) until the next period arrives.
            s.dry = true;
        }
        n
    }

    /// One completion: descriptor chain `head`, `used` bytes written by the device. A head nobody posted is a device fault,
    /// counted and ignored.
    fn complete(&mut self, d: usize, head: usize, used: usize) {
        let slot = self.s[d].head_slot[head] as usize;
        let live = slot < SLOTS
            && self.s[d].busy >> slot & 1 != 0
            && self.s[d].slots[slot].head as usize == head
            && self.vq[d].desc_used[head];
        if !live {
            self.s[d].bad = self.s[d].bad.wrapping_add(1);
            return;
        }
        // SAFETY: as in `submit`. A live slot is a published chain, so the record always has it.
        let freed = unsafe { virtq_reclaim_chain(&mut self.vq[d], head) };
        debug_assert!(freed);
        // SAFETY: the status buffer is this driver's mapped storage.
        let st = unsafe {
            self.dma.sync_for_cpu(self.status_ptr(d, slot), p::LEN_PCM_STATUS, Direction::FromDevice);
            core::ptr::read_volatile(&self.status[d][slot].0)
        };
        let status = p::pcm_status(&st);
        let s = &mut self.s[d];
        let sl = s.slots[slot];
        let geo = s.geo;
        let ok = status.is_some_and(|x| x.status == p::S_OK);
        let mut frames = if d == REC {
            // The device wrote the bytes, then the status.
            let bytes = used.saturating_sub(p::LEN_PCM_STATUS).min(geo.period_bytes as usize);
            (bytes as u32 / geo.frame_bytes.max(1)).min(geo.period_frames)
        } else if ok {
            sl.frames
        } else {
            0
        };
        let mut flags = 0;
        if !ok && s.flush == Flush::None {
            // The device refused or lost the period (its xrun report).
            flags |= PERIOD_XRUN;
            s.xruns = s.xruns.wrapping_add(1);
            if d == PLAY {
                frames = 0;
            }
        }
        if sl.xrun {
            flags |= PERIOD_XRUN;
            s.xruns = s.xruns.wrapping_add(1);
        }
        match s.flush {
            Flush::None => {}
            Flush::Cancel => {
                flags |= PERIOD_CANCELLED;
                if d == PLAY {
                    frames = 0;
                }
            }
            Flush::Partial => {
                if frames == 0 {
                    flags |= PERIOD_CANCELLED;
                }
            }
        }
        if d == REC && frames != 0 {
            // SAFETY: the period lies inside the pinned, mapped arena.
            unsafe {
                let off = geo.period_offset(sl.period).unwrap_or(0) as usize;
                self.dma.sync_for_cpu((s.arena_va + off) as *const u8, frames as usize * geo.frame_bytes as usize, Direction::FromDevice);
            }
        }
        s.frames += frames as u64;
        s.posted.give_back(sl.period);
        s.busy &= !(1 << slot);
        s.push_done(Period { index: sl.period, frames, flags, time_ns: 0 });
    }

    /// The device will not give these chains back (it is dead, or a flush was not honoured): every period it still holds comes
    /// back cancelled, and the stream's queue is forgotten, never reused.
    fn abandon(&mut self, d: usize) {
        let s = &mut self.s[d];
        for slot in 0..SLOTS {
            if s.busy >> slot & 1 != 0 {
                let sl = s.slots[slot];
                s.posted.give_back(sl.period);
                s.push_done(Period { index: sl.period, frames: 0, flags: PERIOD_CANCELLED, time_ns: 0 });
            }
        }
        s.busy = 0;
        self.dead = true;
    }
}

// ── The control queue ────────────────────────────────────────────────────

/// Control waits sleep and the interrupt wakes them ([`enable_sleep`]).
static SLEEP_ON: AtomicBool = AtomicBool::new(false);

/// Let a control request sleep through the wait seam instead of polling (once the scheduler exists).
pub fn enable_sleep() {
    SLEEP_ON.store(true, Ordering::Release);
}

/// The task asleep in a control request (the lock lets one at a time in).
static WAITER: DeviceWait = DeviceWait::new();
/// Interrupts are wired: a control wait can sleep to its deadline.
static IRQ_ARMED: AtomicBool = AtomicBool::new(false);
/// Streams open (the interrupt handler asks the kernel to wake the pump only then).
static OPEN_STREAMS: AtomicU32 = AtomicU32::new(0);
static IRQS: AtomicU32 = AtomicU32::new(0);

struct Ctl {
    t: Option<Transport>,
    dma: Dma,
    vq: Virtq,
    req: DmaPages<Line<{ p::REQ_MAX }>>,
    resp: DmaPages<Line<{ p::INFO_RESP_MAX }>>,
    req_bus: u64,
    resp_bus: u64,
    dead: bool,
}

// SAFETY: the raw pointers inside are used only under `Device::ctl`'s lock.
unsafe impl Send for Ctl {}

fn ticks(ms: u64) -> u64 {
    azos_time::TIMER_FREQ * ms / 1000
}

impl Ctl {
    const fn new() -> Self {
        Ctl {
            t: None,
            dma: Dma::fallback(),
            vq: Virtq::zeroed(),
            req: DmaPages::new(Line::new()),
            resp: DmaPages::new(Line::new()),
            req_bus: 0,
            resp_bus: 0,
            dead: false,
        }
    }

    /// Wait for a used entry. An invalid id or a timeout ends the wait.
    fn wait(&mut self) -> Option<(usize, usize)> {
        azos_sync::lockdep::might_wait_device("virtio-snd control");
        let deadline = azos_time::now().saturating_add(ticks(WAIT_MS));
        loop {
            // SAFETY: the queue is initialised and ours under the lock.
            let entry = unsafe { virtq_poll_with_len(&mut self.vq) };
            if entry.is_some() || self.vq.bad_completions != 0 {
                return entry;
            }
            let now = azos_time::now();
            if now >= deadline {
                return None;
            }
            let tid = azos_sync::wait_seam::current();
            if tid == 0 || !SLEEP_ON.load(Ordering::Acquire) {
                core::hint::spin_loop();
                continue;
            };
            // A line that is not wired cannot wake us: look again soon.
            let slice = if IRQ_ARMED.load(Ordering::Acquire) { ticks(50) } else { ticks(1) };
            let until = deadline.min(now.saturating_add(slice));
            let vq = &self.vq;
            // Re-check after listing: a completion before the listing raised its interrupt when nobody could be woken. SAFETY: as
            // above, read only.
            WAITER.park(tid, || unsafe { virtq_has_used(vq) }, || azos_sync::wait_seam::block_until(until));
        }
    }

    /// One request and its `resp_len`-byte answer, waited for: the answer's status code. `Err(Fault)` for a device that did not
    /// answer (it is then dead) or answered short.
    fn request(&mut self, req: &[u8], resp_len: usize) -> Result<u32, Error> {
        if self.dead || self.t.is_none() {
            return Err(Error::NoDevice);
        }
        debug_assert!(req.len() <= p::REQ_MAX && resp_len <= p::INFO_RESP_MAX && resp_len >= p::RESP_HDR_LEN);
        self.req.0[..req.len()].copy_from_slice(req);
        self.resp.0[..resp_len].fill(0);
        // SAFETY: both ranges are inside the driver's mapped buffers.
        unsafe {
            self.dma.sync_for_device(self.req.0.as_ptr(), req.len(), Direction::ToDevice);
            self.dma.sync_for_device(self.resp.0.as_ptr(), resp_len, Direction::FromDevice);
        }
        // SAFETY: the queue is initialised and ours under the lock.
        unsafe {
            let d0 = virtq_alloc_desc(&mut self.vq).ok_or(Error::Fault)?;
            let Some(d1) = virtq_alloc_desc(&mut self.vq) else {
                virtq_free_desc(&mut self.vq, d0);
                return Err(Error::Fault);
            };
            let a = self.vq.desc.add(d0);
            (*a).addr = self.req_bus;
            (*a).len = req.len() as u32;
            (*a).flags = 0;
            let b = self.vq.desc.add(d1);
            (*b).addr = self.resp_bus;
            (*b).len = resp_len as u32;
            (*b).flags = VIRTQ_DESC_F_WRITE;
            (*b).next = 0;
            virtq_link(&mut self.vq, d0, d1);
            virtq_publish(&mut self.vq, d0);
        }
        if let Some(t) = &self.t {
            t.kick(p::VQ_CONTROL);
        }
        let Some((head, used)) = self.wait() else {
            self.dead = true;
            kprintln!("[VIRTIO-SND] no valid control completion: device stopped");
            return Err(Error::Fault);
        };
        // SAFETY: the queue is initialised and ours under the lock; the answer buffer is this driver's mapped storage.
        unsafe {
            if !virtq_reclaim_chain(&mut self.vq, head) {
                self.dead = true;
                kprintln!("[VIRTIO-SND] control completion {} names no request in flight: device stopped", head);
                return Err(Error::Fault);
            }
            if used < resp_len {
                return Err(Error::Fault);
            }
            self.dma.sync_for_cpu(self.resp.0.as_ptr(), resp_len, Direction::FromDevice);
        }
        p::resp_status(&self.resp.0).ok_or(Error::Fault)
    }

    /// A request whose answer is a bare status, which must be `S_OK`.
    fn command(&mut self, req: &[u8]) -> Result<(), Error> {
        match self.request(req, p::RESP_HDR_LEN)? {
            p::S_OK => Ok(()),
            p::S_NOT_SUPP => Err(Error::Unsupported),
            p::S_BAD_MSG => Err(Error::BadArgument),
            _ => Err(Error::Fault),
        }
    }

    /// An info query (`R_*_INFO`) for item `id`: the item's bytes, in `self.resp` from byte 4.
    fn info(&mut self, code: u32, id: u32, item_len: usize) -> Result<(), InitError> {
        let q = p::query_info(code, id, 1, item_len as u32);
        match self.request(&q, p::RESP_HDR_LEN + item_len) {
            Ok(p::S_OK) => Ok(()),
            _ => Err(InitError::Query(match code {
                p::R_JACK_INFO => "jack info",
                p::R_PCM_INFO => "pcm info",
                _ => "chmap info",
            })),
        }
    }
}

/// What bring-up read from the device.
struct Found {
    caps: [DirCaps; DIRS],
    jacks: u32,
    jacks_connected: u32,
    chmaps: u32,
    streams: u32,
}

impl Ctl {
    /// Read the jack, PCM and channel-map items the config space counts.
    fn survey(&mut self, cfg: p::Config) -> Result<Found, InitError> {
        let mut caps = [DirCaps::default(); DIRS];
        for id in 0..cfg.streams.min(STREAMS_READ) {
            self.info(p::R_PCM_INFO, id, p::PCM_INFO_LEN)?;
            let Some(info) = p::PcmInfo::parse(&self.resp.0[p::RESP_HDR_LEN..]) else {
                return Err(InitError::Query("pcm info"));
            };
            let d = match info.direction {
                p::D_OUTPUT => PLAY,
                p::D_INPUT => REC,
                _ => continue,
            };
            if !caps[d].present {
                caps[d] = DirCaps { present: true, stream_id: id, info, chmap_channels: 0 };
            }
        }
        let mut jacks_connected = 0;
        for id in 0..cfg.jacks.min(JACKS_READ) {
            self.info(p::R_JACK_INFO, id, p::JACK_INFO_LEN)?;
            if p::JackInfo::parse(&self.resp.0[p::RESP_HDR_LEN..]).is_some_and(|j| j.connected) {
                jacks_connected += 1;
            }
        }
        for id in 0..cfg.chmaps.min(CHMAPS_READ) {
            self.info(p::R_CHMAP_INFO, id, p::CHMAP_INFO_LEN)?;
            let Some(m) = p::ChmapInfo::parse(&self.resp.0[p::RESP_HDR_LEN..]) else { continue };
            let d = if m.direction == p::D_INPUT { REC } else { PLAY };
            if caps[d].present && caps[d].chmap_channels == 0 {
                caps[d].chmap_channels = m.channels;
            }
        }
        Ok(Found { caps, jacks: cfg.jacks, jacks_connected, chmaps: cfg.chmaps, streams: cfg.streams })
    }
}

// ── The device ───────────────────────────────────────────────────────────

/// The virtio-sound device: its control queue (a sleeping lock, held across a request's wait) and its data side (a spin lock,
/// never held across a wait). Lock order: `ctl` before `data`.
pub struct Device {
    ctl: Mutex<Ctl>,
    data: SpinLock<Data>,
}

/// The one device the kernel drives.
static DEVICE: Device = Device::new();

impl Device {
    pub const fn new() -> Self {
        Device { ctl: Mutex::new(Ctl::new()), data: SpinLock::new(Data::new()) }
    }

    /// Read the device's items and publish them: the second half of every bring-up, with the queues registered and `DRIVER_OK`
    /// set.
    fn start(&self, cfg: p::Config) -> Result<Found, InitError> {
        let found = self.ctl.lock().survey(cfg)?;
        self.data.lock().caps = found.caps;
        Ok(found)
    }

    /// The device is no longer trusted (a control request went unanswered or got a foreign answer): reset it, and refuse every
    /// further period on both data queues. Once the reset is confirmed the periods it held come back cancelled; until then they
    /// and the arenas stay with the device. `true` when the reset is confirmed.
    fn quiesce(&self, c: &mut Ctl) -> bool {
        c.dead = true;
        let stopped = {
            let mut data = self.data.lock();
            data.dead = true;
            data.stopped
        };
        if stopped {
            return true;
        }
        let confirmed = c.t.is_none_or(|t| t.reset());
        if !confirmed {
            return false;
        }
        let mut data = self.data.lock();
        data.stopped = true;
        for d in 0..DIRS {
            data.abandon(d);
        }
        true
    }

    /// A control command; a device that fails to answer it properly is quiesced.
    fn command(&self, c: &mut Ctl, req: &[u8]) -> Result<(), Error> {
        let r = c.command(req);
        if c.dead && !self.data.lock().dead {
            self.quiesce(c);
        }
        r
    }

    /// What the device can do; `None` without a device, or one with neither direction.
    pub fn caps(&self) -> Option<Caps> {
        let d = self.data.lock();
        if d.dead || d.t.is_none() {
            return None;
        }
        let (rate_hz, channels) = run_point(&d.caps)?;
        let mut dirs = 0;
        let mut formats = u32::MAX;
        for (i, dir) in [(PLAY, DIR_PLAYBACK), (REC, DIR_CAPTURE)] {
            if d.caps[i].present {
                dirs |= dir;
                formats &= sound_formats(&d.caps[i].info);
            }
        }
        Some(Caps { dirs, formats, rate_hz, channels })
    }

    /// Whether the stream of direction `dir` is open (any phase but free).
    pub fn is_open(&self, dir: u32) -> bool {
        dir_index(dir).is_some_and(|d| self.data.lock().s[d].phase != Phase::Free)
    }

    /// Open the stream `p` (already checked against the interface's bounds, geometry `geo`) on the arena at physical address
    /// `arena_phys` (`geo.arena_bytes` of it, physically contiguous, pinned by the caller until [`close`](Self::close)):
    /// `SET_PARAMS` then `PREPARE`.
    pub fn open(&self, dir: u32, p: &Params, geo: &Geometry, arena_phys: u64) -> Result<(), Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        let req = {
            let mut data = self.data.lock();
            if data.dead || data.t.is_none() {
                return Err(Error::NoDevice);
            }
            let caps = data.caps[d];
            if !caps.present {
                return Err(Error::Unsupported);
            }
            if data.s[d].phase != Phase::Free {
                return Err(Error::Busy);
            }
            let format = wire_format(p.format).filter(|&f| caps.info.has_format(f)).ok_or(Error::Unsupported)?;
            let rate = p::rate_bit(p.rate_hz).filter(|&r| caps.info.has_rate(r)).ok_or(Error::Unsupported)?;
            if !caps.info.has_channels(p.channels) {
                return Err(Error::Unsupported);
            }
            let (Ok(period_bytes), Ok(buffer_bytes)) = (u32::try_from(geo.period_bytes), u32::try_from(geo.arena_bytes)) else {
                return Err(Error::BadArgument);
            };
            let bus = data
                .dma
                .map_phys(arena_phys, geo.arena_bytes as usize, Direction::Bidirectional)
                .map_err(|e| {
                    if e == azos_dma::DmaError::MaybeMapped && !cfg!(feature = "virtio-map-fault-canary") {
                        // The domain may still map the user's arena: the caller keeps its pin.
                        azos_dma::note_leak(geo.arena_bytes as usize);
                        Error::ArenaHeld
                    } else {
                        Error::Fault
                    }
                })?;
            let dma = data.dma;
            data.xfer[d].0 = p::xfer(caps.stream_id);
            // SAFETY: the transfer header is this driver's mapped storage.
            unsafe { dma.sync_for_device(data.xfer[d].0.as_ptr(), p::LEN_XFER, Direction::ToDevice) };
            let s = &mut data.s[d];
            s.clear();
            s.phase = Phase::Opening;
            s.geo = *geo;
            s.arena_bus = bus;
            s.arena_va = azos_mm::addr::phys_to_virt(arena_phys as usize);
            p::set_params(&p::SetParams {
                stream_id: caps.stream_id,
                buffer_bytes,
                period_bytes,
                channels: p.channels as u8,
                format,
                rate,
            })
        };
        let stream_id = self.data.lock().caps[d].stream_id;
        let r = self.command(&mut c, &req).and_then(|_| self.command(&mut c, &p::pcm_hdr(p::R_PCM_PREPARE, stream_id)));
        let mut data = self.data.lock();
        match r {
            Ok(()) => {
                data.s[d].phase = Phase::Open;
                OPEN_STREAMS.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            Err(e) => {
                let (bus, len) = (data.s[d].arena_bus, data.s[d].geo.arena_bytes as usize);
                let held = data.dead && !data.stopped;
                let unmapped = if held { Err(()) } else { data.dma.unmap(bus, len) };
                data.s[d].clear();
                if unmapped.is_err() {
                    azos_dma::note_leak(len);
                    return Err(Error::ArenaHeld);
                }
                Err(e)
            }
        }
    }

    /// `OPEN` becomes `RUNNING`: `START`. Served when already running.
    pub fn start_stream(&self, dir: u32) -> Result<(), Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        let stream_id = {
            let data = self.data.lock();
            if data.dead {
                return Err(Error::NoDevice);
            }
            match data.s[d].phase {
                Phase::Open | Phase::Running if data.s[d].draining => return Err(Error::Busy),
                Phase::Running => return Ok(()),
                Phase::Open => data.caps[d].stream_id,
                _ => return Err(Error::NotReady),
            }
        };
        self.command(&mut c, &p::pcm_hdr(p::R_PCM_START, stream_id))?;
        let mut data = self.data.lock();
        if data.s[d].phase == Phase::Open {
            data.s[d].phase = Phase::Running;
        }
        Ok(())
    }

    /// Give every period the device holds back at once, cancelled (`Flush::Cancel`), or keeping what a capture buffer holds
    /// (`Flush::Partial`); the stream ends `OPEN` (`prepared`) or released. `Ok` also for a stream that is not open (nothing to
    /// give back).
    fn flush(&self, c: &mut Ctl, d: usize, mode: Flush, prepared: bool) -> Result<(), Error> {
        let (running, stream_id) = {
            let mut data = self.data.lock();
            if !matches!(data.s[d].phase, Phase::Open | Phase::Running) {
                return Ok(());
            }
            data.s[d].flush = mode;
            (data.s[d].phase == Phase::Running, data.caps[d].stream_id)
        };
        let mut r = Ok(());
        if running {
            r = self.command(c, &p::pcm_hdr(p::R_PCM_STOP, stream_id));
        }
        if r.is_ok() {
            // The device completes every pending I/O message of the stream before it answers RELEASE.
            r = self.command(c, &p::pcm_hdr(p::R_PCM_RELEASE, stream_id));
        }
        if r.is_ok() && prepared {
            r = self.command(c, &p::pcm_hdr(p::R_PCM_PREPARE, stream_id));
        }
        let mut data = self.data.lock();
        data.reap(d);
        if r.is_err() || data.s[d].busy != 0 {
            // A dead device, or one that kept buffers through RELEASE: its periods cannot be got back from it, the host gets them
            // anyway.
            data.abandon(d);
            data.s[d].flush = Flush::None;
            data.s[d].phase = Phase::Open;
            return Err(r.err().unwrap_or(Error::Fault));
        }
        let s = &mut data.s[d];
        s.flush = Flush::None;
        s.draining = false;
        s.dry = false;
        // `PREPARE`d, or released and about to be forgotten by `close`.
        s.phase = Phase::Open;
        Ok(())
    }

    /// Stop at once: the stream is `OPEN` and every period the device held is in the done list, cancelled. Served when not
    /// running.
    pub fn stop(&self, dir: u32) -> Result<(), Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        self.flush(&mut c, d, Flush::Cancel, true)
    }

    /// Begin a drain. Capture: the buffer being filled completes short, the rest cancelled, and the stream is `OPEN` again at
    /// once (the caller then returns the end marker). Playback: nothing is sent; the stream is `DRAINING` until
    /// [`drained`](Self::drained). `Ok(true)` when the drain is over already.
    pub fn drain(&self, dir: u32) -> Result<bool, Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        {
            let mut data = self.data.lock();
            if !matches!(data.s[d].phase, Phase::Open | Phase::Running) {
                return Err(Error::NotReady);
            }
            if d == PLAY {
                data.s[d].draining = true;
                return Ok(false);
            }
        }
        self.flush(&mut c, d, Flush::Partial, true).map(|()| true)
    }

    /// A playback drain whose posted periods have all completed (the caller has also emptied its `ready` queue):
    /// [`finish_drain`](Self::finish_drain) may run.
    pub fn drained(&self, dir: u32) -> bool {
        dir_index(dir).is_some_and(|d| {
            let data = self.data.lock();
            data.s[d].draining && data.s[d].busy == 0
        })
    }

    /// End a playback drain: the device is stopped (`STOP`, `RELEASE`, `PREPARE`: nothing is in flight) and the stream is `OPEN`.
    pub fn finish_drain(&self, dir: u32) -> Result<(), Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        self.flush(&mut c, d, Flush::Cancel, true)
    }

    /// Stop, release the stream on the device and forget it; undo the arena's DMA mapping. Served when no stream is open. The
    /// periods the device held are in the done list (cancelled) for a last look.
    pub fn close(&self, dir: u32) -> Result<(), Error> {
        let d = dir_index(dir).ok_or(Error::BadArgument)?;
        let mut c = self.ctl.lock();
        let was_open = matches!(self.data.lock().s[d].phase, Phase::Open | Phase::Running);
        let r = self.flush(&mut c, d, Flush::Cancel, false);
        // A device that failed the stop may still write the periods it holds, and `abandon` wrote them off as given back.
        let let_go = r.is_ok() || cfg!(feature = "snd-no-reset-canary") || self.quiesce(&mut c);
        let mut data = self.data.lock();
        if was_open {
            OPEN_STREAMS.fetch_sub(1, Ordering::AcqRel);
        }
        let (bus, len) = (data.s[d].arena_bus, data.s[d].geo.arena_bytes as usize);
        let mapped = was_open || data.s[d].phase == Phase::Opening;
        let unmapped = !mapped || (let_go && data.dma.unmap(bus, len).is_ok());
        data.s[d].clear();
        if !unmapped {
            azos_dma::note_leak(len);
            kprintln!("[VIRTIO-SND] {} bytes of arena stay with the device, which will not let go", len);
            return Err(Error::ArenaHeld);
        }
        r
    }

    /// May [`submit`](Self::submit) take a period?
    pub fn room(&self, dir: u32) -> bool {
        dir_index(dir).is_some_and(|d| self.data.lock().room(d))
    }

    pub fn submit(&self, dir: u32, index: u32, frames: u32) -> Submit {
        match dir_index(dir) {
            Some(d) => self.data.lock().submit(d, index, frames),
            None => Submit::Bad,
        }
    }

    /// Reap the used ring of `dir`'s queue; the number of completions.
    pub fn reap(&self, dir: u32) -> usize {
        dir_index(dir).map_or(0, |d| self.data.lock().reap(d))
    }

    /// The next completed period, oldest first.
    pub fn take_done(&self, dir: u32) -> Option<Period> {
        self.data.lock().s[dir_index(dir)?].pop_done()
    }

    /// Whether the stream is draining, and how many periods the device holds.
    pub fn held(&self, dir: u32) -> u32 {
        dir_index(dir).map_or(0, |d| self.data.lock().s[d].posted.held())
    }

    /// `STATE_*` and the counters, as `Sound::status` answers.
    pub fn status(&self, dir: u32) -> StreamStatus {
        let Some(d) = dir_index(dir) else { return StreamStatus::default() };
        let data = self.data.lock();
        let s = &data.s[d];
        let state = match s.phase {
            Phase::Free | Phase::Opening => iface::STATE_CLOSED,
            Phase::Open if s.draining => iface::STATE_DRAINING,
            Phase::Open => iface::STATE_OPEN,
            Phase::Running if s.draining => iface::STATE_DRAINING,
            Phase::Running => iface::STATE_RUNNING,
        };
        StreamStatus { state, xruns: s.xruns, frames: s.frames }
    }

    /// Completions the device got wrong since boot, and whether it died.
    pub fn faults(&self) -> (u32, bool) {
        let data = self.data.lock();
        (data.s.iter().fold(0u32, |a, s| a.wrapping_add(s.bad)) + data.vq.iter().map(|q| q.bad_completions as u32).sum::<u32>(), data.dead)
    }
}

// ── Public entry points on the one device ────────────────────────────────

/// See [`Device::caps`].
pub fn caps() -> Option<Caps> {
    DEVICE.caps()
}
/// See [`Device::is_open`].
pub fn is_open(dir: u32) -> bool {
    DEVICE.is_open(dir)
}
/// See [`Device::open`].
pub fn open(dir: u32, p: &Params, geo: &Geometry, arena_phys: u64) -> Result<(), Error> {
    DEVICE.open(dir, p, geo, arena_phys)
}
/// See [`Device::start_stream`].
pub fn start(dir: u32) -> Result<(), Error> {
    DEVICE.start_stream(dir)
}
/// See [`Device::stop`].
pub fn stop(dir: u32) -> Result<(), Error> {
    DEVICE.stop(dir)
}
/// See [`Device::drain`].
pub fn drain(dir: u32) -> Result<bool, Error> {
    DEVICE.drain(dir)
}
/// See [`Device::drained`].
pub fn drained(dir: u32) -> bool {
    DEVICE.drained(dir)
}
/// See [`Device::finish_drain`].
pub fn finish_drain(dir: u32) -> Result<(), Error> {
    DEVICE.finish_drain(dir)
}
/// See [`Device::close`].
pub fn close(dir: u32) -> Result<(), Error> {
    DEVICE.close(dir)
}
/// See [`Device::room`].
pub fn room(dir: u32) -> bool {
    DEVICE.room(dir)
}
/// See [`Device::submit`].
pub fn submit(dir: u32, index: u32, frames: u32) -> Submit {
    DEVICE.submit(dir, index, frames)
}
/// See [`Device::reap`].
pub fn reap(dir: u32) -> usize {
    DEVICE.reap(dir)
}
/// See [`Device::take_done`].
pub fn take_done(dir: u32) -> Option<Period> {
    DEVICE.take_done(dir)
}
/// See [`Device::held`].
pub fn held(dir: u32) -> u32 {
    DEVICE.held(dir)
}
/// See [`Device::status`].
pub fn status(dir: u32) -> StreamStatus {
    DEVICE.status(dir)
}
/// See [`Device::faults`].
pub fn faults() -> (u32, bool) {
    DEVICE.faults()
}

// ── Interrupts ───────────────────────────────────────────────────────────

/// The virtio-mmio window of the device, once up (its interrupt line is the kernel's to find: `kernel/src/boot/snd_irq.rs`).
static MMIO_BASE: AtomicUsize = AtomicUsize::new(0);
/// The line wired to it (`u32::MAX`: none).
static IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
/// virtio-pci: the vector's token (`MsiRoute::isr_token`) and whether it is armed.
static MSI_TOKEN: AtomicU32 = AtomicU32::new(0);
static MSI_ARMED: AtomicBool = AtomicBool::new(false);

/// `(slot, base)` of the virtio-mmio transport the device is on, once up.
pub fn mmio_window() -> Option<usize> {
    match MMIO_BASE.load(Ordering::Acquire) {
        0 => None,
        b => Some(b),
    }
}

/// Take completions by interrupt on `line` from now on. Call BEFORE the interrupt controller enables `line` (its handler must
/// already recognise it: [`irq`]); the device's pending interrupt is acknowledged here.
pub fn set_irq_line(line: u32) -> bool {
    let base = MMIO_BASE.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // SAFETY: `base` is the device's mapped virtio-mmio window; the two registers are the interrupt status and acknowledge.
    unsafe {
        mmio_ack_irq(base as *mut u32);
    }
    IRQ_LINE.store(line, Ordering::Release);
    IRQ_ARMED.store(true, Ordering::Release);
    true
}

/// Undo [`set_irq_line`]: the interrupt controller refused to enable the line, so control requests poll again rather than sleep
/// to their deadline.
pub fn irq_line_off() {
    IRQ_LINE.store(u32::MAX, Ordering::Release);
    IRQ_ARMED.store(false, Ordering::Release);
}

/// What every interrupt does, whatever the transport: count, wake the task waiting for a control answer, and say whether the pump
/// has work (a stream is open).
fn on_interrupt() -> bool {
    IRQS.fetch_add(1, Ordering::Relaxed);
    if SLEEP_ON.load(Ordering::Acquire) {
        let tid = WAITER.sleeper();
        if tid != 0 {
            azos_sync::wait_seam::wake(tid);
        }
    }
    OPEN_STREAMS.load(Ordering::Acquire) != 0
}

/// The interrupt handler's arm for `line` (interrupt context, any CPU): `None` when the line is not this device's; otherwise the
/// device is acknowledged and the answer is whether the kernel should wake the pump. Takes no lock.
pub fn irq(line: u32) -> Option<bool> {
    if line != IRQ_LINE.load(Ordering::Acquire) {
        return None;
    }
    let base = MMIO_BASE.load(Ordering::Acquire) as *mut u32;
    // SAFETY: as in `set_irq_line`.
    unsafe {
        mmio_ack_irq(base);
    }
    Some(on_interrupt())
}

/// The vector the device armed: what [`msi_irq`] answers for.
pub fn msi_token() -> Option<u32> {
    MSI_ARMED.load(Ordering::Acquire).then(|| MSI_TOKEN.load(Ordering::Relaxed))
}

/// The virtio-pci arm: `token` is what the interrupt controller reported (`MsiRoute::isr_token`). `None` when it is not this
/// device's vector.
pub fn msi_irq(token: u32) -> Option<bool> {
    if !MSI_ARMED.load(Ordering::Acquire) || MSI_TOKEN.load(Ordering::Relaxed) != token {
        return None;
    }
    Some(on_interrupt())
}

/// `token` goes back to the pool: when it is the device's, the device no longer answers for it. The vector of a second device this driver
/// refused is not its own.
pub fn disarm(token: u32) {
    if !MSI_ARMED.load(Ordering::Acquire) || MSI_TOKEN.load(Ordering::Relaxed) != token {
        return;
    }
    MSI_ARMED.store(false, Ordering::Release);
    IRQ_ARMED.store(false, Ordering::Release);
}

/// Interrupts taken since boot.
pub fn irq_count() -> u32 {
    IRQS.load(Ordering::Relaxed)
}

// ── Bring-up ─────────────────────────────────────────────────────────────

/// Map the driver's DMA buffers through `dma` (once; they live as long as the kernel).
fn map_buffers(c: &mut Ctl, d: &mut Data, dma: Dma) -> Result<(), InitError> {
    c.dma = dma;
    d.dma = dma;
    let map = |ptr: *const u8, len: usize| dma.map(ptr, len, Direction::Bidirectional).map_err(|_| InitError::Dma);
    c.req_bus = map(c.req.0.as_ptr(), core::mem::size_of_val(&c.req))?;
    c.resp_bus = map(c.resp.0.as_ptr(), core::mem::size_of_val(&c.resp))?;
    for i in 0..DIRS {
        d.xfer_bus[i] = map(d.xfer[i].0.as_ptr(), core::mem::size_of_val(&d.xfer[i]))?;
        d.status_bus[i] = map(d.status[i][0].0.as_ptr(), core::mem::size_of_val(&d.status[i]))?;
    }
    Ok(())
}

fn report(transport: impl core::fmt::Display, f: &Found, caps: Option<Caps>) {
    let (rate, ch) = caps.map_or((0, 0), |c| (c.rate_hz, c.channels));
    kprintln!(
        "[VIRTIO-SND] {}: {} streams ({}{}), {} jacks ({} connected), {} chmaps, {} Hz x {} ch",
        transport,
        f.streams,
        if f.caps[PLAY].present { "playback" } else { "no playback" },
        if f.caps[REC].present { ", capture" } else { "" },
        f.jacks,
        f.jacks_connected,
        f.chmaps,
        rate,
        ch
    );
}

/// Bring up the virtio-sound device whose virtio-mmio transport is at `base`. Called by the hardware bus when it binds
/// `virtio-snd` to a device (`kernel/src/boot/hwbus.rs`), in task context, before any line is enabled: the line is the kernel's
/// to wire ([`set_irq_line`]). `Err` for a window that is not a sound device, a second device, or a device that fails its
/// bring-up.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn init_at(_base: usize) -> Result<(), InitError> {
    Err(InitError::NotSound)
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn init_at(base: usize) -> Result<(), InitError> {
    let r = init_mmio(&DEVICE, base);
    if let Err(e) = r {
        kprintln!("[VIRTIO-SND] virtio-mmio {:#x} not used: {:?}", base, e);
    }
    r
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
fn init_mmio(dev: &Device, base: usize) -> Result<(), InitError> {
    {
        let c = dev.ctl.lock();
        if c.t.is_some() {
            return Err(InitError::Busy);
        }
    }
    let mut vdev = VirtioDev::zeroed();
    // SAFETY: `base` is a populated virtio-mmio window the bus enumerated.
    if unsafe { probe(base, &mut vdev) }.is_err() || vdev.device_id != VIRTIO_DEV_SND {
        return Err(InitError::NotSound);
    }
    // The sound device has no legacy interface.
    if vdev.version == 1 {
        return Err(InitError::Legacy);
    }
    // SAFETY: the status handshake of the window just probed; no optional feature (the control elements are not used).
    unsafe { init_with(&mut vdev, 0) }.map_err(|_| InitError::Features)?;
    let cfg = {
        let mut c = dev.ctl.lock();
        let mut d = dev.data.lock();
        let dma = Dma::mmio(base);
        map_buffers(&mut c, &mut d, dma)?;
        // SAFETY: queues 0, 2 and 3 of that device; `dma` maps their rings.
        unsafe {
            if virtq_init_sized(&mut vdev, p::VQ_CONTROL, &mut c.vq, QUEUE_SIZE, &dma).is_err()
                || virtq_init_sized(&mut vdev, p::VQ_TX, &mut d.vq[PLAY], QUEUE_SIZE, &dma).is_err()
                || virtq_init_sized(&mut vdev, p::VQ_RX, &mut d.vq[REC], QUEUE_SIZE, &dma).is_err()
            {
                return Err(InitError::Queue);
            }
        }
        dma.enable().map_err(|_| InitError::Dma)?;
        c.t = Some(Transport::Mmio(vdev));
        d.t = c.t;
        // SAFETY: DRIVER_OK after the queues are registered, as the handshake ends; the config space is read after it (3 x u32).
        unsafe {
            let s = mmio_read(vdev.base, VIRTIO_MMIO_STATUS);
            mmio_write(vdev.base, VIRTIO_MMIO_STATUS, s | VIRTIO_STATUS_DRIVER_OK);
            let mut raw = [0u8; p::CONFIG_LEN];
            for i in 0..3 {
                raw[i * 4..i * 4 + 4].copy_from_slice(&super::read_config32(&vdev, i as u32 * 4).to_le_bytes());
            }
            p::Config::parse(&raw).ok_or(InitError::Query("config"))?
        }
    };
    let found = dev.start(cfg)?;
    MMIO_BASE.store(base, Ordering::Release);
    report(format_args!("virtio-mmio {:#x}", base), &found, dev.caps());
    Ok(())
}

/// Bring up the virtio-sound PCI function `info` (`1af4:1059`, modern transport): its BARs are assigned from `window` and mapped,
/// the control, tx and rx queues are registered on one MSI-X vector when `route` can target it (else the queues are polled by the
/// pump).
#[cfg(all(feature = "pci", target_os = "none"))]
pub fn init_pci<C, R>(
    cfg: &mut C,
    info: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut R,
) -> Result<(), InitError>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{settle, Lease};
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(&disarm);
    let r = init_pci_on(&DEVICE, cfg, info, window, &mut lease);
    settle(&mut lease, cfg, info, r.is_ok());
    if let Err(e) = r {
        kprintln!("[VIRTIO-SND] virtio-pci {} not used: {:?}", info.bdf, e);
    }
    r
}

#[cfg(all(feature = "pci", target_os = "none"))]
fn init_pci_on<C, R>(
    dev: &Device,
    cfg: &mut C,
    info: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut super::pci::msix_selftest::Lease<'_, R>,
) -> Result<(), InitError>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{kernel_bar, map_bars};
    use super::pci::{
        common_cfg_bar, find_virtio_caps, Mmio, VirtioPciDevice, VIRTIO_PCI_NO_VECTOR,
    };

    if dev.ctl.lock().t.is_some() {
        return Err(InitError::Busy);
    }
    if info.vendor != 0x1af4 || info.device != p::PCI_DEVICE {
        return Err(InitError::NotSound);
    }
    let bar_base = map_bars(cfg, info, window).map_err(|_| InitError::Pci("bars"))?;
    let dma = Dma::pci(info.bdf.requester_id());
    let cfg_words = {
        let mut c = dev.ctl.lock();
        let mut d = dev.data.lock();
        map_buffers(&mut c, &mut d, dma)?;

        // One vector for every queue, when the function has MSI-X and the route can target it.
        let msix = info.msix.filter(|m| m.table_size >= 1);
        let irq = msix.is_some() && route.prepare(1);
        if let (true, Some(m)) = (irq, msix) {
            let table_base = bar_base.get(m.table_bar as usize).copied().unwrap_or(0);
            if table_base == 0 {
                return Err(InitError::Pci("msi-x table bar unmapped"));
            }
            let table = kernel_bar(table_base);
            // The message is a DMA write: a translating domain has its say in it.
            let (addr, data) = dma.message(route.target(0)).map_err(|_| InitError::Dma)?;
            azos_pci::program_msix_entry(&table, &m, 0, addr, data, false);
            let _ = Mmio::read32(&table, m.table_offset as usize);
            azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
        }

        let (caps, n) = find_virtio_caps(cfg, info.bdf);
        let bar = common_cfg_bar(&caps, n).ok_or(InitError::Pci("no virtio capabilities"))?;
        let dev_base = bar_base.get(bar as usize).copied().filter(|&b| b != 0).ok_or(InitError::Pci("bar unmapped"))?;
        let mut pdev = VirtioPciDevice::new(kernel_bar(dev_base), &caps, n, bar, info.bar_len(bar))
            .ok_or(InitError::Pci("capabilities in different BARs, or outside theirs"))?;
        if !pdev.device_cfg_holds(12) {
            pdev.give_up(cfg, info, &azos_time::Timebase);
            return Err(InitError::Pci("device config too small"));
        }
        pdev.begin(&azos_time::Timebase, 0, dma.translated()).map_err(|_| InitError::Features)?;
        pdev.set_msix_config_vector(VIRTIO_PCI_NO_VECTOR);

        let vector = if irq { 0 } else { VIRTIO_PCI_NO_VECTOR };
        let mut notify = [0usize; 4];
        let [play, rec] = &mut d.vq;
        const _: () = assert!(PLAY == 0 && REC == 1);
        for (q, vq) in [(p::VQ_CONTROL, &mut c.vq), (p::VQ_TX, play), (p::VQ_RX, rec)] {
            // SAFETY: a fresh queue structure; the rings are mapped through `dma`.
            let (dd, aa, uu) = unsafe { super::virtq_alloc_rings(vq, QUEUE_SIZE as u16, &dma) }.map_err(|_| InitError::NoMemory)?;
            let agreed = pdev.setup_queue(q as u16, QUEUE_SIZE as u16, dd, aa, uu, vector);
            if agreed < 2 {
                pdev.give_up(cfg, info, &azos_time::Timebase);
                return Err(InitError::Queue);
            }
            if agreed < QUEUE_SIZE as u16 {
                // SAFETY: the rings above, re-threaded for the smaller size.
                unsafe { super::virtq_resize(vq, agreed) };
            }
            if irq && pdev.queue_msix_vector(q as u16) != 0 {
                pdev.give_up(cfg, info, &azos_time::Timebase);
                return Err(InitError::Pci("vector refused"));
            }
            let off = pdev.queue_notify_off_of(q as u16);
            let Some(at) = pdev.queue_notify_offset(off) else {
                pdev.give_up(cfg, info, &azos_time::Timebase);
                return Err(InitError::Pci("notify offset outside its window"));
            };
            notify[q as usize] = dev_base + at;
        }
        // Three words at the start of the device config: jacks, streams, chmaps.
        let bar_mem = kernel_bar(dev_base);
        let mut raw = [0u8; p::CONFIG_LEN];
        for i in 0..3 {
            raw[i * 4..i * 4 + 4].copy_from_slice(&Mmio::read32(&bar_mem, pdev.device_cfg + i * 4).to_le_bytes());
        }
        dma.enable().map_err(|_| InitError::Dma)?;
        let t = Transport::Pci { notify, status: dev_base + pdev.status_offset() };
        c.t = Some(t);
        d.t = Some(t);
        pdev.set_driver_ok();
        if irq {
            MSI_TOKEN.store(route.isr_token(0), Ordering::Relaxed);
            MSI_ARMED.store(true, Ordering::Release);
            IRQ_ARMED.store(true, Ordering::Release);
            route.running();
        }
        p::Config::parse(&raw).ok_or(InitError::Query("config"))?
    };
    let found = dev.start(cfg_words)?;
    report(
        format_args!("virtio-pci {} ({})", info.bdf, if MSI_ARMED.load(Ordering::Acquire) { "irq" } else { "poll" }),
        &found,
        dev.caps(),
    );
    Ok(())
}

#[cfg(test)]
mod tests;
