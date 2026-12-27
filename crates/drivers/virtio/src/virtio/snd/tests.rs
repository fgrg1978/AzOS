// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The driver against a device simulated in host memory (the suite that pulls this module in, `tests/host/drivers-tests`, builds
//! it with `cfg(test)`): request encoding, the period ring, a stop mid-stream, a drain, a dead or lying device. What needs the
//! real device -- the doorbell, the interrupt, the bring-up of either transport -- is covered by the QEMU rows.

use super::*;
use super::super::VIRTQ_DESC_F_NEXT;
use super::super::{VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem};
use std::sync::atomic::AtomicBool as StdBool;
use std::sync::{Arc, Mutex as StdMutex};

/// The statics (`OPEN_STREAMS`, the MSI token) are shared by every test of the module.
static SERIAL: StdMutex<()> = StdMutex::new(());

/// Resets the transport was asked for, and whether it refuses them.
pub(super) static RESETS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub(super) static RESET_STUCK: AtomicBool = AtomicBool::new(false);

const PERIOD_FRAMES: u32 = 64;
const PERIODS: u32 = 32;
const FRAME: u32 = 4; // S16 stereo
const PERIOD_BYTES: u32 = PERIOD_FRAMES * FRAME;

/// A queue in leaked host memory.
fn queue(num: u16) -> Virtq {
    let desc = Box::leak(Box::new(core::array::from_fn::<VirtqDesc, VIRTQ_CAPACITY, _>(|_| VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    })));
    let avail = Box::leak(Box::new(VirtqAvail { flags: 0, idx: 0, ring: [0; VIRTQ_CAPACITY] }));
    let used = Box::leak(Box::new(VirtqUsed {
        flags: 0,
        idx: 0,
        ring: core::array::from_fn::<VirtqUsedElem, VIRTQ_CAPACITY, _>(|_| VirtqUsedElem { id: 0, len: 0 }),
    }));
    let mut vq = Virtq::zeroed();
    vq.desc = desc.as_mut_ptr();
    vq.avail = avail;
    vq.used = used;
    vq.num = num;
    super::super::init_free_list(&mut vq, num);
    vq
}

/// The device's view of one queue.
#[derive(Clone, Copy)]
struct Q {
    desc: *mut VirtqDesc,
    avail: *const VirtqAvail,
    used: *mut VirtqUsed,
    num: u16,
}
// SAFETY: the rings are leaked host memory the tests hand to one thread at a time.
unsafe impl Send for Q {}

impl Q {
    fn of(vq: &Virtq) -> Q {
        Q { desc: vq.desc, avail: vq.avail, used: vq.used, num: vq.num }
    }
    fn avail_idx(&self) -> u16 {
        // SAFETY: leaked rings.
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*self.avail).idx)) }
    }
    fn head_at(&self, n: u16) -> usize {
        // SAFETY: leaked rings.
        unsafe { core::ptr::addr_of!((*self.avail).ring[(n % self.num) as usize]).read_unaligned() as usize }
    }
    /// The descriptors of the chain at `head`: (addr, len, flags).
    fn chain(&self, head: usize) -> Vec<(u64, u32, u16)> {
        let mut out = Vec::new();
        let mut at = head;
        loop {
            // SAFETY: leaked rings; the chain is the driver's.
            let (addr, len, flags, next) = unsafe {
                let d = self.desc.add(at);
                (
                    core::ptr::addr_of!((*d).addr).read_unaligned(),
                    core::ptr::addr_of!((*d).len).read_unaligned(),
                    core::ptr::addr_of!((*d).flags).read_unaligned(),
                    core::ptr::addr_of!((*d).next).read_unaligned(),
                )
            };
            out.push((addr, len, flags));
            if flags & VIRTQ_DESC_F_NEXT == 0 || out.len() > 4 {
                return out;
            }
            at = next as usize;
        }
    }
    fn push_used(&self, id: u32, len: u32) {
        // SAFETY: leaked rings.
        unsafe {
            let u = core::ptr::addr_of_mut!((*self.used).idx);
            let at = core::ptr::read_volatile(u);
            core::ptr::addr_of_mut!((*self.used).ring[(at % self.num) as usize]).write_unaligned(VirtqUsedElem { id, len });
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(u, at.wrapping_add(1));
        }
    }
}

/// What the simulated device answers a request with.
struct Sim {
    ctl: Q,
    data: [Q; DIRS],
    /// How far into each avail ring (control, tx, rx) the device has looked.
    seen: [u16; 3],
    /// Every control request, in order.
    log: Vec<Vec<u8>>,
    /// Status to answer a request code with (default `S_OK`).
    fail: Vec<(u32, u32)>,
    /// The device answers nothing from now on.
    mute: bool,
    /// The next control answer names this id instead of its request's head.
    misdirect: Option<u32>,
    /// Bytes of the first pending capture buffer the RELEASE finds filled.
    flush_fill: u32,
    /// Data-queue chains completed so far, per direction.
    completed: [u16; DIRS],
}

impl Sim {
    fn pcm_info(dir: u8) -> Vec<u8> {
        let mut b = vec![0u8; p::PCM_INFO_LEN];
        let formats = (1u64 << p::FMT_S16) | (1 << p::FMT_S32) | (1 << p::FMT_FLOAT);
        let rates = (1u64 << p::RATE_44100) | (1 << p::RATE_48000);
        b[8..16].copy_from_slice(&formats.to_le_bytes());
        b[16..24].copy_from_slice(&rates.to_le_bytes());
        b[24] = dir;
        b[25] = 1;
        b[26] = 2;
        b
    }

    /// Answer every control request not seen yet.
    fn step_ctl(&mut self) {
        if self.mute {
            return;
        }
        let idx = self.ctl.avail_idx();
        while self.seen[0] != idx {
            let head = self.ctl.head_at(self.seen[0]);
            self.seen[0] = self.seen[0].wrapping_add(1);
            let chain = self.ctl.chain(head);
            assert_eq!(chain.len(), 2, "a control request is a request and an answer");
            assert_eq!(chain[0].2, VIRTQ_DESC_F_NEXT, "request: device-readable, chained");
            assert_eq!(chain[1].2, VIRTQ_DESC_F_WRITE, "answer: device-writable");
            // SAFETY: the driver's static buffers, mapped identity on the host.
            let req = unsafe { core::slice::from_raw_parts(chain[0].0 as *const u8, chain[0].1 as usize) }.to_vec();
            let code = u32::from_le_bytes(req[..4].try_into().unwrap());
            let status = self.fail.iter().find(|f| f.0 == code).map_or(p::S_OK, |f| f.1);
            let mut resp = status.to_le_bytes().to_vec();
            match code {
                p::R_PCM_INFO => resp.extend(Sim::pcm_info(if req[4] == 0 { p::D_OUTPUT } else { p::D_INPUT })),
                p::R_JACK_INFO => {
                    let mut j = vec![0u8; p::JACK_INFO_LEN];
                    j[16] = 1;
                    resp.extend(j);
                }
                p::R_CHMAP_INFO => {
                    let mut m = vec![0u8; p::CHMAP_INFO_LEN];
                    m[4] = if req[4] == 0 { p::D_OUTPUT } else { p::D_INPUT };
                    m[5] = 2;
                    resp.extend(m);
                }
                p::R_PCM_RELEASE => {
                    // Every pending I/O message of the stream completes before the answer.
                    let d = if u32::from_le_bytes(req[4..8].try_into().unwrap()) == 0 { PLAY } else { REC };
                    self.flush(d);
                }
                _ => {}
            }
            self.log.push(req);
            let n = resp.len().min(chain[1].1 as usize);
            // SAFETY: as above.
            unsafe { core::ptr::copy_nonoverlapping(resp.as_ptr(), chain[1].0 as *mut u8, n) };
            self.ctl.push_used(self.misdirect.take().unwrap_or(head as u32), n as u32);
        }
    }

    /// Complete every pending chain of direction `d`.
    fn flush(&mut self, d: usize) {
        let mut first = true;
        while self.complete(d, p::S_OK, if std::mem::take(&mut first) { Some(self.flush_fill) } else { Some(0) }) {}
    }

    /// Complete the oldest pending chain of direction `d` with `status`; `fill` bytes of a capture buffer written (`None`:
    /// the whole buffer). `false` when there is none.
    fn complete(&mut self, d: usize, status: u32, fill: Option<u32>) -> bool {
        let q = self.data[d];
        let n = self.completed[d];
        if n == q.avail_idx() {
            return false;
        }
        let head = q.head_at(n);
        self.completed[d] = n.wrapping_add(1);
        let chain = q.chain(head);
        assert_eq!(chain.len(), 3, "a period is the header, the bytes and the status");
        let write_data = d == REC;
        assert_eq!(chain[0].2, VIRTQ_DESC_F_NEXT);
        assert_eq!(chain[1].2, VIRTQ_DESC_F_NEXT | if write_data { VIRTQ_DESC_F_WRITE } else { 0 });
        assert_eq!(chain[2].2, VIRTQ_DESC_F_WRITE);
        let mut used = p::LEN_PCM_STATUS as u32;
        if write_data {
            let n = fill.unwrap_or(chain[1].1).min(chain[1].1);
            // The pattern lets a test see where the bytes landed. SAFETY: the test's arena.
            unsafe { core::ptr::write_bytes(chain[1].0 as *mut u8, 0xA5, n as usize) };
            used += n;
        }
        let mut st = [0u8; 8];
        st[..4].copy_from_slice(&status.to_le_bytes());
        // SAFETY: the driver's status buffer.
        unsafe { core::ptr::copy_nonoverlapping(st.as_ptr(), chain[2].0 as *mut u8, 8) };
        q.push_used(head as u32, used);
        true
    }

    fn pending(&self, d: usize) -> u16 {
        self.data[d].avail_idx().wrapping_sub(self.completed[d])
    }

    fn requests(&self) -> Vec<u32> {
        self.log.iter().map(|r| u32::from_le_bytes(r[..4].try_into().unwrap())).collect()
    }
}

struct Rig {
    dev: &'static Device,
    sim: Arc<StdMutex<Sim>>,
    stop: Arc<StdBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    _g: std::sync::MutexGuard<'static, ()>,
    arena: &'static mut [u8],
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
        OPEN_STREAMS.store(0, Ordering::Relaxed);
        MSI_ARMED.store(false, Ordering::Relaxed);
    }
}

/// A device that is up and surveyed (one playback stream, one capture stream, one connected jack, two channel maps) with a
/// thread answering the control queue.
fn rig() -> Rig {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    OPEN_STREAMS.store(0, Ordering::Relaxed);
    let dev: &'static Device = Box::leak(Box::new(Device::new()));
    let sim = {
        let mut c = dev.ctl.lock();
        let mut d = dev.data.lock();
        c.vq = queue(QUEUE_SIZE as u16);
        d.vq = [queue(QUEUE_SIZE as u16), queue(QUEUE_SIZE as u16)];
        map_buffers(&mut c, &mut d, Dma::fallback()).unwrap();
        c.t = Some(Transport::Null);
        d.t = Some(Transport::Null);
        Arc::new(StdMutex::new(Sim {
            ctl: Q::of(&c.vq),
            data: [Q::of(&d.vq[PLAY]), Q::of(&d.vq[REC])],
            seen: [0; 3],
            log: Vec::new(),
            fail: Vec::new(),
            mute: false,
            misdirect: None,
            flush_fill: 0,
            completed: [0; DIRS],
        }))
    };
    let stop = Arc::new(StdBool::new(false));
    let thread = {
        let (sim, stop) = (sim.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                sim.lock().unwrap().step_ctl();
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        })
    };
    let found = dev.start(p::Config { jacks: 1, streams: 2, chmaps: 2 }).expect("survey");
    assert_eq!((found.jacks, found.jacks_connected, found.chmaps), (1, 1, 2));
    let arena = Box::leak(vec![0u8; (PERIOD_BYTES * PERIODS) as usize].into_boxed_slice());
    Rig { dev, sim, stop, thread: Some(thread), _g: g, arena }
}

fn params(dir: u32) -> Params {
    Params { dir, format: iface::FMT_S16, rate_hz: 48_000, channels: 2, period_frames: PERIOD_FRAMES, periods: PERIODS }
}

impl Rig {
    fn geo(&self) -> Geometry {
        params(DIR_PLAYBACK).check().unwrap()
    }
    fn open(&self, dir: u32) -> Result<(), Error> {
        self.dev.open(dir, &params(dir), &self.geo(), self.arena.as_ptr() as u64)
    }
    fn sim(&self) -> std::sync::MutexGuard<'_, Sim> {
        self.sim.lock().unwrap()
    }
    fn requests(&self) -> Vec<u32> {
        self.sim().requests()
    }
    fn data_q(&self, d: usize) -> Q {
        self.sim().data[d]
    }
    /// The chain of the `n`th period posted in direction `d`.
    fn chain(&self, d: usize, n: u16) -> Vec<(u64, u32, u16)> {
        let q = self.data_q(d);
        q.chain(q.head_at(n))
    }
    fn complete_all(&self, d: usize) {
        let mut s = self.sim();
        while s.complete(d, p::S_OK, None) {}
    }
    fn drain_done(&self, dir: u32) -> Vec<Period> {
        std::iter::from_fn(|| self.dev.take_done(dir)).collect()
    }
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

// ── bring-up ─────────────────────────────────────────────────────────

/// The survey asks for every stream, jack and channel map the config counts, in that order, and keeps the first stream of
/// each direction.
///
/// **Canary.** Skip the chmap loop in `survey`: the request list and the run point (stereo from the map, else the channel
/// minimum) change.
#[test]
fn the_survey_reads_streams_jacks_and_chmaps_and_picks_a_run_point() {
    let r = rig();
    let want = vec![p::R_PCM_INFO, p::R_PCM_INFO, p::R_JACK_INFO, p::R_CHMAP_INFO, p::R_CHMAP_INFO];
    assert_eq!(r.requests(), want);
    let log = r.sim().log.clone();
    assert_eq!((le32(&log[0], 4), le32(&log[0], 8), le32(&log[0], 12)), (0, 1, p::PCM_INFO_LEN as u32), "stream 0, one item, its size");
    assert_eq!(le32(&log[1], 4), 1);
    let caps = r.dev.caps().unwrap();
    assert_eq!(caps.dirs, DIR_PLAYBACK | DIR_CAPTURE);
    assert_eq!((caps.rate_hz, caps.channels), (48_000, 2));
    assert_eq!(caps.formats, iface::format_bit(iface::FMT_S16) | iface::format_bit(iface::FMT_S32) | iface::format_bit(iface::FMT_F32));
    assert_eq!(r.dev.data.lock().caps[REC].stream_id, 1);
}

#[test]
fn a_device_without_a_rate_in_common_has_no_run_point_and_one_direction_is_enough() {
    let mut caps = [DirCaps::default(); DIRS];
    assert_eq!(run_point(&caps), None, "no direction");
    let mut info = p::PcmInfo { formats: 1 << p::FMT_S16, rates: 1 << p::RATE_44100, direction: p::D_OUTPUT, channels_min: 1, channels_max: 1 };
    caps[PLAY] = DirCaps { present: true, stream_id: 0, info, chmap_channels: 0 };
    assert_eq!(run_point(&caps), Some((44_100, 1)), "mono only: the channel minimum, not stereo");
    info.rates = 1 << p::RATE_48000;
    info.direction = p::D_INPUT;
    info.channels_max = 2;
    caps[REC] = DirCaps { present: true, stream_id: 1, info, chmap_channels: 0 };
    // No rate in common: the first direction's preferred one.
    assert_eq!(run_point(&caps), Some((44_100, 1)));
}

// ── open ─────────────────────────────────────────────────────────────

/// SET_PARAMS then PREPARE, the buffer being every period of the arena.
///
/// **Canary.** Send `period_bytes` as the buffer size: the 4th field fails.
#[test]
fn open_sends_set_params_then_prepare() {
    let r = rig();
    let n0 = r.sim().log.len();
    r.open(DIR_PLAYBACK).unwrap();
    let log = r.sim().log[n0..].to_vec();
    assert_eq!(log.len(), 2);
    assert_eq!(le32(&log[0], 0), p::R_PCM_SET_PARAMS);
    assert_eq!(le32(&log[0], 4), 0, "the playback stream");
    assert_eq!(le32(&log[0], 8), PERIOD_BYTES * PERIODS, "buffer_bytes: the whole arena");
    assert_eq!(le32(&log[0], 12), PERIOD_BYTES, "period_bytes");
    assert_eq!(&log[0][20..23], &[2, p::FMT_S16, p::RATE_48000], "channels, format, rate");
    assert_eq!((le32(&log[1], 0), le32(&log[1], 4)), (p::R_PCM_PREPARE, 0));
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_OPEN);
    assert_eq!(OPEN_STREAMS.load(Ordering::Relaxed), 1);
    // Capture is the device's second stream.
    r.open(DIR_CAPTURE).unwrap();
    assert_eq!(le32(&r.sim().log[n0 + 2], 4), 1);
}

/// What the device does not have is refused before it is asked, and leaves the direction free.
///
/// **Canary.** Drop the `has_rate` filter: 11025 Hz reaches the device.
#[test]
fn what_the_device_lacks_is_unsupported_without_a_request() {
    let r = rig();
    let n0 = r.sim().log.len();
    let mut p = params(DIR_PLAYBACK);
    p.format = iface::FMT_S24;
    assert_eq!(r.dev.open(DIR_PLAYBACK, &p, &r.geo(), r.arena.as_ptr() as u64), Err(Error::Unsupported));
    let mut p = params(DIR_PLAYBACK);
    p.rate_hz = 11_025;
    assert_eq!(r.dev.open(DIR_PLAYBACK, &p, &r.geo(), r.arena.as_ptr() as u64), Err(Error::Unsupported));
    let mut p = params(DIR_PLAYBACK);
    p.rate_hz = 12_345;
    assert_eq!(r.dev.open(DIR_PLAYBACK, &p, &r.geo(), r.arena.as_ptr() as u64), Err(Error::Unsupported), "a rate with no bit");
    let mut p = params(DIR_PLAYBACK);
    p.channels = 3;
    assert_eq!(r.dev.open(DIR_PLAYBACK, &p, &r.geo(), r.arena.as_ptr() as u64), Err(Error::Unsupported));
    assert_eq!(r.dev.open(0, &params(DIR_PLAYBACK), &r.geo(), 0), Err(Error::BadArgument), "no such direction");
    assert_eq!(r.sim().log.len(), n0, "nothing was sent");
    assert!(!r.dev.is_open(DIR_PLAYBACK));
    assert_eq!(OPEN_STREAMS.load(Ordering::Relaxed), 0);
}

#[test]
fn a_refusal_from_the_device_frees_the_direction_for_another_try() {
    let r = rig();
    r.sim().fail.push((p::R_PCM_SET_PARAMS, p::S_NOT_SUPP));
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::Unsupported));
    assert!(!r.dev.is_open(DIR_PLAYBACK));
    r.sim().fail.clear();
    r.sim().fail.push((p::R_PCM_PREPARE, p::S_BAD_MSG));
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::BadArgument));
    r.sim().fail.clear();
    r.open(DIR_PLAYBACK).expect("a direction the device refused once opens when it agrees");
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::Busy), "a second stream on the direction");
    assert_eq!(OPEN_STREAMS.load(Ordering::Relaxed), 1, "the refused opens counted nothing");
}

// ── the period ring ──────────────────────────────────────────────────

/// A playback period is the header, the period's bytes at the arena's bus address plus `index * period_bytes`, and the status
/// the device fills; a short period sends only its frames.
///
/// **Canary.** Use `period_bytes` as the length of a short period, or forget the `index *` in the address: the second
/// descriptor fails.
#[test]
fn a_playback_period_is_three_descriptors_zero_copy() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 5, 40), Submit::Queued);
    let c = r.chain(PLAY, 0);
    let (xfer_bus, status_lo) = {
        let d = r.dev.data.lock();
        (d.xfer_bus[PLAY], d.status_bus[PLAY])
    };
    assert_eq!(c[0], (xfer_bus, 4, VIRTQ_DESC_F_NEXT));
    assert_eq!(c[1], (r.arena.as_ptr() as u64 + 5 * PERIOD_BYTES as u64, 40 * FRAME, VIRTQ_DESC_F_NEXT));
    assert_eq!((c[2].1, c[2].2), (8, VIRTQ_DESC_F_WRITE));
    assert!(c[2].0 >= status_lo && c[2].0 < status_lo + (SLOTS * 128) as u64, "a status slot");
    // SAFETY: the driver's header buffer, identity-mapped.
    assert_eq!(unsafe { core::slice::from_raw_parts(xfer_bus as *const u8, 4) }, &[0, 0, 0, 0], "stream 0");
    assert_eq!(r.dev.held(DIR_PLAYBACK), 1);
}

#[test]
fn a_capture_period_is_written_by_the_device_whole() {
    let r = rig();
    r.open(DIR_CAPTURE).unwrap();
    assert_eq!(r.dev.submit(DIR_CAPTURE, 3, PERIOD_FRAMES), Submit::Queued);
    let c = r.chain(REC, 0);
    assert_eq!(c[1], (r.arena.as_ptr() as u64 + 3 * PERIOD_BYTES as u64, PERIOD_BYTES, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE));
    let xfer_bus = r.dev.data.lock().xfer_bus[REC];
    // SAFETY: the driver's header buffer, identity-mapped.
    assert_eq!(unsafe { core::slice::from_raw_parts(xfer_bus as *const u8, 4) }, &[1, 0, 0, 0], "stream 1");
    // A capture post is the full room.
    assert_eq!(r.dev.submit(DIR_CAPTURE, 4, PERIOD_FRAMES - 1), Submit::Bad);
}

/// A completion hands the period back with the frames played, and what the driver held is free again.
///
/// **Canary.** Report `period_frames` instead of the posted frames: the 40-frame period reads 64.
#[test]
fn a_completion_returns_the_period_with_its_frames() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 7, 40);
    assert_eq!(r.dev.reap(DIR_PLAYBACK), 0, "the device has not answered");
    assert_eq!(r.dev.take_done(DIR_PLAYBACK), None);
    r.complete_all(PLAY);
    assert_eq!(r.dev.reap(DIR_PLAYBACK), 1);
    assert_eq!(r.dev.take_done(DIR_PLAYBACK), Some(Period { index: 7, frames: 40, flags: 0, time_ns: 0 }));
    assert_eq!(r.dev.held(DIR_PLAYBACK), 0);
    assert_eq!(r.dev.data.lock().vq[PLAY].free_count, QUEUE_SIZE as u16, "the chain's descriptors came back");
    assert_eq!(r.dev.status(DIR_PLAYBACK).frames, 40);
    // The same index can be posted again.
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 7, 64), Submit::Queued);
}

#[test]
fn a_capture_completion_counts_the_frames_the_device_wrote() {
    let r = rig();
    r.open(DIR_CAPTURE).unwrap();
    r.dev.submit(DIR_CAPTURE, 2, PERIOD_FRAMES);
    r.sim().complete(REC, p::S_OK, Some(10 * FRAME));
    r.dev.reap(DIR_CAPTURE);
    assert_eq!(r.dev.take_done(DIR_CAPTURE), Some(Period { index: 2, frames: 10, flags: 0, time_ns: 0 }));
    // The bytes landed in period 2 of the arena.
    let off = 2 * PERIOD_BYTES as usize;
    assert!(r.arena[off..off + 40].iter().all(|&b| b == 0xA5) && r.arena[off + 40] == 0);
}

#[test]
fn a_hostile_post_is_refused_and_takes_nothing() {
    let r = rig();
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 0, 10), Submit::NotOpen, "no stream yet");
    r.open(DIR_PLAYBACK).unwrap();
    assert_eq!(r.dev.submit(DIR_PLAYBACK, PERIODS, 10), Submit::Bad, "past the arena");
    assert_eq!(r.dev.submit(DIR_PLAYBACK, u32::MAX, 10), Submit::Bad);
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 0, 0), Submit::Bad, "no frames");
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 0, PERIOD_FRAMES + 1), Submit::Bad, "more than a period");
    assert_eq!(r.dev.held(DIR_PLAYBACK), 0);
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 1, 10), Submit::Queued);
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 1, 10), Submit::Dup, "the client posts what it does not own");
    assert_eq!(r.dev.held(DIR_PLAYBACK), 1);
    assert_eq!(r.sim().pending(PLAY), 1, "only one chain reached the device");
}

/// More periods than the queue has chains wait; periods come back in the order the device completed them.
///
/// **Canary.** Let `room` ignore the descriptor count: the 22nd post panics in the allocator instead of answering `Full`.
#[test]
fn a_full_queue_says_so_and_frees_in_completion_order() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    for i in 0..SLOTS as u32 {
        assert!(r.dev.room(DIR_PLAYBACK), "room for period {i}");
        assert_eq!(r.dev.submit(DIR_PLAYBACK, i, 10), Submit::Queued);
    }
    assert!(!r.dev.room(DIR_PLAYBACK));
    assert_eq!(r.dev.submit(DIR_PLAYBACK, SLOTS as u32, 10), Submit::Full);
    assert_eq!(r.dev.held(DIR_PLAYBACK), SLOTS as u32, "the refused period is not held");
    r.sim().complete(PLAY, p::S_OK, None);
    r.sim().complete(PLAY, p::S_OK, None);
    assert_eq!(r.dev.reap(DIR_PLAYBACK), 2);
    assert!(r.dev.room(DIR_PLAYBACK));
    assert_eq!(r.dev.submit(DIR_PLAYBACK, SLOTS as u32, 10), Submit::Queued, "the refused period goes in now");
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    let order: Vec<u32> = r.drain_done(DIR_PLAYBACK).iter().map(|p| p.index).collect();
    let mut want: Vec<u32> = (0..SLOTS as u32).collect();
    want.push(SLOTS as u32);
    assert_eq!(order, want);
    assert_eq!(r.dev.held(DIR_PLAYBACK), 0);
}

// ── stop, drain, close ───────────────────────────────────────────────

/// A stop mid-stream gives every period back cancelled and leaves the stream open and startable: STOP, RELEASE, PREPARE.
///
/// **Canary.** Leave out RELEASE: the device keeps the buffers, the periods only come back through the dead-device path and
/// `faults()` reports a dead device.
#[test]
fn a_stop_mid_stream_cancels_every_period_in_flight() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    for i in 0..3 {
        r.dev.submit(DIR_PLAYBACK, i, 30);
    }
    let n0 = r.sim().log.len();
    r.dev.stop(DIR_PLAYBACK).unwrap();
    assert_eq!(r.sim().requests()[n0 - 1..], [p::R_PCM_START, p::R_PCM_STOP, p::R_PCM_RELEASE, p::R_PCM_PREPARE]);
    let done = r.drain_done(DIR_PLAYBACK);
    assert_eq!(
        done,
        (0..3).map(|i| Period { index: i, frames: 0, flags: PERIOD_CANCELLED, time_ns: 0 }).collect::<Vec<_>>()
    );
    assert_eq!(r.dev.held(DIR_PLAYBACK), 0);
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_OPEN);
    assert_eq!(r.dev.status(DIR_PLAYBACK).frames, 0, "cancelled frames are not played frames");
    assert!(!r.dev.faults().1);
    assert_eq!(r.dev.data.lock().vq[PLAY].free_count, QUEUE_SIZE as u16);
    // Open again: periods are accepted and START works.
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 0, 30), Submit::Queued);
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    assert_eq!(*r.sim().requests().last().unwrap(), p::R_PCM_START);
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_RUNNING);
    // A stop while not running sends no STOP.
    let n = r.sim().log.len();
    r.dev.stop(DIR_PLAYBACK).unwrap();
    r.dev.stop(DIR_PLAYBACK).unwrap();
    assert_eq!(r.sim().requests()[n..], [p::R_PCM_STOP, p::R_PCM_RELEASE, p::R_PCM_PREPARE, p::R_PCM_RELEASE, p::R_PCM_PREPARE]);
}

#[test]
fn a_stop_with_no_stream_is_served_and_sends_nothing() {
    let r = rig();
    let n = r.sim().log.len();
    assert_eq!(r.dev.stop(DIR_PLAYBACK), Ok(()));
    assert_eq!(r.sim().log.len(), n);
    assert_eq!(r.dev.start_stream(DIR_PLAYBACK), Err(Error::NotReady));
    assert_eq!(r.dev.drain(DIR_PLAYBACK), Err(Error::NotReady));
}

/// A playback drain waits for the periods already posted to finish and only then stops the device.
///
/// **Canary.** Make `drain` call `flush` straight away: the posted periods come back cancelled and `drained()` never has to
/// wait.
#[test]
fn a_playback_drain_plays_what_is_posted_then_stops() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.dev.submit(DIR_PLAYBACK, 1, 20);
    let n = r.sim().log.len();
    assert_eq!(r.dev.drain(DIR_PLAYBACK), Ok(false));
    assert_eq!(r.sim().log.len(), n, "nothing is sent while periods play");
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_DRAINING);
    assert!(!r.dev.drained(DIR_PLAYBACK));
    assert_eq!(r.dev.start_stream(DIR_PLAYBACK), Err(Error::Busy), "no start while draining");
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    assert!(r.dev.drained(DIR_PLAYBACK));
    let done = r.drain_done(DIR_PLAYBACK);
    assert_eq!(done.iter().map(|p| (p.frames, p.flags)).collect::<Vec<_>>(), [(64, 0), (20, 0)], "played, not cancelled");
    r.dev.finish_drain(DIR_PLAYBACK).unwrap();
    assert_eq!(r.sim().requests()[n..], [p::R_PCM_STOP, p::R_PCM_RELEASE, p::R_PCM_PREPARE]);
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_OPEN);
    assert!(!r.dev.drained(DIR_PLAYBACK));
    // A drain with nothing posted is over at once.
    assert_eq!(r.dev.drain(DIR_PLAYBACK), Ok(false));
    assert!(r.dev.drained(DIR_PLAYBACK));
}

/// A capture drain keeps what the buffer being filled holds and cancels the rest.
///
/// **Canary.** Use `Flush::Cancel` in `drain`: the short period is flagged cancelled and its frames are lost.
#[test]
fn a_capture_drain_returns_the_partial_period_and_cancels_the_rest() {
    let r = rig();
    r.open(DIR_CAPTURE).unwrap();
    r.dev.start_stream(DIR_CAPTURE).unwrap();
    for i in 0..3 {
        r.dev.submit(DIR_CAPTURE, i, PERIOD_FRAMES);
    }
    r.sim().flush_fill = 25 * FRAME;
    assert_eq!(r.dev.drain(DIR_CAPTURE), Ok(true), "a capture drain ends at once");
    let done = r.drain_done(DIR_CAPTURE);
    let got: Vec<(u32, u32, u32)> = done.iter().map(|p| (p.index, p.frames, p.flags)).collect();
    assert_eq!(got, [(0, 25, 0), (1, 0, PERIOD_CANCELLED), (2, 0, PERIOD_CANCELLED)]);
    assert_eq!(r.dev.status(DIR_CAPTURE).state, iface::STATE_OPEN);
    assert_eq!(r.dev.status(DIR_CAPTURE).frames, 25);
}

#[test]
fn a_close_releases_the_stream_and_frees_the_direction() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 4, 30);
    let n = r.sim().log.len();
    r.dev.close(DIR_PLAYBACK).unwrap();
    assert_eq!(r.sim().requests()[n..], [p::R_PCM_STOP, p::R_PCM_RELEASE], "released, not prepared again");
    assert!(!r.dev.is_open(DIR_PLAYBACK));
    assert_eq!(OPEN_STREAMS.load(Ordering::Relaxed), 0);
    assert_eq!(r.dev.status(DIR_PLAYBACK).state, iface::STATE_CLOSED);
    r.dev.close(DIR_PLAYBACK).expect("served when no stream is open");
    r.open(DIR_PLAYBACK).expect("and the direction opens again");
    assert_eq!(OPEN_STREAMS.load(Ordering::Relaxed), 1);
}

// ── xruns and a lying device ─────────────────────────────────────────

/// Playback that ran out of periods while running flags the next one.
///
/// **Canary.** Never set `dry`: the second period is not flagged.
#[test]
fn a_gap_in_a_running_stream_is_an_xrun_on_the_next_period() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    r.dev.submit(DIR_PLAYBACK, 1, 64);
    r.dev.submit(DIR_PLAYBACK, 2, 64);
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    let flags: Vec<u32> = r.drain_done(DIR_PLAYBACK).iter().map(|p| p.flags).collect();
    assert_eq!(flags, [0, PERIOD_XRUN, 0], "the gap precedes period 1 only");
    assert_eq!(r.dev.status(DIR_PLAYBACK).xruns, 1);
}

#[test]
fn an_idle_open_stream_is_not_an_xrun() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    r.dev.submit(DIR_PLAYBACK, 1, 64);
    r.complete_all(PLAY);
    r.dev.reap(DIR_PLAYBACK);
    assert!(r.drain_done(DIR_PLAYBACK).iter().all(|p| p.flags == 0), "not started: no gap");
    assert_eq!(r.dev.status(DIR_PLAYBACK).xruns, 0);
}

#[test]
fn a_period_the_device_reports_as_an_io_error_is_an_xrun_with_no_frames() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 3, 64);
    r.sim().complete(PLAY, p::S_IO_ERR, None);
    r.dev.reap(DIR_PLAYBACK);
    assert_eq!(r.dev.take_done(DIR_PLAYBACK), Some(Period { index: 3, frames: 0, flags: PERIOD_XRUN, time_ns: 0 }));
    assert_eq!(r.dev.status(DIR_PLAYBACK).xruns, 1);
}

/// An id nobody posted, or one completed twice, is counted and ignored.
///
/// **Canary.** Never take the `!live` branch in `complete`: the repeated completion frees descriptors twice and returns
/// period 0 twice.
#[test]
fn a_device_that_completes_what_was_not_posted_is_counted_not_obeyed() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    let q = r.data_q(PLAY);
    let head = q.head_at(0) as u32;
    r.complete_all(PLAY);
    q.push_used(head, 8); // the same chain again
    q.push_used(9, 8); // a descriptor nobody used
    q.push_used(u32::MAX, 8); // past the table
    assert_eq!(r.dev.reap(DIR_PLAYBACK), 4);
    assert_eq!(r.drain_done(DIR_PLAYBACK).len(), 1, "period 0 came back once");
    let (bad, dead) = r.dev.faults();
    assert!(bad >= 3 && !dead, "{bad}");
    assert_eq!(r.dev.data.lock().vq[PLAY].free_count, QUEUE_SIZE as u16, "no descriptor freed twice");
    assert_eq!(r.dev.submit(DIR_PLAYBACK, 0, 64), Submit::Queued);
}

/// A completion frees the chain the driver posted, never the descriptors the device-writable `next` fields name.
///
/// **Canary.** `virtio-chain-table-walk-canary`: the chain is walked through the table again and period 1's descriptors go
/// back with period 0's.
#[test]
fn reclaim_spares_other_period() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.dev.submit(DIR_PLAYBACK, 1, 64);
    let q = r.data_q(PLAY);
    let (h0, h1) = (q.head_at(0), q.head_at(1));
    let other: Vec<usize> = {
        let mut at = h1;
        let mut v = vec![at];
        for _ in 0..2 {
            // SAFETY: leaked rings; read before the device tampers with them.
            at = unsafe { (*q.desc.add(at)).next } as usize;
            v.push(at);
        }
        v
    };
    r.sim().complete(PLAY, p::S_OK, None);
    // SAFETY: leaked rings.
    unsafe { (*q.desc.add(h0)).next = h1 as u16 };
    assert_eq!(r.dev.reap(DIR_PLAYBACK), 1);
    let vq = &r.dev.data.lock().vq[PLAY];
    assert!(other.iter().all(|&i| vq.desc_used[i]), "period 1 is still the device's");
    assert_eq!(vq.free_count as usize, QUEUE_SIZE - 3, "only period 0 came back");
}

#[test]
fn short_control_reply_fails() {
    let r = rig();
    // The simulator returns only the first stream.
    let query = p::query_info(p::R_PCM_INFO, 0, 2, p::PCM_INFO_LEN as u32);
    let mut c = r.dev.ctl.lock();
    assert_eq!(c.request(&query, p::RESP_HDR_LEN + 2 * p::PCM_INFO_LEN), Err(Error::Fault));
    assert_eq!(c.vq.free_count, c.vq.num);
}

#[test]
fn a_close_the_device_did_not_answer_resets_it_before_the_arena_goes_back() {
    let r = rig();
    RESETS.store(0, Ordering::Relaxed);
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.sim().mute = true;
    assert_eq!(r.dev.close(DIR_PLAYBACK), Err(Error::Fault));
    assert_eq!(RESETS.load(Ordering::Relaxed), 1, "the device still holds the period when its arena goes back");
}

/// A domain whose map is never confirmed.
struct Unconfirmed;
impl azos_dma::DmaDomain for Unconfirmed {
    fn map(&self, _pa: u64, _len: usize, _dir: azos_dma::Direction) -> Result<azos_dma::DmaAddr, azos_dma::DmaError> {
        Err(azos_dma::DmaError::MaybeMapped)
    }
    fn unmap(&self, _bus: azos_dma::DmaAddr, _len: usize) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn settle(&self) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn coherent(&self) -> bool {
        true
    }
    fn kind(&self) -> azos_dma::DomainKind {
        azos_dma::DomainKind::Identity
    }
    fn enable(&self) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn allow_msi(&self, _doorbell: u64) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
}
static UNCONFIRMED: Unconfirmed = Unconfirmed;

/// **An `open` whose arena map the unit did not confirm answers `ArenaHeld`, not `Fault`:** the host then keeps its pin on
/// the user's arena (`sound_host`: it unpins for anything but `ArenaHeld`), and the bytes are counted.
///
/// **Canary.** `virtio-map-fault-canary`: every map error is a `Fault`.
#[test]
fn an_arena_the_domain_may_still_map_is_held_not_faulted() {
    let r = rig();
    r.dev.data.lock().dma = Dma::over(&UNCONFIRMED);
    let kept = azos_dma::leaked_bytes();
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::ArenaHeld));
    assert!(azos_dma::leaked_bytes() > kept, "the arena's bytes are counted");
}

#[test]
fn a_device_that_will_not_reset_keeps_its_arena() {
    let r = rig();
    RESET_STUCK.store(true, Ordering::Relaxed);
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.sim().mute = true;
    let closed = r.dev.close(DIR_PLAYBACK);
    RESET_STUCK.store(false, Ordering::Relaxed);
    assert_eq!(closed, Err(Error::ArenaHeld));
}

mod fault;

// ── interrupts ───────────────────────────────────────────────────────

/// The handler answers whether the pump has work and takes no lock.
///
/// **Canary.** Take `DEVICE.data` in `on_interrupt`: this test holds it and deadlocks.
#[test]
fn the_msi_arm_is_lock_free_and_wakes_the_pump_only_with_a_stream_open() {
    let r = rig();
    assert_eq!(msi_irq(7), None, "not armed");
    MSI_TOKEN.store(7, Ordering::Relaxed);
    MSI_ARMED.store(true, Ordering::Release);
    assert_eq!(msi_irq(8), None, "another device's vector");
    let held = r.dev.data.lock();
    let held2 = r.dev.ctl.lock();
    assert_eq!(msi_irq(7), Some(false), "no stream open: nothing for the pump");
    OPEN_STREAMS.store(1, Ordering::Relaxed);
    assert_eq!(msi_irq(7), Some(true));
    drop((held, held2));
    assert!(irq_count() >= 2);
    assert_eq!(irq(3), None, "no virtio-mmio line is wired");
    disarm(8);
    assert!(msi_irq(7).is_some(), "another device's vector went back");
    disarm(7);
    assert_eq!((msi_irq(7), IRQ_ARMED.load(Ordering::Acquire)), (None, false), "a device that gave its vector back answers for none");
}

#[test]
fn a_sleeping_control_wait_is_woken_by_the_interrupt() {
    static WOKEN: AtomicU32 = AtomicU32::new(0);
    struct Fake;
    impl azos_sync::wait_seam::WaitSeam for Fake {
        fn current() -> u32 {
            41
        }
        fn block_until(_deadline_ticks: u64) -> bool {
            true
        }
        fn block_until_killable(_deadline_ticks: u64) -> bool {
            true
        }
        fn wake(tid: u32) {
            WOKEN.store(tid, Ordering::SeqCst);
        }
    }
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    azos_sync::wait_seam::install::<Fake>();
    enable_sleep();
    let tid = 41;
    let slept = WAITER.park(tid, || false, || {
        // The interrupt arrives while the task is listed, before it blocks.
        MSI_TOKEN.store(5, Ordering::Relaxed);
        MSI_ARMED.store(true, Ordering::Release);
        assert!(msi_irq(5).is_some());
        true
    });
    MSI_ARMED.store(false, Ordering::Release);
    assert!(slept);
    assert_eq!(WOKEN.load(Ordering::SeqCst), 41, "the listed task was woken");
    assert_eq!(WAITER.sleeper(), 0, "and delisted when it woke");
}

#[test]
fn the_format_map_follows_the_device() {
    let info = p::PcmInfo { formats: 1 << p::FMT_S16 | 1 << p::FMT_S24, rates: 0, direction: 0, channels_min: 1, channels_max: 2 };
    assert_eq!(sound_formats(&info), iface::format_bit(iface::FMT_S16) | iface::format_bit(iface::FMT_S24));
    assert_eq!(wire_format(iface::FMT_F32), Some(p::FMT_FLOAT));
    assert_eq!(wire_format(0), None);
    assert_eq!(wire_format(99), None);
}
