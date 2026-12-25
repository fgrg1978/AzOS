// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fault injection (Kconfig `CHAOS`, feature `chaos`).
//!
//! A point fires once per `rate` calls, after `skip` calls that never fire, and
//! disarms after `times`. Seeded from `chaos_seed=` and the point index, so
//! the same seed and call order fail the same calls. Off, [`fire`] is `false`.
#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const ON: bool = cfg!(feature = "on");

/// Injection points. The discriminant is the index into [`NAMES`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Point {
    /// `azos_mm::pmm` returns `OutOfMemory` for one frame.
    FrameAlloc = 0,
    /// Kernel `alloc` returns null. Refused on the command line (test scope only): null is fatal except `try_reserve`-style allocs.
    HeapAlloc = 1,
    /// `KPipe::write` returns refused before writing.
    IpcSend = 2,
    /// The timer sweep wakes sleepers `CHAOS_TIMER_DELAY_US` late.
    TimerWake = 3,
    /// The timer sweep rings an unsolicited IPI at the next online CPU.
    SpuriousIrq = 4,
    /// A block read or write returns an I/O error.
    DiskIo = 5,
    /// An NVMe I/O completion is consumed and dropped, so the command runs out of its budget.
    NvmeCompletionDrop = 6,
    /// virtio-net takes no transmitted frame back until reset, so the ring runs out of its budget.
    VirtioNetTxWedge = 7,
    /// An xHCI command is queued with no doorbell, so the controller never answers.
    XhciCommandDrop = 8,
    /// The answer of a USB Attached SCSI command is thrown away, so the command runs out of its budget.
    UasAnswerDrop = 9,
}

pub const N: usize = 10;
pub const POINTS: [Point; N] = [
    Point::FrameAlloc,
    Point::HeapAlloc,
    Point::IpcSend,
    Point::TimerWake,
    Point::SpuriousIrq,
    Point::DiskIo,
    Point::NvmeCompletionDrop,
    Point::VirtioNetTxWedge,
    Point::XhciCommandDrop,
    Point::UasAnswerDrop,
];
/// Command-line name of each point, by index.
pub const NAMES: [&str; N] = [
    "frame-alloc",
    "heap-alloc",
    "ipc-send",
    "timer-wake",
    "spurious-irq",
    "disk-io",
    "nvme-completion-drop",
    "virtio-net-tx-wedge",
    "xhci-command-drop",
    "uas-answer-drop",
];

impl Point {
    pub const fn name(self) -> &'static str {
        NAMES[self as usize]
    }
    pub fn from_name(n: &[u8]) -> Option<Point> {
        NAMES.iter().position(|k| k.as_bytes() == n).map(|i| POINTS[i])
    }
}

struct Slot {
    /// 0: disarmed. Otherwise one firing in `rate` calls.
    rate: AtomicU32,
    skip: AtomicU32,
    /// Firings left before disarm. [`UNCAPPED`] means no cap.
    left: AtomicU32,
    rng: AtomicU64,
    checked: AtomicU64,
    fired: AtomicU64,
    /// Command-line rate, applied at [`go_live`].
    pending: AtomicU32,
    /// Command-line cap on firings (0: none), applied with `pending`.
    pending_times: AtomicU32,
}

#[allow(clippy::declare_interior_mutable_const, reason = "the constant is only an array initializer: every use makes a fresh value")]
const SLOT: Slot = Slot {
    rate: AtomicU32::new(0),
    skip: AtomicU32::new(0),
    left: AtomicU32::new(UNCAPPED),
    rng: AtomicU64::new(0),
    checked: AtomicU64::new(0),
    fired: AtomicU64::new(0),
    pending: AtomicU32::new(0),
    pending_times: AtomicU32::new(0),
};
static SLOTS: [Slot; N] = [SLOT; N];
const UNCAPPED: u32 = u32::MAX;
static SEED: AtomicU64 = AtomicU64::new(azos_limits::CHAOS_SEED as u64);
/// Gate canary `canary=chaos-inert`: [`arm`] arms nothing.
static INERT: AtomicBool = AtomicBool::new(false);
/// Gate canary `canary=chaos-leak`: an injected frame-allocation failure also loses one frame.
static LEAK: AtomicBool = AtomicBool::new(false);

/// Whether `p` fails this call. Constant `false` when chaos is off.
#[inline(always)]
pub fn fire(p: Point) -> bool {
    ON && SLOTS[p as usize].rate.load(Ordering::Relaxed) != 0 && fire_armed(p)
}

#[inline(never)]
fn fire_armed(p: Point) -> bool {
    let s = &SLOTS[p as usize];
    let rate = s.rate.load(Ordering::Relaxed);
    if rate == 0 {
        return false;
    }
    s.checked.fetch_add(1, Ordering::Relaxed);
    if s.skip.load(Ordering::Relaxed) != 0
        && s.skip.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |k| k.checked_sub(1)).is_ok()
    {
        return false;
    }
    let hit = rate == 1 || {
        let x = s
            .rng
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |x| Some(xorshift(x)))
            .map_or(1, xorshift);
        x % rate as u64 == 0
    };
    if !hit {
        return false;
    }
    // Last firing disarms. A racer that finds none left does not fire.
    if s.left.load(Ordering::Relaxed) != UNCAPPED {
        match s.left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |l| l.checked_sub(1)) {
            Ok(1) => s.rate.store(0, Ordering::Release),
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    s.fired.fetch_add(1, Ordering::Relaxed);
    true
}

const fn xorshift(mut x: u64) -> u64 {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn seed_for(p: Point) -> u64 {
    let s = SEED.load(Ordering::Relaxed) ^ (p as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if s == 0 { 0x2545_F491_4F6C_DD1D } else { s }
}

/// One firing in `rate` calls (`1` every call, `0` disarms) after `skip`. Restarts from the seed. No-op under `canary=chaos-inert`.
pub fn arm(p: Point, rate: u32, skip: u32) {
    arm_times(p, rate, skip, 0);
}

/// [`arm`], then disarm after `times` firings (`0` means never).
pub fn arm_times(p: Point, rate: u32, skip: u32, times: u32) {
    if !ON || INERT.load(Ordering::Relaxed) {
        return;
    }
    let s = &SLOTS[p as usize];
    s.rate.store(0, Ordering::Relaxed);
    s.rng.store(seed_for(p), Ordering::Relaxed);
    s.skip.store(skip, Ordering::Relaxed);
    s.left.store(if times == 0 { UNCAPPED } else { times }, Ordering::Relaxed);
    s.rate.store(rate, Ordering::Release);
}

/// Disarm `p`. Its counters stay.
pub fn disarm(p: Point) {
    SLOTS[p as usize].rate.store(0, Ordering::Release);
}

/// `(rate, calls checked while armed, calls that failed)` for `p`.
pub fn stats(p: Point) -> (u32, u64, u64) {
    let s = &SLOTS[p as usize];
    (s.rate.load(Ordering::Relaxed), s.checked.load(Ordering::Relaxed), s.fired.load(Ordering::Relaxed))
}

pub fn fired(p: Point) -> u64 {
    SLOTS[p as usize].fired.load(Ordering::Relaxed)
}

pub fn seed() -> u64 {
    SEED.load(Ordering::Relaxed)
}

/// Arm every point named on the command line. Returns how many were armed.
pub fn go_live() -> usize {
    let mut n = 0;
    for p in POINTS {
        let r = SLOTS[p as usize].pending.swap(0, Ordering::Relaxed);
        if r != 0 {
            arm_times(p, r, 0, SLOTS[p as usize].pending_times.swap(0, Ordering::Relaxed));
            n += 1;
        }
    }
    n
}

/// Gate canary `canary=chaos-inert`.
pub fn set_inert() {
    INERT.store(true, Ordering::Relaxed);
}

/// Gate canary `canary=chaos-leak`.
pub fn set_leak_canary() {
    LEAK.store(true, Ordering::Relaxed);
}

/// Whether `canary=chaos-leak` is armed. Read only where an injection already fired.
pub fn leak_canary() -> bool {
    ON && LEAK.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdlineIssue<'a> {
    /// Not `<point>:<rate>[:<times>]`: unknown point, non-decimal rate, or a cap that is not a decimal of at least 1.
    Malformed(&'a [u8]),
    /// `heap-alloc` is test-only. A null from the infallible kernel heap panics wherever it lands.
    HeapRefused,
    /// `chaos_seed=` is not a decimal number.
    BadSeed(&'a [u8]),
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 19 {
        return None;
    }
    s.iter().try_fold(0u64, |a, &c| c.is_ascii_digit().then(|| a * 10 + (c - b'0') as u64))
}

/// Parse `chaos=<name>:<rate>[:<times>][,...]` and `chaos_seed=<n>`. `issue` hears every word it could not take.
/// Rates wait for [`go_live`]: boot treats an allocation failure as fatal. The seed applies now. Returns how many points are pending.
pub fn parse_cmdline<'a>(line: &'a [u8], mut issue: impl FnMut(CmdlineIssue<'a>)) -> usize {
    if !ON {
        return 0;
    }
    let mut n = 0;
    for w in line.split(|&b| b == b' ' || b == 0) {
        if let Some(v) = w.strip_prefix(b"chaos_seed=") {
            match parse_u64(v) {
                Some(s) => SEED.store(s, Ordering::Relaxed),
                None => issue(CmdlineIssue::BadSeed(v)),
            }
        } else if let Some(list) = w.strip_prefix(b"chaos=") {
            for item in list.split(|&b| b == b',').filter(|i| !i.is_empty()) {
                let mut kv = item.splitn(3, |&b| b == b':');
                let (name, rate) = (kv.next().unwrap_or(&[]), kv.next().and_then(parse_u64));
                // No cap is 0; a cap given must be a number of at least 1.
                let times = kv.next().map_or(Some(0), |t| parse_u64(t).filter(|&t| t != 0 && t < UNCAPPED as u64));
                match (Point::from_name(name), rate, times) {
                    (Some(Point::HeapAlloc), _, _) => issue(CmdlineIssue::HeapRefused),
                    (Some(p), Some(r), Some(t)) if r != 0 && r <= u32::MAX as u64 => {
                        SLOTS[p as usize].pending.store(r as u32, Ordering::Relaxed);
                        SLOTS[p as usize].pending_times.store(t as u32, Ordering::Relaxed);
                        n += 1;
                    }
                    _ => issue(CmdlineIssue::Malformed(item)),
                }
            }
        }
    }
    n
}

/// The rate the command line set for `p`, not yet live (0: none).
pub fn pending(p: Point) -> u32 {
    SLOTS[p as usize].pending.load(Ordering::Relaxed)
}

/// The cap on firings the command line set for `p`, not yet live (0: none).
pub fn pending_times(p: Point) -> u32 {
    SLOTS[p as usize].pending_times.load(Ordering::Relaxed)
}

/// Set `p`'s pending rate and cap (0: none), as [`parse_cmdline`] would.
pub fn set_pending(p: Point, rate: u32, times: u32) {
    SLOTS[p as usize].pending.store(rate, Ordering::Relaxed);
    SLOTS[p as usize].pending_times.store(times, Ordering::Relaxed);
}

/// Set the seed, as `chaos_seed=` would. Applies on the next [`arm`].
pub fn set_seed(seed: u64) {
    SEED.store(seed, Ordering::Relaxed);
}
