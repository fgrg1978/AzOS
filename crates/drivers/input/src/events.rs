// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Events a driver did not turn into a console byte.
//!
//! Mouse motion and buttons, the wheel, tablet positions, modifiers, and keys
//! with no byte are packed with [`azos_input_wire::event::pack`]. PS/2 and
//! virtio-input publish that same word on every ISA.
//!
//! `userspace/services/termd` reads the ring. Boot creates the region
//! ([`install`]); termd maps `MemObj input.events`. Producers write the slots
//! and the head through the kernel's direct map. Termd advances the tail. No
//! syscall carries an event. Both sides use `azos_rings::region::SpscRing`.
//!
//! Kconfig `INPUTD` adds a stream ring of every event, console-byte keys included ([`observe`]),
//! on the focus page `MemObj input.focus`: only the drivers and `userspace/services/inputd` map
//! it, so termd cannot forge a key or the Secure Attention chord. inputd futex-waits on its head;
//! a push that sees the consumer flag calls the [`install`] waker once the lock is dropped.
//!
//! The focus word is 0 for the console, or the generation of the task that holds the
//! keyboard and pointer. It shares that page, so termd cannot write it. Producers read it
//! on each event ([`console_holds`], `keymap::route`). [`attention`] clears it on the Secure
//! Attention chord. Without `INPUTD` there is no focus page and the console keeps both devices.
//!
//! The ring is single-producer, but virtio-input and PS/2 can interrupt on different CPUs,
//! so [`publish`] holds one lock across the push (a few instructions, interrupts off).
//! A full ring drops the newest event and counts it in `ring_drops` and in the counter after
//! the ring (`azos_input_wire::event::DROPS_OFFSET`); consumers resync when it moves.
//!
//! Termd sleeps on console bytes and these events in one `LOG_CONSOLE_WAIT`. It arms
//! `SpscRing::consumer_sleep`; the first push after that returns [`Pushed::Wake`] and the
//! driver wakes the parked reader. A push while termd is awake asks for no wake.

use azos_input_wire::event::{
    DROPS_OFFSET, FOCUS_OFFSET, REGION_BYTES, RING_CAP, STREAM_CAP, STREAM_CONSOLE, STREAM_DROPS_OFFSET, STREAM_OFFSET,
};
pub use azos_input_wire::event::FOCUS_BYTES;
use azos_rings::region::{RingStep, SpscRing};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

// Offsets come from the wire crate, which does not see the ring type. The
// asserts check the sizes, 64-byte alignment of the stream, and that each
// region fits in one page.
const _: () = assert!(DROPS_OFFSET == SpscRing::bytes(RING_CAP));
const _: () = assert!(STREAM_DROPS_OFFSET == STREAM_OFFSET + SpscRing::bytes(STREAM_CAP));
const _: () = assert!(STREAM_OFFSET % 64 == 0 && REGION_BYTES <= 4096 && FOCUS_BYTES <= 4096);

/// Bytes of the event region: the first ring and its drop counter.
pub const RING_BYTES: usize = REGION_BYTES;

/// Wake up to `n` waiters on the word at `offset` in region `obj`.
/// This is the kernel's `notify_wake_kernel`. An interrupt handler may call it.
pub type Waker = fn(obj: u32, offset: u32, n: u32) -> u32;

fn no_waker(_: u32, _: u32, _: u32) -> u32 {
    0
}

/// Installed region. `base` is the kernel direct map, 0 until [`install`].
/// `focus` is the focus page with the stream ring, 0 when there is none and the console holds the keyboard.
#[derive(Clone, Copy)]
struct Region {
    base: usize,
    focus: usize,
    obj: u32,
    wake: Waker,
}

static BASE: SpinLock<Region> = SpinLock::new(Region { base: 0, focus: 0, obj: 0, wake: no_waker });

/// Point the event ring at `base`: at least [`RING_BYTES`] of zeroed, 64-byte
/// aligned memory the kernel owns for good. The headers are cleared. `focus` is
/// the focus page (at least [`FOCUS_BYTES`], under the same rules) or 0 when the
/// build has no input server. `obj` is the reference of that page `wake` uses for
/// the stream's consumer. Once, at boot, before the input lines are enabled.
///
/// # Safety
/// `base` and `focus` must satisfy the above and stay valid and mapped for the
/// life of the kernel; the consumers' mappings of them are shared memory by
/// design.
pub unsafe fn install(base: usize, focus: usize, obj: u32, wake: Waker) -> bool {
    if base == 0 || base % 64 != 0 || focus % 64 != 0 {
        return false;
    }
    let mut g = BASE.lock();
    if g.base != 0 {
        return false;
    }
    SpscRing { base, cap: RING_CAP }.init();
    word(base, DROPS_OFFSET).store(0, Ordering::Relaxed);
    if focus != 0 {
        word(focus, FOCUS_OFFSET).store(0, Ordering::Relaxed);
        SpscRing { base: focus + STREAM_OFFSET, cap: STREAM_CAP }.init();
        word(focus, STREAM_DROPS_OFFSET).store(0, Ordering::Relaxed);
    }
    *g = Region { base, focus, obj, wake };
    true
}

fn word(base: usize, off: usize) -> &'static AtomicU32 {
    // SAFETY: `install` checked the base, the regions are as long as its
    // contract says and never freed; every offset used is inside them.
    unsafe { &*((base + off) as *const AtomicU32) }
}

/// True when the console holds the keyboard and the pointer.
/// Also true with `INPUTD` off (no focus page, nobody else to give the devices
/// to), before a focus page is installed, and when the focus word itself is 0.
pub fn console_holds() -> bool {
    if !azos_limits::INPUTD {
        return true;
    }
    let g = BASE.lock();
    g.focus == 0 || word(g.focus, FOCUS_OFFSET).load(Ordering::Acquire) == 0
}

/// The Secure Attention chord was pressed. The focus word goes back to the
/// console from this event on, whoever held it. Inputd also drops the holder's
/// focus when it sees the chord. This path does not wait for that.
pub fn attention() {
    if !azos_limits::INPUTD {
        return;
    }
    let g = BASE.lock();
    if g.focus != 0 {
        word(g.focus, FOCUS_OFFSET).store(0, Ordering::Release);
    }
}

/// What one [`publish`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pushed {
    /// The ring is full, or there is none yet. The event is gone.
    Lost,
    /// In the ring. The consumer is awake, or will look before it sleeps.
    Kept,
    /// In the ring, and the consumer had armed a sleep. The caller wakes it.
    Wake,
}

impl Pushed {
    /// Is the event in the ring?
    pub const fn kept(self) -> bool {
        !matches!(self, Pushed::Lost)
    }

    /// Does the consumer need a wake?
    pub const fn wake(self) -> bool {
        matches!(self, Pushed::Wake)
    }
}

/// Push `word` onto the stream ring of the focus page at `focus`. A full ring drops it and counts
/// the drop. `Some(offset)` means the consumer armed a sleep: wake the word at that offset.
/// Public so the host suite can drive it with `INPUTD` off.
pub fn stream_push(focus: usize, word: u64) -> Option<u32> {
    let ring = SpscRing { base: focus + STREAM_OFFSET, cap: STREAM_CAP };
    match ring.try_push(word) {
        RingStep::Blocked => {
            let d = self::word(focus, STREAM_DROPS_OFFSET);
            // The caller holds the lock, so only one producer updates this.
            d.store(d.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
            None
        }
        RingStep::Done => None,
        RingStep::DoneWake { addr } => Some((addr - focus) as u32),
    }
}

/// `word` with `STREAM_CONSOLE` set when the console was given the event.
const fn tagged(word: u64, console: bool) -> u64 {
    if console { word | STREAM_CONSOLE } else { word }
}

/// Offer one packed event to the stream, not the terminal ring. The console
/// took it as a byte or swallowed the release (`console` true), or a task
/// holds the focus and the console must not see it (`console` false).
/// No-op without Kconfig `INPUTD`.
pub fn observe(word: u64, console: bool) {
    if !azos_limits::INPUTD {
        return;
    }
    let g = BASE.lock();
    let r = *g;
    let wake = if r.focus != 0 { stream_push(r.focus, tagged(word, console)) } else { None };
    drop(g);
    if let Some(off) = wake {
        (r.wake)(r.obj, off, 1);
    }
}

/// Publish one packed event on the ring termd drains, and with Kconfig
/// `INPUTD` on the stream too. `console` means the console holds the focus,
/// and the stream copy is tagged as the console's.
pub fn publish(word: u64, console: bool) -> Pushed {
    let g = BASE.lock();
    let r = *g;
    if r.base == 0 {
        return Pushed::Lost;
    }
    let wake = if azos_limits::INPUTD && r.focus != 0 { stream_push(r.focus, tagged(word, console)) } else { None };
    let ring = SpscRing { base: r.base, cap: RING_CAP };
    let pushed = match ring.try_push(word) {
        RingStep::Blocked => {
            let d = self::word(r.base, DROPS_OFFSET);
            // The caller holds the lock, so only one producer updates this.
            d.store(d.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
            Pushed::Lost
        }
        RingStep::Done => Pushed::Kept,
        RingStep::DoneWake { .. } => Pushed::Wake,
    };
    drop(g);
    if let Some(off) = wake {
        (r.wake)(r.obj, off, 1);
    }
    pushed
}
