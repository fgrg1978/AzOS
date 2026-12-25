// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Keyboard and pointer focus. `INPUTD.ELF` on [`ENDPOINT`] delivers driver events only to the focus holder. Console key bytes still reach the terminal with no focus.
//! [`Input::take_focus`] lends a generation-badged [`Warrant`] (call right only) and a fresh [`EventRing`]. A later take revokes that warrant and closes the old ring.
//! [`Input::release`] is accepted only through the live warrant.
//! Ctrl+Alt+Delete is never delivered. The server drops focus and counts the chord on [`TrustedPage`], which callers map read-only. With a compositor, only [`TRUSTED_BADGE`] may take focus until the trusted surface has taken it.
//! `DENIED` without the warrant. `BUSY` when no memory object remains for a ring or no capability slot for a warrant.
//! Events are evdev words (`type | code << 16 | value << 32`). A full ring drops the newest and counts it in [`EventRing::drops`]. A consumer that sees the count move resynchronizes the keys and buttons it built from the events.

use crate::outcome::Out;
use azos_idl::{azos_interface, Lent, Reader, Wire, Writer};
use azos_rings::region::{atomic_at, RegionWord};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The interface id (ASCII "INPT").
pub const INPUT_ID: u32 = 0x494E_5054;

pub const ENDPOINT: &str = "endpoint.input";

pub const ENDPOINT_NAME: &str = "input";

/// Event-ring slots (a power of two). With the header they fit one page.
pub const RING_SLOTS: u32 = 64;
pub const RING_PAGES: u64 = 1;

/// Bit 31 marks a warrant the server derived. The low bits are the grant generation.
pub const WARRANT_BADGE: u32 = 1 << 31;

pub const fn warrant_badge(generation: u32) -> u32 {
    WARRANT_BADGE | (generation & !WARRANT_BADGE)
}

/// Badge of the trusted surface's call right on [`ENDPOINT`]: `EXEC` and no `READ`. Bit 31 is clear, so no warrant carries it.
/// After the Secure Attention Key, only a call with this badge may take focus.
pub const TRUSTED_BADGE: u32 = 1 << 30;

pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    let exec = CapPerms::EXEC.bits();
    let read = CapPerms::READ.bits();
    if perms & exec != 0 && perms & read == 0 {
        Some(TRUSTED_BADGE)
    } else {
        None
    }
}

pub const fn generation_of(badge: u32) -> Option<u32> {
    if badge & WARRANT_BADGE != 0 {
        Some(badge & !WARRANT_BADGE)
    } else {
        None
    }
}

/// Call right on the server's endpoint. It lapses when the focus moves.
pub struct Warrant;

/// One holder's event region: an `SpscRing` of [`RING_SLOTS`]. The server produces.
pub struct EventRing;

/// Shared region at `base`: one page, 64-byte aligned, zeroed. Named offsets sit in its first lines.
fn cell<T: RegionWord>(base: usize, off: usize) -> &'static T {
    atomic_at(base, off)
}

// Head-line words the ring leaves free. The head index is the first word.
const CLOSED_OFF: usize = 8;
const DROPS_OFF: usize = 12;

impl EventRing {
    fn word(base: usize, off: usize) -> &'static AtomicU32 {
        cell(base, off)
    }

    /// Stop writing the ring at `base`. Call after the last event is published and before the region is released.
    pub fn close(base: usize) {
        Self::word(base, CLOSED_OFF).store(1, Ordering::Release);
    }

    /// Whether the server has stopped writing, whatever the reason (`azos_abi::reserved::CLOSED_LINK_CUT` and its neighbours).
    /// Once this is true, a drain sees every earlier event, and after it every key and button is up: no release event comes.
    pub fn closed(base: usize) -> bool {
        Self::word(base, CLOSED_OFF).load(Ordering::Acquire) != 0
    }

    pub fn drop_one(base: usize) {
        let w = Self::word(base, DROPS_OFF);
        w.store(w.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
    }

    /// Moves when events for this ring were lost since the grant, here or in the drivers' stream: what is held down may be
    /// out of step. Wraps.
    pub fn drops(base: usize) -> u32 {
        Self::word(base, DROPS_OFF).load(Ordering::Acquire)
    }
}

/// One read-only page, the server the only writer. [`TrustedPage::count`] moves when the attention chord is pressed.
pub struct TrustedPage;

const SAK_COUNT_OFF: usize = 0;
const SAK_AT_OFF: usize = 8;

impl TrustedPage {
    pub fn record(base: usize, now_ns: u64) {
        cell::<AtomicU64>(base, SAK_AT_OFF).store(now_ns, Ordering::Relaxed);
        let c = cell::<AtomicU32>(base, SAK_COUNT_OFF);
        c.store(c.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
    }

    /// Chords since the server started. Wraps.
    pub fn count(base: usize) -> u32 {
        cell::<AtomicU32>(base, SAK_COUNT_OFF).load(Ordering::Acquire)
    }

    /// Monotonic nanoseconds of the last chord, or 0. Read after [`TrustedPage::count`].
    pub fn at_ns(base: usize) -> u64 {
        cell::<AtomicU64>(base, SAK_AT_OFF).load(Ordering::Relaxed)
    }
}

/// Answer of [`Input::take_focus`]: generation, warrant and ring, all or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusLease {
    pub generation: u32,
    pub warrant: Lent<Warrant>,
    pub ring: Lent<EventRing>,
}

impl Default for FocusLease {
    fn default() -> Self {
        FocusLease { generation: 0, warrant: Lent::none(), ring: Lent::none() }
    }
}

impl Wire for FocusLease {
    const WORDS: usize = 1 + <Lent<Warrant> as Wire>::WORDS + <Lent<EventRing> as Wire>::WORDS;
    const CAPS: usize = <Lent<Warrant> as Wire>::CAPS + <Lent<EventRing> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.generation.put(w);
        self.warrant.put(w);
        self.ring.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        FocusLease {
            generation: u32::get(r),
            warrant: <Lent<Warrant> as Wire>::get(r),
            ring: <Lent<EventRing> as Wire>::get(r),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedLease {
    pub page: Lent<TrustedPage>,
}

impl Default for TrustedLease {
    fn default() -> Self {
        TrustedLease { page: Lent::none() }
    }
}

impl Wire for TrustedLease {
    const WORDS: usize = <Lent<TrustedPage> as Wire>::WORDS;
    const CAPS: usize = <Lent<TrustedPage> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.page.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        TrustedLease { page: <Lent<TrustedPage> as Wire>::get(r) }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Generation of the live grant, or 0 when nobody holds the focus. For the trusted surface and the holder's warrant
    /// only, as are `grants`, `events`, `lost` and `refused`: any other caller reads 0, which says it is not the holder.
    /// With them it could time the keys and the focus moves of other programs.
    pub holder: u32,
    /// Grants since the server started. The next generation is one more.
    pub grants: u32,
    pub sak: u32,
    /// Events read from the drivers' stream.
    pub events: u64,
    /// Events the drivers' stream dropped before the server read them, plus events dropped on a full holder ring.
    pub lost: u32,
    /// Calls without the live warrant, and a plain `take_focus` while attention is pending.
    pub refused: u32,
    /// 1 after the Secure Attention Key until the trusted surface takes focus, so every other `take_focus` is refused. A surface that starts late reads this.
    /// 0 otherwise, and always 0 in a build with no trusted surface.
    pub pending: u32,
}

impl Wire for Status {
    // Two 32-bit fields per word. A reply holds eight words with this status and the outcome.
    const WORDS: usize = 4;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.holder as u64 | (self.grants as u64) << 32);
        w.word(self.sak as u64 | (self.pending as u64) << 32);
        w.word(self.events);
        w.word(self.lost as u64 | (self.refused as u64) << 32);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let a = r.word();
        let b = r.word();
        let events = r.word();
        let c = r.word();
        Status {
            holder: a as u32,
            grants: (a >> 32) as u32,
            sak: b as u32,
            pending: (b >> 32) as u32,
            events,
            lost: c as u32,
            refused: (c >> 32) as u32,
        }
    }
}

#[azos_interface(id = 0x494E_5054, level = 1)]
pub trait Input {
    /// Become the holder: lend this grant's warrant and ring, and revoke the previous holder.
    /// `BUSY` when no memory object remains for the ring.
    fn take_focus(&mut self) -> Out<FocusLease>;
    /// Give up the focus. `DENIED` on the plain endpoint or a revoked warrant.
    #[idempotent]
    fn release(&mut self) -> Out<()>;
    #[idempotent]
    fn trusted(&mut self) -> Out<TrustedLease>;
    #[idempotent]
    fn status(&self) -> Out<Status>;
}
