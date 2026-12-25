// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds the focus, which events reach the holder, and what the Secure
//! Attention Key does.
//!
//! Pure given a [`Host`]: the drivers' event stream, the holder's ring, the
//! warrant, the console. `tests/host/inputd-tests` pulls this file in with
//! `#[path]` and drives it through the generated client stub over a loopback.
//! The wire form under test is the one a client sends and receives.
//!
//! Focus is a warrant. The holder was lent the live generation's warrant
//! ([`azos_devif::input::warrant_badge`]) and that generation's ring. A grant
//! makes both before it takes anything from the old holder, so a failure (no
//! memory object, no capability slot) leaves focus where it was. Moving focus
//! revokes the old warrant. The kernel then refuses the old holder's calls.
//! The close word goes into its ring and the region is given back. Nothing
//! is delivered to a ring after it is closed.
//!
//! The server is the one arbiter of the keyboard and the pointer. Nobody
//! holding focus means both belong to the console (the terminal server). A
//! holder has them alone. That choice reaches the drivers as the focus word
//! ([`Host::set_focus`]: 0 means the console, otherwise the holder's
//! generation). The page is `MemObj input.focus`, granted to this server
//! alone. Drivers read it for every event. While it names a holder, no key
//! becomes a console byte and no event reaches the terminal's ring, except
//! modifiers (no text) and the chord below. The stream carries every event
//! and marks the ones the console was given (`STREAM_CONSOLE`). The server
//! keeps state from those and delivers them to nobody, so an event goes to
//! one party. The word moves after the new holder is in place and before the
//! old one is let go. A grant first hands the old holder what the stream
//! already had for it. The one grant that leaves the keyboard with the
//! console is the trusted surface opening the gate below, and that grant is
//! given straight back.
//!
//! The Secure Attention Key is Ctrl+Alt+Delete (either Ctrl, either Alt).
//! The Delete that completes the chord, its repeats, and its release are
//! swallowed. The chord is counted on the trusted-path page and the holder
//! loses focus, so the keyboard is the console's again. Drivers have already
//! set the word back on the chord, and the terminal saw it: the login prompt
//! is the console's trusted path. The modifiers that led up to the chord
//! were already delivered. They are not events the server can tell belong
//! to a chord. The closed ring tells the old holder to drop what it built
//! from them.
//!
//! The chord also chooses who may hold focus next. Focus authority is the
//! call right on `endpoint.input` (what `take_focus` needs). Every program
//! started through `TOOLBOX.ELF` holds it, so on its own the chord would
//! only revoke and the old holder, or any other caller, could take focus
//! straight back. With a trusted surface in the build (`gated`, Kconfig
//! `COMPOSITOR`) the chord sets attention pending. While it is set,
//! `take_focus` from anyone but the trusted surface is refused (`DENIED`,
//! recorded `NO_GRANT`). That surface is the one caller whose call right
//! carries [`input::TRUSTED_BADGE`], a badge the kernel stamps on the
//! compositor's row alone (`azos_devif::input::grant_badge`, `cap_seed.rs`).
//! No application can mint it, and no warrant can look like it. Its
//! `take_focus` clears the flag, and focus is obtainable again, so the
//! compositor decides when plain callers may have it (after the trusted-path
//! banner is up). Without a compositor row the gate is off (`gated` false).
//! A gate with nobody to open it would leave focus unobtainable.
//!
//! A holder keeps focus for a while. Any caller with the plain right can
//! take it, and no gesture tells a user's choice from a loop. With `hold_ms`
//! above 0, a plain `take_focus` sooner than that after the grant is refused
//! (`DENIED`, recorded `NO_GRANT`). The trusted surface, the chord, and the
//! holder's own `release` are not held back. After the floor expires, the
//! keyboard cannot stay with a holder that has died.
//!
//! State rebuilt from events can be wrong. Down modifier keys and mouse
//! buttons are replayed as presses at the start of a new ring
//! ([`Service::take_focus`]). The drivers' stream counts events it dropped
//! while full. If that count moved and the stream has been drained, a release
//! may have been lost. Everything still held is let go, and the holder is
//! told with releases, and by its ring's own count for the keys this server
//! does not track.
//!
//! Every focus move and every refusal is a [`Record`] (newest kept over
//! oldest, and written to the console), in the shape of the kernel's
//! `Rule::Focus` (`from`, `to`, `reason`). A ring-3 server cannot write the
//! kernel's journal. `CapDerive` and `CapRevoke` there already show the
//! warrant being minted and revoked.

use azos_abi::cap::CapPerms;
use azos_devif::input::{self, FocusLease, Input, Status, TrustedLease};
use azos_devif::{outcome, Out};
use azos_idl::Lent;
use azos_input_wire::event::*;

/// Most events one [`Service::pump`] takes, so a flood cannot hold the lock a
/// request waits for.
pub const BATCH: usize = 64;
/// Batches that empty a full stream.
const STREAM_BATCHES: usize = (STREAM_CAP as usize).div_ceil(BATCH);

/// Records kept (the newest overwrite the oldest); the count is not bounded.
pub const RECORDS_KEPT: usize = 8;

/// The rights the warrant carries: the call right, nothing else (not `DUP`:
/// the holder cannot hand the focus on).
pub const WARRANT_RIGHTS: CapPerms = CapPerms::WRITE;
/// The rights of the ring: the holder reads it and moves the tail.
pub const RING_RIGHTS: CapPerms = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP);
/// The rights of the trusted-path page: read and map, never write.
pub const PAGE_RIGHTS: CapPerms = CapPerms::READ.union(CapPerms::MAP);

/// Why a [`Record`] was made.
pub mod reason {
    /// The focus moved to a new holder.
    pub const MOVED: u8 = 0;
    /// The call lacked the live warrant, a plain caller asked while the
    /// Secure Attention Key was still pending, or it asked before the
    /// holder's `INPUTD_FOCUS_HOLD_MS` was over.
    pub const NO_GRANT: u8 = 1;
    /// The Secure Attention Key took the focus. With a trusted surface in
    /// the build, only that surface may take the focus next.
    pub const TRUSTED: u8 = 2;
    /// The holder gave the focus up.
    pub const RELEASED: u8 = 3;
}

/// One focus decision, the shape of the kernel's `Rule::Focus` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub at_ns: u64,
    /// The generation that held the focus (0 none).
    pub from: u32,
    /// The generation that holds it now (0 none).
    pub to: u32,
    pub reason: u8,
}

const NO_RECORD: Record = Record { at_ns: 0, from: 0, to: 0, reason: 0 };

/// A holder's ring: the region's capability and the ring in its mapping.
#[derive(Clone, Copy, Debug)]
pub struct Ring {
    pub handle: azos_abi::cap::HandleWord,
    pub at: azos_rings::region::SpscRing<'static>,
}

/// What the server needs from its surroundings.
pub trait Host {
    /// The next word of the drivers' event stream.
    fn pop(&mut self) -> Option<u64>;
    /// Events the stream lost because it was full, since it began; wraps.
    fn stream_drops(&mut self) -> u32;
    /// The monotonic clock, nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// A fresh, mapped, zeroed ring region; `None` when no memory object is
    /// left.
    fn make_ring(&mut self) -> Option<Ring>;
    /// Put one event word into the ring; `false` when it is full (the host
    /// also counts the drop in the ring).
    fn push(&mut self, ring: &Ring, word: u64) -> bool;
    /// Events meant for this ring were lost before it: count one in the ring, so its reader looks at its state again.
    fn note_loss(&mut self, ring: &Ring);
    /// The ring will not be written again: say so in it.
    fn close_ring(&mut self, ring: &Ring);
    /// Take back what was lent from the ring. The holder's copy is revoked,
    /// so its mapping goes and its frame is no longer charged to this
    /// server's Domain. Unmap it here and give the region back.
    fn revoke_ring(&mut self, ring: &Ring);
    /// Derive the warrant of `generation` from the server's own endpoint: the
    /// handle, or `None` when the capability cannot be made.
    fn derive_warrant(&mut self, generation: u32) -> Option<azos_abi::cap::HandleWord>;
    /// Revoke what was lent through `warrant` and give the handle up.
    fn revoke(&mut self, warrant: azos_abi::cap::HandleWord);
    /// The capability of the trusted-path page.
    fn trusted_page(&mut self) -> Option<azos_abi::cap::HandleWord>;
    /// Write the drivers' focus word. 0 means the console has the keyboard
    /// and the pointer. Any other value is the generation that holds focus.
    fn set_focus(&mut self, generation: u32);
    /// A Secure Attention Key chord was seen at `now_ns`: count it on the page.
    fn note_sak(&mut self, now_ns: u64);
    /// A line for the console.
    fn log(&mut self, line: &[u8]);
}

#[derive(Clone, Copy)]
struct Holder {
    /// When the grant was made, nanoseconds on the server's clock.
    since_ns: u64,
    generation: u32,
    warrant: azos_abi::cap::HandleWord,
    ring: Ring,
}

/// The keys and buttons whose state the server keeps, in bit order.
const HELD: [u16; 11] = [
    KEY_LEFTCTRL,
    KEY_RIGHTCTRL,
    KEY_LEFTSHIFT,
    KEY_RIGHTSHIFT,
    KEY_LEFTALT,
    KEY_RIGHTALT,
    KEY_LEFTMETA,
    KEY_RIGHTMETA,
    BTN_LEFT,
    BTN_RIGHT,
    BTN_MIDDLE,
];

const fn held_bit(code: u16) -> u16 {
    let mut i = 0;
    while i < HELD.len() {
        if HELD[i] == code {
            return 1 << i;
        }
        i += 1;
    }
    0
}

const CTRL: u16 = held_bit(KEY_LEFTCTRL) | held_bit(KEY_RIGHTCTRL);
const ALT: u16 = held_bit(KEY_LEFTALT) | held_bit(KEY_RIGHTALT);

/// The Input object served over a [`Host`].
pub struct Service<H: Host> {
    pub host: H,
    /// The badge of the call being served; the loop sets it from the request
    /// (0 when the request carried none).
    pub caller: u32,
    /// True when a trusted surface can open the gate the Secure Attention Key
    /// closes (Kconfig `COMPOSITOR`). Without one the chord only revokes.
    gated: bool,
    /// Nanoseconds a holder keeps the focus against a plain caller (Kconfig
    /// `INPUTD_FOCUS_HOLD_MS`; 0: none).
    hold_ns: u64,
    /// The Secure Attention Key took the focus and the trusted surface has not
    /// taken it since: no other caller is granted it.
    pending: bool,
    holder: Option<Holder>,
    /// A ring made ahead for the trusted surface's grant, the one that opens
    /// the gate after the Secure Attention Key. A plain caller never takes
    /// it, so memory those callers used up cannot leave the gate closed.
    spare: Option<Ring>,
    /// [`Service::attach`] ran: the reserve is kept.
    reserving: bool,
    grants: u32,
    /// Bit `i` of [`HELD`] is down.
    held: u16,
    /// A chord's Delete is down: its repeats and its release are swallowed.
    swallowing: bool,
    sak: u32,
    events: u64,
    lost: u32,
    refused: u32,
    drops_seen: u32,
    records: [Record; RECORDS_KEPT],
    made: u32,
}

impl<H: Host> Service<H> {
    pub const fn new(host: H, gated: bool, hold_ms: u32) -> Self {
        Self {
            host,
            caller: 0,
            gated,
            hold_ns: hold_ms as u64 * 1_000_000,
            pending: false,
            holder: None,
            spare: None,
            reserving: false,
            grants: 0,
            held: 0,
            swallowing: false,
            sak: 0,
            events: 0,
            lost: 0,
            refused: 0,
            drops_seen: 0,
            records: [NO_RECORD; RECORDS_KEPT],
            made: 0,
        }
    }

    /// Take over the stream. Drop what piled up before a server existed (stale
    /// keys and motion nobody should act on now) and start counting its losses
    /// from here.
    pub fn attach(&mut self) {
        // A server that started again finds the word of the one before it: the
        // holder it named is gone with that server.
        self.host.set_focus(0);
        for _ in 0..STREAM_CAP {
            if self.host.pop().is_none() {
                break;
            }
        }
        self.drops_seen = self.host.stream_drops();
        self.reserving = true;
        self.restock();
    }

    /// Whether the Secure Attention Key's gate is closed, so only the trusted
    /// surface may take focus. The host suite reads this. On target the same
    /// condition is the refusal.
    #[cfg(test)]
    pub fn pending(&self) -> bool {
        self.pending
    }

    /// The generation that holds the focus (0: nobody).
    pub fn holder(&self) -> u32 {
        self.holder.map_or(0, |h| h.generation)
    }

    /// Newest decision first, up to [`RECORDS_KEPT`]. The host suite reads
    /// these records. On target they are the console line.
    #[cfg(test)]
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        let n = (self.made as usize).min(RECORDS_KEPT);
        (0..n).map(move |k| &self.records[(self.made as usize - 1 - k) % RECORDS_KEPT])
    }

    fn record(&mut self, from: u32, to: u32, reason: u8) {
        let at_ns = self.host.now_ns();
        self.records[self.made as usize % RECORDS_KEPT] = Record { at_ns, from, to, reason };
        self.made = self.made.wrapping_add(1);
        let mut line = [0u8; 64];
        let mut w = put(&mut line, 0, b"[inputd] focus ");
        let mut d = [0u8; 10];
        w = put(&mut line, w, dec(from, &mut d));
        w = put(&mut line, w, b" -> ");
        w = put(&mut line, w, dec(to, &mut d));
        w = put(&mut line, w, b" (");
        w = put(
            &mut line,
            w,
            match reason {
                reason::MOVED => b"moved",
                reason::NO_GRANT => b"refused: no grant",
                reason::TRUSTED => b"trusted path",
                _ => b"released",
            },
        );
        w = put(&mut line, w, b")\n");
        self.host.log(&line[..w]);
    }

    /// Take the focus away from the holder, if any, and give the keyboard back
    /// to the console. The generation that held it.
    fn drop_holder(&mut self) -> u32 {
        self.host.set_focus(0);
        let Some(h) = self.holder.take() else { return 0 };
        self.retire(h);
        h.generation
    }

    fn retire(&mut self, h: Holder) {
        self.host.revoke(h.warrant);
        self.retire_ring(&h.ring);
    }

    /// A ring nobody will be delivered to again. The holder's copy is revoked
    /// with the warrant's. A ring a client kept would stay charged to this
    /// server's Domain, and a client that took focus in a loop would leave
    /// no frame for the next grant, the trusted surface's included.
    fn retire_ring(&mut self, ring: &Ring) {
        self.host.close_ring(ring);
        #[cfg(not(feature = "canary-ring-not-revoked"))]
        self.host.revoke_ring(ring);
    }

    /// Keep one ring in reserve for the trusted surface.
    fn restock(&mut self) {
        if self.reserving && self.spare.is_none() {
            self.spare = self.host.make_ring();
        }
    }

    fn deliver(&mut self, word: u64) {
        let Some(h) = self.holder else { return };
        if !self.host.push(&h.ring, word) {
            self.lost = self.lost.wrapping_add(1);
        }
    }

    /// Release everything the server thinks is down, to the holder too.
    fn let_go(&mut self) {
        let held = core::mem::take(&mut self.held);
        self.swallowing = false;
        for (i, &code) in HELD.iter().enumerate() {
            if held & (1 << i) != 0 {
                self.deliver(pack(EV_KEY, code, 0));
            }
        }
    }

    /// Take the events waiting, at most [`BATCH`]. Returns whether any were.
    pub fn pump(&mut self) -> bool {
        // Read before draining: a drop that lands while draining is seen the
        // next time.
        let drops = self.host.stream_drops();
        let mut any = false;
        let mut drained = false;
        for _ in 0..BATCH {
            let Some(w) = self.host.pop() else {
                drained = true;
                break;
            };
            any = true;
            self.events += 1;
            self.route(w);
        }
        if drained && drops != self.drops_seen {
            self.lost = self.lost.wrapping_add(drops.wrapping_sub(self.drops_seen));
            self.drops_seen = drops;
            // The server knows the modifiers and the buttons only. Any other key may be down for the holder with its release
            // lost, and only the holder can tell.
            if let Some(h) = self.holder {
                self.host.note_loss(&h.ring);
            }
            self.let_go();
        }
        any
    }

    fn route(&mut self, w: u64) {
        // The console was given it: it is state here and nobody's to deliver.
        let console = w & STREAM_CONSOLE != 0;
        let w = w & !STREAM_CONSOLE;
        let (ty, code, value) = unpack(w);
        if ty == EV_KEY {
            let bit = held_bit(code);
            if bit != 0 {
                if value == 0 {
                    self.held &= !bit;
                } else {
                    self.held |= bit;
                }
            }
            if code == KEY_DELETE {
                if self.swallowing {
                    // The chord's repeats and its release.
                    if value == 0 {
                        self.swallowing = false;
                    }
                    return;
                }
                if value == 1 && attention(code, self.held & CTRL != 0, self.held & ALT != 0) {
                    self.swallowing = true;
                    self.attention();
                    return;
                }
            }
        }
        if !console {
            self.deliver(w);
        }
    }

    /// Count the Secure Attention Key, take focus away, and with a trusted
    /// surface in the build close the gate on everyone else.
    fn attention(&mut self) {
        let now = self.host.now_ns();
        self.sak = self.sak.wrapping_add(1);
        self.host.note_sak(now);
        self.pending = self.gated;
        let from = self.drop_holder();
        self.record(from, 0, reason::TRUSTED);
    }

    fn refuse(&mut self) {
        self.refused = self.refused.wrapping_add(1);
        let to = self.holder();
        self.record(to, to, reason::NO_GRANT);
    }
}

impl<H: Host> Input for Service<H> {
    fn take_focus(&mut self) -> Out<FocusLease> {
        // Events already queued were routed for focus as it stands. Deliver
        // them before focus moves. A chord in that batch closes the gate first.
        // The stream holds no more than these batches. The pass after them sees
        // it empty, and tells a loss then. A stream that fills as fast as it is
        // read does not hold the caller (the compositor, with its banner up).
        for _ in 0..=STREAM_BATCHES {
            if !self.pump() {
                break;
            }
        }
        let trusted = self.caller == input::TRUSTED_BADGE;
        if self.pending && !trusted {
            // The chord took the focus; only the trusted surface hands it on.
            self.refuse();
            return Out::err(outcome::DENIED);
        }
        // For the length of its hold, a holder keeps focus against anyone but
        // the trusted surface. Plain calls in a loop cannot pass the keyboard
        // back and forth between two keystrokes.
        #[cfg(not(feature = "canary-focus-hold-ignored"))]
        if !trusted && self.hold_ns != 0 {
            let now = self.host.now_ns();
            if self.holder.is_some_and(|h| now.saturating_sub(h.since_ns) < self.hold_ns) {
                self.refuse();
                return Out::err(outcome::DENIED);
            }
        }
        // The new grant is made whole before the old one is touched.
        let made = self.host.make_ring();
        #[cfg(not(feature = "canary-no-spare-ring"))]
        let made = made.or_else(|| if trusted { self.spare.take() } else { None });
        let Some(ring) = made else { return Out::err(outcome::BUSY) };
        let generation = self.grants.wrapping_add(1) & !input::WARRANT_BADGE;
        let generation = if generation == 0 { 1 } else { generation };
        let Some(warrant) = self.host.derive_warrant(generation) else {
            self.retire_ring(&ring);
            return Out::err(outcome::BUSY);
        };
        self.grants = generation;
        // The grant is whole. The trusted surface has taken the focus the
        // chord took, and plain callers may ask again. This grant only opens
        // the gate (the compositor gives it straight back). The keyboard stays
        // the console's, whose prompt is the trusted path the chord opened, so
        // keys typed in that instant are not lost to a ring nobody reads.
        let opens_gate = trusted && self.pending;
        if trusted {
            self.pending = false;
        }
        // The new holder first, then the drivers' word, then the old holder
        // goes: no event is routed to the console in between.
        let since_ns = self.host.now_ns();
        let old = self.holder.replace(Holder { since_ns, generation, warrant, ring });
        if !opens_gate {
            self.host.set_focus(generation);
        }
        let from = old.map_or(0, |h| {
            self.retire(h);
            h.generation
        });
        // The true state at the start of the ring: what is down now.
        for (i, &code) in HELD.iter().enumerate() {
            if self.held & (1 << i) != 0 {
                self.deliver(pack(EV_KEY, code, 1));
            }
        }
        self.record(from, generation, reason::MOVED);
        self.restock();
        Out::ok(FocusLease {
            generation,
            warrant: Lent::dup(warrant, WARRANT_RIGHTS.bits() as u16),
            ring: Lent::dup(ring.handle, RING_RIGHTS.bits() as u16),
        })
    }

    fn release(&mut self) -> Out<()> {
        match (self.holder, input::generation_of(self.caller)) {
            (Some(h), Some(g)) if h.generation == g => {
                let from = self.drop_holder();
                self.record(from, 0, reason::RELEASED);
                Out::ok(())
            }
            _ => {
                self.refuse();
                Out::err(outcome::DENIED)
            }
        }
    }

    fn trusted(&mut self) -> Out<TrustedLease> {
        match self.host.trusted_page() {
            Some(h) => Out::ok(TrustedLease { page: Lent::dup(h, PAGE_RIGHTS.bits() as u16) }),
            None => Out::err(outcome::BUSY),
        }
    }

    fn status(&self) -> Out<Status> {
        // `events` and `lost` move with every key: read in a loop they time what is typed for somebody else. The rest tells
        // when the user goes from one program to another.
        let sees = self.caller == input::TRUSTED_BADGE
            || input::generation_of(self.caller).is_some_and(|g| self.holder.is_some_and(|h| h.generation == g));
        let public = Status { sak: self.sak, pending: self.pending as u32, ..Status::default() };
        if !sees {
            return Out::ok(public);
        }
        Out::ok(Status {
            holder: self.holder(),
            grants: self.grants,
            events: self.events,
            lost: self.lost,
            refused: self.refused,
            ..public
        })
    }
}

fn put(line: &mut [u8], at: usize, s: &[u8]) -> usize {
    let n = s.len().min(line.len() - at);
    line[at..at + n].copy_from_slice(&s[..n]);
    at + n
}

fn dec(mut v: u32, out: &mut [u8; 10]) -> &[u8] {
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &out[i..];
        }
    }
}
