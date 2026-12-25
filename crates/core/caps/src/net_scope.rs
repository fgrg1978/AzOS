// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network scopes of the running topology, one per distinct limit its rows declare. A `NET` caveat names one by number. An entry
//! is written once, before the count that shows it, and never changes, so a use reads it with no lock.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::net::grant::{Reach, Scope};
use azos_abi::net::SockAddr;
use azos_limits::NET_SCOPES_MAX;
use azos_sync::spinlock::SpinLock;

use crate::cap::{caveat, Caveats, Warrant};

const WORDS: usize = 3 * Reach::WORDS;

static ENTRIES: [[AtomicU64; WORDS]; NET_SCOPES_MAX] = [const { [const { AtomicU64::new(0) }; WORDS] }; NET_SCOPES_MAX];
static COUNT: AtomicU32 = AtomicU32::new(0);
static WRITER: SpinLock<()> = SpinLock::new(());

/// The number of `scope`, taken now if no row had it. `None` when the table is full: the grant is then refused.
pub fn number_of(scope: &Scope) -> Option<u32> {
    let _one = WRITER.lock();
    let n = COUNT.load(Ordering::Relaxed);
    if let Some(known) = (0..n).find(|&i| get(i).as_ref() == Some(scope)) {
        return Some(known);
    }
    let entry = ENTRIES.get(n as usize)?;
    let words = [scope.connect, scope.listen, scope.dgram].map(|r| r.to_words());
    for (cell, word) in entry.iter().zip(words.as_flattened()) {
        cell.store(*word, Ordering::Relaxed);
    }
    COUNT.store(n + 1, Ordering::Release);
    Some(n)
}

/// Scope `number`; `None` for a number no row has.
fn get(number: u32) -> Option<Scope> {
    if number >= COUNT.load(Ordering::Acquire) {
        return None;
    }
    let entry = ENTRIES.get(number as usize)?;
    let reach = |k: usize| Reach::from_words(&core::array::from_fn(|i| entry[k * Reach::WORDS + i].load(Ordering::Relaxed)));
    Some(Scope { connect: reach(0), listen: reach(1), dgram: reach(2) })
}

/// What a file or a network object keeps of the capability it is made through: its deadline and every caveat but the ones that speak
/// of the creating call (`caveat::inherited`), and where it hangs. Every scope among the caveats must hold, and one that names no
/// scope holds for nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Under {
    /// The capability it hangs under ([`Warrant::parent`]), 0 none, and how deep.
    pub(crate) parent: u64,
    pub(crate) depth: u8,
    /// It hangs beside the capability it is made through, not under it: recorded.
    pub(crate) beside: bool,
    pub(crate) expiry_ns: u64,
    pub(crate) caveats: Caveats,
}

impl Under {
    /// No limit.
    pub const NONE: Self = Self { parent: 0, depth: 0, beside: false, expiry_ns: 0, caveats: Caveats::NONE };

    /// What an object made through a capability with warrant `w` keeps.
    pub(crate) fn of(w: &Warrant) -> Self {
        let kept = w.caveats.as_slice().iter().filter(|c| azos_abi::cap::caveat::inherited(c.kind));
        let caveats = kept.fold(Caveats::NONE, |list, c| list.with(*c).expect("no longer than the list it comes from"));
        Self { expiry_ns: w.expiry_ns, caveats, ..Self::NONE }
    }

    /// The same, hung under `parent`, `depth` links below its root.
    pub(crate) fn below(self, parent: u64, depth: u8) -> Self {
        Self { parent, depth, ..self }
    }

    /// The warrant of the object.
    pub(crate) fn warrant(&self) -> Warrant {
        Warrant { parent: self.parent, depth: self.depth, expiry_ns: self.expiry_ns, caveats: self.caveats, ..Warrant::ROOT }
    }

    /// The limits alone, to compare them.
    #[doc(hidden)]
    pub fn limits(&self) -> Self {
        self.below(0, 0)
    }

    /// The same without its scopes, for a stream: its one peer was held to them when it was made.
    pub fn of_stream(&self) -> Self {
        let kept = self.caveats.as_slice().iter().filter(|c| c.kind != caveat::NET);
        let caveats = kept.fold(Caveats::NONE, |list, c| list.with(*c).expect("no longer than the list it comes from"));
        Self { caveats, ..*self }
    }

    fn scopes(&self) -> impl Iterator<Item = u64> + '_ {
        self.caveats.as_slice().iter().filter(|c| c.kind == caveat::NET).map(|c| c.arg)
    }

    /// Does it limit no address?
    pub fn reaches_all(&self) -> bool {
        self.scopes().next().is_none()
    }

    fn all(&self, holds: impl Fn(&Scope) -> bool) -> bool {
        self.scopes().all(|a| azos_abi::cap::caveat::net_scope(a).and_then(get).is_some_and(|s| holds(&s)))
    }

    /// May the holder dial `peer`?
    pub fn dials(&self, peer: &SockAddr) -> bool {
        self.all(|s| s.connect.reaches(peer))
    }

    /// May the holder listen on `port`?
    pub fn listens(&self, port: u16) -> bool {
        self.all(|s| s.listen.opens(port))
    }

    /// May the holder take a connection from `peer`?
    pub fn accepts(&self, peer: &SockAddr) -> bool {
        self.all(|s| s.listen.reaches(peer))
    }

    /// May the holder open UDP port `port` (0: one the stack picks)?
    pub fn opens(&self, port: u16) -> bool {
        self.all(|s| s.dgram.opens(port))
    }

    /// May the holder send a datagram to `peer`?
    pub fn sends_to(&self, peer: &SockAddr) -> bool {
        self.all(|s| s.dgram.reaches(peer))
    }

    /// May the holder join `group`? A group has no port, so its address alone is judged.
    pub fn joins(&self, group: [u8; 4]) -> bool {
        self.all(|s| s.dgram.covers(&SockAddr::v4(group, 0)))
    }
}
