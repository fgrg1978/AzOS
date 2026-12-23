// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Orders with no `SpinLock` or `Mutex` behind them, and the search for a cycle among all the orders seen.
//! A raw lock's waiter spins with interrupts off and answers no shootdown, so a shootdown waits for it: [`SHOOT`] comes before every raw class, from the first time the class is waited for.
//! A CPU that parks a page-table word shoots it down before it lifts the park, so [`PARK`] comes before [`SHOOT`].
//! A `SpinLock` waiter answers while it spins, so a shootdown under a `SpinLock` is in order.

use super::*;

/// A raw lock family, or a wait for other CPUs, as lockdep's graph sees it.
pub struct OrderClass {
    class: LockClass,
    kind: Kind,
}

/// A wait has no lock word: its kind names it.
pub(super) const NO_WORD: usize = 0;

/// Entered by the CPU that waits for the others to drop a translation.
pub static SHOOT: OrderClass = OrderClass::here(Kind::Shoot);
/// Held by a user-copy section; `uaccess::wait_readers` waits for it.
pub static SECTION: OrderClass = OrderClass::here(Kind::Section);
/// Held by the CPU that parked a page-table word; a walk that needs the word waits for it.
pub static PARK: OrderClass = OrderClass::here(Kind::Park);

impl OrderClass {
    #[track_caller]
    const fn here(kind: Kind) -> Self {
        OrderClass { class: LockClass::here(kind), kind }
    }

    /// The class of a family of raw locks: an atomic word spun on with interrupts off.
    #[track_caller]
    pub const fn raw() -> Self { Self::here(Kind::Raw) }

    pub fn key(&self) -> u32 { self.class.key() }

    /// Before the spin on `word`.
    #[inline(always)]
    #[track_caller]
    pub fn acquire<T>(&self, word: &T) {
        acquire(&self.class, word as *const T as usize, self.kind, false, Location::caller());
    }

    /// `word` was taken with no wait.
    #[inline(always)]
    #[track_caller]
    pub fn acquired<T>(&self, word: &T) {
        acquired(&self.class, word as *const T as usize, self.kind, false, Location::caller());
    }

    #[inline(always)]
    pub fn release<T>(&self, word: &T) {
        release(word as *const T as usize, self.kind);
    }

    /// A wait for other CPUs starts; it ends at [`leave`](Self::leave).
    #[inline(always)]
    #[track_caller]
    pub fn enter(&self) {
        acquire(&self.class, NO_WORD, self.kind, false, Location::caller());
    }

    /// Others may wait for this CPU from here to [`leave`](Self::leave). It waits for nobody itself.
    #[inline(always)]
    #[track_caller]
    pub fn hold(&self) {
        acquired(&self.class, NO_WORD, self.kind, false, Location::caller());
    }

    #[inline(always)]
    pub fn leave(&self) {
        release(NO_WORD, self.kind);
    }

    /// This CPU may wait here for whoever holds the class.
    #[inline(always)]
    #[track_caller]
    pub fn wait(&self) {
        check(&self.class, NO_WORD, self.kind, Location::caller());
    }

    /// The class as the far end of an order that follows from what it is.
    pub(super) fn implied(&self) -> Held {
        Held { key: self.class.key, kind: self.kind, class: self.class.loc, ..Held::EMPTY }
    }
}

/// Was class `from` ever held when `to` was waited for? Both are keys ([`OrderClass::key`], `SpinLock::lockdep_key`).
pub fn order_seen(from: u32, to: u32) -> bool {
    ON && GRAPH.edge(from, to).is_some()
}

/// Steps of a cycle a report keeps. A longer one says how many it left out.
pub const WAY_MAX: usize = 6;

/// One order: under the class before it, `class` was taken at `to_site`. `from_site` is where the class before it had been taken.
/// Both are unknown in an implied order.
#[derive(Clone, Copy)]
pub struct Step {
    pub kind: Kind,
    pub class: Option<&'static Location<'static>>,
    pub from_site: Option<&'static Location<'static>>,
    pub to_site: Option<&'static Location<'static>>,
}

/// The orders that lead from the lock being taken back to the one held.
#[derive(Clone, Copy)]
pub struct Way {
    pub len: usize,
    pub step: [Step; WAY_MAX],
}

impl Way {
    pub const NONE: Way = Way { len: 0, step: [Step { kind: Kind::Spin, class: None, from_site: None, to_site: None }; WAY_MAX] };
}

impl core::fmt::Display for Way {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for s in &self.step[..self.len.min(WAY_MAX)] {
            write!(f, "; under that, {} {}", s.kind.name(), Site(s.class))?;
            match (s.from_site, s.to_site) {
                (Some(_), Some(_)) => write!(f, " taken at {} (that one at {})", Site(s.to_site), Site(s.from_site))?,
                _ => f.write_str(" is always waited for")?,
            }
        }
        if self.len > WAY_MAX {
            write!(f, "; and {} more", self.len - WAY_MAX)?;
        }
        Ok(())
    }
}

/// [`Search::edge`] of the class the search started from.
const START: u32 = u32::MAX;

/// The classes one search reached: open addressing by key, 0 empty. One per CPU, used with interrupts off under `Cpu::busy`.
pub struct Search<const N: usize> {
    key: [u32; N],
    /// The edge that reached the class, and the slot of the class it left.
    edge: [u32; N],
    from: [u32; N],
    /// Slots, first reached first.
    order: [u32; N],
    n: usize,
}

impl<const N: usize> Search<N> {
    pub const fn new() -> Self {
        Search { key: [0; N], edge: [0; N], from: [0; N], order: [0; N], n: 0 }
    }

    /// `Err` when there is no room for a class not reached before.
    fn reach(&mut self, key: u32, edge: u32, from: usize) -> Result<(), ()> {
        if self.n == N {
            return if self.key.contains(&key) { Ok(()) } else { Err(()) };
        }
        let mut i = mix64(key as u64) as usize % N;
        while self.key[i] != 0 {
            if self.key[i] == key {
                return Ok(());
            }
            i = if i + 1 == N { 0 } else { i + 1 };
        }
        self.key[i] = key;
        self.edge[i] = edge;
        self.from[i] = from as u32;
        self.order[self.n] = i as u32;
        self.n += 1;
        Ok(())
    }
}

impl<const N: usize> Default for Search<N> {
    fn default() -> Self { Self::new() }
}

impl<const E: usize, const C: usize> Graph<E, C> {
    /// Record `from` before `to`, unless the orders already recorded lead from `to` back to `from`: that is the report.
    pub(super) fn order<const N: usize>(&self, from: &Held, to: &Held, s: &mut Search<N>) -> Option<Report> {
        if self.edge(from.key, to.key).is_some() {
            return None;
        }
        let before = self.n_edges.load(Ordering::Acquire);
        let found = self.closes(from, to, s);
        if found.is_some_and(|r| r.what != What::SearchCut) {
            return found;
        }
        #[cfg(test)]
        meanwhile();
        match self.add_edge(from, to) {
            Err(()) => Some(Report::new(What::TableFull, *from, *to)),
            // Another CPU recorded an order after the search began, perhaps the opposite one. Whichever of the two counts last sees both.
            Ok(Some(n)) if n != before => self.closes(from, to, s),
            Ok(_) => found,
        }
    }

    #[inline(never)]
    fn closes<const N: usize>(&self, from: &Held, to: &Held, s: &mut Search<N>) -> Option<Report> {
        match self.way_back(from.key, to.key, s) {
            Ok(None) => None,
            Ok(Some(way)) => {
                let direct = way.len == 1 && way.step[0].from_site.is_some() && way.step[0].to_site.is_some();
                let what = if direct { What::Inversion } else { What::Cycle };
                Some(Report { way, ..Report::new(what, *from, *to) })
            }
            Err(()) => {
                self.n_cut.fetch_add(1, Ordering::Relaxed);
                Some(Report::new(What::SearchCut, *from, *to))
            }
        }
    }

    /// The shortest chain of orders from `to` to `from`. `Err`: `s` ran out of room, so there may be one.
    fn way_back<const N: usize>(&self, from: u32, to: u32, s: &mut Search<N>) -> Result<Option<Way>, ()> {
        s.key.fill(0);
        s.n = 0;
        s.reach(to, START, 0)?;
        let mut i = 0;
        while i < s.n {
            let at = s.order[i] as usize;
            let key = s.key[at];
            let mut link = self.head[Self::bucket(key)].load(Ordering::Acquire);
            while link != 0 {
                let e = link as usize - 1;
                let pair = self.edges[e].load(Ordering::Relaxed);
                if (pair >> 32) as u32 == key {
                    if pair as u32 == from {
                        return Ok(Some(self.way(s, at, e)));
                    }
                    s.reach(pair as u32, e as u32, at)?;
                }
                link = self.next[e].load(Ordering::Relaxed);
            }
            i += 1;
        }
        Ok(None)
    }

    /// The chain that ends with edge `last` out of the class in slot `at`.
    fn way<const N: usize>(&self, s: &Search<N>, at: usize, last: usize) -> Way {
        let mut way = Way { len: 1, ..Way::NONE };
        let mut k = at;
        while s.edge[k] != START {
            way.len += 1;
            k = s.from[k] as usize;
        }
        let (mut e, mut k) = (last, at);
        for i in (0..way.len).rev() {
            if let Some(step) = way.step.get_mut(i) {
                *step = self.step(e);
            }
            e = s.edge[k] as usize;
            k = s.from[k] as usize;
        }
        way
    }

    fn step(&self, e: usize) -> Step {
        Step {
            kind: Kind::of(self.to_kind[e].load(Ordering::Relaxed)),
            class: loc_of(self.to_class[e].load(Ordering::Relaxed)),
            from_site: loc_of(self.from_site[e].load(Ordering::Relaxed)),
            to_site: loc_of(self.to_site[e].load(Ordering::Relaxed)),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// Runs between a search and the record of its order: the other CPU's turn.
    pub static MEANWHILE: core::cell::Cell<Option<fn()>> = const { core::cell::Cell::new(None) };
}

#[cfg(test)]
fn meanwhile() {
    if let Some(f) = MEANWHILE.take() {
        f();
    }
}
