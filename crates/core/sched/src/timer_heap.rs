// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One entry per pool slot. `arm` on an armed slot moves it. A wake from elsewhere leaves the entry for the caller to check at the top.
//! Due Stop, DL and RT timers pop before ordinary timers. The two heaps grow from opposite ends of one slot array.
//! Deadlines are absolute timebase ticks, compared with `>=`, so `u64::MAX` never expires. Equal deadlines order by rank, then slot.
//! A sleeper with slack arms on a live entry inside `[deadline, deadline + slack]`, and both wake on one interrupt.

/// `pos[slot]` for a slot with no entry.
pub const NOT_ARMED: u16 = u16::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side { Ordinary, Urgent }

impl Side {
    fn of(rank: u8) -> Self {
        if rank < crate::sc::Class::Fair as u8 { Self::Urgent } else { Self::Ordinary }
    }

    fn index<const N: usize>(self, i: usize) -> usize {
        match self { Self::Ordinary => i, Self::Urgent => N - 1 - i }
    }
}

pub struct TimerHeap<const N: usize> {
    deadline: [u64; N],
    slot: [u16; N],
    pos: [u16; N],
    /// Per slot, not per heap position: it does not move with the entry.
    rank: [u8; N],
    len: [usize; 2],
}

impl<const N: usize> TimerHeap<N> {
    /// Slot indices and heap positions are stored as `u16`, with `u16::MAX`
    /// reserved for [`NOT_ARMED`].
    const FITS: () = assert!(N < u16::MAX as usize);

    pub const fn new() -> Self {
        #[allow(clippy::let_unit_value, reason = "evaluates the `FITS` assertion")]
        let () = Self::FITS;
        Self { deadline: [0; N], slot: [0; N], pos: [NOT_ARMED; N], rank: [0; N], len: [0; 2] }
    }

    /// [`TimerHeap::new`] written in place on ZEROED memory (a per-CPU area):
    /// only `pos` is not zero when empty. Never builds the heap on a stack.
    ///
    /// # Safety
    /// `p` is valid for writes of one `Self`, aligned, and zeroed.
    pub unsafe fn init_zeroed(p: *mut Self) {
        #[allow(clippy::let_unit_value, reason = "evaluates the `FITS` assertion")]
        let () = Self::FITS;
        // SAFETY: the caller's contract; `pos` is a plain `[u16; N]`.
        unsafe {
            let pos = core::ptr::addr_of_mut!((*p).pos) as *mut u16;
            for i in 0..N {
                pos.add(i).write(NOT_ARMED);
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len[0] + self.len[1]
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The deadline `slot` is armed with, if any.
    #[inline]
    pub fn armed_deadline(&self, slot: usize) -> Option<u64> {
        match self.pos.get(slot) {
            Some(&p) if p != NOT_ARMED => Some(self.deadline[slot]),
            _ => None,
        }
    }

    /// The earliest entry, without removing it.
    #[inline]
    pub fn peek(&self) -> Option<(u64, usize)> {
        let top = [Side::Urgent, Side::Ordinary].into_iter()
            .filter_map(|side| self.root(side))
            .min_by_key(|&slot| self.key(slot))?;
        Some((self.deadline[top], top))
    }

    fn root(&self, side: Side) -> Option<usize> {
        (self.len[side as usize] != 0).then(|| self.slot[side.index::<N>(0)] as usize)
    }

    fn key(&self, slot: usize) -> (u64, u8, usize) {
        (self.deadline[slot], self.rank[slot], slot)
    }

    /// The earliest live entry inside `[deadline, deadline + slack]`, else `deadline`. Never earlier, never later than the saturating end.
    /// Entries are not moved, so a chain cannot drift. `skip` is the slot being replaced. A stale entry fires nothing to ride on.
    pub fn coalesce_target(
        &self,
        deadline: u64,
        slack: u64,
        skip: usize,
        mut live: impl FnMut(usize) -> bool,
    ) -> u64 {
        if slack == 0 || self.is_empty() {
            return deadline;
        }
        let hi = deadline.saturating_add(slack);
        // The top is the earliest of all: nothing armed at or before `hi`.
        if self.peek().is_some_and(|(at, _)| at > hi) {
            return deadline;
        }
        let mut best = deadline;
        let mut found = false;
        let ordinary = &self.slot[..self.len[Side::Ordinary as usize]];
        let urgent = &self.slot[N - self.len[Side::Urgent as usize]..];
        for &slot in ordinary.iter().chain(urgent) {
            let s = slot as usize;
            let e = self.deadline[s];
            // `u64::MAX` is "forever": a sleeper with no timer, nothing fires.
            if e < deadline || e > hi || e == u64::MAX || (found && e >= best) {
                continue;
            }
            if s != skip && live(s) {
                best = e;
                found = true;
            }
        }
        best
    }

    /// Arm `slot` to fire at `deadline`, replacing any deadline it already
    /// has. O(log N). Out-of-range slots are ignored.
    pub fn arm(&mut self, slot: usize, deadline: u64) {
        if slot < N {
            self.arm_ranked(slot, deadline, self.rank[slot]);
        }
    }

    /// [`TimerHeap::arm`] with the slot's rank: among equal deadlines the
    /// lower rank pops first. `arm` keeps the rank the slot had.
    pub fn arm_ranked(&mut self, slot: usize, deadline: u64, rank: u8) {
        if slot >= N {
            return;
        }
        // `timer-rank-canary` (cargo feature, never in a build): every slot
        // has the one rank, so a storm pops by slot index. Ktest
        // `irqoff_timer_storm` and the host test must go red.
        let rank = if cfg!(feature = "timer-rank-canary") { 0 } else { rank };
        let side = Side::of(rank);
        if self.pos[slot] != NOT_ARMED && Side::of(self.rank[slot]) != side {
            self.cancel(slot);
        }
        self.rank[slot] = rank;
        self.deadline[slot] = deadline;
        let pos = self.pos[slot];
        if pos != NOT_ARMED {
            let i = pos as usize;
            self.sift_up(side, i);
            self.sift_down(side, i);
            return;
        }
        let i = self.len[side as usize];
        self.len[side as usize] += 1;
        self.slot[side.index::<N>(i)] = slot as u16;
        self.pos[slot] = i as u16;
        self.sift_up(side, i);
    }

    /// Remove `slot`'s entry. Returns whether it had one. O(log N).
    pub fn cancel(&mut self, slot: usize) -> bool {
        if slot >= N || self.pos[slot] == NOT_ARMED {
            return false;
        }
        let i = self.pos[slot] as usize;
        self.remove_at(Side::of(self.rank[slot]), i);
        true
    }

    /// The rank `slot` was last armed with.
    #[inline]
    pub fn rank_of(&self, slot: usize) -> u8 {
        self.rank.get(slot).copied().unwrap_or(0)
    }

    /// Remove and return the earliest entry. O(log N).
    pub fn pop(&mut self) -> Option<(u64, usize)> {
        let top = self.peek()?;
        self.cancel(top.1);
        Some(top)
    }

    pub fn pop_due(&mut self, now: u64) -> Option<(u64, usize)> {
        for side in [Side::Urgent, Side::Ordinary] {
            if let Some(slot) = self.root(side) {
                let deadline = self.deadline[slot];
                if deadline <= now {
                    self.remove_at(side, 0);
                    return Some((deadline, slot));
                }
            }
        }
        None
    }

    /// A stale top is popped. A misarmed sleeper is moved to the deadline it sleeps on. Popping that one would lose it.
    /// `live` reads other harts, so after `N + 1` fix-ups the top is returned as it stands.
    pub fn peek_live(&mut self, mut live: impl FnMut(usize) -> Option<u64>) -> Option<u64> {
        let mut fixups = 0;
        while let Some((d, slot)) = self.peek() {
            match live(slot) {
                Some(l) if l == d => return Some(d),
                _ if fixups > N => return Some(d),
                Some(l) => self.arm(slot, l),
                None => {
                    self.pop();
                }
            }
            fixups += 1;
        }
        None
    }

    #[inline]
    fn less(&self, side: Side, a: usize, b: usize) -> bool {
        let key = |i| self.key(self.slot[side.index::<N>(i)] as usize);
        key(a) < key(b)
    }

    #[inline]
    fn swap(&mut self, side: Side, a: usize, b: usize) {
        let (ia, ib) = (side.index::<N>(a), side.index::<N>(b));
        self.slot.swap(ia, ib);
        self.pos[self.slot[ia] as usize] = a as u16;
        self.pos[self.slot[ib] as usize] = b as u16;
    }

    fn remove_at(&mut self, side: Side, i: usize) {
        let last = self.len[side as usize] - 1;
        let gone = self.slot[side.index::<N>(i)] as usize;
        if i != last {
            self.swap(side, i, last);
        }
        self.len[side as usize] = last;
        self.pos[gone] = NOT_ARMED;
        if i < last {
            // The entry moved into `i` may belong above or below it.
            self.sift_up(side, i);
            self.sift_down(side, i);
        }
    }

    fn sift_up(&mut self, side: Side, mut i: usize) {
        while i > 0 {
            let parent = (i - 1) / 2;
            if !self.less(side, i, parent) {
                break;
            }
            self.swap(side, i, parent);
            i = parent;
        }
    }

    fn sift_down(&mut self, side: Side, mut i: usize) {
        loop {
            let l = 2 * i + 1;
            if l >= self.len[side as usize] {
                break;
            }
            let r = l + 1;
            let child = if r < self.len[side as usize] && self.less(side, r, l) { r } else { l };
            if !self.less(side, child, i) {
                break;
            }
            self.swap(side, i, child);
            i = child;
        }
    }
}

impl<const N: usize> Default for TimerHeap<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub trait DueSleepers<const N: usize> {
    /// The lock covers every heap access, including the sleeper's own arm after its commit.
    fn locked<R>(&self, f: impl FnOnce(&mut TimerHeap<N>) -> R) -> R;
    fn live(&self, slot: usize) -> Option<u64>;
    /// A sleeper still switching away can only be stamped.
    fn wake(&self, slot: usize, now: u64);
    #[inline]
    fn popped(&self, _slot: usize) {}
    #[inline]
    fn landed(&self, _slot: usize) {}
}

/// Empty one heap into another, entry by entry, so neither lock is held under the other. `pop` takes `(slot, rank)` from the first,
/// `claim` says whether the entry was still the slot's and makes it the second heap's, `arm` puts it there for the instant the slot
/// sleeps on by then, or says it sleeps no more. How many moved.
pub fn move_sleepers(
    mut pop: impl FnMut() -> Option<(usize, u8)>,
    mut claim: impl FnMut(usize) -> bool,
    mut arm: impl FnMut(usize, u8) -> bool,
) -> usize {
    let mut moved = 0;
    while let Some((slot, rank)) = pop() {
        if claim(slot) && arm(slot, rank) {
            moved += 1;
        }
    }
    moved
}

/// The lock is never held across a wake. A slot still blocked after the wake is re-armed, or a tickless hart sleeps past it.
/// The deadline is read under the lock, with the arm. A read before the lock can overwrite a newer arm with an older deadline.
/// At most `limit` entries: the pass runs with interrupts masked. What it leaves stays due at the top.
#[inline]
pub fn wake_due<const N: usize, const BATCH: usize, S: DueSleepers<N>>(s: &S, now: u64, limit: usize) -> usize {
    let mut popped = 0;
    let mut batch = [0usize; BATCH];
    // Each entry present at entry is popped at most about once per call: a
    // re-armed retry can come round again only while this lasts.
    let mut budget = s.locked(|h| h.len()).min(limit);
    while budget > 0 {
        let take = budget.min(BATCH);
        let n = s.locked(|h| {
            let mut n = 0;
            while n < take {
                match h.pop_due(now) {
                    Some((_, slot)) => {
                        s.popped(slot);
                        batch[n] = slot;
                        n += 1;
                    }
                    None => break,
                }
            }
            n
        });
        budget -= n;
        popped += n;
        let mut retry = [0usize; BATCH];
        let mut r = 0;
        for &slot in &batch[..n] {
            s.wake(slot, now);
            // Only a filter: the deadline re-armed is re-read under the lock.
            if s.live(slot).is_some() {
                retry[r] = slot;
                r += 1;
            }
        }
        for &slot in &retry[..r] {
            s.locked(|h| {
                if let Some(d) = s.live(slot) {
                    h.arm(slot, d);
                }
            });
        }
        for &slot in &batch[..n] {
            s.landed(slot);
        }
        if n < BATCH {
            break;
        }
    }
    popped
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Xorshift32(u32);
    impl Xorshift32 {
        fn next(&mut self) -> u32 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            x
        }
    }

    /// Every invariant the heap relies on: heap order, `pos`/`slot` are
    /// inverse permutations over the live prefix, and nothing else is armed.
    fn check_invariants<const N: usize>(h: &TimerHeap<N>) {
        let mut seen = [false; N];
        assert!(h.len() <= N);
        for side in [Side::Ordinary, Side::Urgent] {
            for i in 0..h.len[side as usize] {
                assert!(i == 0 || !h.less(side, i, (i - 1) / 2), "heap order broken at {i}");
                let s = h.slot[side.index::<N>(i)] as usize;
                assert!(Side::of(h.rank[s]) == side);
                assert!(!seen[s], "slot {s} twice");
                seen[s] = true;
                assert_eq!(h.pos[s] as usize, i, "pos[{s}]");
            }
        }
        for s in 0..N {
            if !seen[s] {
                assert_eq!(h.pos[s], NOT_ARMED, "slot {s} not in heap but armed");
            }
        }
    }

    /// Ground truth: the sweep this replaces. `model[slot] = Some(deadline)`.
    fn model_min<const N: usize>(model: &[Option<u64>; N]) -> Option<(u64, usize)> {
        model.iter().enumerate().filter_map(|(s, d)| d.map(|d| (d, s))).min()
    }

    #[test]
    fn pops_in_deadline_order_with_slot_tiebreak() {
        let mut h: TimerHeap<16> = TimerHeap::new();
        for (slot, d) in [(3, 50u64), (1, 10), (7, 50), (2, 5), (9, 10), (0, u64::MAX)] {
            h.arm(slot, d);
            check_invariants(&h);
        }
        let mut got = [(0u64, 0usize); 6];
        for g in got.iter_mut() {
            *g = h.pop().unwrap();
            check_invariants(&h);
        }
        assert_eq!(got, [(5, 2), (10, 1), (10, 9), (50, 3), (50, 7), (u64::MAX, 0)]);
        assert!(h.pop().is_none());
    }

    /// Coalescing: a timer joins the earliest live entry inside its window,
    /// and only that. Not one before its deadline (it must never fire
    /// early), not one past `deadline + slack`, not its own old entry, not a
    /// stale one, and with no slack nothing moves.
    #[test]
    fn coalesce_joins_the_earliest_live_entry_inside_the_window() {
        let mut h = TimerHeap::<16>::new();
        h.arm(1, 90); // before the deadline: cannot be joined
        h.arm(2, 130); // past deadline + slack
        h.arm(3, 112); // inside, live
        h.arm(4, 105); // inside, stale (woken some other way)
        h.arm(5, 118); // inside, live, later than slot 3
        h.arm(6, 108); // the slot being armed: its own old entry
        let live = |s: usize| s != 4;
        assert_eq!(h.coalesce_target(100, 20, 6, live), 112, "earliest live entry in [100, 120]");
        assert_eq!(h.coalesce_target(100, 0, 6, live), 100, "no slack: nothing moves");
        assert_eq!(h.coalesce_target(100, 5, 6, live), 100, "nothing inside [100, 105] is live");
        assert_eq!(h.coalesce_target(113, 10, 6, live), 118, "[113, 123]: only slot 5");
        assert_eq!(h.coalesce_target(131, 1_000, 6, live), 131, "nothing later than the deadline");
        let empty = TimerHeap::<16>::new();
        assert_eq!(empty.coalesce_target(100, 20, 0, |_| true), 100);
        // An entry exactly on either edge of the window is inside it.
        let mut e = TimerHeap::<4>::new();
        e.arm(0, 100);
        e.arm(1, 120);
        assert_eq!(e.coalesce_target(100, 20, 3, |_| true), 100);
        assert_eq!(e.coalesce_target(101, 19, 3, |_| true), 120);
    }

    /// The window saturates at the top of the range: a timer armed for
    /// "forever" (`u64::MAX`) or near it stays where it is, and an entry at
    /// `u64::MAX` (a sleeper with no timer) is never a place to ride.
    #[test]
    fn coalesce_saturates_and_leaves_forever_alone() {
        let mut h = TimerHeap::<4>::new();
        h.arm(0, u64::MAX);
        assert_eq!(h.coalesce_target(u64::MAX - 5, 100, 1, |_| true), u64::MAX - 5, "MAX is not an instant to ride");
        assert_eq!(h.coalesce_target(u64::MAX, 100, 1, |_| true), u64::MAX);
        assert_eq!(h.coalesce_target(1_000, 100, 1, |_| true), 1_000, "far from the entry at MAX");
        h.arm(2, u64::MAX - 3);
        assert_eq!(h.coalesce_target(u64::MAX - 5, 100, 1, |_| true), u64::MAX - 3, "a real instant near the top is");
    }

    /// Whatever the heap holds, the result is in `[deadline, deadline +
    /// slack]`, and arming at the result keeps the heap valid. And the point
    /// of it: many timers whose windows overlap fire at fewer instants than
    /// they have timers.
    #[test]
    fn coalesce_stays_in_window_and_saves_wakeups() {
        let mut rng = Xorshift32(0x9E37_79B9);
        for round in 0..200 {
            let mut h = TimerHeap::<64>::new();
            let mut fires = std::collections::BTreeSet::new();
            let mut exact = std::collections::BTreeSet::new();
            for slot in 0..64usize {
                let d = 10_000 + (rng.next() % 5_000) as u64;
                let slack = if slot % 4 == 0 { 0 } else { (rng.next() % 400) as u64 };
                let at = h.coalesce_target(d, slack, slot, |_| true);
                assert!(at >= d, "round {round}: fires before its deadline");
                assert!(at <= d + slack, "round {round}: fires past its window");
                if slack == 0 {
                    assert_eq!(at, d);
                }
                h.arm(slot, at);
                fires.insert(at);
                exact.insert(d);
                check_invariants(&h);
            }
            assert!(fires.len() < exact.len(), "round {round}: {} wake-ups for {} deadlines", fires.len(), exact.len());
        }
    }

    #[test]
    fn rearm_moves_the_one_entry_and_cancel_removes_it() {
        let mut h: TimerHeap<8> = TimerHeap::new();
        h.arm(4, 100);
        h.arm(5, 200);
        h.arm(4, 300); // later: 5 is now first
        assert_eq!(h.len(), 2);
        assert_eq!(h.peek(), Some((200, 5)));
        h.arm(4, 1); // earlier again
        assert_eq!(h.peek(), Some((1, 4)));
        assert_eq!(h.armed_deadline(4), Some(1));
        assert!(h.cancel(4));
        assert!(!h.cancel(4));
        assert_eq!(h.armed_deadline(4), None);
        assert_eq!(h.peek(), Some((200, 5)));
        check_invariants(&h);
        h.arm(99, 7); // out of range: ignored
        assert_eq!(h.len(), 1);
    }

    /// `pop_due` uses the sweep's plain `now >= deadline`: nothing pops
    /// early, everything due pops, and `u64::MAX` never pops before
    /// `now == u64::MAX` — deadlines near the top of the range order and
    /// fire exactly like small ones (no wrapping comparison anywhere).
    #[test]
    fn pop_due_matches_the_sweep_comparison_including_the_top_of_the_range() {
        let mut h: TimerHeap<8> = TimerHeap::new();
        h.arm(0, u64::MAX);
        h.arm(1, u64::MAX - 1);
        h.arm(2, 0);
        h.arm(3, 1000);
        assert_eq!(h.pop_due(0), Some((0, 2)));
        assert_eq!(h.pop_due(999), None);
        assert_eq!(h.pop_due(1000), Some((1000, 3)));
        assert_eq!(h.pop_due(u64::MAX - 2), None);
        assert_eq!(h.pop_due(u64::MAX - 1), Some((u64::MAX - 1, 1)));
        assert_eq!(h.pop_due(u64::MAX - 1), None);
        assert_eq!(h.pop_due(u64::MAX), Some((u64::MAX, 0)));
        assert!(h.is_empty());
    }

    /// `peek_live` drops entries whose slot no longer sleeps and MOVES an
    /// entry whose slot sleeps on another deadline (the misarmed case a
    /// stale re-arm used to leave behind: popping it lost the sleeper).
    #[test]
    fn peek_live_moves_a_misarmed_entry_and_drops_only_stale_ones() {
        let mut h: TimerHeap<8> = TimerHeap::new();
        h.arm(1, 10); // slot 1 now sleeps on 30: misarmed
        h.arm(2, 20); // slot 2 no longer sleeps: stale
        h.arm(3, 40); // slot 3 sleeps on 40: live
        let live = |s: usize| match s {
            1 => Some(30),
            3 => Some(40),
            _ => None,
        };
        assert_eq!(h.peek_live(live), Some(30));
        assert_eq!(h.armed_deadline(1), Some(30), "misarmed sleeper lost");
        assert_eq!(h.armed_deadline(2), None);
        assert_eq!(h.len(), 2);
        check_invariants(&h);
        assert_eq!(h.pop_due(35), Some((30, 1)));
        assert_eq!(h.peek_live(live), Some(40));
        assert_eq!(h.peek_live(|_| None), None);
        assert!(h.is_empty());
    }

    /// A `live` that never agrees (another hart rewriting the reason on
    /// every read) cannot spin `peek_live` forever.
    #[test]
    fn peek_live_is_bounded_when_live_never_settles() {
        let mut h: TimerHeap<4> = TimerHeap::new();
        h.arm(0, 5);
        let mut k = 100u64;
        let got = h.peek_live(|_| {
            k += 1;
            Some(k)
        });
        assert!(got.is_some());
        assert_eq!(h.len(), 1);
        check_invariants(&h);
    }

    /// Random arm / re-arm / cancel / pop_due against the sweep model,
    /// invariants and minimum checked after every step.
    #[test]
    fn random_ops_match_the_sweep_model() {
        const N: usize = 64;
        let mut rng = Xorshift32(0x5EED_71AE);
        let mut h: TimerHeap<N> = TimerHeap::new();
        let mut model: [Option<u64>; N] = [None; N];
        let mut now: u64 = 0;
        for step in 0..20_000 {
            let r = rng.next();
            let slot = (r as usize >> 8) % N;
            match r % 4 {
                0 | 1 => {
                    // Deadlines cluster near `now` (many ties) with the odd
                    // far-future and "forever" sleeper.
                    let d = match (r >> 20) % 8 {
                        0 => u64::MAX,
                        1 => now + 1_000_000,
                        _ => now + u64::from((r >> 24) % 16),
                    };
                    h.arm(slot, d);
                    model[slot] = Some(d);
                }
                2 => {
                    assert_eq!(h.cancel(slot), model[slot].is_some(), "step {step}");
                    model[slot] = None;
                }
                _ => {
                    now += u64::from((r >> 16) % 4);
                    while let Some((d, s)) = h.pop_due(now) {
                        let want = model_min(&model).unwrap();
                        assert_eq!((d, s), want, "step {step}");
                        assert!(now >= d);
                        model[s] = None;
                    }
                    if let Some((d, _)) = model_min(&model) {
                        assert!(d > now, "step {step}: due entry left behind");
                    }
                }
            }
            check_invariants(&h);
            assert_eq!(h.peek(), model_min(&model), "step {step}");
            for s in 0..N {
                assert_eq!(h.armed_deadline(s), model[s], "step {step} slot {s}");
            }
        }
    }

    // ── `wake_due` under another hart: the race ──────────
    //
    // Slot 0 is a sleeper whose own hart runs a script of atomic steps; the
    // model runs them inside `wake_due`'s calls (its interleaving points),
    // and every placement of the steps over the points is tried. A step
    // that needs the heap (the sleeper's own arm) never runs while the tick
    // holds the lock; the others (state commits) may, as on hardware.
    // Slot 1 is a plain due sleeper, so batches of 1 split the pass.

    use core::cell::{Cell, RefCell};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum St {
        Blocked(u64),
        Ready,
    }

    const NOW: u64 = 20;
    const D1: u64 = 10;
    const D2: u64 = 50;

    struct Model<'a> {
        heap: RefCell<TimerHeap<4>>,
        st: [Cell<St>; 2],
        /// Slot 0 still switching away: a wake can only stamp it.
        switching: Cell<bool>,
        stamped: Cell<bool>,
        in_lock: Cell<bool>,
        point: Cell<usize>,
        next: Cell<usize>,
        /// `first[i]`: the first point at which script step `i` may run.
        first: &'a [usize],
    }

    impl Model<'_> {
        /// Script step `i` for slot 0, if it can run now.
        fn try_step(&self, i: usize) -> bool {
            match i {
                // The switch away completes; the reaper takes a stamp.
                0 => {
                    if !self.switching.get() {
                        return false;
                    }
                    self.switching.set(false);
                    if self.stamped.replace(false) {
                        self.st[0].set(St::Ready);
                    }
                }
                // Dispatched, runs, commits `Blocked` on a later timer.
                1 => {
                    if self.st[0].get() != St::Ready {
                        return false;
                    }
                    self.st[0].set(St::Blocked(D2));
                    self.switching.set(true);
                }
                // `block_current`'s arm, after the commit, under the lock.
                2 => {
                    if self.in_lock.get() {
                        return false;
                    }
                    self.heap.borrow_mut().arm(0, D2);
                }
                // The second switch away completes.
                _ => self.switching.set(false),
            }
            true
        }

        fn run_due(&self, upto: usize) {
            while self.next.get() < self.first.len()
                && self.first[self.next.get()] <= upto
                && self.try_step(self.next.get())
            {
                self.next.set(self.next.get() + 1);
            }
        }

        fn point(&self) {
            let p = self.point.get();
            self.point.set(p + 1);
            self.run_due(p);
        }
    }

    impl DueSleepers<4> for Model<'_> {
        fn locked<R>(&self, f: impl FnOnce(&mut TimerHeap<4>) -> R) -> R {
            self.point();
            self.in_lock.set(true);
            // The heap is taken out for the hold: the sleeper's arm cannot
            // run inside it (`try_step` refuses), so nothing else touches it.
            let mut h = core::mem::take(&mut *self.heap.borrow_mut());
            let r = f(&mut h);
            *self.heap.borrow_mut() = h;
            self.in_lock.set(false);
            r
        }

        fn live(&self, slot: usize) -> Option<u64> {
            let r = match self.st[slot].get() {
                St::Blocked(d) => Some(d),
                St::Ready => None,
            };
            self.point();
            r
        }

        fn wake(&self, slot: usize, now: u64) {
            if let St::Blocked(d) = self.st[slot].get() {
                if now >= d {
                    if slot == 0 && self.switching.get() {
                        self.stamped.set(true);
                    } else {
                        self.st[slot].set(St::Ready);
                    }
                }
            }
            self.point();
        }

        fn popped(&self, _slot: usize) {
            self.point();
        }
    }

    /// Every placement of slot 0's script over `points` interleaving points
    /// (non-decreasing first points; `points` = after the pass).
    fn placements(steps: usize, points: usize, mut f: impl FnMut(&[usize])) {
        let mut v = vec![0usize; steps];
        loop {
            f(&v);
            let mut i = steps;
            loop {
                if i == 0 {
                    return;
                }
                i -= 1;
                if v[i] < points {
                    v[i] += 1;
                    for j in i + 1..steps {
                        v[j] = v[i];
                    }
                    break;
                }
            }
        }
    }

    /// One pass of `wake_due::<BATCH>` with slot 0's script placed at
    /// `first`; returns slot 0's end state and armed deadline after the
    /// sleeper's hart finishes its script.
    fn race<const BATCH: usize>(first: &[usize], start: (St, bool)) -> (St, Option<u64>, Option<u64>) {
        let mut h = TimerHeap::<4>::new();
        h.arm(0, D1);
        h.arm(1, 15);
        let m = Model {
            heap: RefCell::new(h),
            st: [Cell::new(start.0), Cell::new(St::Blocked(15))],
            switching: Cell::new(start.1),
            stamped: Cell::new(false),
            in_lock: Cell::new(false),
            point: Cell::new(0),
            next: Cell::new(if start.1 { 0 } else { 1 }),
            first,
        };
        wake_due::<4, BATCH, _>(&m, NOW, usize::MAX);
        m.run_due(usize::MAX);
        let live = |s: usize| match m.st[s].get() {
            St::Blocked(d) => Some(d),
            St::Ready => None,
        };
        let st = m.st[0].get();
        let armed = m.heap.borrow().armed_deadline(0);
        // Slot 1 too: a pass whose budget a due retry used up leaves it to
        // the next tick, still armed exactly.
        if let St::Blocked(d) = m.st[1].get() {
            assert_eq!(m.heap.borrow().armed_deadline(1), Some(d), "slot 1, placement={first:?}");
        }
        let want = [0, 1].iter().filter_map(|&s| live(s)).min();
        let nearest = m.heap.borrow_mut().peek_live(live);
        assert_eq!(nearest, want, "nearest, placement={first:?}");
        (st, armed, nearest)
    }

    fn check_all_races<const BATCH: usize>() -> usize {
        let mut runs = 0;
        // (a) Slot 0 popped while still switching away from its block on
        // D1: the wake only stamps it, the reaper readies it, it runs and
        // blocks on D2 — the gate-185 shape. (b) Slot 0 woken early by TID
        // before the tick, so its D1 entry is stale when popped.
        for start in [(St::Blocked(D1), true), (St::Ready, false)] {
            let steps = if start.1 { 4 } else { 3 };
            placements(steps, 16, |p| {
                let first: Vec<usize> =
                    if start.1 { p.to_vec() } else { core::iter::once(0).chain(p.iter().copied()).collect() };
                let (st, armed, nearest) = race::<BATCH>(&first, start);
                runs += 1;
                if let St::Blocked(d) = st {
                    // Exact, not merely present: an older deadline left on a
                    // sleeper is an early tick at best, and was a lost
                    // sleeper once `nearest` popped it.
                    assert_eq!(armed, Some(d), "BATCH={BATCH} start={start:?} placement={first:?}");
                    assert!(nearest.is_some_and(|n| n <= d), "BATCH={BATCH} start={start:?} placement={first:?}");
                }
            });
        }
        runs
    }

    /// A storm is taken in passes of `limit`, each leaving the rest due at the
    /// top of the heap for the re-arm of the tick that ran it, none lost.
    #[test]
    fn wake_due_stops_at_its_limit_and_the_rest_stay_due() {
        struct Model {
            heap: core::cell::RefCell<TimerHeap<64>>,
            woken: core::cell::Cell<usize>,
        }
        impl DueSleepers<64> for Model {
            fn locked<R>(&self, f: impl FnOnce(&mut TimerHeap<64>) -> R) -> R {
                f(&mut self.heap.borrow_mut())
            }
            fn live(&self, _slot: usize) -> Option<u64> {
                None
            }
            fn wake(&self, _slot: usize, _now: u64) {
                self.woken.set(self.woken.get() + 1);
            }
        }
        const AT: u64 = 100;
        let m = Model { heap: core::cell::RefCell::new(TimerHeap::new()), woken: core::cell::Cell::new(0) };
        for s in 0..40 {
            m.heap.borrow_mut().arm(s, AT);
        }
        assert_eq!(wake_due::<64, 8, _>(&m, AT, 16), 16);
        assert_eq!(m.woken.get(), 16);
        assert_eq!(m.heap.borrow().peek().map(|(d, _)| d), Some(AT), "the rest fire the next tick at once");
        assert_eq!(wake_due::<64, 8, _>(&m, AT, 16), 16);
        assert_eq!(wake_due::<64, 8, _>(&m, AT, 16), 8);
        assert_eq!(m.woken.get(), 40);
        assert_eq!(m.heap.borrow().peek(), None);
    }

    /// Sleepers due at one instant pop by rank, then slot, whatever the slot of the
    /// urgent one: a pass that stops at its limit has taken it.
    #[test]
    fn wake_due_pops_the_urgent_class_first() {
        struct Model {
            heap: core::cell::RefCell<TimerHeap<64>>,
            woken: core::cell::RefCell<Vec<usize>>,
        }
        impl DueSleepers<64> for Model {
            fn locked<R>(&self, f: impl FnOnce(&mut TimerHeap<64>) -> R) -> R {
                f(&mut self.heap.borrow_mut())
            }
            fn live(&self, _slot: usize) -> Option<u64> {
                None
            }
            fn wake(&self, slot: usize, _now: u64) {
                self.woken.borrow_mut().push(slot);
            }
        }
        const AT: u64 = 100;
        for spread in [0, 1] {
            let m = Model { heap: core::cell::RefCell::new(TimerHeap::new()), woken: core::cell::RefCell::new(Vec::new()) };
            for s in 0..40 {
                m.heap.borrow_mut().arm_ranked(s, AT - spread * (40 - s as u64), 3);
            }
            m.heap.borrow_mut().arm_ranked(41, AT, 2);
            m.heap.borrow_mut().arm_ranked(42, AT, 1);
            // An armed slot changes rank: the heap re-sorts it.
            m.heap.borrow_mut().arm_ranked(39, AT, 0);
            assert_eq!(wake_due::<64, 8, _>(&m, AT, 4), 4);
            assert_eq!(m.woken.borrow()[..4], [39, 42, 41, 0], "by rank, then slot");
            assert_eq!(m.heap.borrow().rank_of(41), 2);
        }
    }

    #[test]
    fn due_realtime_beats_older_fair() {
        use crate::sc::Class;
        let mut h = TimerHeap::<8>::new();
        for slot in 0..8 {
            h.arm_ranked(slot, slot as u64, Class::Fair as u8);
        }
        h.arm_ranked(7, 10, Class::Rt as u8);
        h.arm_ranked(6, 12, Class::Dl as u8);
        check_invariants(&h);
        assert_eq!(h.peek(), Some((0, 0)));
        assert_eq!(h.pop_due(9), Some((0, 0)));
        assert_eq!(h.pop_due(10), Some((10, 7)));
        h.arm(7, 14);
        h.arm_ranked(6, 1, Class::Fair as u8);
        assert_eq!(h.pop_due(14), Some((14, 7)));
        check_invariants(&h);
        assert_eq!(h.pop_due(14), Some((1, 1)));
    }

    /// The tick's retry re-arm must not overwrite the deadline a sleeper
    /// armed itself after the pop: every interleaving of the sleeper's
    /// switch / run / re-block / arm with one pass of `wake_due`, with the
    /// pass split into batches of 1 and in one batch. Red with the original
    /// bug (the re-armed deadline read before the lock is taken).
    #[test]
    fn wake_due_retry_never_overwrites_a_newer_arm() {
        let runs = check_all_races::<1>() + check_all_races::<8>();
        assert!(runs > 1000, "only {runs} interleavings tried");
    }

    /// A CPU goes offline: its sleepers wake on the other's heap, at their instants and in their class order, among the ones already
    /// there; one that woke or sleeps elsewhere by now does not come along.
    ///
    /// Mutants `timer-move-lost`, `timer-move-stale`.
    #[test]
    fn sleepers_move_with_their_instants() {
        let (mut from, mut to) = (TimerHeap::<8>::new(), TimerHeap::<8>::new());
        from.arm_ranked(1, 300, 2);
        from.arm_ranked(2, 100, 1);
        from.arm_ranked(3, 200, 1);
        from.arm_ranked(4, 300, 0);
        to.arm_ranked(5, 150, 1);
        // Slot 3 sleeps elsewhere by now; slot 4 woke after its entry was claimed, slot 1 woke and sleeps on for later.
        let now = |slot: usize| [None, Some(400), Some(100), Some(200), None][slot];
        let moved = move_sleepers(
            || from.pop().map(|(_, slot)| (slot, from.rank_of(slot))),
            |slot| slot != 3,
            |slot, rank| now(slot).map(|fire| to.arm_ranked(slot, fire, rank)).is_some(),
        );
        check_invariants(&to);
        assert_eq!((moved, from.is_empty(), to.len()), (2, true, 3));
        assert_eq!([1, 2].map(|s| to.rank_of(s)), [2, 1]);
        let woken: Vec<(u64, usize)> = core::iter::from_fn(|| to.pop()).collect();
        assert_eq!(woken, [(100, 2), (150, 5), (400, 1)]);
    }
}
