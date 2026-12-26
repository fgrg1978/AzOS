// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A free block of order `k` is `2^k` frames at a pfn divisible by `2^k`. Only the head is linked. Its buddy is `pfn ^ (1 << order)`, and a buddy outside the table never merges.
//! Each memory node has its own lists and its own lock. A block is wholly on one node, so an operation takes one node's lock, or node 0's and then its own while a total is read ([`Buddy::frozen_total`]).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use azos_sync::{IrqSaveGuard, SpinLock};
use crate::frame::{
    FrameTable, Pfn, F_ALLOCATED, F_CACHED, F_FREE, F_RESERVED, NIL, NOT_HEAD,
};
use crate::numa::{NodeIndex, NodeMap, MAX_NODES};

/// A request that names no node.
pub const ANY_NODE: u32 = u32::MAX;

/// The largest block order, Kconfig `PMM_MAX_ORDER`.
pub const MAX_ORDER: usize = azos_limits::PMM_MAX_ORDER;

/// The smallest order whose block holds `frames` frames.
#[inline(always)]
pub const fn order_for(frames: usize) -> usize {
    if frames <= 1 { 0 } else { (usize::BITS - (frames - 1).leading_zeros()) as usize }
}

/// 0: none yet, every list keeps its plain LIFO order (Kconfig `ALLOC_RANDOM`).
static SEED: AtomicU64 = AtomicU64::new(0);

/// Lock-free, so a caller with no page-allocator lock can feed it. Rotation walks the lists, so it runs from [`Buddy::reseed`]. `0` is the "none yet" mark.
pub fn stir(word: u64) {
    if azos_limits::ALLOC_RANDOM && word != 0 {
        SEED.fetch_add(word | 1, Ordering::Relaxed);
    }
}

/// The longest walk a list rotation makes (at most this many blocks move).
const ROTATE_MAX: usize = 4096;

/// SplitMix64 step.
fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Blocks looked at per lock hold when an allocation has an address limit: each order is its own hold, so every order is searched and no hold is long.
const BELOW_WALK: usize = 1024;

/// The free lists of one node, one per order, linked through the descriptors. Reached only under the node's lock.
struct Lists {
    head: [u32; MAX_ORDER + 1],
    /// `ALLOC_RANDOM`: the last block of each list (kept only then).
    tail: [u32; MAX_ORDER + 1],
    blocks: [usize; MAX_ORDER + 1],
    free: usize,
    /// `ALLOC_RANDOM`: placement state, the seed last folded, and whether the lists were rotated.
    rng: u64,
    seen: u64,
    rotated: bool,
    /// Blocks walked by rotations, ever: the allocation path must not add to it.
    walked: usize,
}

impl Lists {
    const fn new() -> Lists {
        Lists {
            head: [NIL; MAX_ORDER + 1],
            tail: [NIL; MAX_ORDER + 1],
            blocks: [0; MAX_ORDER + 1],
            free: 0,
            rng: 0,
            seen: 0,
            rotated: false,
            walked: 0,
        }
    }

    fn reseed(&mut self, t: &FrameTable, seed: u64) {
        if !azos_limits::ALLOC_RANDOM { return; }
        let mut x = self.fold(seed);
        if self.rotated { return; }
        self.rotated = true;
        for order in 0..=MAX_ORDER {
            let n = self.blocks[order].min(ROTATE_MAX);
            if n >= 2 {
                let k = splitmix(&mut x) as usize % n;
                self.rotate(t, order, k);
            }
        }
    }

    fn fold(&mut self, seed: u64) -> u64 {
        self.seen = seed;
        let mut x = self.rng ^ seed;
        self.rng = splitmix(&mut x);
        x
    }

    #[inline(always)]
    fn observe(&mut self, t: &FrameTable, seed: u64) {
        if !azos_limits::ALLOC_RANDOM || seed == self.seen { return; }
        // Canary `buddy-rotate-hot-canary`: the rotation stays on this path, so an allocation can walk thousands of blocks under the lock.
        if cfg!(feature = "buddy-rotate-hot-canary") {
            self.rotated = false;
            self.reseed(t, seed);
        } else {
            self.fold(seed);
        }
    }

    #[inline(always)]
    fn sync_seed(&mut self, t: &FrameTable) {
        if azos_limits::ALLOC_RANDOM { self.observe(t, SEED.load(Ordering::Relaxed)); }
    }

    /// True puts a pushed block at the tail. False until the first seed, so early boot keeps the plain order.
    #[inline(always)]
    fn at_tail(&mut self) -> bool {
        if !azos_limits::ALLOC_RANDOM || self.seen == 0 { return false; }
        let mut x = self.rng;
        let r = splitmix(&mut x);
        self.rng = x;
        r & 1 != 0
    }

    /// Move the first `k` blocks of the list of `order` to its end.
    fn rotate(&mut self, t: &FrameTable, order: usize, k: usize) {
        if k == 0 || self.blocks[order] < 2 { return; }
        let old_head = self.head[order];
        let old_tail = self.tail[order];
        // The k-th block becomes the head, the (k-1)-th the tail.
        let mut new_tail = old_head;
        self.walked += k;
        for _ in 1..k {
            new_tail = t.at(new_tail as usize).next.load(Ordering::Relaxed);
            if new_tail == NIL { Buddy::corrupt("rotate walked off the list", old_head as usize, order); }
        }
        let new_head = t.at(new_tail as usize).next.load(Ordering::Relaxed);
        if new_head == NIL { return; }
        t.at(new_tail as usize).next.store(NIL, Ordering::Relaxed);
        t.at(new_head as usize).prev.store(NIL, Ordering::Relaxed);
        t.at(old_tail as usize).next.store(old_head, Ordering::Relaxed);
        t.at(old_head as usize).prev.store(old_tail, Ordering::Relaxed);
        self.head[order] = new_head;
        self.tail[order] = new_tail;
    }

    fn push(&mut self, t: &FrameTable, idx: usize, order: usize) {
        let d = t.at(idx);
        let h = self.head[order];
        d.order.store(order as u32, Ordering::Relaxed);
        if azos_limits::ALLOC_RANDOM && h != NIL && self.at_tail() {
            let tl = self.tail[order];
            d.next.store(NIL, Ordering::Relaxed);
            d.prev.store(tl, Ordering::Relaxed);
            t.at(tl as usize).next.store(idx as u32, Ordering::Relaxed);
            self.tail[order] = idx as u32;
        } else {
            d.prev.store(NIL, Ordering::Relaxed);
            d.next.store(h, Ordering::Relaxed);
            if h != NIL {
                t.at(h as usize).prev.store(idx as u32, Ordering::Relaxed);
            } else {
                self.tail[order] = idx as u32;
            }
            self.head[order] = idx as u32;
        }
        self.blocks[order] += 1;
        self.free += 1 << order;
    }

    fn unlink(&mut self, t: &FrameTable, idx: usize, order: usize) {
        let d = t.at(idx);
        let n = d.next.load(Ordering::Relaxed);
        let p = d.prev.load(Ordering::Relaxed);
        // Safe unlink: the neighbours must point back, and the descriptor must name this list's order.
        let (lim, ord) = (t.len(), d.order.load(Ordering::Relaxed));
        if ord != order as u32 { Buddy::corrupt("descriptor names another order", idx, order); }
        if (p != NIL && p as usize >= lim) || (n != NIL && n as usize >= lim) {
            Buddy::corrupt("link outside the table", idx, order);
        }
        let back = if p == NIL { self.head[order] == idx as u32 }
                   else { t.at(p as usize).next.load(Ordering::Relaxed) == idx as u32 };
        let fwd = if n != NIL { t.at(n as usize).prev.load(Ordering::Relaxed) == idx as u32 }
                  else { !azos_limits::ALLOC_RANDOM || self.tail[order] == idx as u32 };
        if !back || !fwd { Buddy::corrupt("neighbour does not link back", idx, order); }
        if p != NIL {
            t.at(p as usize).next.store(n, Ordering::Relaxed);
        } else {
            self.head[order] = n;
        }
        if n != NIL {
            t.at(n as usize).prev.store(p, Ordering::Relaxed);
        } else if azos_limits::ALLOC_RANDOM {
            self.tail[order] = p;
        }
        d.order.store(NOT_HEAD, Ordering::Relaxed);
        d.next.store(NIL, Ordering::Relaxed);
        d.prev.store(NIL, Ordering::Relaxed);
        self.blocks[order] -= 1;
        self.free -= 1 << order;
    }

    /// Every frame must already carry exactly `F_FREE`, and the block lies on this node. Merges while the buddy is a whole free block of the same order.
    fn release(&mut self, t: &FrameTable, nodes: &NodeIndex, pfn: Pfn, order: usize) {
        debug_assert!(pfn.0 & ((1 << order) - 1) == 0);
        self.sync_seed(t);
        let mut p = pfn.0;
        let mut o = order;
        // Canary `buddy-merge-canary`: blocks never merge.
        while o < MAX_ORDER && !cfg!(feature = "buddy-merge-canary") {
            let bp = p ^ (1 << o);
            let Some(bi) = t.index(Pfn(bp)) else { break };
            // A block is wholly on one node: the buddy across a node's edge stays where it is.
            // Canary `numa-merge-across-canary`: it merges.
            if MAX_NODES > 1 && !cfg!(feature = "numa-merge-across-canary") && nodes.node_of(bp) != nodes.node_of(p) { break; }
            let b = t.at(bi);
            if b.flags.load(Ordering::Relaxed) != F_FREE || b.order.load(Ordering::Relaxed) != o as u32 {
                break;
            }
            self.unlink(t, bi, o);
            p = p.min(bp);
            o += 1;
        }
        self.push(t, t.index(Pfn(p)).expect("block inside the table"), o);
    }

    /// Fewest aligned blocks, largest first, all on this node. The frames must already carry `F_FREE`.
    fn release_range(&mut self, t: &FrameTable, nodes: &NodeIndex, lo: usize, hi: usize) {
        let mut p = lo;
        while p < hi {
            let mut k = if p == 0 { MAX_ORDER } else { (p.trailing_zeros() as usize).min(MAX_ORDER) };
            while p + (1 << k) > hi {
                k -= 1;
            }
            self.release(t, nodes, Pfn(p), k);
            p += 1 << k;
        }
    }

    /// The smallest block that holds `order`, split down to it.
    fn take(&mut self, t: &FrameTable, order: usize) -> Option<Pfn> {
        self.sync_seed(t);
        let mut o = order;
        while self.head[o] == NIL {
            o += 1;
            if o > MAX_ORDER { return None; }
        }
        let idx = self.head[o] as usize;
        Some(self.cut(t, idx, o, order))
    }

    /// From the list of order `o` (at least `order`), a block that holds `order` frames ending at or before frame `limit`, split down to `order`. At most [`BELOW_WALK`] blocks are looked at: one call is one lock hold.
    /// Canary `numa-limit-ignored-canary`: the limit is not looked at.
    fn take_below_at(&mut self, t: &FrameTable, order: usize, o: usize, limit: usize) -> Option<Pfn> {
        self.sync_seed(t);
        let mut at = self.head[o];
        let mut walked = 0;
        while at != NIL && walked < BELOW_WALK {
            let idx = at as usize;
            if cfg!(feature = "numa-limit-ignored-canary") || t.pfn(idx).0.saturating_add(1 << order) <= limit {
                return Some(self.cut(t, idx, o, order));
            }
            at = t.at(idx).next.load(Ordering::Relaxed);
            walked += 1;
        }
        None
    }

    /// The block at `idx` on the list of order `o`, unlinked and split down to `order`, its lower part kept.
    fn cut(&mut self, t: &FrameTable, idx: usize, mut o: usize, order: usize) -> Pfn {
        self.unlink(t, idx, o);
        let pfn = t.pfn(idx).0;
        // Keep the lower half, give the upper half back, until the block fits.
        while o > order {
            o -= 1;
            let up = t.index(Pfn(pfn + (1 << o))).expect("upper half inside the table");
            // Canary `buddy-split-canary`: the upper half is dropped, not given back, so every split loses frames.
            if !cfg!(feature = "buddy-split-canary") {
                self.push(t, up, o);
            }
        }
        for i in idx..idx + (1 << order) {
            let d = t.at(i);
            d.flags.store(F_ALLOCATED, Ordering::Relaxed);
            d.refcount.store(0, Ordering::Relaxed);
        }
        Pfn(pfn)
    }

    /// How many places a run of `frames` can start at in this node's free blocks: a block of order `o` holds `2^o - frames + 1`.
    fn run_places(&self, frames: usize) -> usize {
        let first = order_for(frames);
        if first > MAX_ORDER { return 0; }
        (first..=MAX_ORDER).map(|o| self.blocks[o] * ((1usize << o) - frames + 1)).sum()
    }

    /// The run of `frames` at place `pick` (of [`run_places`](Self::run_places)): its block is unlinked and the frames around the run go back.
    /// Canary `buddy-run-block-only-canary`: the run starts at its block's first frame, so most places are unreachable.
    fn take_run_at(&mut self, t: &FrameTable, nodes: &NodeIndex, frames: usize, mut pick: usize) -> Option<Pfn> {
        let mut order = order_for(frames);
        if order > MAX_ORDER { return None; }
        let starts = |o: usize| (1usize << o) - frames + 1;
        while order <= MAX_ORDER && pick >= self.blocks[order] * starts(order) {
            pick -= self.blocks[order] * starts(order);
            order += 1;
        }
        if order > MAX_ORDER { return None; }
        let mut idx = self.head[order] as usize;
        for _ in 0..pick / starts(order) {
            idx = t.at(idx).next.load(Ordering::Relaxed) as usize;
        }
        self.unlink(t, idx, order);
        let block = t.pfn(idx).0;
        let skip = if cfg!(feature = "buddy-run-block-only-canary") { 0 } else { pick % starts(order) };
        for i in idx + skip..idx + skip + frames {
            let d = t.at(i);
            d.flags.store(F_ALLOCATED, Ordering::Relaxed);
            d.refcount.store(0, Ordering::Relaxed);
        }
        self.release_range(t, nodes, block, block + skip);
        self.release_range(t, nodes, block + skip + frames, block + (1 << order));
        Some(Pfn(block + skip))
    }

    /// The free block holding `pfn`: its first frame and order.
    fn head_of(&self, t: &FrameTable, pfn: usize) -> Option<(usize, usize)> {
        for k in 0..=MAX_ORDER {
            let hp = pfn & !((1usize << k) - 1);
            if let Some(hi) = t.index(Pfn(hp)) {
                let d = t.at(hi);
                if d.flags.load(Ordering::Relaxed) == F_FREE && d.order.load(Ordering::Relaxed) == k as u32 {
                    return Some((hp, k));
                }
            }
        }
        None
    }
}

/// The free lists of the machine: one set and one lock per memory node ([`NodeMap`]). Every method takes `&self` and holds at most two node locks, always node 0's first.
pub struct Buddy {
    index: NodeIndex,
    nodes: [SpinLock<Lists>; MAX_NODES],
    /// Each node's free frames as of its last unlock: a lock-free read that may lag a concurrent change.
    node_free: [AtomicUsize; MAX_NODES],
    /// Set only while [`frozen_total`](Self::frozen_total) holds node 0's lock with interrupts off.
    frozen: AtomicBool,
    #[cfg(feature = "numa-one-lock-canary")]
    one: SpinLock<()>,
}

impl Buddy {
    /// Empty lists: nothing is free.
    pub const fn new() -> Buddy {
        Buddy {
            index: NodeIndex::new(),
            nodes: [const { SpinLock::new(Lists::new()) }; MAX_NODES],
            node_free: [const { AtomicUsize::new(0) }; MAX_NODES],
            frozen: AtomicBool::new(false),
            #[cfg(feature = "numa-one-lock-canary")]
            one: SpinLock::new(()),
        }
    }

    #[inline(always)]
    fn lock(&self, node: usize) -> IrqSaveGuard<'_, Lists> {
        #[cfg(feature = "pmm-counters")]
        {
            let mut spins = 0usize;
            let guard = self.nodes[node].lock_irqsave_observed(|| spins = spins.wrapping_add(1));
            if spins != 0 {
                crate::pmm::note_buddy_spin(spins);
            }
            guard
        }
        #[cfg(not(feature = "pmm-counters"))]
        self.nodes[node].lock_irqsave()
    }

    /// `f` on the lists of `node` under its lock; the node's lock-free free count follows. An operation on another node that meets [`frozen_total`](Self::frozen_total) waits in node 0's queue and keeps node 0 while it works: the lock order is always 0, then the node, so at most two locks are held and no reader comes in between.
    /// Canary `numa-freeze-ignored-canary`: the freeze is not looked at.
    #[inline(always)]
    fn with<R>(&self, node: usize, f: impl FnOnce(&mut Lists) -> R) -> R {
        // Canary `numa-one-lock-canary`: one lock in front of every node's.
        #[cfg(feature = "numa-one-lock-canary")]
        let _one = self.one.lock_irqsave();
        let mut g = self.lock(node);
        let mut zero = None;
        if node != 0 && !cfg!(feature = "numa-freeze-ignored-canary") && self.frozen.load(Ordering::Acquire) {
            drop(g);
            zero = Some(self.lock(0));
            g = self.lock(node);
        }
        let r = f(&mut g);
        self.node_free[node].store(g.free, Ordering::Relaxed);
        drop(g);
        drop(zero);
        r
    }

    /// The lists of `node` locked while `f` runs, as an allocation holds them.
    #[cfg(test)]
    pub(crate) fn hold<R>(&self, node: usize, f: impl FnOnce() -> R) -> R {
        self.with(node, |_| f())
    }

    /// First call rotates every list by at most [`ROTATE_MAX`] blocks, so the start is not the order boot seeded. Once at boot, never from an allocation.
    pub fn reseed(&self, t: &FrameTable, seed: u64) {
        if !azos_limits::ALLOC_RANDOM { return; }
        for n in 0..MAX_NODES {
            self.with(n, |l| l.reseed(t, seed));
        }
    }

    /// A seed not seen yet is folded into the placement bits of every node, O(1) each.
    #[inline(always)]
    pub fn observe(&self, t: &FrameTable, seed: u64) {
        if !azos_limits::ALLOC_RANDOM { return; }
        for n in 0..MAX_NODES {
            self.with(n, |l| l.observe(t, seed));
        }
    }

    /// Blocks walked by rotations since this list set was made.
    pub fn rotation_steps(&self) -> usize { (0..MAX_NODES).map(|n| self.lock(n).walked).sum() }

    /// The last seed folded in (0: none yet).
    pub fn seen(&self) -> u64 { self.lock(0).seen }

    /// The panic names the descriptor and the list.
    #[cold]
    #[inline(never)]
    fn corrupt(what: &str, idx: usize, order: usize) -> ! {
        panic!("pmm buddy: corrupt free list: {} (frame index {}, order {})", what, idx, order);
    }

    /// Forget every block (the descriptors are rebuilt by the caller). The node map stays.
    pub fn reset(&self) {
        for n in 0..MAX_NODES {
            self.with(n, |l| *l = Lists::new());
        }
    }

    /// Where the nodes lie. Before the first block is released: blocks already listed were cut by the old map.
    pub fn set_nodes(&self, map: NodeMap) {
        debug_assert!(self.free_frames() == 0);
        self.index.publish(&map);
    }

    /// Frames in the lists of `node`.
    pub fn node_free_frames(&self, node: usize) -> usize {
        self.node_free.get(node).map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// The node of a frame.
    #[inline(always)]
    pub fn node_of(&self, pfn: usize) -> usize { self.index.node_of(pfn) }

    /// Frames in the lists (not counting any hart's cache). Not a snapshot while others allocate; [`frozen_total`](Self::frozen_total) is.
    #[inline(always)]
    pub fn free_frames(&self) -> usize { self.node_free.iter().take(self.index.nodes()).map(|c| c.load(Ordering::Relaxed)).sum() }

    /// `f` with the frames in the lists, while no operation is inside a node's lists and none starts: they wait until `f` returns. The freeze lives only while node 0's lock is held with interrupts off; the other nodes' locks are taken and let go one at a time, so a machine of any number of nodes stays inside the lock depth lockdep tracks.
    /// Readers queue on node 0's lock like every other operation on it.
    pub fn frozen_total<R>(&self, f: impl FnOnce(usize) -> R) -> R {
        let n = self.index.nodes();
        let first = self.lock(0);
        self.frozen.store(true, Ordering::Relaxed);
        let mut total = first.free;
        // An operation that took its lock before the freeze finishes before this lock is free; one after it sees the freeze.
        for k in 1..n {
            drop(self.lock(k));
            total += self.node_free[k].load(Ordering::Relaxed);
        }
        let r = f(total);
        self.frozen.store(false, Ordering::Release);
        drop(first);
        r
    }

    /// Free blocks of exactly `order`.
    pub fn blocks(&self, order: usize) -> usize { (0..MAX_NODES).map(|n| self.lock(n).blocks[order]).sum() }

    /// Free blocks of `order` or larger.
    pub fn blocks_from(&self, order: usize) -> usize {
        let mut total = 0;
        for n in 0..MAX_NODES {
            let g = self.lock(n);
            total += g.blocks.get(order..).map_or(0, |b| b.iter().sum::<usize>());
        }
        total
    }

    /// Every frame must already carry exactly `F_FREE`. Merges while the buddy is a whole free block of the same order.
    pub fn release(&self, t: &FrameTable, pfn: Pfn, order: usize) {
        self.with(self.index.node_of(pfn.0), |l| l.release(t, &self.index, pfn, order));
    }

    /// Fewest aligned blocks, largest first, a node at a time. The frames must already carry `F_FREE`.
    pub fn release_range(&self, t: &FrameTable, lo: Pfn, hi: Pfn) {
        let mut p = lo.0;
        while p < hi.0 {
            let end = self.index.run_end(p, hi.0);
            self.with(self.index.node_of(p), |l| l.release_range(t, &self.index, p, end));
            p = end;
        }
    }

    /// `frames` free frames that one block holds, at the place `word` picks among every such place on every node. It walks lists: boot only.
    pub fn alloc_run_at(&self, t: &FrameTable, frames: usize, word: u64) -> Option<Pfn> {
        if frames == 0 { return None; }
        let nodes = self.index.nodes();
        let per: [usize; MAX_NODES] = core::array::from_fn(|k| if k < nodes { self.with(k, |l| l.run_places(frames)) } else { 0 });
        let total: usize = per.iter().sum();
        if total == 0 { return None; }
        let mut pick = (word % total as u64) as usize;
        for (k, &places) in per.iter().enumerate() {
            if pick < places {
                return self.with(k, |l| l.take_run_at(t, &self.index, frames, pick));
            }
            pick -= places;
        }
        None
    }

    /// `None` when no block that size can be made. Frames come back `F_ALLOCATED`, unshared, contents unchanged.
    pub fn alloc(&self, t: &FrameTable, order: usize) -> Option<Pfn> {
        self.alloc_node(t, order, ANY_NODE)
    }

    /// From `node` when it has a block, else from the nearest node that does ([`NodeMap::visit`]). [`ANY_NODE`], or a node the map does not use, starts at node 0.
    /// Canary `numa-node-ignored-canary`: the request names no node.
    pub fn alloc_node(&self, t: &FrameTable, order: usize, node: u32) -> Option<Pfn> {
        if order > MAX_ORDER { return None; }
        let want = if cfg!(feature = "numa-node-ignored-canary") || (node as usize) >= self.index.nodes() { 0 } else { node as usize };
        let mut i = 0;
        while let Some(n) = self.index.visit(want, i) {
            if let Some(pfn) = self.with(n, |l| l.take(t, order)) {
                return Some(pfn);
            }
            i += 1;
        }
        None
    }

    /// Starts at a multiple of `2^min_order` frames, from `home`'s lists first, then the nearest node's. Frames past `frames` go back under the lock that took the block, so no frame is unlisted and unlocked meanwhile.
    /// Canary `numa-home-ignored-canary`: the search starts at node 0.
    pub fn alloc_run(&self, t: &FrameTable, frames: usize, min_order: usize, home: usize) -> Option<Pfn> {
        let order = order_for(frames).max(min_order);
        if order > MAX_ORDER { return None; }
        let home = self.home(home);
        let mut i = 0;
        while let Some(n) = self.index.visit(home, i) {
            let got = self.run_on(t, n, frames, order, |l| l.take(t, order));
            if got.is_some() { return got; }
            i += 1;
        }
        None
    }

    /// As [`alloc_run`](Self::alloc_run), the frames all below frame `limit` (exclusive), from the node that starts lowest first: a caller's own node does not matter to a device that reaches only the low addresses.
    /// A node that starts at or past `limit` is not looked at, and each order of a node is a lock hold of its own.
    pub fn alloc_run_below(&self, t: &FrameTable, frames: usize, min_order: usize, limit: usize) -> Option<Pfn> {
        let order = order_for(frames).max(min_order);
        if order > MAX_ORDER { return None; }
        let mut done = [false; MAX_NODES];
        for _ in 0..self.index.nodes() {
            let next = (0..self.index.nodes()).filter(|&n| !done[n]).min_by_key(|&n| self.index.lowest(n))?;
            done[next] = true;
            if self.index.lowest(next) >= limit {
                continue;
            }
            for o in order..=MAX_ORDER {
                let got = self.run_on(t, next, frames, order, |l| l.take_below_at(t, order, o, limit));
                if got.is_some() { return got; }
            }
        }
        None
    }

    /// The run of `frames` on `node` from a block of `order`; the block's frames past the run go back under the lock that took the block, so no frame is unlisted and unlocked meanwhile.
    fn run_on(&self, t: &FrameTable, node: usize, frames: usize, order: usize, pick: impl FnOnce(&mut Lists) -> Option<Pfn>) -> Option<Pfn> {
        self.with(node, |l| {
            let pfn = pick(l)?;
            let (lo, hi) = (pfn.0 + frames, pfn.0 + (1 << order));
            if lo < hi {
                let i0 = t.index(Pfn(lo)).expect("tail inside the table");
                for k in i0..i0 + (hi - lo) {
                    t.at(k).flags.store(F_FREE, Ordering::Relaxed);
                }
                l.release_range(t, &self.index, lo, hi);
            }
            Some(pfn)
        })
    }

    /// The node a search starts at: `home`, or node 0 when the map does not use it.
    #[inline(always)]
    fn home(&self, home: usize) -> usize {
        if cfg!(feature = "numa-home-ignored-canary") || home >= self.index.nodes() { 0 } else { home }
    }

    /// Free frames in `[lo, hi)` become `F_RESERVED`, and `each` names every one of them. A block that straddles an edge is split and the outside part goes back. A frame that is free but not yet on a list (a free in flight) is left.
    pub fn carve(&self, t: &FrameTable, lo: Pfn, hi: Pfn, mut each: impl FnMut(Pfn)) {
        let mut p = lo.0.max(t.first().0);
        let hi = hi.0.min(t.end().0);
        while p < hi {
            let i = t.index(Pfn(p)).expect("inside the table");
            if t.at(i).flags.load(Ordering::Relaxed) != F_FREE {
                p += 1;
                continue;
            }
            let at = p;
            p = self.with(self.index.node_of(at), |l| {
                let Some((hp, k)) = l.head_of(t, at) else { return at + 1 };
                l.unlink(t, t.index(Pfn(hp)).expect("head inside the table"), k);
                let bend = hp + (1 << k);
                let (cut_lo, cut_hi) = (hp.max(lo.0), bend.min(hi));
                for q in cut_lo..cut_hi {
                    t.at(t.index(Pfn(q)).expect("inside the table")).flags.store(F_RESERVED, Ordering::Relaxed);
                    each(Pfn(q));
                }
                l.release_range(t, &self.index, hp, cut_lo);
                l.release_range(t, &self.index, cut_hi, bend);
                cut_hi
            });
        }
    }
}

/// Only this hart, interrupts off, touches `head` and the links. `count` is read relaxed by anyone.
#[repr(align(64))]
pub struct Pcp {
    head: AtomicU32,
    count: AtomicU32,
    /// The hart is stopping: the cache takes no frame until it is started again.
    off: AtomicBool,
    /// Another hart wants the frames back.
    wanted: AtomicBool,
}

impl Pcp {
    pub const fn new() -> Pcp { Pcp { head: AtomicU32::new(NIL), count: AtomicU32::new(0), off: AtomicBool::new(false), wanted: AtomicBool::new(false) } }

    /// This hart's cache is out of use: it neither hands out nor takes a frame.
    #[inline(always)]
    pub fn is_off(&self) -> bool { self.off.load(Ordering::Relaxed) }

    pub fn set_off(&self, off: bool) { self.off.store(off, Ordering::Relaxed); }

    /// Ask this hart, from any other, to give its frames back.
    pub fn want(&self) { self.wanted.store(true, Ordering::Release); }

    #[inline(always)]
    pub fn is_wanted(&self) -> bool { self.wanted.load(Ordering::Acquire) }

    /// The request, taken by the hart that serves it.
    #[inline(always)]
    pub fn take_wanted(&self) -> bool { self.is_wanted() && self.wanted.swap(false, Ordering::AcqRel) }

    /// Frames held.
    #[inline(always)]
    pub fn len(&self) -> usize { self.count.load(Ordering::Relaxed) as usize }

    /// Forget the frames held (their descriptors are rebuilt by the caller).
    pub fn reset(&self) {
        self.head.store(NIL, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
        self.off.store(false, Ordering::Relaxed);
        self.wanted.store(false, Ordering::Relaxed);
    }

    /// Take the newest frame: it comes back `F_ALLOCATED`, unshared.
    #[inline(always)]
    pub fn pop(&self, t: &FrameTable) -> Option<Pfn> {
        let h = self.head.load(Ordering::Relaxed);
        if h == NIL { return None; }
        let d = t.at(h as usize);
        self.head.store(d.next.load(Ordering::Relaxed), Ordering::Relaxed);
        self.count.store(self.count.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
        d.next.store(NIL, Ordering::Relaxed);
        d.flags.store(F_ALLOCATED, Ordering::Relaxed);
        d.refcount.store(0, Ordering::Relaxed);
        Some(t.pfn(h as usize))
    }

    /// Keep the frame `idx` (array index) for this hart: `F_CACHED`.
    #[inline(always)]
    pub fn push(&self, t: &FrameTable, idx: usize) {
        let d = t.at(idx);
        d.flags.store(F_CACHED, Ordering::Relaxed);
        d.next.store(self.head.load(Ordering::Relaxed), Ordering::Relaxed);
        self.head.store(idx as u32, Ordering::Relaxed);
        self.count.store(self.count.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    /// One step, frames already `F_CACHED`.
    #[inline(always)]
    pub fn splice(&self, t: &FrameTable, c: Chain) {
        if c.n == 0 { return; }
        t.at(c.tail as usize).next.store(self.head.load(Ordering::Relaxed), Ordering::Relaxed);
        self.head.store(c.head, Ordering::Relaxed);
        self.count.store(self.count.load(Ordering::Relaxed) + c.n, Ordering::Relaxed);
    }

    /// Still `F_CACHED`. Touches no lock: the caller releases the chain after unmasking interrupts.
    #[inline(always)]
    pub fn detach(&self, t: &FrameTable, n: usize) -> Chain {
        let head = self.head.load(Ordering::Relaxed);
        let (mut cur, mut tail, mut k) = (head, NIL, 0u32);
        while (k as usize) < n && cur != NIL {
            tail = cur;
            cur = t.at(cur as usize).next.load(Ordering::Relaxed);
            k += 1;
        }
        if k == 0 { return Chain::EMPTY; }
        t.at(tail as usize).next.store(NIL, Ordering::Relaxed);
        self.head.store(cur, Ordering::Relaxed);
        self.count.store(self.count.load(Ordering::Relaxed) - k, Ordering::Relaxed);
        Chain { head, tail, n: k }
    }
}

/// All `F_CACHED`. The list walk holds the lock with the caller's interrupts. The splice onto a cache is masked and lock-free.
pub struct Chain {
    head: u32,
    tail: u32,
    n: u32,
}

impl Chain {
    pub const EMPTY: Chain = Chain { head: NIL, tail: NIL, n: 0 };

    /// Frames in the chain.
    pub fn len(&self) -> usize { self.n as usize }

    /// Put the frame at array index `idx`, which `free` claimed, in front.
    pub fn push_front(&mut self, t: &FrameTable, idx: usize) {
        let d = t.at(idx);
        d.flags.store(F_CACHED, Ordering::Relaxed);
        d.next.store(self.head, Ordering::Relaxed);
        if self.tail == NIL { self.tail = idx as u32; }
        self.head = idx as u32;
        self.n += 1;
    }
}

impl Chain {
    /// Put the frame at array index `idx`, which `free` claimed, last.
    pub fn push_back(&mut self, t: &FrameTable, idx: usize) {
        let d = t.at(idx);
        d.flags.store(F_CACHED, Ordering::Relaxed);
        d.next.store(NIL, Ordering::Relaxed);
        if self.tail == NIL { self.head = idx as u32; } else { t.at(self.tail as usize).next.store(idx as u32, Ordering::Relaxed); }
        self.tail = idx as u32;
        self.n += 1;
    }
}

impl Buddy {
    /// Fewer when the lists run dry, from `home`'s lists first, then the nearest node's. Frames come back `F_CACHED`.
    /// Canary `numa-home-ignored-canary`: the search starts at node 0. `inflight` grows by each frame under the lock that took it, so [`frozen_total`](Self::frozen_total) sees a frame in the lists or counted there.
    pub fn take_chain(&self, t: &FrameTable, n: usize, inflight: &AtomicUsize, home: usize) -> Chain {
        let home = self.home(home);
        let mut c = Chain::EMPTY;
        // Canary `pcp-refill-canary`: a batch is one frame short.
        let n = if cfg!(feature = "pcp-refill-canary") { n.saturating_sub(1) } else { n };
        let mut i = 0;
        while (c.n as usize) < n {
            let Some(node) = self.index.visit(home, i) else { break };
            self.with(node, |l| {
                while (c.n as usize) < n {
                    let Some(pfn) = l.take(t, 0) else { break };
                    c.push_front(t, t.index(pfn).expect("inside the table"));
                    inflight.fetch_add(1, Ordering::Relaxed);
                }
            });
            i += 1;
        }
        c
    }

    /// Give a chain's frames back to the lists, each merging with its buddy, a run of one node's frames per lock. `inflight` falls by one per frame released, for the first `counted` frames.
    pub fn release_chain(&self, t: &FrameTable, c: Chain, inflight: &AtomicUsize, mut counted: usize) {
        let mut cur = c.head;
        while cur != NIL {
            let node = self.index.node_of(t.pfn(cur as usize).0);
            self.with(node, |l| {
                while cur != NIL && self.index.node_of(t.pfn(cur as usize).0) == node {
                    let d = t.at(cur as usize);
                    let next = d.next.load(Ordering::Relaxed);
                    d.next.store(NIL, Ordering::Relaxed);
                    d.flags.store(F_FREE, Ordering::Relaxed);
                    // Canary `pcp-drain-canary`: the frames are taken as given back and never reach the lists.
                    if !cfg!(feature = "pcp-drain-canary") {
                        l.release(t, &self.index, t.pfn(cur as usize), 0);
                    }
                    if counted > 0 {
                        counted -= 1;
                        inflight.fetch_sub(1, Ordering::Relaxed);
                    }
                    cur = next;
                }
            });
        }
    }
}
