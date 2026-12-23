// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which memory node a frame belongs to, and which nodes an allocation tries in what order.
//! The node of a frame is not stored: it follows from the range the frame lies in, as the firmware (SRAT, device tree `numa-node-id`) gave the ranges.
//! A node number the firmware gives that this build has no list for is node 0, and a range the table has no room for is node 0 too: a malformed table cannot index outside the lists.
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// Node lists the allocator keeps (`PMM_MAX_NODES`). With 1 every lookup is the constant 0.
pub const MAX_NODES: usize = azos_limits::PMM_MAX_NODES as usize;

/// Memory ranges the map holds.
pub const MAX_RANGES: usize = MAX_NODES * 4;

/// The distance of a node to itself and, with no table, to every other one (ACPI's scale).
pub const LOCAL: u8 = 10;
pub const REMOTE: u8 = 20;

#[derive(Clone, Copy)]
pub struct NodeMap {
    first: [usize; MAX_RANGES],
    end: [usize; MAX_RANGES],
    node: [u8; MAX_RANGES],
    ranges: usize,
    dist: [[u8; MAX_NODES]; MAX_NODES],
    /// `order[n]`: the nodes to try for node `n`, nearest first, ties by number.
    order: [[u8; MAX_NODES]; MAX_NODES],
    /// Nodes named by a range: `0..nodes`.
    nodes: usize,
    /// Firmware domain numbers in the order they appeared: the node of `domains[i]` is `i`.
    domains: [u32; MAX_NODES],
    known: usize,
}

impl NodeMap {
    /// One node holding every frame.
    pub const fn new() -> NodeMap {
        let mut order = [[0u8; MAX_NODES]; MAX_NODES];
        let mut n = 0;
        while n < MAX_NODES {
            order[n][0] = n as u8;
            n += 1;
        }
        NodeMap {
            first: [0; MAX_RANGES],
            end: [0; MAX_RANGES],
            node: [0; MAX_RANGES],
            ranges: 0,
            dist: [[REMOTE; MAX_NODES]; MAX_NODES],
            order,
            nodes: 1,
            domains: [0; MAX_NODES],
            known: 0,
        }
    }

    /// The node the firmware named, or 0 when this build has no list for it.
    /// Canary `numa-node-unchecked-canary`: the number is believed.
    #[inline(always)]
    pub const fn clamp(node: u32) -> usize {
        if (node as usize) < MAX_NODES || cfg!(feature = "numa-node-unchecked-canary") { node as usize } else { 0 }
    }

    /// Frames `first..end` are on `node`. False when the table is full: the range is not recorded and its frames are on node 0.
    pub fn add(&mut self, first: usize, end: usize, node: u32) -> bool {
        if end <= first {
            return true;
        }
        let node = Self::clamp(node);
        if self.ranges == MAX_RANGES {
            return false;
        }
        self.first[self.ranges] = first;
        self.end[self.ranges] = end;
        self.node[self.ranges] = node as u8;
        self.ranges += 1;
        self.nodes = self.nodes.max(node + 1);
        true
    }

    /// The node of firmware domain `domain`: domains are numbered in the order they appear, because the firmware's numbers may be sparse.
    /// A domain that appears once the lists are used up is node 0.
    /// Canary `numa-domain-sparse-canary`: the domain number is the node number.
    fn node_for(&mut self, domain: u32) -> u32 {
        if cfg!(feature = "numa-domain-sparse-canary") {
            return domain;
        }
        if let Some(i) = self.domains[..self.known].iter().position(|&d| d == domain) {
            return i as u32;
        }
        if self.known == MAX_NODES {
            return 0;
        }
        self.domains[self.known] = domain;
        self.known += 1;
        (self.known - 1) as u32
    }

    /// The node of firmware domain `domain` when memory was added for it, else `None`.
    pub fn node_of_domain(&self, domain: u32) -> Option<usize> {
        if cfg!(feature = "numa-domain-sparse-canary") {
            return ((domain as usize) < self.nodes).then_some(domain as usize);
        }
        self.domains[..self.known].iter().position(|&d| d == domain).filter(|&i| i < self.nodes)
    }

    /// The bytes `base..base + len` are on firmware domain `domain`. Only the frames that lie wholly inside are recorded.
    /// False when the span wraps or the table is full (the frames are then on node 0).
    pub fn add_region(&mut self, domain: u32, base: u64, len: u64) -> bool {
        let Some(top) = base.checked_add(len) else { return false };
        let page = azos_arch::PAGE_SIZE as u64;
        let (first, end) = (base.div_ceil(page), top / page);
        let node = self.node_for(domain);
        match (usize::try_from(first), usize::try_from(end)) {
            (Ok(first), Ok(end)) => self.add(first, end, node),
            _ => false,
        }
    }

    /// The firmware's distance from domain `a` to domain `b`. A domain that holds no memory here is ignored, and so is a value below the local distance.
    pub fn set_domain_distance(&mut self, a: u32, b: u32, d: u8) {
        if d < LOCAL {
            return;
        }
        let (Some(x), Some(y)) = (
            self.domains[..self.known].iter().position(|&v| v == a),
            self.domains[..self.known].iter().position(|&v| v == b),
        ) else {
            return;
        };
        self.set_distance(x as u32, y as u32, d);
    }

    /// The frames of `first..end` that no range covers, in ascending order: a hole between two memory nodes is not RAM.
    pub fn gaps(&self, first: usize, end: usize, mut f: impl FnMut(usize, usize)) {
        let mut at = first;
        while at < end {
            let mut next = end;
            let mut covered = false;
            for i in 0..self.ranges {
                if self.first[i] <= at && at < self.end[i] {
                    at = self.end[i];
                    covered = true;
                    break;
                }
                if self.first[i] > at {
                    next = next.min(self.first[i]);
                }
            }
            if !covered {
                f(at, next);
                at = next;
            }
        }
    }

    /// The distance from node `a` to node `b`. A node outside the lists is ignored.
    pub fn set_distance(&mut self, a: u32, b: u32, d: u8) {
        if (a as usize) < MAX_NODES && (b as usize) < MAX_NODES {
            self.dist[a as usize][b as usize] = d;
        }
    }

    /// Fix the visiting order. Call after the last [`add`](Self::add) and [`set_distance`](Self::set_distance).
    pub fn finish(&mut self) {
        let n = self.nodes;
        for a in 0..n {
            let mut ids = [0u8; MAX_NODES];
            for (i, id) in ids.iter_mut().enumerate().take(n) {
                *id = i as u8;
            }
            // Insertion sort: nearest first, ties by number.
            for i in 1..n {
                let mut j = i;
                while j > 0 && self.farther(a, ids[j - 1], ids[j]) {
                    ids.swap(j - 1, j);
                    j -= 1;
                }
            }
            self.order[a] = ids;
        }
    }

    fn farther(&self, from: usize, x: u8, y: u8) -> bool {
        let (dx, dy) = (self.distance(from, x as usize), self.distance(from, y as usize));
        dx > dy || (dx == dy && x > y)
    }

    fn distance(&self, a: usize, b: usize) -> u8 {
        if a == b { LOCAL } else { self.dist[a][b] }
    }

    /// Nodes in use.
    #[inline(always)]
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// The node of frame `pfn`. A frame in no range is on node 0.
    #[inline(always)]
    pub fn node_of(&self, pfn: usize) -> usize {
        if MAX_NODES == 1 {
            return 0;
        }
        for i in 0..self.ranges {
            if pfn >= self.first[i] && pfn < self.end[i] {
                return self.node[i] as usize;
            }
        }
        0
    }

    /// The `i`-th node to try for an allocation that wants `node`: `node` itself first, then the nearest. `None` past the last.
    #[inline(always)]
    pub fn visit(&self, node: usize, i: usize) -> Option<usize> {
        (i < self.nodes).then(|| self.order[node][i] as usize)
    }
}

impl Default for NodeMap {
    fn default() -> Self {
        Self::new()
    }
}

/// A [`NodeMap`] any CPU reads without a lock. [`publish`](Self::publish) writes it before the allocator holds its first frame (boot, one CPU); after that it is only read.
pub struct NodeIndex {
    first: [AtomicUsize; MAX_RANGES],
    end: [AtomicUsize; MAX_RANGES],
    node: [AtomicU8; MAX_RANGES],
    ranges: AtomicUsize,
    nodes: AtomicUsize,
    order: [[AtomicU8; MAX_NODES]; MAX_NODES],
}

impl NodeIndex {
    /// One node holding every frame.
    pub const fn new() -> NodeIndex {
        NodeIndex {
            first: [const { AtomicUsize::new(0) }; MAX_RANGES],
            end: [const { AtomicUsize::new(0) }; MAX_RANGES],
            node: [const { AtomicU8::new(0) }; MAX_RANGES],
            ranges: AtomicUsize::new(0),
            nodes: AtomicUsize::new(1),
            order: [const { [const { AtomicU8::new(0) }; MAX_NODES] }; MAX_NODES],
        }
    }

    pub fn publish(&self, m: &NodeMap) {
        self.ranges.store(0, Ordering::Release);
        for i in 0..m.ranges {
            self.first[i].store(m.first[i], Ordering::Relaxed);
            self.end[i].store(m.end[i], Ordering::Relaxed);
            self.node[i].store(m.node[i], Ordering::Relaxed);
        }
        for (row, from) in self.order.iter().zip(m.order.iter()) {
            for (cell, id) in row.iter().zip(from.iter()) {
                cell.store(*id, Ordering::Relaxed);
            }
        }
        self.nodes.store(m.nodes, Ordering::Relaxed);
        self.ranges.store(m.ranges, Ordering::Release);
    }

    /// Nodes in use.
    #[inline(always)]
    pub fn nodes(&self) -> usize {
        self.nodes.load(Ordering::Relaxed)
    }

    /// As [`NodeMap::node_of`].
    #[inline(always)]
    pub fn node_of(&self, pfn: usize) -> usize {
        if MAX_NODES == 1 {
            return 0;
        }
        for i in 0..self.ranges.load(Ordering::Acquire) {
            if pfn >= self.first[i].load(Ordering::Relaxed) && pfn < self.end[i].load(Ordering::Relaxed) {
                return self.node[i].load(Ordering::Relaxed) as usize;
            }
        }
        0
    }

    /// The first frame of the lowest range of `node`: `usize::MAX` for a node no range names. Node 0 also holds every frame no range names, so it starts at 0.
    pub fn lowest(&self, node: usize) -> usize {
        if node == 0 {
            return 0;
        }
        (0..self.ranges.load(Ordering::Acquire))
            .filter(|&i| self.node[i].load(Ordering::Relaxed) as usize == node)
            .map(|i| self.first[i].load(Ordering::Relaxed))
            .min()
            .unwrap_or(usize::MAX)
    }

    /// As [`NodeMap::visit`].
    #[inline(always)]
    pub fn visit(&self, node: usize, i: usize) -> Option<usize> {
        (i < self.nodes()).then(|| self.order[node][i].load(Ordering::Relaxed) as usize)
    }

    /// The end of the run of frames from `pfn` that are on the node of `pfn`, cut at `hi`: the frames `pfn..run_end` share one node.
    pub fn run_end(&self, pfn: usize, hi: usize) -> usize {
        if MAX_NODES == 1 {
            return hi;
        }
        let node = self.node_of(pfn);
        let mut at = pfn;
        loop {
            let mut next = hi;
            for i in 0..self.ranges.load(Ordering::Acquire) {
                let (first, end) = (self.first[i].load(Ordering::Relaxed), self.end[i].load(Ordering::Relaxed));
                if first > at {
                    next = next.min(first);
                } else if end > at {
                    next = next.min(end);
                }
            }
            if next >= hi || self.node_of(next) != node {
                return next;
            }
            at = next;
        }
    }
}

impl Default for NodeIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// CPUs the NUMA table or the device tree places, by the firmware's CPU id (APIC id, hart id, MPIDR affinity), each with its firmware domain.
#[derive(Clone, Copy)]
pub struct CpuDomains {
    id: [u64; azos_limits::NR_CPUS],
    domain: [u32; azos_limits::NR_CPUS],
    n: usize,
    /// CPUs past the table, not placed.
    pub dropped: usize,
}

impl CpuDomains {
    pub const fn new() -> CpuDomains {
        CpuDomains { id: [0; azos_limits::NR_CPUS], domain: [0; azos_limits::NR_CPUS], n: 0, dropped: 0 }
    }

    /// An id the table already has keeps its first domain.
    pub fn add(&mut self, id: u64, domain: u32) {
        if self.domain_of(id).is_some() {
            return;
        }
        if self.n == azos_limits::NR_CPUS {
            self.dropped += 1;
            return;
        }
        self.id[self.n] = id;
        self.domain[self.n] = domain;
        self.n += 1;
    }

    pub fn domain_of(&self, id: u64) -> Option<u32> {
        self.id[..self.n].iter().position(|&i| i == id).map(|i| self.domain[i])
    }

    /// Every `(id, domain)` placed, in the order added.
    pub fn entries(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.id[..self.n].iter().copied().zip(self.domain[..self.n].iter().copied())
    }

    pub const fn len(&self) -> usize {
        self.n
    }

    /// Tell `put(cpu, node)` the node of every `(cpu, id)` whose firmware id has a domain that holds memory in `map`. Returns how many were placed; the rest are on node 0.
    /// Canary `numa-cpu-id-ignored-canary`: the id looked up is the CPU's own number.
    pub fn place(&self, map: &NodeMap, cpus: impl Iterator<Item = (usize, u64)>, mut put: impl FnMut(usize, usize)) -> usize {
        let mut placed = 0;
        for (cpu, id) in cpus {
            let id = if cfg!(feature = "numa-cpu-id-ignored-canary") { cpu as u64 } else { id };
            if let Some(node) = self.domain_of(id).and_then(|d| map.node_of_domain(d)) {
                put(cpu, node);
                placed += 1;
            }
        }
        placed
    }
}

impl Default for CpuDomains {
    fn default() -> Self {
        Self::new()
    }
}
