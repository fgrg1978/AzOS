// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slots up to `MAX_SMALL`, then a private mapping. Headers carry a keyed checksum. A freed small chunk waits in quarantine until the budget or a pressure `trim`, and poison is checked when it leaves.
//! A free is looked up in the mapping table before any read. The table starts inline and moves to mappings of its own as it fills, so no allocation fails for want of a table entry. Blocks stay mapped. Large mappings are unmapped on free. Guard pages sit unmapped on both sides of every mapping.


#[path = "sip.rs"]
mod sip;
use sip::{header_sum, sip13};

use crate::chunk::{poison, poison_gap, rd, wr};
use crate::table::{Map, Table};

/// Chunk header size, and the allocator's minimum alignment.
pub const HDR: usize = 16;
/// Slot sizes (header included), ascending. Four steps per doubling above 128.
pub const SLOT: [usize; NCLASS] = [
    32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896, 1024,
    1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192, 10240, 12288, 14336,
    16384, 20480, 24576, 28672, 32768,
];
pub const NCLASS: usize = 39;
/// Largest slot; a request needing more than this is a large allocation.
pub const MAX_SMALL: usize = 32768;
/// Slots a block holds at least, whatever the configured block size.
const BLOCK_SLOTS: usize = 2;
/// `class` value of a header (and a mapping) that is a large allocation.
pub const LARGE: u8 = 0xff;
/// Free-list hops a random pop chooses among.
pub const HOPS: usize = 8;
/// Fresh slots shuffled together.
pub const FRESH: usize = 16;
/// Bytes of a freed chunk that are filled and checked.
pub const POISON_SPAN: usize = 512;
/// The fill byte.
pub const POISON: u8 = 0xa5;

pub(crate) const ST_AVAIL: u8 = 0;
pub(crate) const ST_ALLOC: u8 = 1;
pub(crate) const ST_QUAR: u8 = 2;
/// In a thread cache: handed out by the heap and not yet allocated, or freed and not yet returned.
pub(crate) const ST_CACHED: u8 = 3;

/// What the engine detected. Every one of them is fatal to the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// A chunk freed while quarantined or already free.
    DoubleFree,
    /// A pointer that is not a chunk of this heap (foreign, misaligned,
    /// inside a block's tail, or into an unmapped large allocation).
    InvalidFree,
    /// A chunk header whose checksum does not match: overwritten by an
    /// overflow from the chunk before it, or forged.
    HeaderCorrupt,
    /// A freed chunk written through a stale pointer (the poison changed).
    UseAfterFree,
    /// A free list link that does not name a free slot of its class.
    FreelistCorrupt,
    /// `free` told a size that is not the one the chunk was allocated with.
    SizeMismatch,
    /// No strong entropy with `Config::seed_required` enabled, or a draw that stayed busy.
    SeedMissing,
}

impl Fault {
    pub const fn name(self) -> &'static str {
        match self {
            Fault::DoubleFree => "double free",
            Fault::InvalidFree => "invalid free",
            Fault::HeaderCorrupt => "chunk header corrupted",
            Fault::UseAfterFree => "write after free",
            Fault::FreelistCorrupt => "free list corrupted",
            Fault::SizeMismatch => "size mismatch on free",
            Fault::SeedMissing => "no kernel entropy",
        }
    }

    /// Write the fault diagnostic into a stack buffer and return the used length.
    pub fn write_line(self, addr: usize, line: &mut [u8; 96]) -> usize {
        let mut n = 0;
        for part in [b"[ualloc] FAULT: ".as_slice(), self.name().as_bytes(), b" at 0x".as_slice()] {
            line[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        let addr = addr as u64;
        for i in (0..16).rev() {
            let d = ((addr >> (4 * i)) & 0xf) as u8;
            line[n] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            n += 1;
        }
        n
    }
}

/// Result of drawing bytes to initialize the heap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SeedStatus {
    Strong,
    Weak,
    None,
    /// The generator is contended or the draw crossed a generation change: ask again.
    Busy,
}

/// Naps the first allocation takes for a busy generator before it is a fault: another thread of the program holds it for a
/// call to the entropy service at most.
pub const SEED_NAPS: u32 = 10_000;

/// What the engine needs from the system. The AzOS implementation is
/// `native::NativeSys`; the host tests model it.
pub trait Sys {
    /// The running kernel's page size, the same at every call.
    fn page(&self) -> usize;
    /// `len` bytes (a page multiple) of zeroed read-write memory at a page
    /// aligned address, with one reserved unmapped page before and one after
    /// it, so a touch there faults; `None` if the system cannot place them.
    fn map(&mut self, len: usize) -> Option<usize>;
    /// Give back what [`Sys::map`] returned (same `len`).
    fn unmap(&mut self, base: usize, len: usize);
    /// Fill `out` and report its strength. Only Strong and Weak supply usable bytes.
    fn entropy(&mut self, out: &mut [u8]) -> SeedStatus;
    /// Sleep about a millisecond, so a holder of any priority runs.
    fn nap(&mut self);
    /// A one-line diagnostic.
    fn note(&mut self, msg: &[u8]);
    /// Is the program under memory pressure now: is the last level the kernel
    /// reported for it warning or worse? Asked only where the heap is about to
    /// take memory from the system, so it may cost a call. No source of
    /// pressure: never.
    fn pressure(&mut self) -> bool {
        false
    }
    /// Stop the program with a recorded fault. Never returns.
    fn fault(&mut self, kind: Fault, addr: usize) -> !;
}

/// The knobs (Kconfig `USER_ALLOC_*`, read by `native.rs`).
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Quarantine budget in slot bytes; 0 = no quarantine.
    pub quarantine_bytes: usize,
    /// Block taken from the system by a size class.
    pub block_bytes: usize,
    pub randomize: bool,
    pub poison: bool,
    pub seed_required: bool,
}

/// Counters, for the programs' own gates and the tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub allocs: u64,
    pub frees: u64,
    /// Chunks that left quarantine for the free lists.
    pub evictions: u64,
    /// Blocks taken for size classes / large mappings made and unmapped.
    pub blocks: u32,
    pub large_maps: u32,
    pub large_unmaps: u32,
    /// Mappings made for the mapping table itself (growth and shrink).
    pub table_maps: u32,
    /// [`Heap::trim`]s that found something in quarantine, and the chunks they
    /// gave back.
    pub trims: u32,
    pub trimmed: u64,
    /// Chunks in quarantine now, and their slot bytes.
    pub quarantined: u32,
    pub quarantined_bytes: usize,
    /// A strong draw keyed the headers and placement.
    pub seeded: bool,
    /// The last fault, set just before [`Sys::fault`] is called.
    pub last_fault: Option<(Fault, usize)>,
}

#[derive(Clone, Copy)]
struct Class {
    /// Free list head (a slot start, 0 = empty) and length.
    head: usize,
    free_len: usize,
    /// The unused tail of the current block.
    cur: usize,
    end: usize,
    /// A shuffled window of fresh slots.
    fresh: [usize; FRESH],
    fresh_n: usize,
}

impl Class {
    const EMPTY: Class = Class { head: 0, free_len: 0, cur: 0, end: 0, fresh: [0; FRESH], fresh_n: 0 };
}

#[derive(Clone, Copy)]
pub(crate) struct Hdr {
    pub size: usize,
    pub class: u8,
    pub state: u8,
    pub front: u32,
}

pub(crate) fn hdr_write(key: [u64; 2], p: usize, size: usize, class: u8, state: u8, front: u32) {
    let w0 = size as u64 | (class as u64) << 48 | (state as u64) << 56;
    let w1 = front as u64 | (header_sum(key, p, w0, front) as u64) << 32;
    wr(p - HDR, w0);
    wr(p - HDR + 8, w1);
}

/// `None`: the checksum is not the header's.
pub(crate) fn hdr_read(key: [u64; 2], p: usize) -> Option<Hdr> {
    let (w0, w1) = (rd(p - HDR), rd(p - HDR + 8));
    let front = w1 as u32;
    if (w1 >> 32) as u32 != header_sum(key, p, w0, front) {
        return None;
    }
    Some(Hdr { size: (w0 & 0xffff_ffff_ffff) as usize, class: (w0 >> 48) as u8, state: (w0 >> 56) as u8, front })
}

/// Bytes of a free chunk's body that carry poison, from its second word.
pub(crate) fn poison_len(c: usize) -> usize {
    (SLOT[c] - HDR - 8).min(POISON_SPAN)
}

/// What a thread cache reads from the heap once.
#[derive(Clone, Copy)]
pub struct CacheParams {
    pub key: [u64; 2],
    pub poison: bool,
}

#[inline]
fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// The smallest class whose slot holds `need` bytes (header included).
pub(crate) fn class_for(need: usize) -> Option<usize> {
    if need > MAX_SMALL {
        return None;
    }
    Some(SLOT.partition_point(|&s| s < need))
}

pub struct Heap<S: Sys, const MAPS: usize, const QN: usize> {
    sys: S,
    cfg: Config,
    ready: bool,
    header_key: [u64; 2],
    placement_key: [u64; 2],
    placement_counter: u64,
    link_mask: u64,
    have_entropy: bool,
    table: Table<MAPS>,
    classes: [Class; NCLASS],
    q: [usize; QN],
    qn: usize,
    qbytes: usize,
    stats: Stats,
}

impl<S: Sys, const MAPS: usize, const QN: usize> Heap<S, MAPS, QN> {
    pub const fn new(sys: S, cfg: Config) -> Self {
        Heap {
            sys,
            cfg,
            ready: false,
            header_key: [0; 2],
            placement_key: [0; 2],
            placement_counter: 0,
            link_mask: 0,
            have_entropy: false,
            table: Table::new(),
            classes: [Class::EMPTY; NCLASS],
            q: [0; QN],
            qn: 0,
            qbytes: 0,
            stats: Stats {
                allocs: 0,
                frees: 0,
                evictions: 0,
                blocks: 0,
                large_maps: 0,
                large_unmaps: 0,
                table_maps: 0,
                trims: 0,
                trimmed: 0,
                quarantined: 0,
                quarantined_bytes: 0,
                seeded: false,
                last_fault: None,
            },
        }
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats;
        s.table_maps = self.table.mappings();
        s.quarantined = self.qn as u32;
        s.quarantined_bytes = self.qbytes;
        s
    }

    /// Give back what the heap holds back: every chunk in quarantine goes to
    /// its class's free list (the poison of each is checked, so a write
    /// through a stale pointer is still a [`Fault`]). The chunks stay mapped;
    /// what changes is that they are reused before another block is taken.
    /// Returns how many left quarantine.
    pub fn trim(&mut self) -> usize {
        self.ensure_init();
        let n = self.qn;
        while self.qn != 0 {
            self.evict();
        }
        if n != 0 {
            self.stats.trims += 1;
            self.stats.trimmed += n as u64;
        }
        n
    }

    pub fn sys(&mut self) -> &mut S {
        &mut self.sys
    }

    pub fn config(&self) -> Config {
        self.cfg
    }


    #[cold]
    fn raise(&mut self, kind: Fault, addr: usize) -> ! {
        self.stats.last_fault = Some((kind, addr));
        self.sys.fault(kind, addr)
    }

    /// The first call seeds the heap. A busy generator is waited for: a null here would tell the program that memory ran out.
    fn ensure_init(&mut self) {
        if self.ready {
            return;
        }
        let mut seed = [0u8; 32];
        let mut status = self.sys.entropy(&mut seed);
        for _ in 0..SEED_NAPS {
            if status != SeedStatus::Busy {
                break;
            }
            self.sys.nap();
            status = self.sys.entropy(&mut seed);
        }
        match status {
            SeedStatus::Busy => self.raise(Fault::SeedMissing, 0),
            SeedStatus::Weak | SeedStatus::None if self.cfg.seed_required => self.raise(Fault::SeedMissing, 0),
            status @ (SeedStatus::Strong | SeedStatus::Weak) => {
                let w = |i: usize| u64::from_le_bytes(seed[i * 8..i * 8 + 8].try_into().unwrap());
                self.header_key = [w(0), w(1)];
                self.placement_key = [w(2), w(3)];
                self.have_entropy = true;
                self.stats.seeded = status == SeedStatus::Strong;
                if status == SeedStatus::Weak {
                    self.sys.note(b"[ualloc] weak process seed: header key and placement predictable");
                }
            }
            SeedStatus::None => {
                // Not secret: the checksum still catches accidents.
                self.header_key = [self as *const Self as usize as u64, 0x4157_4f53_414c_4c43];
                if self.cfg.randomize {
                    self.sys.note(b"[ualloc] no kernel entropy: header key predictable, placement not randomized");
                } else {
                    self.sys.note(b"[ualloc] no kernel entropy: header key predictable");
                }
            }
        }
        // The link mask can appear in freed slots. Its empty message is distinct
        // from every three-word header authenticated under the same key.
        self.link_mask = sip13(self.header_key, &[]);
        self.ready = true;
    }

    fn next_u64(&mut self) -> u64 {
        let counter = self.placement_counter;
        self.placement_counter = counter.wrapping_add(1);
        sip13(self.placement_key, &[counter])
    }

    /// Shuffle placement when configured and a strong or weak draw supplied the stream.
    fn random(&self) -> bool {
        self.cfg.randomize && self.have_entropy
    }

    /// A number in `0..n`; 0 when placement is not randomized.
    fn rand(&mut self, n: usize) -> usize {
        if n <= 1 || !self.random() {
            return 0;
        }
        ((self.next_u64() >> 32) as u128 * n as u128 >> 32) as usize % n
    }


    fn put_hdr(&self, p: usize, size: usize, class: u8, state: u8, front: u32) {
        hdr_write(self.header_key, p, size, class, state, front)
    }

    fn get_hdr(&self, p: usize) -> Option<Hdr> {
        hdr_read(self.header_key, p)
    }


    /// Is `b` the start of a slot of class `c` in one of its blocks?
    fn slot_ok(&self, c: usize, b: usize) -> bool {
        match self.table.find(b) {
            Some(i) => {
                let m = self.table.get(i);
                let s = SLOT[c];
                m.class == c as u8 && (b - m.base) % s == 0 && b + s <= m.base + m.len / s * s
            }
            None => false,
        }
    }


    /// `size` bytes aligned to `align` (a power of two, at most the page
    /// size), or null: out of memory or a request the system refuses. The
    /// memory is NOT zeroed (a recycled chunk holds the poison or old data).
    pub fn alloc(&mut self, size: usize, align: usize) -> *mut u8 {
        self.ensure_init();
        if align == 0 || !align.is_power_of_two() || align > self.sys.page() || size >= 1 << 47 {
            return core::ptr::null_mut();
        }
        let align = align.max(HDR);
        let extra = align - HDR;
        let need = match HDR.checked_add(size).and_then(|n| n.checked_add(extra)) {
            Some(n) => n,
            None => return core::ptr::null_mut(),
        };
        let p = match class_for(need) {
            Some(c) => self.alloc_small(c, size, align),
            None => self.alloc_large(size, align),
        };
        if p != 0 {
            self.stats.allocs += 1;
        }
        p as *mut u8
    }

    fn alloc_small(&mut self, c: usize, size: usize, align: usize) -> usize {
        let b = match self.take_slot(c) {
            Some(b) => b,
            None => return 0,
        };
        let p = align_up(b + HDR, align);
        self.put_hdr(p, size, c as u8, ST_ALLOC, (p - HDR - b) as u32);
        p
    }

    fn take_slot(&mut self, c: usize) -> Option<usize> {
        if self.classes[c].free_len == 0 && self.classes[c].fresh_n == 0 && !self.refill_fresh(c) {
            return None;
        }
        let (len, fresh) = (self.classes[c].free_len, self.classes[c].fresh_n);
        if self.rand(len + fresh) < len {
            return Some(self.pop_free(c));
        }
        let cl = &mut self.classes[c];
        cl.fresh_n -= 1;
        Some(cl.fresh[cl.fresh_n])
    }

    /// Cut up to [`FRESH`] slots off the class's block (a new block when it
    /// is used up) into its fresh window, shuffled.
    fn refill_fresh(&mut self, c: usize) -> bool {
        let s = SLOT[c];
        if self.classes[c].cur + s > self.classes[c].end {
            // A new block is memory taken from the system: when the kernel says
            // it is short, hand back the quarantine and reuse it first.
            if self.sys.pressure() && self.trim() != 0 && self.classes[c].free_len != 0 {
                return true;
            }
            let len = align_up(self.cfg.block_bytes.max(s * BLOCK_SLOTS), self.sys.page());
            if !self.table.reserve(&mut self.sys) {
                return false;
            }
            let Some(base) = self.sys.map(len) else { return false };
            self.table.insert(Map { base, len, class: c as u8 });
            self.stats.blocks += 1;
            let cl = &mut self.classes[c];
            cl.cur = base;
            cl.end = base + len / s * s;
        }
        let n = ((self.classes[c].end - self.classes[c].cur) / s).min(FRESH);
        let cur = self.classes[c].cur;
        // Descending, so the unshuffled pop order is ascending addresses.
        for k in 0..n {
            self.classes[c].fresh[k] = cur + (n - 1 - k) * s;
        }
        self.classes[c].cur = cur + n * s;
        self.classes[c].fresh_n = n;
        if self.random() {
            for k in (1..n).rev() {
                let j = self.rand(k + 1);
                self.classes[c].fresh.swap(k, j);
            }
        }
        true
    }

    fn link(&self, next: usize) -> u64 {
        next as u64 ^ self.link_mask
    }

    /// The slot `node` points to, checked.
    fn next_of(&mut self, c: usize, node: usize) -> usize {
        // `node` passed `slot_ok`: inside a block of the table.
        let next = (rd(node + HDR) ^ self.link_mask) as usize;
        if next != 0 && !self.slot_ok(c, next) {
            self.raise(Fault::FreelistCorrupt, node);
        }
        next
    }

    fn pop_free(&mut self, c: usize) -> usize {
        let len = self.classes[c].free_len;
        let k = self.rand(len.min(HOPS));
        let (mut prev, mut cur) = (0usize, self.classes[c].head);
        if !self.slot_ok(c, cur) {
            self.raise(Fault::FreelistCorrupt, cur);
        }
        for _ in 0..k {
            let next = self.next_of(c, cur);
            if next == 0 {
                self.raise(Fault::FreelistCorrupt, cur);
            }
            prev = cur;
            cur = next;
        }
        let next = self.next_of(c, cur);
        match self.get_hdr(cur + HDR) {
            Some(h) if h.state == ST_AVAIL && h.class == c as u8 => {}
            _ => self.raise(Fault::FreelistCorrupt, cur),
        }
        if self.cfg.poison {
            let n = poison_len(c);
            self.check_poison(cur + HDR + 8, n);
        }
        if prev == 0 {
            self.classes[c].head = next;
        } else {
            let l = self.link(next);
            // `prev` was checked by `slot_ok` on the way here.
            wr(prev + HDR, l);
        }
        self.classes[c].free_len -= 1;
        cur
    }

    fn alloc_large(&mut self, size: usize, align: usize) -> usize {
        let page = self.sys.page();
        // At least one payload byte inside the pages, so the pointer of a
        // zero-size chunk is still inside the mapping `free` looks it up in.
        let room = size.max(1);
        let Some(want) = HDR.checked_add(room) else { return 0 };
        let Some(mut len) = want.checked_add(page - 1).map(|n| n & !(page - 1)) else { return 0 };
        // `x` is the payload offset in the mapping: a multiple of `align`
        // (the base is page aligned), room for the header before and `size`
        // after.
        let x_min = align_up(HDR, align);
        let mut x_max = (len - room) & !(align - 1);
        if x_max < x_min {
            let Some(l) = len.checked_add(page) else { return 0 };
            len = l;
            x_max = (len - room) & !(align - 1);
        }
        if !self.table.reserve(&mut self.sys) {
            return 0;
        }
        let Some(base) = self.sys.map(len) else { return 0 };
        self.table.insert(Map { base, len, class: LARGE });
        self.stats.large_maps += 1;
        let x = if self.random() {
            x_min + align * self.rand((x_max - x_min) / align + 1)
        } else {
            // Ends at the guard page: the tightest overflow detection.
            x_max
        };
        let p = base + x;
        self.put_hdr(p, size, LARGE, ST_ALLOC, (x - HDR) as u32);
        p
    }


    /// Release a chunk. `size`, when known (a `Layout`), must be the one it
    /// was allocated with. A pointer this heap did not hand out, or hands out
    /// no more, is a [`Fault`].
    pub fn free(&mut self, p: *mut u8, size: Option<usize>) {
        self.free_state(p as usize, size, ST_ALLOC)
    }

    fn free_state(&mut self, a: usize, size: Option<usize>, want: u8) {
        if a == 0 {
            return;
        }
        self.ensure_init();
        if a % HDR != 0 {
            self.raise(Fault::InvalidFree, a);
        }
        let Some(mi) = self.table.find(a) else { self.raise(Fault::InvalidFree, a) };
        let m = self.table.get(mi);
        if a - m.base < HDR {
            self.raise(Fault::InvalidFree, a);
        }
        let Some(h) = self.get_hdr(a) else { self.raise(Fault::HeaderCorrupt, a) };
        if h.state != want {
            self.raise(Fault::DoubleFree, a);
        }
        if h.class != m.class {
            self.raise(Fault::HeaderCorrupt, a);
        }
        if size.is_some_and(|s| s != h.size) {
            self.raise(Fault::SizeMismatch, a);
        }
        self.stats.frees += 1;
        if m.class == LARGE {
            self.free_large(mi, a, h);
        } else {
            self.free_small(m, a, h, want == ST_CACHED);
        }
    }

    /// What a thread cache needs to check a header without the heap.
    pub fn cache_params(&mut self) -> CacheParams {
        self.ensure_init();
        CacheParams { key: self.header_key, poison: self.cfg.poison }
    }

    /// Hand up to `out.len()` chunks of class `c` to a thread cache, in the cached state. Returns how many.
    pub fn cache_refill(&mut self, c: usize, out: &mut [usize]) -> usize {
        let mut n = 0;
        while n < out.len() {
            let Some(b) = self.take_slot(c) else { break };
            let p = b + HDR;
            if self.cfg.poison {
                poison(p + 8, poison_len(c));
            }
            self.put_hdr(p, 0, c as u8, ST_CACHED, 0);
            out[n] = p;
            n += 1;
        }
        self.stats.allocs += n as u64;
        n
    }

    /// A freed chunk from a thread cache goes the way of any freed chunk: quarantine first.
    pub fn cache_free(&mut self, p: usize) {
        self.free_state(p, None, ST_CACHED);
    }

    /// A chunk a thread cache never handed out goes back to the free list.
    pub fn cache_return(&mut self, p: usize) {
        let Some(mi) = self.table.find(p) else { self.raise(Fault::InvalidFree, p) };
        let m = self.table.get(mi);
        if m.class == LARGE || p - m.base < HDR {
            self.raise(Fault::InvalidFree, p);
        }
        match self.get_hdr(p) {
            Some(h) if h.state == ST_CACHED && h.class == m.class => {}
            _ => self.raise(Fault::HeaderCorrupt, p),
        }
        if self.cfg.poison {
            self.check_poison(p + 8, poison_len(m.class as usize));
        }
        self.stats.allocs -= 1;
        self.release(m.class as usize, p - HDR);
    }

    /// The small-class block holding `a`: base, length and class.
    pub fn block_of(&self, a: usize) -> Option<(usize, usize, u8)> {
        let m = self.table.get(self.table.find(a)?);
        (m.class != LARGE).then_some((m.base, m.len, m.class))
    }

    /// A thread cache found a chunk it cannot trust.
    pub fn cache_fault(&mut self, kind: Fault, addr: usize) -> ! {
        self.raise(kind, addr)
    }

    fn free_large(&mut self, mi: usize, a: usize, h: Hdr) {
        let m = self.table.get(mi);
        if h.front as usize != a - HDR - m.base || h.size > m.len {
            self.raise(Fault::HeaderCorrupt, a);
        }
        self.table.remove(&mut self.sys, mi);
        self.stats.large_unmaps += 1;
        // The kernel keeps the range out of use for a while (`MM_VA_QUARANTINE_MIB`): a stale pointer into it faults.
        self.sys.unmap(m.base, m.len);
    }

    fn free_small(&mut self, m: Map, a: usize, h: Hdr, cached: bool) {
        let c = m.class as usize;
        let s = SLOT[c];
        let front = h.front as usize;
        let ok = front <= s
            && a >= m.base + HDR + front
            && (a - HDR - front - m.base) % s == 0
            && a - HDR - front + s <= m.base + m.len / s * s
            && h.size + HDR + front <= s;
        if !ok {
            self.raise(Fault::HeaderCorrupt, a);
        }
        let b = a - HDR - front;
        if cached && self.cfg.poison {
            self.check_poison(a, ((b + s - a).min(POISON_SPAN)) & !7);
        }
        if self.cfg.quarantine_bytes < s || QN == 0 {
            if front != 0 {
                // `release` writes its header at the slot start; the one at
                // `a - HDR` would stay a validly checksummed ST_ALLOC and a
                // second free(a) would put the slot on the list twice.
                self.put_hdr(a, 0, c as u8, ST_AVAIL, h.front);
            }
            self.release(c, b);
            return;
        }
        if self.cfg.poison {
            let n = ((b + s - a).min(POISON_SPAN)) & !7;
            poison(a, n);
        }
        self.put_hdr(a, h.size, c as u8, ST_QUAR, h.front);
        while self.qn == QN || self.qbytes + s > self.cfg.quarantine_bytes {
            self.evict();
        }
        self.q[self.qn] = a;
        self.qn += 1;
        self.qbytes += s;
    }

    /// One chunk leaves quarantine for its class's free list.
    fn evict(&mut self) {
        let i = self.rand(self.qn);
        let a = self.q[i];
        if self.random() {
            self.q[i] = self.q[self.qn - 1];
        } else {
            self.q.copy_within(i + 1..self.qn, i);
        }
        self.qn -= 1;
        let h = match self.get_hdr(a) {
            Some(h) if h.state == ST_QUAR => h,
            _ => self.raise(Fault::HeaderCorrupt, a),
        };
        let c = h.class as usize;
        let s = SLOT[c];
        let b = a - HDR - h.front as usize;
        self.qbytes -= s;
        if self.cfg.poison {
            let n = ((b + s - a).min(POISON_SPAN)) & !7;
            self.check_poison(a, n);
        }
        self.stats.evictions += 1;
        self.release(c, b);
    }

    /// Put the slot at `b` on its class's free list.
    fn release(&mut self, c: usize, b: usize) {
        let p = b + HDR;
        self.put_hdr(p, 0, c as u8, ST_AVAIL, 0);
        if self.cfg.poison {
            let n = poison_len(c);
            poison(p + 8, n);
        }
        let l = self.link(self.classes[c].head);
        wr(p, l);
        self.classes[c].head = b;
        self.classes[c].free_len += 1;
    }

    fn check_poison(&mut self, from: usize, n: usize) {
        if let Some(at) = poison_gap(from, n) {
            self.raise(Fault::UseAfterFree, at);
        }
    }
}
