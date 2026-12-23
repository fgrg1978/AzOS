// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sampling profiler (`PROFILER`, class `prof`). Builds pass `-C force-frame-pointers=yes`. [`Layout`] holds the per-ISA offsets. Frame 0 is the interrupted PC; later frames are return addresses.
//! A frame stays only if its pointer is aligned and climbing inside this sample's stack, `read` succeeds, and the return address is aligned and in code. `read` must not fault the kernel. The caller owns that.
//! The first miss stops the walk ([`Stop`]). A short stack is better than a wrong one. A call caught before the prologue sets the frame pointer, or after the epilogue clears it, drops its caller.

use azos_abi::trace::{TRACE_EV_PROF_FRAMES, TRACE_EV_PROF_SAMPLE};

/// Offsets from the frame pointer to the return address and the caller's frame pointer, and how those words are aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub ra_off: i64,
    pub fp_off: i64,
    /// A frame pointer is a multiple of this.
    pub align: u64,
    /// Return addresses are multiples of this: 2 on riscv64 (compressed instructions), 4 on aarch64, 1 on x86_64 (any byte, and half of them are odd).
    pub code_align: u64,
}

/// riscv64. `fp` is the frame address, the stack pointer at entry. Return address at `fp - 8`, caller `fp` at `fp - 16`.
pub const RISCV64: Layout = Layout { ra_off: -8, fp_off: -16, align: 16, code_align: 2 };
/// aarch64. `x29` points at `[caller x29, x30]`.
pub const AARCH64: Layout = Layout { ra_off: 8, fp_off: 0, align: 16, code_align: 4 };
/// x86_64. `rbp` points at `[caller rbp, return address]`. Kernel stubs are only 8-byte aligned, so that is all we ask.
pub const X86_64: Layout = Layout { ra_off: 8, fp_off: 0, align: 8, code_align: 1 };

/// Why a walk stopped. Stored in 3 bits of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Stop {
    /// Zero frame pointer or return address.
    End = 0,
    /// Hit the frame cap.
    Depth = 1,
    /// Frame pointer was not aligned.
    Misaligned = 2,
    /// Frame record sits outside the stack.
    Bounds = 3,
    /// Frame pointer did not climb. A loop, or a stale register.
    NotAscending = 4,
    /// Return address is misaligned for this ISA, or does not point into code.
    BadReturn = 5,
    /// The read failed. Usually an unmapped user page.
    ReadFault = 6,
    /// The interrupted SP is not on a stack the kernel knows. Only the PC is kept.
    NoStack = 7,
}

impl Stop {
    /// Decode the 3-bit field in a record's `meta`.
    pub const fn from_bits(b: u32) -> Stop {
        match b & 7 {
            0 => Stop::End,
            1 => Stop::Depth,
            2 => Stop::Misaligned,
            3 => Stop::Bounds,
            4 => Stop::NotAscending,
            5 => Stop::BadReturn,
            6 => Stop::ReadFault,
            _ => Stop::NoStack,
        }
    }

    /// Label `tracectl` prints for this stop.
    pub const fn name(self) -> &'static str {
        match self {
            Stop::End => "end",
            Stop::Depth => "depth",
            Stop::Misaligned => "misaligned",
            Stop::Bounds => "bounds",
            Stop::NotAscending => "not-ascending",
            Stop::BadReturn => "bad-return",
            Stop::ReadFault => "read-fault",
            Stop::NoStack => "no-stack",
        }
    }
}

/// `out[..depth]` holds the frames, PC first. `stop` says why the walk ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    pub depth: usize,
    pub stop: Stop,
}

/// Walk frame pointers from `pc` and `fp`. `lo..hi` is the stack, from the interrupted SP up to the top. A frame record has to lie wholly inside.
/// `ret_ok` accepts a return address that points into code. `read` loads one 8-byte word, or returns `None`, and is only asked for addresses inside `lo..hi`. `out[0]` is always `pc`.
pub fn walk(
    layout: &Layout,
    pc: u64,
    fp: u64,
    lo: u64,
    hi: u64,
    ret_ok: impl Fn(u64) -> bool,
    mut read: impl FnMut(u64) -> Option<u64>,
    out: &mut [u64],
) -> Walk {
    if out.is_empty() {
        return Walk { depth: 0, stop: Stop::Depth };
    }
    out[0] = pc;
    let mut n = 1;
    let mut cur = fp;
    let mut prev: Option<u64> = None;
    let inside = |a: u64| a >= lo && a.checked_add(8).is_some_and(|e| e <= hi);
    loop {
        if n == out.len() {
            return Walk { depth: n, stop: Stop::Depth };
        }
        if cur == 0 {
            return Walk { depth: n, stop: Stop::End };
        }
        if cur % layout.align != 0 {
            return Walk { depth: n, stop: Stop::Misaligned };
        }
        if prev.is_some_and(|p| cur <= p) {
            return Walk { depth: n, stop: Stop::NotAscending };
        }
        let ra_at = cur.wrapping_add_signed(layout.ra_off);
        let fp_at = cur.wrapping_add_signed(layout.fp_off);
        if !inside(ra_at) || !inside(fp_at) {
            return Walk { depth: n, stop: Stop::Bounds };
        }
        let (Some(ra), Some(next)) = (read(ra_at), read(fp_at)) else {
            return Walk { depth: n, stop: Stop::ReadFault };
        };
        if ra == 0 {
            return Walk { depth: n, stop: Stop::End };
        }
        if ra % layout.code_align != 0 || !ret_ok(ra) {
            return Walk { depth: n, stop: Stop::BadReturn };
        }
        out[n] = ra;
        n += 1;
        prev = Some(cur);
        cur = next;
    }
}

/// Most frames a sample can hold, PC included. Ceiling of Kconfig `PROFILER_DEPTH`.
pub const MAX_DEPTH: usize = 32;

/// What took the sample. Stored in 2 bits of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Origin {
    /// Scheduler tick, every `PROFILER_TICK_DIV`-th one.
    Tick = 0,
    /// Overflow of the CPU's PMU sampling counter (`PROFILER_PMU`).
    Pmu = 1,
    /// Tick on a real-time CPU. PMU sampling is refused there, so only the interrupted PC is kept.
    RtTick = 2,
}

impl Origin {
    /// Decode the 2-bit origin in `meta`. `None` is the unused encoding.
    pub const fn from_bits(b: u32) -> Option<Origin> {
        match b & 3 {
            0 => Some(Origin::Tick),
            1 => Some(Origin::Pmu),
            2 => Some(Origin::RtTick),
            _ => None,
        }
    }
}

/// Sample-header `meta`: depth in bits 0..=7, user mode in bit 8, stop in 9..=11, origin in 12..=13.
pub const fn meta(depth: usize, user: bool, stop: Stop, origin: Origin) -> u32 {
    (depth as u32 & 0xff) | (user as u32) << 8 | (stop as u32) << 9 | (origin as u32) << 12
}

/// Frame records after the header. Two frames per record. The PC stays in the header.
pub const fn frame_records(depth: usize) -> usize {
    depth.saturating_sub(1).div_ceil(2)
}

/// Header, then frame pairs, in ring order. `emit` receives `(event, args)`.
pub fn encode(tid: u32, user: bool, origin: Origin, w: Walk, frames: &[u64], mut emit: impl FnMut(u16, [u32; 4])) {
    let depth = w.depth.min(frames.len()).min(MAX_DEPTH);
    if depth == 0 {
        return;
    }
    emit(TRACE_EV_PROF_SAMPLE, [tid, meta(depth, user, w.stop, origin), frames[0] as u32, (frames[0] >> 32) as u32]);
    for pair in frames[1..depth].chunks(2) {
        let b = pair.get(1).copied().unwrap_or(0);
        emit(TRACE_EV_PROF_FRAMES, [pair[0] as u32, (pair[0] >> 32) as u32, b as u32, (b >> 32) as u32]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Header timestamp, in the ring's own unit.
    pub ts: u64,
    pub tid: u32,
    pub user: bool,
    pub stop: Stop,
    pub origin: Origin,
    pub depth: usize,
    pub frames: [u64; MAX_DEPTH],
}

impl Sample {
    /// Frames, innermost first.
    pub fn frames(&self) -> &[u64] {
        &self.frames[..self.depth]
    }
}

/// One ring's samples, in ring order. One interrupt writes a sample's records back to back, so they do not interleave inside a ring.
/// A sample whose head was overwritten, or whose tail is not written yet, counts in [`Assembler::torn`] and is not reported.
pub struct Assembler {
    cur: Sample,
    /// Frame records still owed for `cur`. Zero when no sample is open.
    missing: usize,
    got: usize,
    /// Torn samples and stray frame records.
    pub torn: u64,
    pub samples: u64,
}

impl Assembler {
    pub const fn new() -> Assembler {
        Assembler {
            cur: Sample { ts: 0, tid: 0, user: false, stop: Stop::End, origin: Origin::Tick, depth: 0, frames: [0; MAX_DEPTH] },
            missing: 0,
            got: 0,
            torn: 0,
            samples: 0,
        }
    }

    /// Drop an unfinished sample at the end of capture.
    pub fn finish(&mut self) {
        if self.missing != 0 {
            self.torn += 1;
            self.missing = 0;
        }
    }

    /// Take one record. Returns a sample when this record finishes it. Other event classes are ignored.
    pub fn feed(&mut self, ts: u64, event: u16, a: [u32; 4]) -> Option<&Sample> {
        match event {
            TRACE_EV_PROF_SAMPLE => {
                self.finish();
                let depth = (a[1] & 0xff) as usize;
                let origin = Origin::from_bits(a[1] >> 12);
                let Some(origin) = origin.filter(|_| depth != 0 && depth <= MAX_DEPTH) else {
                    self.torn += 1;
                    return None;
                };
                self.cur.ts = ts;
                self.cur.tid = a[0];
                self.cur.user = a[1] >> 8 & 1 != 0;
                self.cur.stop = Stop::from_bits(a[1] >> 9);
                self.cur.origin = origin;
                self.cur.depth = depth;
                self.cur.frames[0] = a[2] as u64 | (a[3] as u64) << 32;
                self.got = 1;
                self.missing = frame_records(depth);
                if self.missing == 0 {
                    self.samples += 1;
                    return Some(&self.cur);
                }
                None
            }
            TRACE_EV_PROF_FRAMES => {
                if self.missing == 0 {
                    self.torn += 1;
                    return None;
                }
                for k in 0..2 {
                    if self.got < self.cur.depth {
                        self.cur.frames[self.got] = a[2 * k] as u64 | (a[2 * k + 1] as u64) << 32;
                        self.got += 1;
                    }
                }
                self.missing -= 1;
                if self.missing == 0 {
                    self.samples += 1;
                    return Some(&self.cur);
                }
                None
            }
            _ => None,
        }
    }
}

/// One distinct stack, and how many samples hit it.
#[derive(Clone, Copy)]
pub struct Stack<const D: usize> {
    pub tid: u32,
    pub user: bool,
    pub count: u32,
    pub depth: u8,
    /// Frames, innermost first.
    pub frames: [u64; D],
}

impl<const D: usize> Stack<D> {
    pub fn frames(&self) -> &[u64] {
        &self.frames[..self.depth as usize]
    }
}

/// Distinct stacks keyed by `(user, tid, frames)`. `S` slots, at most `D` frames each. A deeper sample keeps its innermost `D`. A sample that finds the table full counts in `lost`.
pub struct StackTable<const S: usize, const D: usize> {
    stacks: [Stack<D>; S],
    len: usize,
    pub samples: u64,
    pub lost: u64,
}

impl<const S: usize, const D: usize> StackTable<S, D> {
    pub const fn new() -> Self {
        StackTable {
            stacks: [Stack { tid: 0, user: false, count: 0, depth: 0, frames: [0; D] }; S],
            len: 0,
            samples: 0,
            lost: 0,
        }
    }

    pub fn stacks(&self) -> &[Stack<D>] {
        &self.stacks[..self.len]
    }

    /// Count one sample. Index of its stack, or `None` when the table is full.
    pub fn add(&mut self, tid: u32, user: bool, frames: &[u64]) -> Option<usize> {
        self.samples += 1;
        let f = &frames[..frames.len().min(D)];
        if let Some(i) = self.stacks[..self.len]
            .iter()
            .position(|s| s.tid == tid && s.user == user && s.frames() == f)
        {
            self.stacks[i].count += 1;
            return Some(i);
        }
        if self.len == S {
            self.lost += 1;
            return None;
        }
        let s = &mut self.stacks[self.len];
        *s = Stack { tid, user, count: 1, depth: f.len() as u8, frames: [0; D] };
        s.frames[..f.len()].copy_from_slice(f);
        self.len += 1;
        Some(self.len - 1)
    }
}

/// One sample kept for the timeline export.
#[derive(Clone, Copy)]
pub struct Logged {
    /// Timestamp, in nanoseconds.
    pub ts_ns: u64,
    pub cpu: u16,
    /// Index into the [`StackTable`].
    pub stack: u16,
}

/// The first `N` samples, in arrival order, for [`write_perfetto`].
pub struct SampleLog<const N: usize> {
    log: [Logged; N],
    len: usize,
    /// Samples that did not fit in the log.
    pub dropped: u64,
}

impl<const N: usize> SampleLog<N> {
    pub const fn new() -> Self {
        SampleLog { log: [Logged { ts_ns: 0, cpu: 0, stack: 0 }; N], len: 0, dropped: 0 }
    }

    pub fn push(&mut self, ts_ns: u64, cpu: u16, stack: usize) {
        if self.len == N || stack > u16::MAX as usize {
            self.dropped += 1;
            return;
        }
        self.log[self.len] = Logged { ts_ns, cpu, stack: stack as u16 };
        self.len += 1;
    }

    pub fn entries(&self) -> &[Logged] {
        &self.log[..self.len]
    }
}

/// Where text goes. Flushed later to a file or the console.
pub trait Sink {
    fn put(&mut self, b: &[u8]);
}

/// Name for an address, or `None` when nothing is known.
pub trait Namer {
    fn name(&self, addr: u64, user: bool) -> Option<&[u8]>;
}

fn put_dec(o: &mut dyn Sink, mut v: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    o.put(&d[i..]);
}

fn put_hex(o: &mut dyn Sink, v: u64) {
    let mut d = [0u8; 18];
    let mut i = d.len();
    let mut v = v;
    loop {
        i -= 1;
        d[i] = b"0123456789abcdef"[(v & 15) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    i -= 2;
    d[i] = b'0';
    d[i + 1] = b'x';
    o.put(&d[i..]);
}

/// One frame as text. Separator characters are replaced, or escaped when `json` is set. An unknown address prints as hex.
fn put_frame(o: &mut dyn Sink, names: &dyn Namer, addr: u64, user: bool, json: bool) {
    match names.name(addr, user) {
        Some(n) => {
            for &c in n {
                if json && (c == b'"' || c == b'\\') {
                    o.put(b"\\");
                }
                let c = match c {
                    b';' | b' ' if !json => b'_',
                    c if c < 0x20 => b'?',
                    c => c,
                };
                o.put(&[c]);
            }
        }
        None => put_hex(o, addr),
    }
}

/// Folded stacks, Brendan Gregg's flame-graph input. One line per stack: `mode:tidN;outermost;...;innermost COUNT`.
pub fn write_folded<const S: usize, const D: usize>(t: &StackTable<S, D>, names: &dyn Namer, o: &mut dyn Sink) {
    for s in t.stacks() {
        o.put(if s.user { b"user:tid" } else { b"kernel:tid" });
        put_dec(o, s.tid as u64);
        for &f in s.frames().iter().rev() {
            o.put(b";");
            put_frame(o, names, f, s.user, false);
        }
        o.put(b" ");
        put_dec(o, s.count as u64);
        o.put(b"\n");
    }
}

/// How many CPUs the timeline export can tell apart.
const TL_CPUS: usize = 64;

/// Mean gap between consecutive samples on one CPU, using CPUs that have at least two. Zero when none do.
pub fn period_ns<const N: usize>(l: &SampleLog<N>) -> u64 {
    let mut first = [u64::MAX; TL_CPUS];
    let mut last = [0u64; TL_CPUS];
    let mut count = [0u64; TL_CPUS];
    for e in l.entries() {
        let c = e.cpu as usize % TL_CPUS;
        first[c] = first[c].min(e.ts_ns);
        last[c] = last[c].max(e.ts_ns);
        count[c] += 1;
    }
    let (mut gaps, mut span) = (0u64, 0u64);
    for c in 0..TL_CPUS {
        if count[c] >= 2 {
            gaps += count[c] - 1;
            span += last[c] - first[c];
        }
    }
    span.checked_div(gaps).unwrap_or(0)
}

fn put_us(o: &mut dyn Sink, ns: u64) {
    put_dec(o, ns / 1000);
    o.put(b".");
    let f = ns % 1000;
    o.put(&[b'0' + (f / 100) as u8, b'0' + (f / 10 % 10) as u8, b'0' + (f % 10) as u8]);
}

/// Chrome trace-event JSON, which `ui.perfetto.dev` opens. One track per CPU. Each sample is a stack of nested slices rooted at the task.
/// A slice runs until that CPU's next sample, and never longer than 1.5 periods, so an idle gap does not stretch the last slice.
pub fn write_perfetto<const S: usize, const D: usize, const N: usize>(
    t: &StackTable<S, D>,
    l: &SampleLog<N>,
    names: &dyn Namer,
    o: &mut dyn Sink,
) {
    let period = period_ns(l);
    let cap = if period == 0 { 1_000_000 } else { period + period / 2 };
    o.put(b"{\"traceEvents\":[\n");
    let mut seen = [false; TL_CPUS];
    let mut first = true;
    let ents = l.entries();
    for e in ents {
        let c = e.cpu as usize;
        if c < TL_CPUS && !seen[c] {
            seen[c] = true;
            if !first {
                o.put(b",\n");
            }
            first = false;
            o.put(b"{\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":0,\"tid\":");
            put_dec(o, c as u64);
            o.put(b",\"args\":{\"name\":\"cpu ");
            put_dec(o, c as u64);
            o.put(b"\"}}");
        }
    }
    for (i, e) in ents.iter().enumerate() {
        let Some(s) = t.stacks().get(e.stack as usize) else { continue };
        let next = ents[i + 1..].iter().find(|n| n.cpu == e.cpu).map(|n| n.ts_ns);
        let dur = next.map_or(cap, |n| n.saturating_sub(e.ts_ns).min(cap)).max(1000);
        // Task first, then frames from outermost to innermost. Same start and duration, so the slices nest.
        for depth in 0..=s.frames().len() {
            if !first {
                o.put(b",\n");
            }
            first = false;
            o.put(b"{\"name\":\"");
            if depth == 0 {
                o.put(if s.user { b"user tid " } else { b"kernel tid " });
                put_dec(o, s.tid as u64);
            } else {
                put_frame(o, names, s.frames()[s.frames().len() - depth], s.user, true);
            }
            o.put(if s.user { b"\",\"cat\":\"user\",\"ph\":\"X\",\"ts\":" } else { b"\",\"cat\":\"kernel\",\"ph\":\"X\",\"ts\":" });
            put_us(o, e.ts_ns);
            o.put(b",\"dur\":");
            put_us(o, dur);
            o.put(b",\"pid\":0,\"tid\":");
            put_dec(o, e.cpu as u64);
            o.put(b"}");
        }
    }
    o.put(b"\n]}\n");
}

/// The medium or the file system failed a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadFailed;

/// Random access to a file. `read_at` reports how many bytes landed in `buf`: fewer than asked only at the end of the file.
pub trait ReadAt {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, ReadFailed>;
}

/// Why a symbol table failed to load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Not a 64-bit little-endian ELF.
    NotElf,
    /// A header or table runs past the end of the file.
    Truncated,
    /// No symbol table. The file was stripped.
    NoSymtab,
    /// A read failed: nothing is known about the rest of the file.
    Unreadable,
}

impl From<ReadFailed> for ElfError {
    fn from(_: ReadFailed) -> Self {
        ElfError::Unreadable
    }
}

fn le16(b: &[u8], o: usize) -> u64 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u64
}
fn le32(b: &[u8], o: usize) -> u64 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// Longest demangled name we keep.
const NAME_MAX: usize = 96;

/// Names for up to `N` addresses from an ELF symbol table, with `P` bytes of name storage. Call [`Resolver::add`], then [`Resolver::load`] once, then [`Resolver::name_of`].
/// The table is read once, in order, 768 bytes at a time. A sized symbol covers the addresses it spans, and the innermost wins. Unsized symbols (assembly labels) are skipped. Anything left over stays unnamed.
pub struct Resolver<const N: usize, const P: usize> {
    addrs: [u64; N],
    n: usize,
    // While loading, per address: the best symbol so far, its start and its string-table offset.
    sym_val: [u64; N],
    sym_name: [u32; N],
    found: [bool; N],
    // After loading: the demangled bytes live in the pool.
    pool: [u8; P],
    pool_len: usize,
    name_at: [u32; N],
    name_len: [u8; N],
    /// Addresses or names dropped because there was no room.
    pub overflow: u64,
}

impl<const N: usize, const P: usize> Resolver<N, P> {
    pub const fn new() -> Self {
        Resolver {
            addrs: [0; N],
            n: 0,
            sym_val: [0; N],
            sym_name: [0; N],
            found: [false; N],
            pool: [0; P],
            pool_len: 0,
            name_at: [0; N],
            name_len: [0; N],
            overflow: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    /// Request a name for `addr`.
    pub fn add(&mut self, addr: u64) {
        if let Err(i) = self.addrs[..self.n].binary_search(&addr) {
            if self.n == N {
                self.overflow += 1;
                return;
            }
            let n = self.n;
            self.addrs.copy_within(i..n, i + 1);
            self.addrs[i] = addr;
            self.n += 1;
        }
    }

    /// Name of `addr`, if it was added and some symbol covers it.
    pub fn name_of(&self, addr: u64) -> Option<&[u8]> {
        let i = self.addrs[..self.n].binary_search(&addr).ok()?;
        let l = self.name_len[i] as usize;
        (l != 0).then(|| &self.pool[self.name_at[i] as usize..self.name_at[i] as usize + l])
    }

    /// Read the symbol table in `f` and name each added address it covers. Returns how many received a name.
    pub fn load(&mut self, f: &mut dyn ReadAt) -> Result<usize, ElfError> {
        let mut h = [0u8; 64];
        if f.read_at(0, &mut h)? < 64 {
            return Err(ElfError::Truncated);
        }
        // Magic, 64-bit class, little-endian.
        if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
            return Err(ElfError::NotElf);
        }
        let (shoff, shentsize, shnum) = (le64(&h, 0x28), le16(&h, 0x3a), le16(&h, 0x3c));
        if shoff == 0 || shnum == 0 || shentsize < 64 {
            return Err(ElfError::NoSymtab);
        }
        let sh = |f: &mut dyn ReadAt, i: u64| -> Result<[u8; 64], ElfError> {
            let mut s = [0u8; 64];
            let off = i.checked_mul(shentsize).and_then(|n| shoff.checked_add(n)).ok_or(ElfError::Truncated)?;
            if f.read_at(off, &mut s)? < 64 {
                return Err(ElfError::Truncated);
            }
            Ok(s)
        };
        // SHT_SYMTAB is 2. Its `link` field names the string table.
        let mut symtab = None;
        for i in 0..shnum {
            let s = sh(f, i)?;
            if le32(&s, 4) == 2 {
                symtab = Some(s);
                break;
            }
        }
        let st = symtab.ok_or(ElfError::NoSymtab)?;
        let (sym_off, sym_bytes) = (le64(&st, 0x18), le64(&st, 0x20));
        let link = le32(&st, 0x28);
        if link >= shnum {
            return Err(ElfError::Truncated);
        }
        let str_off = le64(&sh(f, link)?, 0x18);

        const PIECE: usize = 32;
        let mut buf = [0u8; PIECE * 24];
        let total = sym_bytes / 24;
        let mut i = 0u64;
        while i < total {
            let want = (total - i).min(PIECE as u64) as usize;
            let off = i.checked_mul(24).and_then(|n| sym_off.checked_add(n)).ok_or(ElfError::Truncated)?;
            let got = f.read_at(off, &mut buf[..want * 24])?;
            if got < 24 {
                return Err(ElfError::Truncated);
            }
            for k in 0..got / 24 {
                let e = &buf[k * 24..k * 24 + 24];
                let (info, shndx, val, size) = (e[4], le16(e, 6), le64(e, 8), le64(e, 16));
                // FUNC (2) or NOTYPE (0), a real section, and a non-zero size.
                if size == 0 || shndx == 0 || shndx >= 0xff00 || !matches!(info & 0xf, 0 | 2) {
                    continue;
                }
                self.cover(val, val.saturating_add(size), le32(e, 0) as u32);
            }
            i += (got / 24) as u64;
        }
        let mut named = 0;
        for k in 0..self.n {
            if !self.found[k] {
                continue;
            }
            let mut raw = [0u8; 256];
            let off = str_off.checked_add(self.sym_name[k] as u64).ok_or(ElfError::Truncated)?;
            let got = f.read_at(off, &mut raw)?;
            let end = raw[..got].iter().position(|&c| c == 0).unwrap_or(got);
            if end == 0 {
                continue;
            }
            let mut dm = [0u8; NAME_MAX];
            let len = demangle(&raw[..end], &mut dm);
            if self.pool_len + len > P {
                self.overflow += 1;
                continue;
            }
            self.pool[self.pool_len..self.pool_len + len].copy_from_slice(&dm[..len]);
            self.name_at[k] = self.pool_len as u32;
            self.name_len[k] = len as u8;
            self.pool_len += len;
            named += 1;
        }
        Ok(named)
    }

    /// A symbol covering `[val, end)`. The innermost start wins.
    fn cover(&mut self, val: u64, end: u64, name: u32) {
        let first = self.addrs[..self.n].partition_point(|&a| a < val);
        for k in first..self.n {
            if self.addrs[k] >= end {
                break;
            }
            if !self.found[k] || val > self.sym_val[k] {
                self.found[k] = true;
                self.sym_val[k] = val;
                self.sym_name[k] = name;
            }
        }
    }
}

/// Kernel and user addresses, each resolved from its own file.
pub struct Names<'a, const N: usize, const P: usize> {
    pub kernel: &'a Resolver<N, P>,
    pub user: &'a Resolver<N, P>,
}

impl<const N: usize, const P: usize> Namer for Names<'_, N, P> {
    fn name(&self, addr: u64, user: bool) -> Option<&[u8]> {
        if user { self.user.name_of(addr) } else { self.kernel.name_of(addr) }
    }
}

/// Demangle a Rust symbol into `out`. v0 (`_R…`, rustc's default) or legacy (`_ZN…E`, hash dropped). Generics are omitted. A name looks like `crate::module::function` or `<Type as Trait>::function`.
/// Anything else, or a symbol that does not parse, is copied unchanged. Returns how many bytes were written, trimmed to `out`.
pub fn demangle(sym: &[u8], out: &mut [u8]) -> usize {
    if let Some(rest) = sym.strip_prefix(b"_R") {
        let mut v = V0 { s: rest, pos: 0, out, w: 0, depth: 0, steps: 0 };
        v.skip_version();
        if v.path(true).is_some() {
            // A suffix the compiler or the linker tacked on (`.0`, `.llvm.…`).
            if v.peek() == Some(b'.') {
                let tail = &v.s[v.pos..];
                v.put(tail);
            }
            return v.w;
        }
        let out = v.out;
        let n = sym.len().min(out.len());
        out[..n].copy_from_slice(&sym[..n]);
        return n;
    }
    demangle_legacy(sym, out)
}

fn demangle_legacy(sym: &[u8], out: &mut [u8]) -> usize {
    fn copy(out: &mut [u8], w: &mut usize, b: &[u8]) {
        for &c in b {
            if *w < out.len() {
                out[*w] = c;
                *w += 1;
            }
        }
    }
    let mut w = 0;
    let Some(mut rest) = sym.strip_prefix(b"_ZN") else {
        copy(out, &mut w, sym);
        return w;
    };
    // Length-prefixed identifiers, up to `E`.
    let mut segs = 0;
    loop {
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 4 {
            break;
        }
        let len = rest[..digits].iter().fold(0usize, |a, &c| a * 10 + (c - b'0') as usize);
        let body = &rest[digits..];
        if len > body.len() {
            // Ill-formed. Show the original symbol.
            segs = 0;
            break;
        }
        let (seg, tail) = body.split_at(len);
        rest = tail;
        // A trailing `h` plus 16 hex digits is the hash. Skip it.
        if seg.len() == 17 && seg[0] == b'h' && seg[1..].iter().all(|c| c.is_ascii_hexdigit()) && rest.first() == Some(&b'E') {
            break;
        }
        if segs > 0 {
            copy(out, &mut w, b"::");
        }
        segs += 1;
        put_segment(seg, &mut |b| copy(out, &mut w, b));
    }
    if segs == 0 {
        w = 0;
        copy(out, &mut w, sym);
    }
    w
}

/// One identifier, with `$xx$` escapes and `..` (meaning `::`) decoded.
fn put_segment(seg: &[u8], put: &mut dyn FnMut(&[u8])) {
    // `_$` means the identifier would have started with `$`.
    let mut s = if seg.starts_with(b"_$") { &seg[1..] } else { seg };
    while let Some(&c) = s.first() {
        if c == b'$' {
            if let Some(end) = s[1..].iter().position(|&c| c == b'$') {
                let rep: &[u8] = match &s[1..1 + end] {
                    b"LT" => b"<",
                    b"GT" => b">",
                    b"RF" => b"&",
                    b"BP" => b"*",
                    b"LP" => b"(",
                    b"RP" => b")",
                    b"C" => b",",
                    b"SP" => b"@",
                    b"u20" => b" ",
                    b"u27" => b"'",
                    b"u5b" => b"[",
                    b"u5d" => b"]",
                    b"u7b" => b"{",
                    b"u7d" => b"}",
                    b"u3b" => b";",
                    b"u2b" => b"+",
                    b"u22" => b"\"",
                    _ => b"?",
                };
                put(rep);
                s = &s[end + 2..];
                continue;
            }
        }
        if c == b'.' && s.get(1) == Some(&b'.') {
            put(b"::");
            s = &s[2..];
            continue;
        }
        put(&[c]);
        s = &s[1..];
    }
}

/// Parser for rustc's v0 mangling. With `emit` it prints as it goes. Otherwise it only advances, for a backreference target or a generic argument.
/// `depth` caps nesting, `steps` caps the work, and a backreference has to point before itself.
struct V0<'a> {
    /// Bytes after `_R`. Backreferences are offsets from the start of this slice.
    s: &'a [u8],
    pos: usize,
    out: &'a mut [u8],
    w: usize,
    depth: u32,
    steps: u32,
}

const V0_DEPTH: u32 = 24;
const V0_STEPS: u32 = 4000;

impl<'a> V0<'a> {
    fn put(&mut self, b: &[u8]) {
        for &c in b {
            if self.w < self.out.len() {
                self.out[self.w] = c;
                self.w += 1;
            }
        }
    }

    fn put_if(&mut self, emit: bool, b: &[u8]) {
        if emit {
            self.put(b);
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn eat(&mut self, c: u8) -> bool {
        let yes = self.peek() == Some(c);
        self.pos += yes as usize;
        yes
    }

    /// Digits after `_R` would be a version. None is defined; skip them if they appear.
    fn skip_version(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
    }

    /// Base-62 digits ended by `_`. A lone `_` is 0. Any other value is the digits plus one.
    fn base62(&mut self) -> Option<u64> {
        let (mut v, mut digits) = (0u64, 0);
        loop {
            let c = self.next()?;
            let d = match c {
                b'_' => return if digits == 0 { Some(0) } else { v.checked_add(1) },
                b'0'..=b'9' => c - b'0',
                b'a'..=b'z' => c - b'a' + 10,
                b'A'..=b'Z' => c - b'A' + 36,
                _ => return None,
            };
            v = v.checked_mul(62)?.checked_add(d as u64)?;
            digits += 1;
        }
    }

    /// Optional disambiguator, optional `u`, a decimal length, an optional `_`, then that many bytes. Returns the bytes and the disambiguator, 0 if it was omitted.
    fn ident(&mut self) -> Option<(&'a [u8], u64)> {
        // An explicit `s` prefix counts from 1. With no prefix the disambiguator is 0.
        let dis = if self.eat(b's') { self.base62()?.checked_add(1)? } else { 0 };
        self.eat(b'u');
        let mut len = 0usize;
        let mut digits = 0;
        while let Some(c) = self.peek().filter(u8::is_ascii_digit) {
            len = len.checked_mul(10)?.checked_add((c - b'0') as usize)?;
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
        self.eat(b'_');
        let end = self.pos.checked_add(len)?;
        let id = self.s.get(self.pos..end)?;
        self.pos = end;
        Some((id, dis))
    }

    /// `B` is already consumed. Parse at the backreference with `f`, then resume here.
    fn back<T>(&mut self, at: usize, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let target = self.base62()? as usize;
        // The target has to sit strictly before this `B`.
        if target >= at || self.depth >= V0_DEPTH {
            return None;
        }
        let resume = self.pos;
        self.pos = target;
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        self.pos = resume;
        r
    }

    fn path(&mut self, emit: bool) -> Option<()> {
        self.steps += 1;
        if self.steps > V0_STEPS || self.depth >= V0_DEPTH {
            return None;
        }
        let at = self.pos;
        match self.next()? {
            b'C' => {
                let (id, _) = self.ident()?;
                if emit {
                    self.put(id);
                }
            }
            b'M' => {
                self.eat_impl_disambiguator()?;
                self.depth += 1;
                self.path(false)?;
                self.put_if(emit, b"<");
                self.ty(emit)?;
                self.put_if(emit, b">");
                self.depth -= 1;
            }
            b'X' => {
                self.eat_impl_disambiguator()?;
                self.depth += 1;
                self.path(false)?;
                self.put_if(emit, b"<");
                self.ty(emit)?;
                self.put_if(emit, b" as ");
                self.path(emit)?;
                self.put_if(emit, b">");
                self.depth -= 1;
            }
            b'Y' => {
                self.depth += 1;
                self.put_if(emit, b"<");
                self.ty(emit)?;
                self.put_if(emit, b" as ");
                self.path(emit)?;
                self.put_if(emit, b">");
                self.depth -= 1;
            }
            b'N' => {
                let ns = self.next()?;
                self.depth += 1;
                self.path(emit)?;
                let (id, dis) = self.ident()?;
                self.depth -= 1;
                if emit {
                    self.put(b"::");
                    match ns {
                        b'C' | b'S' => {
                            self.put(if ns == b'C' { b"{closure" } else { b"{shim" });
                            if !id.is_empty() {
                                self.put(b":");
                                self.put(id);
                            }
                            self.put(b"#");
                            let mut d = [0u8; 20];
                            let mut i = d.len();
                            let mut v = dis;
                            loop {
                                i -= 1;
                                d[i] = b'0' + (v % 10) as u8;
                                v /= 10;
                                if v == 0 {
                                    break;
                                }
                            }
                            self.put(&d[i..]);
                            self.put(b"}");
                        }
                        _ => self.put(id),
                    }
                }
            }
            b'I' => {
                self.depth += 1;
                self.path(emit)?;
                while self.peek()? != b'E' {
                    self.generic_arg()?;
                }
                self.pos += 1;
                self.depth -= 1;
            }
            b'B' => return self.back(at, |v| v.path(emit)),
            _ => return None,
        }
        Some(())
    }

    /// An impl path may open with an `s` disambiguator, then a path.
    fn eat_impl_disambiguator(&mut self) -> Option<()> {
        if self.eat(b's') {
            self.base62()?;
        }
        Some(())
    }

    fn generic_arg(&mut self) -> Option<()> {
        self.steps += 1;
        if self.steps > V0_STEPS {
            return None;
        }
        match self.peek()? {
            b'L' => {
                self.pos += 1;
                self.base62()?;
            }
            b'K' => {
                self.pos += 1;
                self.konst(false)?;
            }
            _ => self.ty(false)?,
        }
        Some(())
    }

    /// Const generic or array length: a placeholder, a backreference, or `<type> [n] <hex digits> _`. Integers print in decimal. Anything else prints as `_`.
    fn konst(&mut self, emit: bool) -> Option<()> {
        let at = self.pos;
        match self.peek()? {
            b'p' => {
                self.pos += 1;
                self.put_if(emit, b"_");
            }
            b'B' => {
                self.pos += 1;
                return self.back(at, |v| v.konst(emit));
            }
            _ => {
                self.ty(false)?;
                let neg = self.eat(b'n');
                let mut v = Some(0u64);
                while let Some(d) = self.peek().and_then(|c| (c as char).to_digit(16)) {
                    v = v.and_then(|x| x.checked_mul(16)).and_then(|x| x.checked_add(d as u64));
                    self.pos += 1;
                }
                if !self.eat(b'_') {
                    return None;
                }
                match v {
                    Some(mut v) if emit => {
                        if neg {
                            self.put(b"-");
                        }
                        let mut d = [0u8; 20];
                        let mut i = d.len();
                        loop {
                            i -= 1;
                            d[i] = b'0' + (v % 10) as u8;
                            v /= 10;
                            if v == 0 {
                                break;
                            }
                        }
                        self.put(&d[i..]);
                    }
                    None if emit => self.put(b"_"),
                    _ => {}
                }
            }
        }
        Some(())
    }

    fn ty(&mut self, emit: bool) -> Option<()> {
        self.steps += 1;
        if self.steps > V0_STEPS || self.depth >= V0_DEPTH {
            return None;
        }
        let at = self.pos;
        let c = self.peek()?;
        if c.is_ascii_lowercase() {
            self.pos += 1;
            let name: &[u8] = match c {
                b'a' => b"i8",
                b'b' => b"bool",
                b'c' => b"char",
                b'd' => b"f64",
                b'e' => b"str",
                b'f' => b"f32",
                b'h' => b"u8",
                b'i' => b"isize",
                b'j' => b"usize",
                b'l' => b"i32",
                b'm' => b"u32",
                b'n' => b"i128",
                b'o' => b"u128",
                b'p' => b"_",
                b's' => b"i16",
                b't' => b"u16",
                b'u' => b"()",
                b'v' => b"...",
                b'x' => b"i64",
                b'y' => b"u64",
                b'z' => b"!",
                _ => return None,
            };
            self.put_if(emit, name);
            return Some(());
        }
        self.depth += 1;
        let r = (|| -> Option<()> {
            match c {
                b'A' => {
                    self.pos += 1;
                    self.put_if(emit, b"[");
                    self.ty(emit)?;
                    self.put_if(emit, b"; ");
                    self.konst(emit)?;
                    self.put_if(emit, b"]");
                }
                b'S' => {
                    self.pos += 1;
                    self.put_if(emit, b"[");
                    self.ty(emit)?;
                    self.put_if(emit, b"]");
                }
                b'T' => {
                    self.pos += 1;
                    self.put_if(emit, b"(");
                    let mut first = true;
                    while self.peek()? != b'E' {
                        if !first {
                            self.put_if(emit, b", ");
                        }
                        first = false;
                        self.ty(emit)?;
                    }
                    self.pos += 1;
                    self.put_if(emit, b")");
                }
                b'R' | b'Q' => {
                    self.pos += 1;
                    if self.eat(b'L') {
                        self.base62()?;
                    }
                    self.put_if(emit, if c == b'R' { b"&" } else { b"&mut " });
                    self.ty(emit)?;
                }
                b'P' | b'O' => {
                    self.pos += 1;
                    self.put_if(emit, if c == b'P' { b"*const " } else { b"*mut " });
                    self.ty(emit)?;
                }
                b'F' => {
                    self.pos += 1;
                    self.binder()?;
                    self.eat(b'U');
                    if self.eat(b'K') && !self.eat(b'C') {
                        self.ident()?;
                    }
                    while self.peek()? != b'E' {
                        self.ty(false)?;
                    }
                    self.pos += 1;
                    self.ty(false)?;
                    self.put_if(emit, b"fn(..)");
                }
                b'D' => {
                    self.pos += 1;
                    self.binder()?;
                    self.put_if(emit, b"dyn ");
                    let mut first = true;
                    while self.peek()? != b'E' {
                        self.path(emit && first)?;
                        first = false;
                        // Associated-type binding: `p`, an identifier, then a type.
                        while self.eat(b'p') {
                            self.ident()?;
                            self.ty(false)?;
                        }
                    }
                    self.pos += 1;
                    if self.eat(b'L') {
                        self.base62()?;
                    }
                }
                b'B' => {
                    self.pos += 1;
                    return self.back(at, |v| v.ty(emit));
                }
                _ => return self.path(emit),
            }
            Some(())
        })();
        self.depth -= 1;
        r
    }

    /// Optional `G` and a base-62 count: how many lifetimes the binder introduces.
    fn binder(&mut self) -> Option<()> {
        if self.eat(b'G') {
            self.base62()?;
        }
        Some(())
    }
}
