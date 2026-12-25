// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `TRACECTL.ELF`: the kernel tracer's reader (TRACE).
//!
//! Its topology row is the whole of its authority: `Cap<Trace>` (found with
//! `SYS_CAP_INFO`, presented to the tracer's ops on every call) and
//! `/fat` read-write for a trace file. Without the capability it still asks,
//! with a handle of the tracer's type that names no capability (generation 0,
//! which no slot is granted with), so the refusal is the kernel's
//! capability check and is recorded. The null handle would not do:
//! `SYS_INVOKE` reads an op in the namespace of the handle's type, and a null
//! handle's type has no tracer ops (`Invalid`, before any table is read).
//!
//! The kernel writes one ring per CPU in one shared region
//! (`azos_rings::region::trace`); this program maps it, is the single consumer of
//! every ring, and polls: the producer rings no doorbell, which is what keeps
//! a record to one cache line. Two readers at once would race each other's
//! tails; run one.
//!
//! ```text
//! tracectl info                      geometry, classes, mask, per-CPU drops
//! tracectl start [CLASSES]           start recording (default: every class)
//! tracectl stop                      stop recording (mask 0)
//! tracectl stream [-n N] [-t MS] [-c CLASSES] [-p MS] [-m N] [-q] [-o FILE]
//!     record CLASSES (default: every class) and stream decoded records
//!     until N records or MS milliseconds (default 5000 ms), polling every
//!     -p MS (default 2); -q prints only the summary; -o writes the records
//!     to FILE (e.g. /fat/TRACE.TXT). The previous mask is restored if the
//!     capture mask is still active. A
//!     change of the runtime mask while it streams opens a segment; the
//!     summary counts each segment's records per class, those of a masked
//!     class near a boundary ("late") and past it ("outside", which must be
//!     0). -m N stops 300 ms after the Nth change.
//! tracectl profile [-t MS] [-p MS] [-k KERNEL_ELF] [-u USER_ELF] [-o FOLDED] [-j PERFETTO]
//!     the sampling profiler (Kconfig PROFILER; see `profile.rs`): folded
//!     stacks for flame graphs, and a Perfetto trace, symbolized from the ELF
//!     files given.
//! CLASSES: all | a comma list of sched,irq,syscall,ipc,fault,proc,lat,prof | 0xMASK
//! ```
//!
//! Exit 0 on success, 1 when the kernel refused or the tracer is compiled
//! out, 2 on a usage error.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod capture;
mod profile;

use azos_libsys as sys;
use sys::targets::{Dir, File};
use sys::roles::Role;
use sys::{Cap, CapRef};
use azos_rings::region::trace::{Pop, TraceConsumer, TraceGeometry, TraceHead, TraceRecord};
use azos_rings::region::SharedMap;
use azos_abi::trace::*;


fn put(to: Role, b: &[u8]) {
    let _ = sys::roles::write_all(to, b);
}

/// A line buffer flushed to the console or to a `Cap<File>`.
struct Out {
    buf: [u8; 2048],
    len: usize,
    /// `Some(file)`: a file; `None`: stdout.
    file: Option<Cap<File>>,
    quiet: bool,
    error: Option<isize>,
}

impl Out {
    fn new(file: Option<Cap<File>>, quiet: bool) -> Self {
        Self { buf: [0; 2048], len: 0, file, quiet, error: None }
    }

    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        match &self.file {
            Some(f) => {
                if self.error.is_none() {
                    self.error = capture::write_file(&self.buf[..self.len], |buf| {
                        sys::fs::append(f.as_ref(), buf).map_err(|e| -(e.code() as isize))
                    }).err();
                }
            }
            None => put(Role::Out, &self.buf[..self.len]),
        }
        self.len = 0;
    }
    fn close(&mut self) -> Result<(), isize> {
        self.flush();
        if let Some(f) = self.file.take() {
            if let Err(e) = sys::fs::fsync(f.as_ref()) {
                self.error.get_or_insert(-(e.code() as isize));
            }
        }
        self.error.take().map_or(Ok(()), Err)
    }
    fn s(&mut self, b: &[u8]) {
        if self.quiet {
            return;
        }
        if self.len + b.len() > self.buf.len() {
            self.flush();
        }
        let n = b.len().min(self.buf.len());
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }
    fn dec(&mut self, v: u64) {
        let mut d = [0u8; 20];
        let n = fmt_dec(v, &mut d);
        self.s(&d[20 - n..]);
    }
    fn dec_pad(&mut self, v: u64, width: usize) {
        let mut d = [0u8; 20];
        let n = fmt_dec(v, &mut d);
        for _ in n..width {
            self.s(b"0");
        }
        self.s(&d[20 - n..]);
    }
    fn hex(&mut self, v: u64) {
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
        self.s(&d[i..]);
    }
    fn kv(&mut self, k: &[u8], v: u64) {
        self.s(b" ");
        self.s(k);
        self.s(b"=");
        self.dec(v);
    }
    fn kvi(&mut self, k: &[u8], v: i64) {
        self.s(b" ");
        self.s(k);
        self.s(b"=");
        if v < 0 {
            self.s(b"-");
        }
        self.dec(v.unsigned_abs());
    }
    fn kx(&mut self, k: &[u8], v: u64) {
        self.s(b" ");
        self.s(k);
        self.s(b"=");
        self.hex(v);
    }
}

fn fmt_dec(mut v: u64, d: &mut [u8; 20]) -> usize {
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    d.len() - i
}

fn err(msg: &[u8]) {
    put(Role::Log, b"tracectl: ");
    put(Role::Log, msg);
    put(Role::Log, b"\n");
}

/// A file written whole: made when missing, cut to zero.
const REWRITE: sys::OpenFlags = sys::OpenFlags::WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::TRUNCATE).union(sys::OpenFlags::APPEND);

/// The row's own directory, the one tree it holds: every file is opened
/// beneath it.
const OWN: &[u8] = b"/fat";

fn root_dir() -> Result<CapRef<'static, Dir>, i32> {
    sys::fs::own_dir().map_err(|e| err_rc(b"directory", -(e.code() as isize)))
}

/// The name beneath [`OWN`] of `path` (not NUL-terminated): an absolute path
/// beneath it, or a relative name, which is beneath it already. `None` for an
/// absolute path elsewhere.
pub(crate) fn beneath_own(path: &[u8]) -> Option<&[u8]> {
    if path.first() == Some(&b'/') { sys::name_beneath(OWN, path) } else { Some(path) }
}

/// Open `path` ([`beneath_own`]) beneath `root`: `NODE_OPENAT`. A name of 64
/// bytes or more, or a path outside the directory, is `Invalid`.
fn open_beneath(root: CapRef<'_, Dir>, path: &[u8], flags: sys::OpenFlags) -> Result<Cap<File>, sys::call_error::FsError> {
    let path = beneath_own(path).ok_or(sys::call_error::FsError::Invalid)?;
    let mut p = [0u8; 64];
    if path.len() >= p.len() {
        return Err(sys::call_error::FsError::Invalid);
    }
    p[..path.len()].copy_from_slice(path);
    sys::fs::open_at(root, &p[..path.len() + 1], flags)
}

fn err_rc(what: &[u8], r: isize) -> i32 {
    let mut o = Out::new(None, false);
    o.s(b"tracectl: ");
    o.s(what);
    if r == -(azos_abi::error::Status::Unsupported as isize) {
        o.s(b": the tracer is compiled out (KTRACE)\n");
    } else {
        o.s(b" refused: ");
        o.kvi(b"rc", r as i64);
        o.s(b"\n");
    }
    let n = o.len;
    put(Role::Log, &o.buf[..n]);
    1
}


fn parse_dec(a: &[u8]) -> Option<u64> {
    if a.is_empty() || a.len() > 12 {
        return None;
    }
    let mut v = 0u64;
    for &b in a {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    Some(v)
}

/// `all`, `0xMASK`, or a comma list of class names.
fn parse_classes(a: &[u8]) -> Option<u32> {
    if a == b"all" {
        return Some(TRACE_MASK_ALL);
    }
    if let Some(h) = a.strip_prefix(b"0x") {
        let mut v = 0u32;
        if h.is_empty() || h.len() > 8 {
            return None;
        }
        for &b in h {
            let d = (b as char).to_digit(16)?;
            v = (v << 4) | d;
        }
        return Some(v);
    }
    let mut m = 0u32;
    for name in a.split(|&b| b == b',') {
        let c = (0..TRACE_CLASSES).find(|&c| trace_class_name(c).as_bytes() == name)?;
        m |= 1 << c;
    }
    (m != 0).then_some(m)
}

fn usage() -> i32 {
    put(
        Role::Log,
        b"usage: tracectl info | start [CLASSES] | stop |\n       \
          stream [-n N] [-t MS] [-c CLASSES] [-p MS] [-m N] [-q] [-o FILE] |\n       \
          profile [-t MS] [-p MS] [-k KERNEL_ELF] [-u USER_ELF] [-o FOLDED] [-j PERFETTO]\n\
          CLASSES: all | sched,irq,syscall,ipc,fault,proc,lat,prof | 0xMASK\n",
    );
    2
}


fn cap() -> azos_abi::cap::HandleWord {
    // No grant in the row: a tracer-typed handle that names no slot.
    // The kernel's capability check refuses the call and records that refusal.
    sys::caps::find::<sys::targets::Trace>(0)
        .map_or_else(|_| azos_abi::cap::CapHandle::pack_checked(sys::ty::TRACE, 0, 0).map_or(0, |h| h.to_word()), |h| h.raw())
}

fn ctl<const OP: u16>(cap: azos_abi::cap::HandleWord, arg: u64) -> isize {
    sys::call_error::word_of(sys::trace_ctl::<OP>(cap, arg))
}

/// The trace region, its header words and the geometry they state.
type Mapped = (SharedMap<'static>, TraceHead<'static>, TraceGeometry);

fn map(cap: azos_abi::cap::HandleWord) -> Result<Mapped, i32> {
    let bytes = ctl::<{ sys::invoke_abi::LOG_TRACE_REGION_BYTES }>(cap, 0);
    if bytes < 0 {
        return Err(err_rc(b"region", bytes));
    }
    let base = ctl::<{ sys::invoke_abi::LOG_TRACE_MAP }>(cap, 0);
    if base < 0 {
        return Err(err_rc(b"map", base));
    }
    // SAFETY: the kernel mapped its region here for good, `bytes` long and writable, and this program reads it as that layout only.
    let region = unsafe { SharedMap::from_mapping(base as usize, bytes as usize) };
    match region.and_then(|m| Some((m, m.words()?, TraceGeometry::from_header(m)?))) {
        Some(v) => Ok(v),
        None => {
            err(b"the trace region's header is not one this reader knows");
            Err(1)
        }
    }
}

fn info() -> i32 {
    let c = cap();
    let classes = ctl::<{ sys::invoke_abi::LOG_TRACE_INFO }>(c, 0);
    if classes < 0 {
        return err_rc(b"info", classes);
    }
    let (region, head, g) = match map(c) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut o = Out::new(None, false);
    o.s(b"tracectl:");
    o.kv(b"cpus", g.ncpu as u64);
    o.kv(b"entries", g.entries as u64);
    o.s(if g.policy == azos_rings::region::trace::POLICY_OVERWRITE { b" policy=overwrite" } else { b" policy=drop" });
    o.s(if g.ts_source == azos_rings::region::trace::TS_CYCLES { b" ts=cycles" } else { b" ts=timebase" });
    o.kv(b"hz", g.ts_hz);
    o.kx(b"classes", classes as u64);
    o.kx(b"mask", TraceGeometry::mask(head) as u64);
    o.s(b"\n");
    for cpu in 0..g.ncpu {
        let cons = TraceConsumer::new(region, &g, cpu);
        o.s(b"tracectl: cpu");
        o.dec(cpu as u64);
        o.kv(b"drops", cons.drops() as u64);
        o.kv(b"tail", cons.tail() as u64);
        o.s(b"\n");
    }
    o.flush();
    0
}

fn set_mask(mask: u32, what: &[u8]) -> i32 {
    let c = cap();
    let prev = ctl::<{ sys::invoke_abi::LOG_TRACE_SET_MASK }>(c, mask as u64);
    if prev < 0 {
        return err_rc(what, prev);
    }
    let now = ctl::<{ sys::invoke_abi::LOG_TRACE_GET_MASK }>(c, 0);
    let mut o = Out::new(None, false);
    o.s(b"tracectl: ");
    o.s(what);
    o.kx(b"mask", now.max(0) as u64);
    o.kx(b"was", prev as u64);
    o.s(b"\n");
    o.flush();
    0
}

/// Mask segments a stream tracks (the first, and one per observed change).
const MAX_SEGS: usize = 8;
/// A class absent from the segment mask is "late" within this many
/// nanoseconds of a boundary whose other side has the class: the record
/// was in flight, or this reader had not noticed the change yet.
/// Farther out it is "outside", which the mask forbids.
const SEG_GRACE_NS: u64 = 20_000_000;
/// With `-m N`: how long to keep reading after the Nth change.
const SEG_TAIL_MS: u64 = 300;

/// One stretch of the stream under one runtime mask, as the reader saw it.
#[derive(Clone, Copy)]
struct Seg {
    start_ns: u64,
    mask: u32,
    counts: [u64; TRACE_CLASSES as usize],
    late: u64,
    outside: u64,
    /// Timestamp of the first "outside" record, in ns. Printed beside `at_ns`
    /// (the kernel-dated change) so the gap past the boundary is visible.
    first_outside_ns: u64,
}

impl Seg {
    const fn new(start_ns: u64, mask: u32) -> Seg {
        Seg { start_ns, mask, counts: [0; TRACE_CLASSES as usize], late: 0, outside: 0, first_outside_ns: 0 }
    }
}

fn seg_book(segs: &mut [Seg], class: u32, ns: u64) {
    let Some(k) = segs.iter().rposition(|s| s.start_ns <= ns) else { return };
    let bit = 1u32 << class;
    segs[k].counts[class as usize] += 1;
    if segs[k].mask & bit != 0 {
        return;
    }
    let near_prev = k > 0 && segs[k - 1].mask & bit != 0 && ns < segs[k].start_ns + SEG_GRACE_NS;
    let near_next = k + 1 < segs.len() && segs[k + 1].mask & bit != 0 && ns + SEG_GRACE_NS >= segs[k + 1].start_ns;
    if near_prev || near_next {
        segs[k].late += 1;
    } else {
        if segs[k].outside == 0 {
            segs[k].first_outside_ns = ns;
        }
        segs[k].outside += 1;
    }
}

/// Rings this reader drains: the layout's bound (a region never has more).
const MAX_RINGS: usize = azos_rings::region::trace::TRACE_MAX_CPUS as usize;

/// Records taken per poll, all rings together, before the merge.
/// Shared across rings (`per_ring`). 64 apiece would be 128 KiB
/// once a region holds `MAX_RINGS` CPUs (`NR_CPUS`).
const BATCH_RECORDS: usize = 512;

fn per_ring(ncpu: usize) -> usize {
    (BATCH_RECORDS / ncpu.max(1)).max(1)
}

/// The per-poll batches, in `.bss`: 16 KiB would not fit the stack.
static BATCH_BUF: sys::Claim<[TraceRecord; BATCH_RECORDS]> =
    sys::Claim::new([TraceRecord { ts: 0, seq: 0, event: 0, cpu: 0, flags: 0, args: [0; 4] }; BATCH_RECORDS]);

/// Ftrace-like text line for one record.
fn emit(o: &mut Out, r: &TraceRecord, hz: u64) {
    o.s(b"[cpu");
    o.dec(r.cpu as u64);
    o.s(b"] ");
    if hz != 0 {
        let ns = (r.ts as u128 * 1_000_000_000 / hz as u128) as u64;
        o.dec(ns / 1_000_000_000);
        o.s(b".");
        o.dec_pad(ns % 1_000_000_000, 9);
    } else {
        o.dec(r.ts);
    }
    o.s(b" ");
    o.s(trace_event_name(r.event).as_bytes());
    let a = r.args;
    match r.event {
        TRACE_EV_SCHED_SWITCH => {
            o.kv(b"prev", a[0] as u64);
            o.kv(b"next", a[1] as u64);
            o.kv(b"prev_state", a[2] as u64);
            o.s(match a[3] {
                0 => b" reason=voluntary" as &[u8],
                1 => b" reason=preempted",
                _ => b" reason=ipc-handoff",
            });
        }
        TRACE_EV_SCHED_WAKEUP => {
            o.kv(b"tid", a[0] as u64);
            o.kv(b"cpu", a[1] as u64);
            o.kv(b"waker", a[2] as u64);
        }
        TRACE_EV_IRQ_ENTRY | TRACE_EV_IRQ_EXIT => o.kv(b"irq", a[0] as u64),
        TRACE_EV_SYS_ENTER => {
            o.kv(b"nr", a[0] as u64);
            o.kv(b"tid", a[1] as u64);
            o.kx(b"a0", a[2] as u64);
            o.kx(b"a1", a[3] as u64);
        }
        TRACE_EV_SYS_EXIT => {
            o.kv(b"nr", a[0] as u64);
            o.kv(b"tid", a[1] as u64);
            o.kvi(b"ret", (a[2] as u64 | (a[3] as u64) << 32) as i64);
        }
        TRACE_EV_SYS_DENY => {
            o.kv(b"nr", a[0] as u64);
            o.kv(b"tid", a[1] as u64);
        }
        TRACE_EV_IPC_CALL => {
            o.kv(b"caller", a[0] as u64);
            o.kv(b"server", a[1] as u64);
            o.kx(b"label", a[2] as u64);
        }
        TRACE_EV_IPC_REPLY => {
            o.kv(b"server", a[0] as u64);
            o.kv(b"caller", a[1] as u64);
            o.kv(b"status", a[2] as u64);
        }
        TRACE_EV_PAGE_FAULT => {
            o.kx(b"addr", a[0] as u64 | (a[1] as u64) << 32);
            o.kv(b"cause", a[2] as u64);
            o.kv(b"tid", a[3] as u64);
        }
        TRACE_EV_PROC_SPAWN => {
            o.kv(b"child", a[0] as u64);
            o.kv(b"parent", a[1] as u64);
        }
        TRACE_EV_PROC_EXIT => {
            o.kv(b"tid", a[0] as u64);
            o.kvi(b"code", a[1] as i32 as i64);
        }
        TRACE_EV_PROC_SIGNAL => {
            o.kv(b"tid", a[0] as u64);
            o.kv(b"signo", a[1] as u64);
            o.kv(b"sender", a[2] as u64);
            o.kv(b"action", a[3] as u64);
        }
        TRACE_EV_LAT_IRQSOFF | TRACE_EV_LAT_PREEMPTOFF => {
            o.kv(b"ticks", a[0] as u64 | (a[1] as u64) << 32);
            o.kx(b"open", a[2] as u64);
            o.kx(b"close", a[3] as u64);
        }
        _ => {
            for (i, v) in a.iter().enumerate() {
                o.kx([b"a0", b"a1", b"a2", b"a3"][i], *v as u64);
            }
        }
    }
    o.s(b"\n");
}

struct Opts {
    count: u64,
    ms: u64,
    poll_ms: u64,
    classes: Option<u32>,
    quiet: bool,
    file: Option<&'static [u8]>,
    /// Stop [`SEG_TAIL_MS`] after this many changes of the runtime mask.
    mask_changes: u64,
}

fn parse_stream_opts() -> Option<Opts> {
    let mut o = Opts { count: u64::MAX, ms: 0, poll_ms: 2, classes: None, quiet: false, file: None, mask_changes: 0 };
    let mut i = 2;
    while let Some(a) = sys::arg(i) {
        match a {
            b"-q" => o.quiet = true,
            b"-n" | b"-t" | b"-p" | b"-c" | b"-o" | b"-m" => {
                let v = sys::arg(i + 1)?;
                match a {
                    b"-n" => o.count = parse_dec(v).filter(|&n| n > 0)?,
                    b"-t" => o.ms = parse_dec(v).filter(|&n| n > 0)?,
                    b"-p" => o.poll_ms = parse_dec(v).filter(|&n| n > 0 && n <= 1000)?,
                    b"-c" => o.classes = Some(parse_classes(v)?),
                    b"-m" => o.mask_changes = parse_dec(v).filter(|&n| n > 0 && n < MAX_SEGS as u64)?,
                    _ => o.file = Some(v),
                }
                i += 1;
            }
            _ => return None,
        }
        i += 1;
    }
    if o.ms == 0 && o.count == u64::MAX {
        o.ms = 5000;
    }
    Some(o)
}

fn restore_mask(c: azos_abi::cap::HandleWord, head: TraceHead<'static>, want: u32, prev: isize) {
    capture::restore_mask(TraceGeometry::mask(head), want, || {
        ctl::<{ sys::invoke_abi::LOG_TRACE_SET_MASK }>(c, prev as u64);
    });
}

fn stream() -> i32 {
    let Some(opts) = parse_stream_opts() else { return usage() };
    let Some(batch) = BATCH_BUF.take() else { return 1 };
    let c = cap();
    let compiled = ctl::<{ sys::invoke_abi::LOG_TRACE_INFO }>(c, 0);
    if compiled < 0 {
        return err_rc(b"info", compiled);
    }
    let (region, head, g) = match map(c) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let ncpu = (g.ncpu as usize).min(MAX_RINGS);
    let mut cons = [None::<TraceConsumer>; MAX_RINGS];
    let mut drops0 = [0u32; MAX_RINGS];
    // Records left by an earlier session are not this one's: skip them, and
    // count drops from here on.
    let mut stale = 0u64;
    for cpu in 0..ncpu {
        let mut k = TraceConsumer::new(region, &g, cpu as u32);
        while let Pop::Rec(_) | Pop::Lost(_) = k.pop() {
            stale += 1;
        }
        k.release();
        drops0[cpu] = k.drops();
        cons[cpu] = Some(k);
    }
    let want = opts.classes.unwrap_or(TRACE_MASK_ALL) & compiled as u32;
    let prev = ctl::<{ sys::invoke_abi::LOG_TRACE_SET_MASK }>(c, want as u64);
    if prev < 0 {
        return err_rc(b"start", prev);
    }
    let file = match opts.file {
        Some(path) => {
            let root = match root_dir() {
                Ok(r) => r,
                Err(code) => {
                    restore_mask(c, head, want, prev);
                    return code;
                }
            };
            match open_beneath(root, path, REWRITE) {
                Ok(f) => Some(f),
                Err(e) => {
                    restore_mask(c, head, want, prev);
                    return err_rc(b"open", -(e.code() as isize));
                }
            }
        }
        None => None,
    };
    // Always printed, `-q` or not: a controller started beside this stream
    // waits for it, so its mask change cannot land before this one.
    {
        let mut hello = Out::new(None, false);
        hello.s(b"tracectl: stream");
        hello.kx(b"mask", TraceGeometry::mask(head) as u64);
        hello.kv(b"cpus", ncpu as u64);
        hello.s(b"\n");
        hello.flush();
    }
    let mut out = Out::new(file, opts.quiet);
    let t0 = sys::vdso_now_ns();
    let mut segs = [Seg::new(0, 0); MAX_SEGS];
    let mut nsegs = 1;
    segs[0] = Seg::new(t0, TraceGeometry::mask(head));
    let mut changes_done_at: Option<u64> = None;
    let deadline = if opts.ms == 0 { u64::MAX } else { t0 + opts.ms * 1_000_000 };
    let (mut read, mut lost) = (0u64, 0u64);
    let mut per_class = [0u64; TRACE_CLASSES as usize];
    let mut n = [0usize; MAX_RINGS];
    let per = per_ring(ncpu);
    let mut unprinted = 0;
    'outer: loop {
        let mut any = false;
        for cpu in 0..ncpu {
            let k = cons[cpu].as_mut().unwrap();
            n[cpu] = 0;
            while n[cpu] < per {
                match k.pop() {
                    Pop::Rec(r) => {
                        batch[cpu * per + n[cpu]] = r;
                        n[cpu] += 1;
                    }
                    Pop::Lost(l) => lost += l as u64,
                    Pop::Empty => break,
                }
            }
            k.release();
            any |= n[cpu] != 0;
        }
        // A mask change (by `tracectl start`/`stop`, or anyone holding
        // Cap<Trace>) opens a new segment.
        // Checked after the batches were taken and before they are booked:
        // a record of this batch that is later than the change belongs to
        // the new segment.
        let now = sys::vdso_now_ns();
        let m = TraceGeometry::mask(head);
        if m != segs[nsegs - 1].mask && nsegs < MAX_SEGS {
            // Dated by the kernel's clock when it can be (the same timebase
            // as the records), else by when this reader saw it.
            let kts = TraceGeometry::mask_ts(head);
            let at = if g.ts_hz != 0 && kts != 0 { (kts as u128 * 1_000_000_000 / g.ts_hz as u128) as u64 } else { now };
            segs[nsegs] = Seg::new(at, m);
            nsegs += 1;
            if opts.mask_changes != 0 && nsegs as u64 > opts.mask_changes && changes_done_at.is_none() {
                changes_done_at = Some(now);
            }
        }
        // Merge the CPUs' batches by timestamp (each batch is in order).
        let mut at = [0usize; MAX_RINGS];
        loop {
            let mut best: Option<usize> = None;
            for cpu in 0..ncpu {
                if at[cpu] < n[cpu] && best.is_none_or(|b| batch[cpu * per + at[cpu]].ts < batch[b * per + at[b]].ts) {
                    best = Some(cpu);
                }
            }
            let Some(cpu) = best else { break };
            let r = batch[cpu * per + at[cpu]];
            at[cpu] += 1;
            emit(&mut out, &r, g.ts_hz);
            let class = trace_event_class(r.event) as usize;
            if class < per_class.len() {
                per_class[class] += 1;
                if g.ts_hz != 0 {
                    let ns = (r.ts as u128 * 1_000_000_000 / g.ts_hz as u128) as u64;
                    seg_book(&mut segs[..nsegs], class as u32, ns);
                }
            }
            read += 1;
            if read >= opts.count {
                unprinted = capture::unprinted(&n[..ncpu], &at[..ncpu]);
                break 'outer;
            }
        }
        let now = sys::vdso_now_ns();
        if now >= deadline {
            break;
        }
        if changes_done_at.is_some_and(|t| now >= t + SEG_TAIL_MS * 1_000_000) {
            break;
        }
        if !any {
            sys::sleep(opts.poll_ms);
        }
    }
    let elapsed_ms = (sys::vdso_now_ns() - t0) / 1_000_000;
    restore_mask(c, head, want, prev);
    let output = out.close();
    let mut drops = 0u64;
    for cpu in 0..ncpu {
        let k = cons[cpu].as_ref().unwrap();
        drops += k.drops().wrapping_sub(drops0[cpu]) as u64;
    }
    let mut s = Out::new(None, false);
    s.s(b"tracectl: read ");
    s.dec(read);
    s.s(b" records from ");
    s.dec(ncpu as u64);
    s.s(b" cpus in ");
    s.dec(elapsed_ms);
    s.s(b" ms,");
    s.kv(b"drops", drops);
    s.kv(b"lost", lost);
    s.kv(b"skipped", stale);
    s.kv(b"unprinted", unprinted);
    s.s(b"\ntracectl: classes");
    for (cl, v) in per_class.iter().enumerate() {
        if compiled as u32 & (1 << cl) != 0 {
            s.kv(trace_class_name(cl as u32).as_bytes(), *v);
        }
    }
    s.s(b" \n");
    if nsegs > 1 || opts.mask_changes != 0 {
        for (k, seg) in segs[..nsegs].iter().enumerate() {
            s.s(b"tracectl: segment ");
            s.dec(k as u64);
            s.kx(b"mask", seg.mask as u64);
            for (cl, v) in seg.counts.iter().enumerate() {
                if compiled as u32 & (1 << cl) != 0 {
                    s.kv(trace_class_name(cl as u32).as_bytes(), *v);
                }
            }
            s.kv(b"late", seg.late);
            s.kv(b"outside", seg.outside);
            s.kv(b"at_ns", seg.start_ns);
            if seg.outside != 0 {
                s.kv(b"first_outside_ns", seg.first_outside_ns);
            }
            s.s(b" \n");
        }
    }
    s.flush();
    capture::output_exit(output, |code| err_rc(b"write", code))
}

#[sys::main(panic_exit = 70)]
fn run() -> i32 {
    match sys::arg(1).unwrap_or(b"") {
        b"info" if sys::arg(2).is_none() => info(),
        b"start" => match sys::arg(2) {
            None => set_mask(TRACE_MASK_ALL, b"start"),
            Some(a) if sys::arg(3).is_none() => match parse_classes(a) {
                Some(m) => set_mask(m, b"start"),
                None => usage(),
            },
            _ => usage(),
        },
        b"stop" if sys::arg(2).is_none() => set_mask(0, b"stop"),
        b"stream" => stream(),
        b"profile" => profile::run(),
        _ => usage(),
    }
}
