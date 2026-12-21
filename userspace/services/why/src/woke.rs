// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `why woke [N]` lists the newest wakes (source, target, time) and the first
//! Domain groups the tree publishes, in bind order.
//!
//! Values are plain loads from the introspection tree (`metrics/wake/`,
//! `kernel/src/boot/inspect_metrics.rs`, Kconfig `WAKE_RING_ENTRIES`):
//!
//! ```text
//! metrics/wake/total        wakes since boot
//! metrics/wake/offered      wakes offered to the ring
//! metrics/wake/now_us       clock in microseconds at the write
//! metrics/wake/sources      source names in index order, spaces between them
//! metrics/wake/r<K>         K-th newest wake: [seq, at_us, src, line, domain, cpu, from_cpu]
//! metrics/wake/d<G>/{domain, wakes, per_s}
//! wake/now_us               admin region: same clock when that tree was written
//! wake/r<K>                 admin region: the public fields, then [tid, waker]
//! ```
//!
//! Any task may map the public region, so those rows carry source and Domain
//! and no task id. If this program's row also holds the admin region, and that
//! tree has the log, the listing adds the woken task and its waker. The header
//! names the view ([`View`]). Counters and Domain groups stay on the public tree.
//!
//! Host tests compile this file through `#[path]`
//! (`tests/host/inspect-tests/src/metrics.rs`).

use core::fmt::{self, Write};

use azos_inspect_lib::{Error, Inspector, Source, Value};

/// Buckets in a public ring entry. An admin node is [`ADMIN_FIELDS`]: these, then the woken task and its waker.
pub const FIELDS: usize = 7;
pub const ADMIN_FIELDS: usize = FIELDS + 2;
/// How many wakes to print when the command gives no count.
pub const DEFAULT_ROWS: usize = 16;
pub const ROWS_MAX: usize = 64;
/// Domain groups the tree has (`DOMAIN_GROUPS`).
const GROUPS: usize = 4;

/// Region the entries came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    /// No task ids. That is all the public region stores.
    #[default]
    Public,
    /// Woken task and its waker, from the admin region.
    Admin,
}

/// One ring entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub seq: u64,
    pub at_us: u64,
    pub src: u8,
    /// Interrupt line for an `irq` wake. Other sources store 0.
    pub line: u32,
    /// Domain key of the woken task. 0 is a kernel task.
    pub domain: u32,
    pub cpu: u8,
    pub from_cpu: u8,
    /// Task that was woken. 0 means this source names no task.
    /// Admin region only. The public view leaves this and `waker` at 0.
    pub tid: u32,
    pub waker: u32,
}

impl Row {
    fn of(b: &[u64]) -> Option<Row> {
        if b.len() != FIELDS && b.len() != ADMIN_FIELDS {
            return None;
        }
        Some(Row {
            seq: b[0],
            at_us: b[1],
            src: b[2] as u8,
            line: b[3] as u32,
            domain: b[4] as u32,
            cpu: b[5] as u8,
            from_cpu: b[6] as u8,
            tid: b.get(7).map_or(0, |v| *v as u32),
            waker: b.get(8).map_or(0, |v| *v as u32),
        })
    }
}

/// A Domain group: its key, wakes aimed at it, and the rate over the last refresh.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub domain: u64,
    pub wakes: u64,
    pub per_s: u64,
}

/// Snapshot taken from the wake tree.
pub struct Report {
    pub view: View,
    pub now_us: u64,
    pub total: u64,
    pub offered: u64,
    /// How many entries were filled. Newest first.
    pub n: usize,
    pub rows: [Row; ROWS_MAX],
    pub groups: [Group; GROUPS],
    /// Space-separated source names, copied from `metrics/wake/sources`.
    names: [u8; 128],
    names_len: usize,
}

impl Report {
    /// Name for source `n`. `?` if the kernel's list has no such entry.
    pub fn source(&self, n: u8) -> &str {
        let all = core::str::from_utf8(&self.names[..self.names_len]).unwrap_or("");
        all.split(' ').nth(n as usize).filter(|s| !s.is_empty()).unwrap_or("?")
    }
}

/// The wake tree could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No `metrics/wake` node. `WAKE_RING_ENTRIES` is 0, or the kernel has no introspection.
    Off,
    Tree,
}

/// Newest wakes, up to `want`, and the Domain counters.
/// Reads the admin ring when this mapping has it and that tree holds the log. Otherwise the public ring.
pub fn read(view: &mut Inspector<'_>, want: usize, report: &mut Report) -> Result<(), ReadError> {
    read_with(|path| view.read(path), want, report)
}

pub(crate) fn read_with(
    mut read: impl FnMut(&str) -> Result<Option<(Source, Value)>, Error>,
    want: usize,
    report: &mut Report,
) -> Result<(), ReadError> {
    let mut read = |path: &str| read(path).map_err(|_| ReadError::Tree);
    for _ in 0..3 {
        read_once(&mut read, want.min(ROWS_MAX), report)?;
        if report.rows[..report.n].windows(2).all(|pair| pair[0].seq > pair[1].seq)
            && u64_value(read("metrics/wake/total")?) == Some(report.total)
        {
            return Ok(());
        }
    }
    report.n = 0;
    Err(ReadError::Tree)
}

fn u64_value(value: Option<(Source, Value)>) -> Option<u64> {
    match value {
        Some((_, Value::U64(v))) => Some(v),
        _ => None,
    }
}

fn read_once(
    read: &mut impl FnMut(&str) -> Result<Option<(Source, Value)>, ReadError>,
    want: usize,
    report: &mut Report,
) -> Result<(), ReadError> {
    report.n = 0;
    let Some(total) = u64_value(read("metrics/wake/total")?) else {
        return Err(ReadError::Off);
    };
    report.total = total;
    report.offered = u64_value(read("metrics/wake/offered")?).unwrap_or(0);
    // The two regions share no path, so the node that answers is the region.
    // Admin unreadable (a rebuild still settling) stays on the public view.
    let (prefix, clock) = match read("wake/now_us").ok().flatten() {
        Some((Source::Admin, Value::U64(t))) => {
            report.view = View::Admin;
            ("wake/r", t)
        }
        _ => {
            report.view = View::Public;
            ("metrics/wake/r", u64_value(read("metrics/wake/now_us")?).unwrap_or(0))
        }
    };
    report.now_us = clock;
    report.names_len = 0;
    if let Some((_, Value::Str(s))) = read("metrics/wake/sources")? {
        let s = s.as_str().as_bytes();
        let n = s.len().min(report.names.len());
        report.names[..n].copy_from_slice(&s[..n]);
        report.names_len = n;
    }
    let mut path = Path::new();
    for k in 0..want {
        let p = path.set(prefix, k);
        let Some((_, Value::Hist(h))) = read(p)? else { break };
        let Some(row) = Row::of(h.buckets()) else { break };
        // Empty slot on a young boot: zeros, seq 0, no timestamp. Not a wake.
        if row.at_us == 0 {
            break;
        }
        report.rows[report.n] = row;
        report.n += 1;
    }
    for g in 0..GROUPS {
        let mut out = Group::default();
        for (leaf, slot) in [("domain", &mut out.domain), ("wakes", &mut out.wakes), ("per_s", &mut out.per_s)] {
            let p = path.group(g, leaf);
            *slot = u64_value(read(p)?).unwrap_or(0);
        }
        report.groups[g] = out;
    }
    Ok(())
}

impl Report {
    pub const fn new() -> Report {
        Report {
            view: View::Public,
            now_us: 0,
            total: 0,
            offered: 0,
            n: 0,
            rows: [Row { seq: 0, at_us: 0, src: 0, line: 0, domain: 0, cpu: 0, from_cpu: 0, tid: 0, waker: 0 }; ROWS_MAX],
            groups: [Group { domain: 0, wakes: 0, per_s: 0 }; GROUPS],
            names: [0; 128],
            names_len: 0,
        }
    }
}

/// Path kept on the stack, so a read does not allocate.
struct Path {
    buf: [u8; 40],
    len: usize,
}

impl Path {
    const fn new() -> Path {
        Path { buf: [0; 40], len: 0 }
    }

    fn set(&mut self, prefix: &str, n: usize) -> &str {
        self.len = 0;
        let _ = write!(self, "{prefix}{n}");
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    fn group(&mut self, g: usize, leaf: &str) -> &str {
        self.len = 0;
        let _ = write!(self, "metrics/wake/d{g}/{leaf}");
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for Path {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.buf.get_mut(self.len..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Age in microseconds, scaled so about three digits show: `850us`, `12.3ms`, `4.52s`, `3m07s`.
pub fn age(w: &mut dyn Write, us: u64) -> fmt::Result {
    match us {
        0..=999 => write!(w, "{us}us"),
        1_000..=99_999 => write!(w, "{}.{}ms", us / 1000, us % 1000 / 100),
        100_000..=999_999 => write!(w, "{}ms", us / 1000),
        1_000_000..=59_999_999 => write!(w, "{}.{:02}s", us / 1_000_000, us % 1_000_000 / 10_000),
        _ => write!(w, "{}m{:02}s", us / 60_000_000, us / 1_000_000 % 60),
    }
}

const HEADER_PUBLIC: &str = "     AGE      SEQ SOURCE     FROM         DOMAIN       CPU\n";
const HEADER_ADMIN: &str = "     AGE      SEQ SOURCE     FROM         WOKE         DOMAIN       CPU\n";

/// Sources the machine raises itself, so they name no waker (`azos_sched::wake_log::names_waker`).
/// The public view prints `-` for these, and `(admin)` when a task did the wake.
const MACHINE_SOURCES: [&str; 4] = ["timer", "irq", "isr", "reap"];

/// The listing: which view, a header, newest wake first, then Domains that have been woken.
pub fn render(r: &Report, w: &mut dyn Write) -> fmt::Result {
    let view = match r.view {
        View::Admin => "admin view",
        View::Public => "public view: task IDs are in the admin region, which this program does not hold",
    };
    writeln!(w, "{} wakes since boot, {} offered to the ring; the last {} logged below ({view})", r.total, r.offered, r.n)?;
    w.write_str(if r.view == View::Admin { HEADER_ADMIN } else { HEADER_PUBLIC })?;
    for row in &r.rows[..r.n] {
        // Pad from a buffer. `{:>8}` on a `Display` that writes in pieces pads only the first piece.
        let mut col = Col::new();
        age(&mut col, r.now_us.saturating_sub(row.at_us))?;
        let src = r.source(row.src);
        write!(w, "{:>8} {:>8} {:<10} ", col.as_str(), row.seq, src)?;
        let mut from = Col::new();
        match (src, r.view, row.waker) {
            ("irq", _, _) => write!(from, "line {}", row.line)?,
            (s, _, _) if MACHINE_SOURCES.contains(&s) => from.write_str("-")?,
            (_, View::Public, _) => from.write_str("(admin)")?,
            (_, View::Admin, 0) => from.write_str("-")?,
            (_, View::Admin, tid) => write!(from, "tid {tid}")?,
        }
        write!(w, "{:<12} ", from.as_str())?;
        if r.view == View::Admin {
            let mut woke = Col::new();
            write!(woke, "tid {}", row.tid)?;
            write!(w, "{:<12} ", woke.as_str())?;
        }
        let mut dom = Col::new();
        if row.domain == 0 {
            dom.write_str("kernel")?;
        } else {
            write!(dom, "{:#x}", row.domain)?;
        }
        write!(w, "{:<12} {}", dom.as_str(), row.cpu)?;
        if row.from_cpu != row.cpu {
            write!(w, " (from {})", row.from_cpu)?;
        }
        w.write_str("\n")?;
    }
    let mut any = false;
    for g in r.groups.iter().filter(|g| g.domain != 0) {
        if !any {
            any = true;
            writeln!(w, "woken Domains (key, wakes, per second):")?;
        }
        writeln!(w, "  {:#x} {:>10} {:>7}/s", g.domain, g.wakes, g.per_s)?;
    }
    Ok(())
}

/// One column, held whole so width padding covers all of it.
struct Col {
    buf: [u8; 24],
    len: usize,
}

impl Col {
    const fn new() -> Col {
        Col { buf: [0; 24], len: 0 }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for Col {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.buf.get_mut(self.len..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Printed before the program usage when `woke` is used wrong.
pub const USAGE: &str = "usage: why woke [N], N from 1 to 64";

/// How many wakes `why woke [N]` should print.
pub fn parse_count(args: &[&str]) -> Option<usize> {
    match args {
        [] => Some(DEFAULT_ROWS),
        [n] => n.parse::<usize>().ok().filter(|n| (1..=ROWS_MAX).contains(n)),
        _ => None,
    }
}
