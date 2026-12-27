// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The panic message in the report and the crash-log entry: no allocation, no lock, valid UTF-8.

use core::fmt::{self, Write};
use core::panic::{Location, PanicMessage};
use core::sync::atomic::{AtomicUsize, Ordering};

/// A panic message that tells a literal, which runs no formatting code, from one with arguments.
pub trait Message: fmt::Display {
    fn literal(&self) -> Option<&'static str>;
}

impl Message for PanicMessage<'_> {
    fn literal(&self) -> Option<&'static str> {
        self.as_str()
    }
}

impl Message for fmt::Arguments<'_> {
    fn literal(&self) -> Option<&'static str> {
        self.as_str()
    }
}

/// The reset path's line for a message with arguments: their Display/Debug code may wait on a lock a parked CPU holds.
pub const WITHHELD: &str = "(formatted message withheld on the reset path)";

/// The reset path's message line: the literal, or [`WITHHELD`].
pub fn reset_line(msg: &impl Message) -> &'static str {
    msg.literal().unwrap_or(WITHHELD)
}

struct BoundedWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    cut: bool,
}

impl Write for BoundedWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // A Display impl may ignore the error and write on: nothing lands after a gap.
        if self.cut {
            return Err(fmt::Error);
        }
        let mut n = s.len().min(self.buf.len() - self.len);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        if n < s.len() {
            self.cut = true;
            return Err(fmt::Error);
        }
        Ok(())
    }
}

/// Writes `[t=..] hart=.. task=.. [CONTAINED][ taint=..]` at the start of `buf`, leaving room for the entry's final newline. Returns the bytes written.
pub fn head(buf: &mut [u8], ts: u64, hart: usize, task: &str, contained: bool, bad_frees: (usize, Option<u64>)) -> usize {
    let Some(end) = buf.len().checked_sub(1) else {
        return 0;
    };
    let mut w = BoundedWriter { buf: &mut buf[..end], len: 0, cut: false };
    let _ = write!(w, "[t={ts}] hart={hart} task={task}{}", if contained { " CONTAINED" } else { "" });
    let n = w.len;
    n + crate::taint::pmm_bad_free(&mut buf[n..end], bad_frees)
}

/// Writes ` at file:line message\n` at `buf[pos..]`, cut at a char boundary so the newline always fits. Returns the bytes
/// written, 0 when `pos` is past the end. Without `formatted` only a literal message is written, so no Display code runs.
pub fn tail(buf: &mut [u8], pos: usize, loc: Option<&Location<'_>>, msg: &impl Message, formatted: bool) -> usize {
    let Some(end) = buf.len().checked_sub(1).filter(|&end| pos <= end) else {
        return 0;
    };
    let mut w = BoundedWriter { buf: &mut buf[pos..end], len: 0, cut: false };
    if let Some(loc) = loc {
        let _ = write!(w, " at {}:{}", loc.file(), loc.line());
    }
    let _ = match (formatted, msg.literal()) {
        (true, _) => write!(w, " {msg}"),
        (false, Some(s)) => write!(w, " {s}"),
        (false, None) => Ok(()),
    };
    let n = w.len;
    buf[pos + n] = b'\n';
    n + 1
}

/// The whole crash-log entry of a halt that takes no panic handler (a fatal kernel trap, a refused boot). Returns its length.
pub fn halt_entry(buf: &mut [u8], ts: u64, hart: usize, task: &str, bad_frees: (usize, Option<u64>)) -> usize {
    let pos = head(buf, ts, hart, task, false, bad_frees);
    pos + tail(buf, pos, None, &format_args!("fatal kernel halt, not a switch-off; its report went to the console only"), false)
}

/// `kernel stack overflow: task <tid> '<name>', stack slot <n>, pc 0x.., sp 0x..` into `buf`, without a newline: the line an
/// overflow prints before its report, which may not fit the stack the trap runs on. Returns its length.
pub fn overflow_line(buf: &mut [u8], tid: u32, name: &str, slot: usize, pc: usize, sp: usize) -> usize {
    let mut w = BoundedWriter { buf, len: 0, cut: false };
    let _ = write!(w, "kernel stack overflow: task {tid} '{name}', ");
    let _ = if slot == NO_SLOT { write!(w, "no stack slot") } else { write!(w, "stack slot {slot}") };
    let _ = write!(w, ", pc {pc:#x}, sp {sp:#x}");
    w.len
}

/// What the reset path's report cannot print from a panic message with arguments: where a kernel stack ran out. The overflow trap stores it
/// (lock-free, one CPU wins), its panic carries a literal, and the report prints [`OverflowNote::line`] after the message.
pub struct OverflowNote {
    hart: AtomicUsize,
    fields: [AtomicUsize; 4],
    ready: AtomicUsize,
}

const NO_HART: usize = usize::MAX;

/// A stack slot number that names no slot (the SP was outside the window).
pub const NO_SLOT: usize = usize::MAX;

pub static OVERFLOW: OverflowNote = OverflowNote::new();

impl OverflowNote {
    pub const fn new() -> Self {
        Self { hart: AtomicUsize::new(NO_HART), fields: [const { AtomicUsize::new(0) }; 4], ready: AtomicUsize::new(0) }
    }

    /// The first overflow keeps its note; a second one on another CPU leaves it alone, since only one report runs.
    pub fn note(&self, hart: usize, pc: usize, sp: usize, slot: usize, addr: usize) {
        if self.hart.compare_exchange(NO_HART, hart, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        for (cell, v) in self.fields.iter().zip([pc, sp, slot, addr]) {
            cell.store(v, Ordering::Relaxed);
        }
        self.ready.store(1, Ordering::Release);
    }

    /// `pc 0x.., sp 0x.., slot N, fault at 0x..` into `buf` when `hart` took the overflow, else 0 bytes. Integers only: no lock, no allocation.
    pub fn line(&self, hart: usize, buf: &mut [u8]) -> usize {
        if self.ready.load(Ordering::Acquire) != 1 || self.hart.load(Ordering::Relaxed) != hart {
            return 0;
        }
        let [pc, sp, slot, addr] = [0, 1, 2, 3].map(|i| self.fields[i].load(Ordering::Relaxed));
        let mut w = BoundedWriter { buf, len: 0, cut: false };
        let _ = write!(w, "pc {pc:#x}, sp {sp:#x}, ");
        let _ = if slot == NO_SLOT { write!(w, "no stack slot") } else { write!(w, "below the stack of slot {slot}") };
        let _ = write!(w, ", fault at {addr:#x}");
        w.len
    }
}
