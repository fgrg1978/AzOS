// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The frame of the native test programs: the check line and its tally, bounded waits on the guest's clock, and ([`start`]) the
//! children a check starts. `NTEST.ELF` (`main.rs`) runs every area; `NTFILES.ELF` (`bin/ntfiles`) is the child of the `files` area.

#![no_std]

use azos_libsys as sys;

pub mod start;
pub use start::*;

/// A child whose argument names no mode of its area.
pub const EXIT_NO_MODE: i32 = 0x7e;

/// The tally of one run. Each check prints one line, in one write, so a gate reads it whole.
pub struct Tap {
    /// The area the next checks belong to.
    pub area: &'static [u8],
    ok: u32,
    fail: u32,
}

impl Tap {
    pub const fn new(area: &'static [u8]) -> Self {
        Tap { area, ok: 0, fail: 0 }
    }

    /// Prints `[NTEST]   ok   <area>: <name> rc=<got>`; `got` is the number that decided it.
    pub fn check(&mut self, name: &[u8], ok: bool, got: isize) {
        let mut l = Line::new();
        l.put(if ok { b"[NTEST]   ok   " } else { b"[NTEST]  FAIL  " });
        l.put(self.area);
        l.put(b": ");
        l.put(name);
        l.put(b" rc=");
        l.int(got as i64);
        l.end();
        if ok {
            self.ok = self.ok.saturating_add(1);
        } else {
            self.fail = self.fail.saturating_add(1);
        }
    }

    /// The exit code that hands this tally, at most 63 checks of each kind, to the parent's [`Tap::absorb`].
    pub fn code(&self) -> i32 {
        TALLY_GOOD | (self.fail.min(63) << 6 | self.ok.min(63)) as i32
    }

    /// One check, `name`, that a child which printed its own checks reported them; the child's counts join this tally.
    pub fn absorb(&mut self, name: &[u8], code: isize) {
        let tally = code as i32;
        let reported = tally & !0xFFF == TALLY_GOOD;
        self.check(name, reported, code);
        if reported {
            self.ok = self.ok.saturating_add((tally & 63) as u32);
            self.fail = self.fail.saturating_add((tally >> 6 & 63) as u32);
        }
    }

    /// Prints the last line of a run, which the gate judges, and answers the run's exit code.
    pub fn done(&self) -> i32 {
        let mut l = Line::new();
        l.put(b"[NTEST] done: ");
        l.int(i64::from(self.ok));
        l.put(b" ok, ");
        l.int(i64::from(self.fail));
        l.put(b" failed");
        l.end();
        i32::from(self.fail != 0)
    }
}

/// A child that printed its own checks exits with this code and their counts ([`Tap::code`]).
const TALLY_GOOD: i32 = 0x2000;

/// One console line, written with one call.
pub struct Line {
    buf: [u8; 192],
    len: usize,
}

impl Line {
    pub const fn new() -> Self {
        Line { buf: [0; 192], len: 0 }
    }

    pub fn put(&mut self, s: &[u8]) {
        let room = self.buf.len() - 1 - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    pub fn int(&mut self, v: i64) {
        if v < 0 {
            self.put(b"-");
        }
        let mut digits = [0u8; 20];
        let mut n = v.unsigned_abs();
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.put(&digits[i..]);
    }

    pub fn end_with(mut self, s: &[u8]) {
        self.put(s);
        self.end();
    }

    pub fn end(mut self) {
        self.buf[self.len] = b'\n';
        sys::print(&self.buf[..=self.len]);
    }
}

/// Monotonic nanoseconds, the clock a call's deadline is read on.
pub fn now_ns() -> u64 {
    sys::vdso_now_ns()
}

/// The negative word of status `s`, as a call answers it.
pub const fn st(s: sys::Status) -> isize {
    s.to_syscall_ret() as isize
}

/// A wait bounded on the guest's clock.
pub struct Deadline(u64);

impl Deadline {
    pub fn in_ms(ms: u64) -> Self {
        Deadline(now_ns().saturating_add(ms.saturating_mul(1_000_000)))
    }

    pub fn expired(&self) -> bool {
        now_ns() >= self.0
    }
}

/// `done` within `ms`, asked once a millisecond.
pub fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let d = Deadline::in_ms(ms);
    loop {
        if done() {
            return true;
        }
        if d.expired() {
            return false;
        }
        sys::sleep(1);
    }
}

/// A child that reports steps exits with this code and one bit set for each step that failed.
pub const STEPS_GOOD: i32 = 0x1000;

/// The exit code of a child whose steps went as `steps` says, at most 12 of them.
pub fn steps_code(steps: &[bool]) -> i32 {
    steps.iter().take(12).enumerate().fold(STEPS_GOOD, |acc, (bit, &ok)| acc | (i32::from(!ok) << bit))
}

/// One check that the child reported, then one per step of `names`, from the exit code `code` of [`steps_code`].
pub fn report_steps(t: &mut Tap, child: &[u8], code: isize, names: &[&[u8]]) {
    let code = code as i32;
    let reported = code & !0xFFF == STEPS_GOOD;
    t.check(child, reported, code as isize);
    for (bit, name) in names.iter().enumerate() {
        t.check(name, reported && code & (1 << bit) == 0, code as isize);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::exit(2)
}
