// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TAP for the ring-3 [`EARLY`] tests, in name order.
//! `# running` is printed first so a test that aborts still names itself.

use core::fmt::Write;

use crate::{count, duplicate, nth, KTest, EARLY};

/// One stack line, emitted whole. The last byte is reserved for the newline.
struct Line {
    b: [u8; 192],
    n: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        // A reason too long for the line is cut (at a character), not refused.
        let mut take = s.len().min(self.b.len() - 1 - self.n);
        while !s.is_char_boundary(take) {
            take -= 1;
        }
        self.b[self.n..self.n + take].copy_from_slice(&s.as_bytes()[..take]);
        self.n += take;
        Ok(())
    }
}

fn emit(out: &mut dyn FnMut(&str), args: core::fmt::Arguments<'_>) {
    let mut l = Line { b: [0; 192], n: 0 };
    let _ = l.write_fmt(args);
    l.b[l.n] = b'\n';
    l.n += 1;
    // Only whole characters were copied, so this holds.
    if let Ok(s) = core::str::from_utf8(&l.b[..l.n]) {
        out(s);
    }
}

/// Run every [`EARLY`] test in name order. Returns how many failed. A duplicate name returns 1 before any test runs.
pub fn run(tests: &'static [KTest], out: &mut dyn FnMut(&str), mut exec: impl FnMut(&'static KTest) -> Result<(), &'static str>) -> usize {
    emit(out, format_args!("TAP version 14"));
    if let Some(name) = duplicate(tests) {
        emit(out, format_args!("Bail out! test {name} is registered twice"));
        return 1;
    }
    let total = count(tests, EARLY);
    emit(out, format_args!("1..{total}"));
    let mut failed = 0;
    let mut skipped = 0;
    for r in 0..total {
        let Some(t) = nth(tests, EARLY, r) else { break };
        emit(out, format_args!("# running {}", t.name));
        match exec(t) {
            Ok(()) => emit(out, format_args!("ok {} - {}", r + 1, t.name)),
            Err(why) if crate::skip_reason(why).is_some() => {
                skipped += 1;
                emit(out, format_args!("ok {} - {} # SKIP {}", r + 1, t.name, crate::skip_reason(why).unwrap_or("")));
            }
            Err(why) => {
                failed += 1;
                emit(out, format_args!("not ok {} - {} # {}", r + 1, t.name, why));
            }
        }
    }
    if skipped == 0 {
        emit(out, format_args!("# {total} tests, {failed} failed"));
    } else {
        emit(out, format_args!("# {total} tests, {failed} failed, {skipped} skipped"));
    }
    failed
}
