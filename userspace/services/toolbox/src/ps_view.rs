// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admin tree, fixed rows at `sched/tasks/<row>/{tid,name,state,priority,parent}`.
//! TID 0 is a free row. The kernel rewrites a row when the task changes.

use core::fmt::{self, Write};

/// Column headings for the listing.
pub const HEADER: &str = "  TID  PPID PRI S NAME\n";

/// Rows stored here. A task past this is only counted, on the closing `... N more` line.
pub const ROWS_MAX: usize = 128;

/// Longest name the kernel publishes.
const NAME_MAX: usize = 16;

const TASKS: &str = "sched/tasks/";

/// One list row. TID 0 means empty.
#[derive(Clone, Copy)]
pub struct Row {
    row: u64,
    tid: u64,
    parent: u64,
    priority: u64,
    state: u8,
    name: [u8; NAME_MAX],
    name_len: u8,
}

const ROW0: Row = Row { row: 0, tid: 0, parent: 0, priority: 0, state: b'?', name: [0; NAME_MAX], name_len: 0 };

/// A leaf under a task directory.
pub enum Leaf<'a> {
    U64(u64),
    Str(&'a str),
}

/// Rows one walk has seen.
pub struct Table {
    rows: [Row; ROWS_MAX],
    n: usize,
    /// Tasks that did not fit, plus the row currently being counted. Its leaves arrive together.
    over: usize,
    over_row: Option<u64>,
}

impl Table {
    pub const fn new() -> Self {
        Table { rows: [ROW0; ROWS_MAX], n: 0, over: 0, over_row: None }
    }

    /// A retried walk starts again at the root, so drop what the previous pass stored.
    /// Cleared in place: another table would be 6 KiB more on the stack. Only `rows[..n]` is live.
    pub fn clear(&mut self) {
        self.n = 0;
        self.over = 0;
        self.over_row = None;
    }

    /// How many tasks are held.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rows[..self.n].iter().filter(|r| r.tid != 0).count()
    }

    /// Leaves arrive in pre-order, one row at a time, so only the latest row can still be open.
    pub fn feed(&mut self, path: &str, leaf: Leaf<'_>) {
        let Some(rest) = path.strip_prefix(TASKS) else { return };
        let Some((row, field)) = rest.split_once('/') else { return };
        let Some(row) = parse_num(row) else { return };
        let Some(row) = self.row_of(row, matches!((field, &leaf), ("tid", Leaf::U64(t)) if *t != 0)) else { return };
        match (field, leaf) {
            ("tid", Leaf::U64(v)) => row.tid = v,
            ("parent", Leaf::U64(v)) => row.parent = v,
            ("priority", Leaf::U64(v)) => row.priority = v,
            ("state", Leaf::Str(s)) => row.state = s.as_bytes().first().copied().unwrap_or(b'?'),
            ("name", Leaf::Str(s)) => {
                let n = s.len().min(NAME_MAX);
                row.name[..n].copy_from_slice(&s.as_bytes()[..n]);
                row.name_len = n as u8;
            }
            _ => {}
        }
    }

    /// Count an overflow task once. Its tid is the first leaf of the row.
    fn row_of(&mut self, row: u64, holds: bool) -> Option<&mut Row> {
        if self.n > 0 && self.rows[self.n - 1].row == row {
            return Some(&mut self.rows[self.n - 1]);
        }
        if self.n == ROWS_MAX {
            if holds && self.over_row != Some(row) {
                self.over += 1;
                self.over_row = Some(row);
            }
            return None;
        }
        self.rows[self.n] = Row { row, ..ROW0 };
        self.n += 1;
        self.rows.get_mut(self.n - 1)
    }

    /// Headings, one line per task, then `... N more` when the table filled up.
    pub fn render(&self, w: &mut dyn Write) -> fmt::Result {
        w.write_str(HEADER)?;
        for r in self.rows[..self.n].iter().filter(|r| r.tid != 0) {
            let name = core::str::from_utf8(&r.name[..r.name_len as usize]).unwrap_or("?");
            writeln!(w, "{:5} {:5} {:3} {} {}", r.tid, r.parent, r.priority, r.state as char, name)?;
        }
        if self.over > 0 {
            writeln!(w, "... {} more", self.over)?;
        }
        Ok(())
    }
}

fn parse_num(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 10 {
        return None;
    }
    s.bytes().try_fold(0u64, |v, c| if c.is_ascii_digit() { Some(v * 10 + (c - b'0') as u64) } else { None })
}
