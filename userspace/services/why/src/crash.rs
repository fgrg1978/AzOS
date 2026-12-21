// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `why crash [TID]` prints the minidump of a ring-3 task a fault killed.
//! The on-disk layout is the kernel's source, included with `#[path]`, so both sides share one definition.
//! A task id prints that task's newest dump. No id prints one line per dump.
//! Exit 0, 1 when nothing matches, 2 on a usage error.

use crate::crashdump as cd;
use core::fmt::{self, Write};

pub trait Dumps {
    fn files(&self) -> Vec<Vec<u8>>;
}

/// `None` if `args` is not a crash command. Otherwise the task id (`None`: every dump), or a usage error.
pub fn parse(args: &[&[u8]]) -> Option<Result<Option<u32>, &'static str>> {
    match args {
        [b"crash"] => Some(Ok(None)),
        [b"crash", tid] => Some(
            std::str::from_utf8(tid).ok().and_then(|t| t.parse::<u32>().ok()).map(Some).ok_or("the task is a number"),
        ),
        [b"crash", ..] => Some(Err("crash takes at most one task")),
        _ => None,
    }
}

pub fn run(tid: Option<u32>, src: &impl Dumps, names: &cd::Names, out: &mut impl Write) -> Result<i32, fmt::Error> {
    let files = src.files();
    let mut torn = 0usize;
    let mut found: Vec<cd::View<'_>> = Vec::new();
    for f in &files {
        match cd::decode(f) {
            Ok(v) => found.push(v),
            // Wrong layout, or cut short. Count it and skip it.
            Err(_) => torn += 1,
        }
    }
    // Oldest first. Serial order wraps at 2^32.
    found.sort_by(|a, b| (a.serial().wrapping_sub(b.serial()) as i32).cmp(&0));
    match tid {
        None => {
            for v in &found {
                cd::write_line(v, out)?;
            }
            write!(out, "# {} dumps{}\n", found.len(), if torn > 0 { format!(", {} unreadable", torn) } else { String::new() })?;
            Ok(0)
        }
        Some(t) => match found.iter().rev().find(|v| v.tid() == t) {
            Some(v) => {
                cd::write_report(v, names, out)?;
                Ok(0)
            }
            None => {
                write!(out, "why: no crash dump of task {} ({} dumps held{})\n", t, found.len(),
                    if torn > 0 { format!(", {} unreadable", torn) } else { String::new() })?;
                Ok(1)
            }
        },
    }
}
