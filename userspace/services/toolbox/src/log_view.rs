// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What `log` prints from the kernel log `logd` keeps (Kconfig KLOG), in the
//! shape of a ring-buffer dump.
//!
//! ```text
//! [    1.234567] W ipc::trace: [TRACE] op 0x8407 REFUSED
//! ```
//!
//! No system call here. `main.rs` reads the files. The line grammar is
//! `wire.rs` (`crates/drivers/console/src/klog/wire.rs`), the same one `logd`
//! writes. Host tests compile this file as it ships (`tests/host/libsys-tests`).

use crate::wire::{self, Line};

/// Lines `log` is willing to show.
pub struct Filter<'a> {
    /// At or below this level. Linux numbering: 3 err .. 7 debug.
    pub max_level: u8,
    /// Module prefix. Empty keeps every module.
    pub module: &'a [u8],
}

impl Filter<'_> {
    /// File-open banners (`file N`) never pass.
    pub fn accepts(&self, l: &Line<'_>) -> bool {
        if wire::head_serial(l).is_some() {
            return false;
        }
        // Level 0 is `?`. Show it; there is no level there to drop.
        (l.level == 0 || l.level <= self.max_level) && l.module.starts_with(self.module)
    }
}

/// `e`/`err`, `w`/`warn`, `i`/`info`, `d`/`debug`, or a Linux level 3 to 7.
pub fn parse_level(a: &[u8]) -> Option<u8> {
    match a {
        b"e" | b"err" => Some(wire::LEVEL_ERR),
        b"w" | b"warn" => Some(wire::LEVEL_WARN),
        b"i" | b"info" => Some(wire::LEVEL_INFO),
        b"d" | b"debug" => Some(wire::LEVEL_DEBUG),
        [d @ b'3'..=b'7'] => Some(d - b'0'),
        _ => None,
    }
}

/// Upper bound on what `render` writes.
pub const RENDER_MAX: usize = 40 + 4 + wire::MODULE_BYTES + 2 + wire::MSG_BYTES + 1;

fn dec(v: u64, width: usize, out: &mut [u8], n: &mut usize) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    let mut v = v;
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for _ in (d.len() - i)..width {
        out[*n] = b'0';
        *n += 1;
    }
    out[*n..*n + d.len() - i].copy_from_slice(&d[i..]);
    *n += d.len() - i;
}

/// One formatted line. Length is at most [`RENDER_MAX`], and `out` must be that long.
/// The message is unescaped. A partial fragment (`I+`) is marked with `+`.
pub fn render(l: &Line<'_>, out: &mut [u8]) -> usize {
    let mut n = 0;
    out[n] = b'[';
    n += 1;
    // Seconds, right-aligned in five columns, same layout as a kernel ring dump.
    let secs = l.ts_us / 1_000_000;
    let mut digits = 1;
    let mut t = secs;
    while t >= 10 {
        t /= 10;
        digits += 1;
    }
    for _ in digits..5 {
        out[n] = b' ';
        n += 1;
    }
    dec(secs, 0, out, &mut n);
    out[n] = b'.';
    n += 1;
    dec(l.ts_us % 1_000_000, 6, out, &mut n);
    out[n..n + 2].copy_from_slice(b"] ");
    n += 2;
    out[n] = wire::level_letter(l.level);
    n += 1;
    if l.partial {
        out[n] = b'+';
        n += 1;
    }
    out[n] = b' ';
    n += 1;
    let module = if l.module == b"-" { &b""[..] } else { &l.module[..l.module.len().min(wire::MODULE_BYTES)] };
    out[n..n + module.len()].copy_from_slice(module);
    n += module.len();
    if !module.is_empty() {
        out[n..n + 2].copy_from_slice(b": ");
        n += 2;
    }
    n += wire::unescape(l.msg, &mut out[n..n + wire::MSG_BYTES]);
    out[n] = b'\n';
    n + 1
}

/// Slots in ascending serial. Each pair is `(serial, slot)` for a file whose opening line had one.
pub fn reading_order(files: &mut [(u64, u8)]) -> impl Iterator<Item = u8> + '_ {
    files.sort_unstable();
    files.iter().map(|f| f.1)
}
