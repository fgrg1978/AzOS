// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Introspection leaves as text lines, or as Chrome trace-event counter tracks.

use core::fmt::{self, Write};

/// Longest path kept. A walk past `DEPTH_MAX` is dropped.
pub const PATH_MAX: usize = 128;
pub const DEPTH_MAX: usize = 8;

/// Path of the node a pre-order walk is standing on.
pub struct PathStack {
    buf: [u8; PATH_MAX],
    ends: [usize; DEPTH_MAX],
}

impl PathStack {
    pub const fn new() -> Self {
        PathStack { buf: [0; PATH_MAX], ends: [0; DEPTH_MAX] }
    }

    /// Pre-order, parent already entered. Root children are depth 1.
    /// Too long or too deep comes back empty, and an empty path matches no prefix.
    pub fn enter(&mut self, depth: u32, name: &str) -> &str {
        let d = depth as usize;
        if d == 0 || d > DEPTH_MAX {
            return "";
        }
        let mut n = if d == 1 { 0 } else { self.ends[d - 2] };
        if d > 1 {
            if n == 0 || n >= PATH_MAX {
                self.ends[d - 1] = 0;
                return "";
            }
            self.buf[n] = b'/';
            n += 1;
        }
        if n + name.len() > PATH_MAX {
            self.ends[d - 1] = 0;
            return "";
        }
        self.buf[n..n + name.len()].copy_from_slice(name.as_bytes());
        n += name.len();
        self.ends[d - 1] = n;
        core::str::from_utf8(&self.buf[..n]).unwrap_or("")
    }
}

/// True when `path` is `prefix` or sits under it on a `/` boundary.
/// An empty prefix matches every nonempty path.
pub fn under(prefix: &str, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let prefix = prefix.trim_end_matches('/');
    prefix.is_empty()
        || path == prefix
        || (path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'/')
}

/// One leaf.
pub enum Val<'a> {
    U(u64),
    I(i64),
    S(&'a str),
    H(&'a [u64]),
    /// Raw bytes, printed in hex.
    B(&'a [u8]),
}

/// `path = value` and a newline.
pub fn flat(out: &mut dyn Write, path: &str, v: Val<'_>) -> fmt::Result {
    write!(out, "{path} = ")?;
    match v {
        Val::U(x) => write!(out, "{x}")?,
        Val::I(x) => write!(out, "{x}")?,
        Val::S(s) => write!(out, "{s}")?,
        Val::B(b) => {
            out.write_str("0x")?;
            for x in b {
                write!(out, "{x:02x}")?;
            }
        }
        Val::H(b) => {
            for (i, x) in b.iter().enumerate() {
                if i > 0 {
                    out.write_str(",")?;
                }
                write!(out, "{x}")?;
            }
        }
    }
    out.write_str("\n")
}

/// Opening of the trace document.
pub fn trace_begin(out: &mut dyn Write) -> fmt::Result {
    out.write_str("{\"traceEvents\":[\n{\"name\":\"process_name\",\"ph\":\"M\",\"pid\":0,\"args\":{\"name\":\"azos inspect\"}}")
}

/// `ts_ns` is nanoseconds since the first sample. Perfetto gives each distinct path its own track.
pub fn trace_counter(out: &mut dyn Write, path: &str, ts_ns: u64, v: u64) -> fmt::Result {
    write!(
        out,
        ",\n{{\"name\":\"{}\",\"ph\":\"C\",\"ts\":{}.{:03},\"pid\":0,\"args\":{{\"v\":{v}}}}}",
        Json(path),
        ts_ns / 1000,
        ts_ns % 1000
    )
}

struct Json<'a>(&'a str);

impl fmt::Display for Json<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// Closing of the trace document.
pub fn trace_end(out: &mut dyn Write) -> fmt::Result {
    out.write_str("\n]}\n")
}
