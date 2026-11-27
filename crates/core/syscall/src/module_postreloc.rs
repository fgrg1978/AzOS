// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Executable text must match the digest the build computed for that exact window address.

/// `(8.3 name, text address, page-rounded text bytes, SHA-256 after relocation)`.
pub type Row = (&'static str, u64, u64, [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Placed,
    Match,
    NoRow,
    Misplaced,
    Tampered,
}

fn row<'t>(table: &'t [Row], name: &[u8]) -> Option<&'t Row> {
    table.iter().find(|r| r.0.as_bytes() == name)
}

/// `[addr, addr + len)` is the module's text as the build placed it.
pub fn placement(table: &[Row], name: &[u8], addr: u64, len: u64) -> Verdict {
    match row(table, name) {
        None => Verdict::NoRow,
        Some(r) if r.1 == addr && r.2 == len => Verdict::Placed,
        Some(_) => Verdict::Misplaced,
    }
}

pub fn digest<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut h = azos_crypto::sha256::Sha256::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize()
}

// The canary feature is the host suite's (`tests/host/lx-loader-tests` declares it); no crate that ships declares it.
#[allow(unexpected_cfgs)]
pub fn judge(table: &[Row], name: &[u8], got: &[u8; 32]) -> Verdict {
    match row(table, name) {
        None => Verdict::NoRow,
        // Host and gate canary, never in a real build: the compare is skipped.
        Some(_) if cfg!(feature = "lx-postreloc-canary") => Verdict::Match,
        Some(r) if &r.3 == got => Verdict::Match,
        Some(_) => Verdict::Tampered,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Admit,
    Refuse,
    Terminate,
}

pub const TAMPER_EXIT_STATUS: i32 = 128 + 31;

/// Only a digest mismatch ends the task. A missing row or a bad placement is refused.
// The canary feature is the host suite's (`tests/host/lx-loader-tests` declares it); no crate that ships declares it.
#[allow(unexpected_cfgs)]
pub fn outcome(v: Verdict) -> Outcome {
    match v {
        Verdict::Match => Outcome::Admit,
        // Host canary, never in a real build: the old behaviour, an error code.
        Verdict::Tampered if cfg!(feature = "lx-postreloc-eperm-canary") => Outcome::Refuse,
        Verdict::Tampered => Outcome::Terminate,
        Verdict::Placed | Verdict::NoRow | Verdict::Misplaced => Outcome::Refuse,
    }
}
