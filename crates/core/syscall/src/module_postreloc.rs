// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The post-relocation half of `DOMAIN_MODULE_MAP_X` (`module_ops.rs`,
//! Kconfig `LX_MODULE_POSTRELOC_DIGEST`): what the kernel makes executable must
//! be the text the build computed for the module's exact window address.
//!
//! A server places each module at a fixed address of the module window and the
//! relocation and the ring-3 rewrite are deterministic, so
//! `tools/build/module_hashes.py` (through `tests/host/lx-loader-tests`, the same
//! `azos_lx_loader` the server links) emits, per module, the address and page-rounded
//! length of its text and the SHA-256 of those bytes once relocated. The tables
//! live in `build/module_hashes*.rs`, inside the signed kernel image.
//!
//! Pure and std-free apart from the hash, so `tests/host/syscall-tests` and
//! `tests/host/lx-loader-tests` pull this file in with `#[path]`.

/// `(8.3 name, text address, page-rounded text bytes, SHA-256 of those bytes
/// after relocation and rewrite)`.
pub type Row = (&'static str, u64, u64, [u8; 32]);

/// What the table says about a range the server asks to make executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The row exists and the range is where and as long as it says.
    Placed,
    /// The bytes hash to the module's own row.
    Match,
    /// No row for this module: the build computed nothing to compare with.
    NoRow,
    /// The row exists, but the range is not at its address or of its length.
    Misplaced,
    /// The bytes about to become executable are not the ones the build computed.
    Tampered,
}

fn row<'t>(table: &'t [Row], name: &[u8]) -> Option<&'t Row> {
    table.iter().find(|r| r.0.as_bytes() == name)
}

/// The range `[addr, addr + len)` is exactly the module's text as the build placed it.
pub fn placement(table: &[Row], name: &[u8], addr: u64, len: u64) -> Verdict {
    match row(table, name) {
        None => Verdict::NoRow,
        Some(r) if r.1 == addr && r.2 == len => Verdict::Placed,
        Some(_) => Verdict::Misplaced,
    }
}

/// SHA-256 of the text bytes, given in address order in any chunking.
pub fn digest<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut h = azos_crypto::sha256::Sha256::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize()
}

/// The verdict on text whose bytes hash to `got`. Only the module's own row
/// is compared: another module's digest does not admit this one.
// The canary feature is the host suite's (`tests/host/lx-loader-tests` declares
// it); no crate that ships declares it.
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

/// What `DOMAIN_MODULE_MAP_X` does about a verdict on the bytes it hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Make the range read-execute.
    Admit,
    /// Unmap the range and return `EPERM`; the server goes on.
    Refuse,
    /// Unmap the range and end the calling task: text that is not the one the
    /// build computed was written by whoever holds the server, so the server
    /// does not go on. The refusal is recorded first and the supervisor
    /// decides about a restart.
    Terminate,
}

/// Exit status of a task ended for [`Outcome::Terminate`], read by the
/// supervisor from the exit record.
pub const TAMPER_EXIT_STATUS: i32 = 128 + 31;

/// The consequence of the verdict on the hashed text. Only a digest mismatch
/// ends the task: a missing row or a wrong placement is a build or planning
/// fault, refused.
// The canary feature is the host suite's (`tests/host/lx-loader-tests` declares
// it); no crate that ships declares it.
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
