// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The capDL-shaped view of an admitted topology, and the grant schema it
//! names. Both are written from the structures the kernel reads, never by
//! hand: the view from the admitted [`Topology`], the schema from the parser's
//! tables. The view carries no key and no digest but the generation's.

use core::fmt::Write;

use azos_abi::cap::CapKind;

use super::{perm_letters, quoted, section_name, write_hex, EmitError, EMIT_FORMAT};
use crate::parser::{cap_kind_word, grant_keys, grant_reserved_keys, grant_takes_ops, task_endpoint_prefix, wake_grants};
use crate::signed::Generation;
use crate::types::{CapSpec, Topology};
use crate::AdmissionError;

/// Why a topology has no capDL-shaped view.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapdlError {
    /// The topology is not admitted: a view names only what a kernel installs.
    NotAdmitted(AdmissionError),
    /// The text could not be written.
    Emit(EmitError),
}

impl From<EmitError> for CapdlError {
    fn from(e: EmitError) -> Self {
        CapdlError::Emit(e)
    }
}

impl From<core::fmt::Error> for CapdlError {
    fn from(_: core::fmt::Error) -> Self {
        CapdlError::Emit(EmitError::Write)
    }
}

fn word_list<W: Write>(out: &mut W, key: &str, words: &[&str]) -> Result<(), EmitError> {
    write!(out, "{} = [", key)?;
    for (i, w) in words.iter().enumerate() {
        write!(out, "{}\"{}\"", if i == 0 { "" } else { ", " }, w)?;
    }
    writeln!(out, "]")?;
    Ok(())
}

/// Write the grant schema: the keys a grant may carry and those it may not,
/// the perm letters, those of a directory, then one `[kind.WORD]` per kind a grant may name, in
/// kind order, with its code, whether `ops` may narrow it and the targets
/// `thaws` may sit on.
pub fn emit_grant_schema<W: Write>(out: &mut W) -> Result<(), EmitError> {
    writeln!(out, "# The grants a CAPS.TOML row may carry, written from the parser's tables.")?;
    writeln!(out, "format = {}.{}", EMIT_FORMAT, crate::parser::CAPS_FORMAT_MINOR)?;
    word_list(out, "keys", grant_keys())?;
    word_list(out, "reserved", grant_reserved_keys())?;
    write!(out, "perm = \"")?;
    for &(letter, _) in crate::parser::perm_letters() {
        write!(out, "{}", letter as char)?;
    }
    writeln!(out, "\"")?;
    write!(out, "perm_on_directory = \"")?;
    for &(letter, _) in crate::parser::dir_letters() {
        write!(out, "{}", letter as char)?;
    }
    writeln!(out, "\"")?;
    writeln!(out, "ops_refused_on = \"{}\"", task_endpoint_prefix())?;
    for raw in 0..=u8::MAX {
        let Some(kind) = CapKind::from_raw(raw) else { continue };
        let Some(word) = cap_kind_word(kind) else { continue };
        writeln!(out)?;
        writeln!(out, "[kind.{}]", word)?;
        writeln!(out, "code = {}", kind as u8)?;
        writeln!(out, "ops = {}", grant_takes_ops(kind, b""))?;
        write!(out, "thaws = [")?;
        for (i, (_, target, _)) in wake_grants().iter().filter(|w| w.0 == kind).enumerate() {
            write!(out, "{}\"{}\"", if i == 0 { "" } else { ", " }, target)?;
        }
        writeln!(out, "]")?;
    }
    Ok(())
}

struct Hashing(azos_crypto::sha256::Sha256);

impl Write for Hashing {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

fn grant_schema_sha256() -> Result<[u8; 32], EmitError> {
    let mut h = Hashing(azos_crypto::sha256::Sha256::new());
    emit_grant_schema(&mut h)?;
    Ok(h.0.finalize())
}

fn same_object(a: &CapSpec<'_>, b: &CapSpec<'_>) -> bool {
    a.kind == b.kind && a.target.as_bytes() == b.target.as_bytes()
}

fn object<W: Write>(out: &mut W, c: &CapSpec<'_>) -> Result<(), EmitError> {
    let word = cap_kind_word(c.kind).ok_or(EmitError::UnnamedCapKind(c.kind as u8))?;
    write!(out, "{} \"{}\"", word, quoted(&c.target)?)?;
    Ok(())
}

/// Write the capDL-shaped view of `topo`. The topology must pass
/// `admission_check`, the walk a kernel runs before it installs one, so a
/// topology a `neverallow` rule refuses has no view. `generation` names the
/// signed file it was read from, when there is one.
///
/// `objects` lists each object a grant names once, in the order the rows
/// first name it; `caps` lists every row in row order, each grant at its
/// position in the row:
///
/// ```text
/// -- generation <32 hex>.<counter>
/// -- grant schema <first 16 hex of the schema's SHA-256>
/// objects {
///   endpoint "names"
/// }
/// caps {
///   SHELL.ELF {
///     0: endpoint "names" (rw) transfer ops 0x6
///   }
///   IDLE.ELF {}
/// }
/// ```
pub fn emit_capdl<W: Write>(topo: &Topology<'_>, generation: Option<&Generation>, out: &mut W) -> Result<(), CapdlError> {
    topo.admission_check().map_err(CapdlError::NotAdmitted)?;
    writeln!(out, "-- capDL-shaped view of an admitted topology, written from it")?;
    match generation {
        Some(g) => writeln!(out, "-- generation {}", g)?,
        None => writeln!(out, "-- generation none")?,
    }
    write!(out, "-- grant schema ")?;
    write_hex(out, &grant_schema_sha256()?[..8])?;
    writeln!(out)?;
    let grants = move || topo.tasks().iter().flat_map(move |t| topo.caps_of(t).iter());
    writeln!(out, "objects {{")?;
    for (i, c) in grants().enumerate() {
        if !grants().take(i).any(|p| same_object(p, c)) {
            write!(out, "  ")?;
            object(out, c)?;
            writeln!(out)?;
        }
    }
    writeln!(out, "}}")?;
    writeln!(out, "caps {{")?;
    let rows = topo.tasks();
    #[cfg(feature = "capdl-skip-row-canary")]
    let rows = &rows[..rows.len().saturating_sub(1)];
    for t in rows {
        let caps = topo.caps_of(t);
        if caps.is_empty() {
            writeln!(out, "  {} {{}}", section_name(&t.name)?)?;
            continue;
        }
        writeln!(out, "  {} {{", section_name(&t.name)?)?;
        for (i, c) in caps.iter().enumerate() {
            write!(out, "    {}: ", i)?;
            object(out, c)?;
            let (letters, n) = perm_letters(c);
            let perm = core::str::from_utf8(&letters[..n]).map_err(|_| EmitError::Unrepresentable)?;
            write!(out, " ({})", if perm.is_empty() { "-" } else { perm })?;
            if c.transfer && !c.is_folder() {
                write!(out, " transfer")?;
            }
            if c.ops != 0 && !c.is_folder() {
                write!(out, " ops {:#x}", c.ops)?;
            }
            writeln!(out)?;
        }
        writeln!(out, "  }}")?;
    }
    writeln!(out, "}}")?;
    Ok(())
}
