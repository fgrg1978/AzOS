// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rewriting is deterministic over the digested file bytes. Only explicitly supported privileged encodings may be rewritten.
//! Reject other privileged instructions and text with embedded data. x86-64 per-CPU accesses already use `%gs`.

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use core::ops::Deref;

use azos_relobj as relobj;
pub use azos_relobj::{
    encode, Error, Isa, Layout, Placement, Region, Section, Window, WindowError, EM_AARCH64, EM_RISCV, EM_X86_64,
    MAX_SECTION_ALIGN,
};
use azos_relobj::{SHN_LORESERVE, SHN_UNDEF, SHT_NOBITS};

pub mod rewrite;

/// Read `.modinfo` and the `__versions` CRCs without mapping them. Refuse runtime-patching sections.
/// Allow x86 `.altinstr_aux` because unpatched `static_cpu_has()` can branch there.
pub static POLICY: relobj::Policy = relobj::Policy {
    unplaced: &[b".modinfo", b"__versions"],
    refused_prefixes: &[b".altinstr", b".alternative"],
    placed_despite_prefix: &[b".altinstr_aux"],
};

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// A parsed, unloaded Linux module.
#[derive(Debug, Clone, Copy)]
pub struct Module<'a> {
    object: relobj::Module<'a>,
    /// Section indices of `__ksymtab` and `__ksymtab_gpl`. Zero means the section is absent.
    ksymtab: [u16; 2],
}

impl<'a> Deref for Module<'a> {
    type Target = relobj::Module<'a>;

    fn deref(&self) -> &Self::Target {
        &self.object
    }
}

impl<'a> Module<'a> {
    /// Parse and validate `obj` under [`POLICY`].
    pub fn parse(obj: &'a [u8], expect: Option<Isa>) -> Result<Self, Error<'a>> {
        let object = relobj::Module::parse_with(obj, expect, &POLICY)?;
        let mut ksymtab = [0u16; 2];
        for i in 1..object.section_count().min(u16::MAX as usize) {
            match object.section_name(i)? {
                b"__ksymtab" => ksymtab[0] = i as u16,
                b"__ksymtab_gpl" => ksymtab[1] = i as u16,
                _ => {}
            }
        }
        Ok(Module { object, ksymtab })
    }

    /// Value of `key` in `.modinfo` (`key=value` records, NUL-separated).
    pub fn modinfo(&self, key: &[u8]) -> Option<&'a [u8]> {
        let m = &self.object;
        for i in 0..m.section_count() {
            if m.section_name(i).ok()? != b".modinfo" {
                continue;
            }
            for rec in m.section_bytes(i).ok()?.split(|&c| c == 0) {
                if rec.len() > key.len() && rec.starts_with(key) && rec[key.len()] == b'=' {
                    return Some(&rec[key.len() + 1..]);
                }
            }
        }
        None
    }

    /// The ring-3 rewrite runs immediately after the copy, before symbol resolution or relocation.
    pub fn load(
        &self,
        text: &mut [u8],
        text_base: u64,
        data: &mut [u8],
        data_base: u64,
        resolve: &mut dyn FnMut(&[u8]) -> Option<u64>,
    ) -> Result<Loaded<'a>, Error<'a>> {
        let (inner, rewrites) = self.object.load_with(text, text_base, data, data_base, resolve, ring3)?;
        Ok(Loaded { inner, ksymtab: self.ksymtab, rewrites })
    }
}

/// Refuse text with a `$d` mapping symbol: linear decoding could mistake data for instructions.
fn ring3<'a>(m: &relobj::Module<'a>, text: &mut [u8]) -> Result<Rewrites, Error<'a>> {
    for i in 1..m.symbol_count() {
        let s = m.symbol_at(i)?;
        if s.shndx != SHN_UNDEF && s.shndx < SHN_LORESERVE && s.name.starts_with(b"$d")
            && matches!(m.placement(s.shndx as usize)?, Some((Region::Text, _)))
        {
            return Err(Error::RefusedSection(m.section_name(s.shndx as usize)?));
        }
    }
    let mut counts = Rewrites::default();
    for i in 0..m.section_count() {
        let Some((Region::Text, at)) = m.placement(i)? else { continue };
        let sec = m.section(i)?;
        if sec.kind == SHT_NOBITS {
            continue;
        }
        let code = &mut text[at as usize..(at + sec.size) as usize];
        if let Err((off, insn)) = rewrite_text(m.isa(), code, &mut counts) {
            return Err(Error::Privileged(m.section_name(i)?, off, insn));
        }
    }
    Ok(counts)
}

/// A loaded Linux module: its rewrites and its exports.
#[derive(Debug, Clone, Copy)]
pub struct Loaded<'a> {
    inner: relobj::Loaded<'a>,
    ksymtab: [u16; 2],
    rewrites: Rewrites,
}

impl<'a> Deref for Loaded<'a> {
    type Target = relobj::Loaded<'a>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a> Loaded<'a> {
    /// What the ring-3 rewrite changed in the module's text.
    pub fn rewrites(&self) -> Rewrites {
        self.rewrites
    }

    /// Pass the module's relocated data region. Visit only exports and return their count or `None` for a malformed table.
    /// Value, name and namespace use 24-byte absolute-pointer entries on riscv64 or 12-byte field-relative entries on aarch64/x86-64.
    pub fn for_each_export(&self, data: &[u8], mut f: impl FnMut(&'_ [u8], u64)) -> Option<usize> {
        let m = self.inner.module();
        let stride: u64 = match m.isa() {
            Isa::Riscv64 => 24,
            Isa::Aarch64 | Isa::X86_64 => 12,
        };
        let db = self.inner.base(Region::Data);
        let mut count = 0;
        for i in self.ksymtab.iter().map(|&i| i as usize).filter(|&i| i != 0) {
            let s = m.section(i).ok()?;
            let (Region::Data, at) = m.placement(i).ok()?? else { return None };
            if s.size % stride != 0 {
                return None;
            }
            for e in 0..s.size / stride {
                let off = at.checked_add(e * stride)?;
                let o = usize::try_from(off).ok()?;
                let (value, name_at) = match m.isa() {
                    Isa::Riscv64 => (rd_u64(data, o)?, rd_u64(data, o + 8)?),
                    Isa::Aarch64 | Isa::X86_64 => {
                        let p = db.wrapping_add(off);
                        let rel = |k: usize| rd_u32(data, o + k).map(|v| v as i32 as i64 as u64);
                        (p.wrapping_add(rel(0)?), p.wrapping_add(4).wrapping_add(rel(4)?))
                    }
                };
                let start = usize::try_from(name_at.checked_sub(db)?).ok()?;
                let tail = data.get(start..)?;
                let len = tail.iter().position(|&b| b == 0)?;
                f(&tail[..len], value);
                count += 1;
            }
        }
        Some(count)
    }

    /// Run-time address of the exported symbol `name`.
    pub fn export(&self, data: &[u8], name: &[u8]) -> Option<u64> {
        let mut hit = None;
        self.for_each_export(data, |n, v| {
            if hit.is_none() && n == name {
                hit = Some(v);
            }
        })?;
        hit
    }
}


/// Use Linux's GPL-compatible tags plus `Dual Apache/GPL` for this project's dual-licensed modules.
/// Admission requires one of these tags because the layer's exports stand in for `EXPORT_SYMBOL_GPL`.
pub const GPL_COMPATIBLE: &[&[u8]] = &[
    b"GPL",
    b"GPL v2",
    b"GPL and additional rights",
    b"Dual BSD/GPL",
    b"Dual MIT/GPL",
    b"Dual MPL/GPL",
    b"Dual Apache/GPL",
];

/// Whether `tag` is in [`GPL_COMPATIBLE`] (exact match, as Linux does).
pub fn license_is_gpl_compatible(tag: &[u8]) -> bool {
    GPL_COMPATIBLE.contains(&tag)
}

/// Why [`admit`] refused a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal<'a> {
    /// The `.modinfo` licence tag is missing or not GPL-compatible.
    License(&'a [u8]),
    /// The `.modinfo` `vermagic` is missing or differs from the server's.
    Vermagic(&'a [u8]),
}

/// Before layout, require a GPL-compatible `license` and an exact `vermagic` match.
pub fn admit<'a>(m: &Module<'a>, vermagic: &[u8]) -> Result<(), Refusal<'a>> {
    match m.modinfo(b"license") {
        Some(l) if license_is_gpl_compatible(l) => {}
        Some(l) => return Err(Refusal::License(l)),
        None => return Err(Refusal::License(b"")),
    }
    match m.modinfo(b"vermagic") {
        Some(v) if v == vermagic => Ok(()),
        Some(v) => Err(Refusal::Vermagic(v)),
        None => Err(Refusal::Vermagic(b"")),
    }
}


/// What the ring-3 rewrite does with one instruction of module text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    /// Runs in ring 3 as it is.
    Keep,
    /// Becomes this encoding, of the same length.
    Rewrite(u32, Rewrite),
    /// Privileged, with no stand-in: the module is refused.
    Refuse,
}

/// Which rule rewrote an instruction (the counts are [`Rewrites`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrite {
    /// riscv64 `csrrci rd, sstatus, SIE` (`rd` not `x0`): `addi rd, zero, SIE`.
    IrqSave,
    /// riscv64 `csrs`/`csrc sstatus, rs`, `csrci`/`csrsi sstatus, SIE`: `nop`.
    SstatusWrite,
    /// aarch64 `mrs xN, SP_EL0`: `mrs xN, TPIDR_EL0`.
    Current,
    /// aarch64 `mrs xN, TPIDR_EL1` or `TPIDR_EL2`: `movz xN, #0`.
    PercpuBase,
}

/// How many instructions each rule rewrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rewrites {
    /// Count of [`Rewrite::IrqSave`].
    pub irq_save: u32,
    /// Count of [`Rewrite::SstatusWrite`].
    pub sstatus_write: u32,
    /// Count of [`Rewrite::Current`].
    pub current: u32,
    /// Count of [`Rewrite::PercpuBase`].
    pub percpu_base: u32,
}

impl Rewrites {
    fn count(&mut self, r: Rewrite) {
        let n = match r {
            Rewrite::IrqSave => &mut self.irq_save,
            Rewrite::SstatusWrite => &mut self.sstatus_write,
            Rewrite::Current => &mut self.current,
            Rewrite::PercpuBase => &mut self.percpu_base,
        };
        *n += 1;
    }
}

/// Decode one placed text section from its start. Ignore a tail shorter than one instruction, including aarch64 placeholders.
/// Return `Err((offset, encoding))` at the first refused instruction or riscv64 encoding longer than 32 bits.
pub fn rewrite_text(isa: Isa, code: &mut [u8], counts: &mut Rewrites) -> Result<(), (u64, u32)> {
    let mut at = 0usize;
    while let Some(lo) = rd_u16(code, at) {
        let n = match isa {
            Isa::Riscv64 => rewrite::riscv64::len(lo),
            Isa::Aarch64 => 4,
            Isa::X86_64 => return Ok(()),
        };
        if n == 0 {
            return Err((at as u64, lo as u32));
        }
        // Keep compressed RISC-V encodings because privileged instructions have no compressed form.
        if n == 2 {
            at += 2;
            continue;
        }
        let Some(insn) = rd_u32(code, at) else { break };
        let verdict = match isa {
            Isa::Riscv64 => rewrite::riscv64::classify(insn),
            Isa::Aarch64 => rewrite::aarch64::classify(insn),
            Isa::X86_64 => Insn::Keep,
        };
        match verdict {
            Insn::Keep => {}
            Insn::Rewrite(new, why) => {
                code[at..at + 4].copy_from_slice(&new.to_le_bytes());
                counts.count(why);
            }
            Insn::Refuse => return Err((at as u64, insn)),
        }
        at += 4;
    }
    Ok(())
}
