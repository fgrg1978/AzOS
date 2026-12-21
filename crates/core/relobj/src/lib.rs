// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ELF64 `ET_REL` loader for riscv64, aarch64 and x86_64.
//! `SHF_EXECINSTR` is text. Everything else, `.rodata` included, is data: an executable constant pool is a gadget source.
//! Data stays read-write and never executable. Text is read-write only until `DOMAIN_MODULE_MAP_X`, never both.
//! [`Window`] places the two regions on separate pages, inside the host's module window.
//! [`Policy`] names sections the loader reads and never places, and prefixes it refuses.
//! [`Module::load_with`] may rewrite the copied text before any symbol is resolved.
//! The policy is a `&'static` table and the rewrite is a generic closure, not a table of function pointers.
//! Objects are compiled `-mcmodel=medany -mno-relax` (riscv64), the small code model with `-mgeneral-regs-only` (aarch64), or `-mcmodel=small`/`kernel` with `-mno-red-zone -mgeneral-regs-only` (x86_64), and `-fno-pic -fno-common`.
//! GOT, PLT, TLS, IFUNC and the dynamic-linking types are refused by name. A branch that does not reach is refused, never truncated.
//! `DOMAIN_MODULE_VERIFY` decides whether the bytes may run, before any of this.

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod aarch64;
mod riscv64;
mod window;
mod x86_64;

pub use window::{Placement, Window, WindowError};

/// Public API level.
pub const API_LEVEL: u16 = 1;

const ET_REL: u16 = 1;
/// `e_machine` of RISC-V.
pub const EM_RISCV: u16 = 243;
/// `e_machine` of AArch64.
pub const EM_AARCH64: u16 = 183;
/// `e_machine` of x86-64.
pub const EM_X86_64: u16 = 62;

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOTE: u32 = 7;
/// `sh_type` of a section with no file bytes (`.bss`).
pub const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_INIT_ARRAY: u32 = 14;
const SHT_FINI_ARRAY: u32 = 15;
const SHT_PREINIT_ARRAY: u32 = 16;

const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHF_TLS: u64 = 0x400;

/// `st_shndx` of an undefined symbol.
pub const SHN_UNDEF: u16 = 0;
/// The first reserved `st_shndx`: no section index is at or above it.
pub const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;
const SHN_XINDEX: u16 = 0xffff;

const STB_LOCAL: u8 = 0;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;

const EHDR_LEN: usize = 64;
const SHDR_LEN: usize = 64;
const SYM_LEN: usize = 24;
const RELA_LEN: usize = 24;

/// Largest section alignment accepted. A bigger value is a bad or hostile header: honouring it would let one section push the layout out of any bounded region.
pub const MAX_SECTION_ALIGN: u64 = 4096;

/// Section names an object format reserves beyond the ELF rules. A `&'static` table, not function pointers.
#[derive(Debug)]
pub struct Policy {
    /// Allocated sections the caller reads and the layout never places.
    pub unplaced: &'static [&'static [u8]],
    /// Section-name prefixes refused outright ([`Error::RefusedSection`]).
    pub refused_prefixes: &'static [&'static [u8]],
    /// Exact names placed although a refused prefix matches them.
    pub placed_despite_prefix: &'static [&'static [u8]],
}

impl Policy {
    /// Plain ELF: no name is special.
    pub const ELF: Policy = Policy { unplaced: &[], refused_prefixes: &[], placed_despite_prefix: &[] };

    fn refuses(&self, name: &[u8]) -> bool {
        !self.placed_despite_prefix.contains(&name) && self.refused_prefixes.iter().any(|p| name.starts_with(p))
    }
}

/// Why a module was refused. Each variant carries what a caller reports. None of them is fixed by guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<'a> {
    /// Not an ELF64 little-endian file, or the header is cut short.
    NotElf64Le,
    /// An ELF file, but not `ET_REL` (a linked executable or a shared object).
    NotRelocatable,
    /// `e_machine` is not riscv64, aarch64 or x86_64, or not the one expected.
    WrongMachine(u16),
    /// A header, table or string lies outside the file.
    Truncated,
    /// A section header's values are inconsistent (bad entry size, bad link, alignment not a power of two or above [`MAX_SECTION_ALIGN`]).
    BadSection(usize),
    /// No `SHT_SYMTAB` section, or more than one.
    NoSymtab,
    /// TLS, `SHT_REL` on an allocated section, a name [`Policy`] refuses, or a section the text pass ([`Module::load_with`]) cannot handle.
    RefusedSection(&'a [u8]),
    /// An instruction a text pass ([`Module::load_with`]) refuses: `(text section name, offset in it, encoding)`.
    Privileged(&'a [u8], u64, u32),
    /// `STT_TLS`, `STT_GNU_IFUNC` or `SHN_COMMON`. The object was not built with the flags this loader accepts.
    RefusedSymbol(&'a [u8]),
    /// An undefined symbol the caller's table does not provide.
    Unresolved(&'a [u8]),
    /// A relocation type outside the supported subset, on an allocated section. `(type, target section index)`.
    UnsupportedReloc(u32, usize),
    /// The result does not fit the field (a branch out of reach, a misaligned target, a 32-bit field overflowing). `(type, offset)`.
    Overflow(u32, u64),
    /// A relocation writes outside its section.
    RelocOutOfBounds(u32, u64),
    /// A `PCREL_LO12` whose paired `PCREL_HI20` is not in the same table at the address its symbol names.
    MissingHi20(u64),
    /// The caller's text or data buffer is smaller than [`Layout`], or a base is not aligned to that region.
    RegionTooSmall,
}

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

/// The ISA a module was built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isa {
    /// RV64 (`EM_RISCV`, ELFCLASS64).
    Riscv64,
    /// AArch64 (`EM_AARCH64`).
    Aarch64,
    /// x86-64 (`EM_X86_64`).
    X86_64,
}

impl Isa {
    /// The ISA of the ELF `e_machine` `m`.
    pub const fn of_machine(m: u16) -> Option<Isa> {
        match m {
            EM_RISCV => Some(Isa::Riscv64),
            EM_AARCH64 => Some(Isa::Aarch64),
            EM_X86_64 => Some(Isa::X86_64),
            _ => None,
        }
    }
}

impl Isa {
    /// The ISA this crate was compiled for, if it is one of the three.
    pub const fn native() -> Option<Isa> {
        if cfg!(target_arch = "riscv64") {
            Some(Isa::Riscv64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Isa::Aarch64)
        } else if cfg!(target_arch = "x86_64") {
            Some(Isa::X86_64)
        } else {
            None
        }
    }
}

/// One section header, decoded.
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// Offset of the name in the section-name string table.
    pub name_off: u32,
    /// `sh_type`.
    pub kind: u32,
    /// `sh_flags`.
    pub flags: u64,
    /// `sh_offset`.
    pub offset: u64,
    /// `sh_size`.
    pub size: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// `sh_addralign` (0 and 1 both mean "no constraint").
    pub align: u64,
    /// `sh_entsize`.
    pub entsize: u64,
}

/// Which region a placed section lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    /// Executable once the kernel flips it; read-write until then.
    Text,
    /// Read-write, never executable.
    Data,
}

/// Sizes and alignments of the two regions a module needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layout {
    /// Bytes of the text region.
    pub text_size: u64,
    /// Largest alignment of any text section (at least 1).
    pub text_align: u64,
    /// Bytes of the data region (`.bss` included).
    pub data_size: u64,
    /// Largest alignment of any data section (at least 1).
    pub data_align: u64,
}

/// A parsed, unloaded module: borrowed views into the object bytes.
#[derive(Debug, Clone, Copy)]
pub struct Module<'a> {
    obj: &'a [u8],
    isa: Isa,
    shoff: usize,
    shnum: usize,
    shstr: Section,
    symtab_index: usize,
    /// Text bits for the first 128 sections (`data_mask` is the data side). Left unclassified past 128 sections, or when a section is refused, so the walk still reports that refusal.
    text_mask: u128,
    data_mask: u128,
    classified: bool,
    /// Offset of each classified section in its region. Valid where a mask bit is set.
    offsets: [u32; 128],
    /// Symbol-table header, decoded once at parse.
    symtab_sec: Section,
    strtab_sec: Section,
    policy: &'static Policy,
}

#[derive(Debug, Clone, Copy)]
struct Sym {
    name: u32,
    info: u8,
    shndx: u16,
    value: u64,
}

/// A symbol-table entry, for a caller walking the object on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// Its name.
    pub name: &'a [u8],
    /// `st_info`: binding in the high nibble, type in the low one.
    pub info: u8,
    /// `st_shndx`: the section it is defined in, or a reserved index.
    pub shndx: u16,
    /// `st_value`: its offset in that section.
    pub value: u64,
}

impl<'a> Module<'a> {
    /// Parse `obj` as plain ELF ([`Policy::ELF`]). With `expect = Some(isa)`, a different machine is refused here, before the first relocation.
    pub fn parse(obj: &'a [u8], expect: Option<Isa>) -> Result<Self, Error<'a>> {
        Self::parse_with(obj, expect, &Policy::ELF)
    }

    /// [`Module::parse`] under an object format's section `policy`.
    pub fn parse_with(obj: &'a [u8], expect: Option<Isa>, policy: &'static Policy) -> Result<Self, Error<'a>> {
        if obj.len() < EHDR_LEN || &obj[0..4] != b"\x7fELF" || obj[4] != 2 || obj[5] != 1 {
            return Err(Error::NotElf64Le);
        }
        let e_type = rd_u16(obj, 16).ok_or(Error::Truncated)?;
        if e_type != ET_REL {
            return Err(Error::NotRelocatable);
        }
        let machine = rd_u16(obj, 18).ok_or(Error::Truncated)?;
        let Some(isa) = Isa::of_machine(machine) else { return Err(Error::WrongMachine(machine)) };
        if let Some(want) = expect {
            if want != isa {
                return Err(Error::WrongMachine(machine));
            }
        }
        let shoff = rd_u64(obj, 40).ok_or(Error::Truncated)?;
        let shentsize = rd_u16(obj, 58).ok_or(Error::Truncated)? as usize;
        let shnum = rd_u16(obj, 60).ok_or(Error::Truncated)? as usize;
        let shstrndx = rd_u16(obj, 62).ok_or(Error::Truncated)? as usize;
        // Extended numbering (`shnum == 0` or `shstrndx == SHN_XINDEX`) only appears past 65 279 sections. No module here is that large.
        if shentsize != SHDR_LEN || shnum == 0 || shstrndx >= shnum || shstrndx == SHN_XINDEX as usize {
            return Err(Error::BadSection(0));
        }
        let shoff = usize::try_from(shoff).map_err(|_| Error::Truncated)?;
        let table_end = shnum.checked_mul(SHDR_LEN).and_then(|n| n.checked_add(shoff)).ok_or(Error::Truncated)?;
        if table_end > obj.len() {
            return Err(Error::Truncated);
        }
        let mut m = Module {
            obj,
            isa,
            shoff,
            shnum,
            shstr: Section { name_off: 0, kind: 0, flags: 0, offset: 0, size: 0, link: 0, info: 0, align: 0, entsize: 0 },
            symtab_index: 0,
            text_mask: 0,
            data_mask: 0,
            classified: false,
            offsets: [0; 128],
            symtab_sec: Section { name_off: 0, kind: 0, flags: 0, offset: 0, size: 0, link: 0, info: 0, align: 0, entsize: 0 },
            strtab_sec: Section { name_off: 0, kind: 0, flags: 0, offset: 0, size: 0, link: 0, info: 0, align: 0, entsize: 0 },
            policy,
        };
        // Bounds and alignment, before any offset is trusted.
        let mut symtabs = 0usize;
        for i in 0..shnum {
            let s = m.section(i)?;
            if s.kind != SHT_NOBITS && i != 0 {
                let end = s.offset.checked_add(s.size).ok_or(Error::BadSection(i))?;
                if end > obj.len() as u64 {
                    return Err(Error::Truncated);
                }
            }
            if s.align > MAX_SECTION_ALIGN || (s.align > 1 && !s.align.is_power_of_two()) {
                return Err(Error::BadSection(i));
            }
            if s.kind == SHT_SYMTAB {
                symtabs += 1;
                m.symtab_index = i;
                if s.entsize != SYM_LEN as u64 || s.size % SYM_LEN as u64 != 0 || s.link as usize >= shnum {
                    return Err(Error::BadSection(i));
                }
            }
            if s.kind == SHT_RELA
                && (s.entsize != RELA_LEN as u64 || s.size % RELA_LEN as u64 != 0
                    || s.link as usize >= shnum || s.info as usize >= shnum)
            {
                return Err(Error::BadSection(i));
            }
        }
        if symtabs != 1 {
            return Err(Error::NoSymtab);
        }
        m.shstr = m.section(shstrndx)?;
        m.symtab_sec = m.section(m.symtab_index)?;
        m.strtab_sec = m.section(m.symtab_sec.link as usize)?;
        // Every RELA must name the symbol table. The first pass only checked that the link was in range.
        for i in 0..shnum {
            let s = m.section(i)?;
            if s.kind == SHT_RELA && s.link as usize != m.symtab_index {
                return Err(Error::BadSection(i));
            }
        }
        if shnum <= 128 {
            let (mut text, mut data, mut ok) = (0u128, 0u128, true);
            let (mut tcur, mut dcur) = (0u64, 0u64);
            for i in 0..shnum {
                let r = match m.placement_kind(i) {
                    Ok(Some(r)) => r,
                    Ok(None) => continue,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                };
                let sec = m.section(i)?;
                let a = sec.align.max(1);
                let cur = if r == Region::Text { &mut tcur } else { &mut dcur };
                let Some(at) = cur.checked_add(a - 1).map(|v| v & !(a - 1)) else { ok = false; break };
                let Some(end) = at.checked_add(sec.size) else { ok = false; break };
                let Ok(at32) = u32::try_from(at) else { ok = false; break };
                *cur = end;
                m.offsets[i] = at32;
                if r == Region::Text { text |= 1 << i } else { data |= 1 << i }
            }
            if ok {
                m.text_mask = text;
                m.data_mask = data;
                m.classified = true;
            }
        }
        Ok(m)
    }

    /// The ISA the module was built for.
    pub fn isa(&self) -> Isa {
        self.isa
    }

    /// Number of section headers.
    pub fn section_count(&self) -> usize {
        self.shnum
    }

    /// Section header `i`.
    pub fn section(&self, i: usize) -> Result<Section, Error<'a>> {
        if i >= self.shnum {
            return Err(Error::BadSection(i));
        }
        let o = self.shoff + i * SHDR_LEN;
        let b = self.obj;
        Ok(Section {
            name_off: rd_u32(b, o).ok_or(Error::Truncated)?,
            kind: rd_u32(b, o + 4).ok_or(Error::Truncated)?,
            flags: rd_u64(b, o + 8).ok_or(Error::Truncated)?,
            offset: rd_u64(b, o + 24).ok_or(Error::Truncated)?,
            size: rd_u64(b, o + 32).ok_or(Error::Truncated)?,
            link: rd_u32(b, o + 40).ok_or(Error::Truncated)?,
            info: rd_u32(b, o + 44).ok_or(Error::Truncated)?,
            align: rd_u64(b, o + 48).ok_or(Error::Truncated)?,
            entsize: rd_u64(b, o + 56).ok_or(Error::Truncated)?,
        })
    }

    fn str_at(&self, strtab: &Section, off: u32) -> Result<&'a [u8], Error<'a>> {
        let start = strtab.offset.checked_add(off as u64).ok_or(Error::Truncated)? as usize;
        let end = (strtab.offset + strtab.size) as usize;
        if start >= end {
            return Err(Error::Truncated);
        }
        let s = &self.obj[start..end];
        let n = s.iter().position(|&c| c == 0).ok_or(Error::Truncated)?;
        Ok(&s[..n])
    }

    /// The name of section `i`.
    pub fn section_name(&self, i: usize) -> Result<&'a [u8], Error<'a>> {
        let s = self.section(i)?;
        self.str_at(&self.shstr, s.name_off)
    }

    /// The bytes of section `i` (empty for `SHT_NOBITS`).
    pub fn section_bytes(&self, i: usize) -> Result<&'a [u8], Error<'a>> {
        let s = self.section(i)?;
        if s.kind == SHT_NOBITS {
            return Ok(&[]);
        }
        Ok(&self.obj[s.offset as usize..(s.offset + s.size) as usize])
    }

    fn symtab(&self) -> Result<(Section, Section), Error<'a>> {
        Ok((self.symtab_sec, self.strtab_sec))
    }

    fn sym(&self, idx: usize) -> Result<Sym, Error<'a>> {
        let (st, _) = self.symtab()?;
        let count = (st.size / SYM_LEN as u64) as usize;
        if idx >= count {
            return Err(Error::Truncated);
        }
        let o = st.offset as usize + idx * SYM_LEN;
        let b = self.obj;
        Ok(Sym {
            name: rd_u32(b, o).ok_or(Error::Truncated)?,
            info: *b.get(o + 4).ok_or(Error::Truncated)?,
            shndx: rd_u16(b, o + 6).ok_or(Error::Truncated)?,
            value: rd_u64(b, o + 8).ok_or(Error::Truncated)?,
        })
    }

    fn sym_name(&self, s: &Sym) -> Result<&'a [u8], Error<'a>> {
        let (_, strs) = self.symtab()?;
        self.str_at(&strs, s.name)
    }

    /// Number of entries in the symbol table (index 0 is the null symbol).
    pub fn symbol_count(&self) -> usize {
        self.symtab().map_or(0, |(st, _)| (st.size / SYM_LEN as u64) as usize)
    }

    /// Symbol table entry `i`.
    pub fn symbol_at(&self, i: usize) -> Result<Symbol<'a>, Error<'a>> {
        let s = self.sym(i)?;
        Ok(Symbol { name: self.sym_name(&s)?, info: s.info, shndx: s.shndx, value: s.value })
    }

    /// Hand `f` each undefined, non-local symbol. Those are the imports the host must provide.
    pub fn for_each_import(&self, mut f: impl FnMut(&'a [u8])) -> Result<usize, Error<'a>> {
        let mut n = 0;
        for i in 1..self.symbol_count() {
            let s = self.sym(i)?;
            if s.shndx == SHN_UNDEF && (s.info >> 4) != STB_LOCAL {
                f(self.sym_name(&s)?);
                n += 1;
            }
        }
        Ok(n)
    }

    /// Where section `i` is placed, or `Ok(None)` if it is not loaded. Kinds this loader does not support are refused.
    fn placement_kind(&self, i: usize) -> Result<Option<Region>, Error<'a>> {
        let s = self.section(i)?;
        if i == 0 || s.flags & SHF_ALLOC == 0 {
            return Ok(None);
        }
        let name = self.section_name(i)?;
        if s.flags & SHF_TLS != 0 || self.policy.refuses(name) {
            return Err(Error::RefusedSection(name));
        }
        // A toolchain may mark `.note.gnu.build-id` allocated. Nothing refers to it, so it stays unplaced.
        if self.policy.unplaced.contains(&name) || s.kind == SHT_NOTE {
            return Ok(None);
        }
        match s.kind {
            SHT_PROGBITS | SHT_NOBITS | SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY => {}
            // Any other allocated kind, `SHT_REL` included, is refused. Dropping it would hide the section.
            _ => return Err(Error::RefusedSection(name)),
        }
        Ok(Some(if s.flags & SHF_EXECINSTR != 0 { Region::Text } else { Region::Data }))
    }

    /// Region and offset of section `i`, or `None` if it is not placed.
    pub fn placement(&self, i: usize) -> Result<Option<(Region, u64)>, Error<'a>> {
        if self.classified {
            if i >= self.shnum {
                return Ok(None);
            }
            let bit = 1u128 << i;
            let r = if self.text_mask & bit != 0 {
                Region::Text
            } else if self.data_mask & bit != 0 {
                Region::Data
            } else {
                return Ok(None);
            };
            return Ok(Some((r, self.offsets[i] as u64)));
        }
        let mut text = 0u64;
        let mut data = 0u64;
        for j in 0..self.shnum {
            let Some(r) = self.placement_kind(j)? else { continue };
            let s = self.section(j)?;
            let a = s.align.max(1);
            let cur = if r == Region::Text { &mut text } else { &mut data };
            let at = cur.checked_add(a - 1).ok_or(Error::BadSection(j))? & !(a - 1);
            if j == i {
                return Ok(Some((r, at)));
            }
            *cur = at.checked_add(s.size).ok_or(Error::BadSection(j))?;
        }
        Ok(None)
    }

    /// The two regions this module needs.
    pub fn layout(&self) -> Result<Layout, Error<'a>> {
        let mut l = Layout { text_size: 0, text_align: 1, data_size: 0, data_align: 1 };
        for j in 0..self.shnum {
            let Some(r) = self.placement_kind(j)? else { continue };
            let s = self.section(j)?;
            let a = s.align.max(1);
            let (size, align) = if r == Region::Text {
                (&mut l.text_size, &mut l.text_align)
            } else {
                (&mut l.data_size, &mut l.data_align)
            };
            let at = size.checked_add(a - 1).ok_or(Error::BadSection(j))? & !(a - 1);
            *size = at.checked_add(s.size).ok_or(Error::BadSection(j))?;
            *align = (*align).max(a);
        }
        Ok(l)
    }

    /// Copy, resolve and relocate into `text` at `text_base` and `data` at `data_base`. Both buffers are zeroed first, so `.bss` and padding are zero.
    /// `resolve` returns an import's run-time address. `None` fails the load with [`Error::Unresolved`]: a missing import is a build error, and the loader invents no stub.
    pub fn load(
        &self,
        text: &mut [u8],
        text_base: u64,
        data: &mut [u8],
        data_base: u64,
        resolve: &mut dyn FnMut(&[u8]) -> Option<u64>,
    ) -> Result<Loaded<'a>, Error<'a>> {
        self.load_with(text, text_base, data, data_base, resolve, |_, _| Ok(())).map(|(l, ())| l)
    }

    /// [`Module::load`] with a pass over the copied text, before any symbol is resolved or any relocation is applied.
    /// What `pass` returns comes back with the object. Its error refuses the load.
    pub fn load_with<R>(
        &self,
        text: &mut [u8],
        text_base: u64,
        data: &mut [u8],
        data_base: u64,
        resolve: &mut dyn FnMut(&[u8]) -> Option<u64>,
        pass: impl FnOnce(&Self, &mut [u8]) -> Result<R, Error<'a>>,
    ) -> Result<(Loaded<'a>, R), Error<'a>> {
        let l = self.layout()?;
        if (text.len() as u64) < l.text_size || (data.len() as u64) < l.data_size
            || text_base % l.text_align != 0 || data_base % l.data_align != 0
        {
            return Err(Error::RegionTooSmall);
        }
        // One lookup per import. The caller's lookup is the slow part, keyed by the name's address: each symbol is one string-table entry.
        let mut cache = [(0usize, 0u64); 64];
        let mut cached = 0usize;
        let outer = resolve;
        let resolve = &mut |n: &[u8]| -> Option<u64> {
            let key = n.as_ptr() as usize;
            if let Some(&(_, v)) = cache[..cached].iter().find(|(k, _)| *k == key) {
                return Some(v);
            }
            let v = outer(n)?;
            if cached < cache.len() {
                cache[cached] = (key, v);
                cached += 1;
            }
            Some(v)
        };
        let resolve: &mut dyn FnMut(&[u8]) -> Option<u64> = resolve;
        text.fill(0);
        data.fill(0);
        for i in 0..self.shnum {
            let Some((r, at)) = self.placement(i)? else { continue };
            let bytes = self.section_bytes(i)?;
            let dst = if r == Region::Text { &mut *text } else { &mut *data };
            dst[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        }
        let passed = pass(self, text)?;
        // Refuse or resolve every symbol before a relocation is applied, so a bad import changes nothing beyond the copy and the pass.
        for i in 1..self.symbol_count() {
            let s = self.sym(i)?;
            let kind = s.info & 0xf;
            if kind == STT_TLS || kind == STT_GNU_IFUNC || s.shndx == SHN_COMMON {
                return Err(Error::RefusedSymbol(self.sym_name(&s)?));
            }
            if s.shndx == SHN_UNDEF && (s.info >> 4) != STB_LOCAL && resolve(self.sym_name(&s)?).is_none() {
                return Err(Error::Unresolved(self.sym_name(&s)?));
            }
        }
        let bases = Bases { text_base, data_base };
        for ri in 0..self.shnum {
            let rs = self.section(ri)?;
            if rs.kind == SHT_REL {
                // The psABIs do not emit REL (implicit addend) for relocatable objects. Refuse it when the target is placed.
                if self.placement(rs.info as usize)?.is_some() {
                    return Err(Error::RefusedSection(self.section_name(ri)?));
                }
                continue;
            }
            if rs.kind != SHT_RELA {
                continue;
            }
            let target = rs.info as usize;
            let tgt = self.section(target)?;
            let placed = self.placement(target)?;
            let count = (rs.size / RELA_LEN as u64) as usize;
            for k in 0..count {
                let o = rs.offset as usize + k * RELA_LEN;
                let r_offset = rd_u64(self.obj, o).ok_or(Error::Truncated)?;
                let r_info = rd_u64(self.obj, o + 8).ok_or(Error::Truncated)?;
                let addend = rd_u64(self.obj, o + 16).ok_or(Error::Truncated)? as i64;
                let rtype = (r_info & 0xffff_ffff) as u32;
                let Some((region, sec_at)) = placed else {
                    // Not loaded (debug info). Nothing to apply, but a type only legal on an allocated section is still checked.
                    self.check_unplaced_reloc(rtype, target)?;
                    continue;
                };
                let sym_idx = (r_info >> 32) as usize;
                let s_val = self.sym_value(sym_idx, &bases, resolve)?;
                let (buf, base) = if region == Region::Text { (&mut *text, text_base) } else { (&mut *data, data_base) };
                if r_offset >= tgt.size {
                    return Err(Error::RelocOutOfBounds(rtype, r_offset));
                }
                let site = (sec_at + r_offset) as usize;
                let p = base.wrapping_add(sec_at + r_offset);
                let mut ctx = RelocCtx { module: self, rela: &rs, bases: &bases, resolve: &mut *resolve };
                match self.isa {
                    Isa::Riscv64 => riscv64::apply(rtype, buf, site, p, s_val, addend, r_offset, &mut ctx, target)?,
                    Isa::Aarch64 => {
                        let _ = &mut ctx;
                        aarch64::apply(rtype, buf, site, p, s_val, addend, r_offset, target)?
                    }
                    Isa::X86_64 => x86_64::apply(rtype, buf, site, p, s_val, addend, r_offset, target)?,
                }
            }
        }
        Ok((Loaded { module: *self, bases }, passed))
    }

    fn check_unplaced_reloc(&self, rtype: u32, target: usize) -> Result<(), Error<'a>> {
        match self.isa {
            Isa::Riscv64 => riscv64::check_unplaced(rtype, target),
            Isa::Aarch64 | Isa::X86_64 => Ok(()),
        }
    }

    fn sym_value(&self, idx: usize, bases: &Bases, resolve: &mut dyn FnMut(&[u8]) -> Option<u64>) -> Result<u64, Error<'a>> {
        let s = self.sym(idx)?;
        if idx == 0 {
            return Ok(0);
        }
        match s.shndx {
            SHN_UNDEF => {
                let name = self.sym_name(&s)?;
                resolve(name).ok_or(Error::Unresolved(name))
            }
            SHN_ABS => Ok(s.value),
            SHN_COMMON => Err(Error::RefusedSymbol(self.sym_name(&s)?)),
            n if n >= SHN_LORESERVE => Err(Error::RefusedSymbol(self.sym_name(&s)?)),
            n => match self.placement(n as usize)? {
                Some((r, at)) => Ok(bases.of(r).wrapping_add(at).wrapping_add(s.value)),
                // A section the policy does not load has no run-time address.
                None => Err(Error::RefusedSymbol(self.sym_name(&s)?)),
            },
        }
    }

    /// `(st_shndx, st_value)`. On riscv64 `PCREL_LO12` the symbol names the `auipc`.
    fn sym_raw(&self, idx: usize) -> Result<(u16, u64), Error<'a>> {
        let s = self.sym(idx)?;
        Ok((s.shndx, s.value))
    }
}

#[derive(Debug, Clone, Copy)]
struct Bases {
    text_base: u64,
    data_base: u64,
}

impl Bases {
    fn of(&self, r: Region) -> u64 {
        if r == Region::Text { self.text_base } else { self.data_base }
    }
}

/// State for a relocation that names another one (riscv64 `PCREL_LO12_*`).
struct RelocCtx<'m, 'a, 'r> {
    module: &'m Module<'a>,
    rela: &'m Section,
    bases: &'m Bases,
    resolve: &'r mut dyn FnMut(&[u8]) -> Option<u64>,
}

/// A loaded module: symbol lookups against the run-time addresses.
#[derive(Debug, Clone, Copy)]
pub struct Loaded<'a> {
    module: Module<'a>,
    bases: Bases,
}

impl<'a> Loaded<'a> {
    /// The object this was loaded from.
    pub fn module(&self) -> &Module<'a> {
        &self.module
    }

    /// The run-time base address of region `r`.
    pub fn base(&self, r: Region) -> u64 {
        self.bases.of(r)
    }

    /// Run-time address of the defined, non-local symbol `name`.
    pub fn symbol(&self, name: &[u8]) -> Option<u64> {
        let m = &self.module;
        for i in 1..m.symbol_count() {
            let s = m.sym(i).ok()?;
            if s.shndx == SHN_UNDEF || s.shndx >= SHN_LORESERVE || (s.info >> 4) == STB_LOCAL {
                continue;
            }
            if m.sym_name(&s).ok()? == name {
                let (r, at) = m.placement(s.shndx as usize).ok()??;
                return Some(self.bases.of(r).wrapping_add(at).wrapping_add(s.value));
            }
        }
        None
    }
}

fn get32(buf: &[u8], at: usize, rtype: u32, off: u64) -> Result<u32, Error<'static>> {
    let s = buf.get(at..at + 4).ok_or(Error::RelocOutOfBounds(rtype, off))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn put32(buf: &mut [u8], at: usize, v: u32, rtype: u32, off: u64) -> Result<(), Error<'static>> {
    buf.get_mut(at..at + 4).ok_or(Error::RelocOutOfBounds(rtype, off))?.copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn get16(buf: &[u8], at: usize, rtype: u32, off: u64) -> Result<u16, Error<'static>> {
    let s = buf.get(at..at + 2).ok_or(Error::RelocOutOfBounds(rtype, off))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn put16(buf: &mut [u8], at: usize, v: u16, rtype: u32, off: u64) -> Result<(), Error<'static>> {
    buf.get_mut(at..at + 2).ok_or(Error::RelocOutOfBounds(rtype, off))?.copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn get_n(buf: &[u8], at: usize, n: usize, rtype: u32, off: u64) -> Result<u64, Error<'static>> {
    let s = buf.get(at..at + n).ok_or(Error::RelocOutOfBounds(rtype, off))?;
    let mut a = [0u8; 8];
    a[..n].copy_from_slice(s);
    Ok(u64::from_le_bytes(a))
}
fn put_n(buf: &mut [u8], at: usize, n: usize, v: u64, rtype: u32, off: u64) -> Result<(), Error<'static>> {
    buf.get_mut(at..at + n).ok_or(Error::RelocOutOfBounds(rtype, off))?.copy_from_slice(&v.to_le_bytes()[..n]);
    Ok(())
}

fn fits_signed(v: i64, bits: u32) -> bool {
    let lim = 1i64 << (bits - 1);
    v >= -lim && v < lim
}

/// Field encoders, public so a host test can check them against hand-assembled encodings without loading a module.
pub mod encode {
    pub use crate::aarch64::encode as aarch64;
    pub use crate::riscv64::encode as riscv64;
}
