// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one reader of the structure block, over the blob as a slice: a token that is not whole inside it ends the scan.

use super::*;

/// The tree was made from ACPI tables and says it leaves `what` of the machine out (`/chosen`, `azos,missing`).
pub fn dtb_leaves_out(tree: Dtb<'_>, what: &[u8]) -> bool {
    let names = dtb_root_child_prop(tree, b"chosen", b"azos,missing");
    names.is_some_and(|names| lists(names, what))
}

/// `what` is one of the names of a string list.
pub(crate) fn lists(names: &[u8], what: &[u8]) -> bool {
    names.split(|&b| b == 0).any(|name| name == what)
}

pub(crate) fn be32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn be64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from(be32_at(b, off)?) << 32 | u64::from(be32_at(b, off.checked_add(4)?)?))
}

/// One structure-block token.
pub(crate) enum Tok {
    Begin,
    End,
    /// `(name offset into the strings block, payload offset in the blob, payload length)`.
    Prop(u32, usize, usize),
    Nop,
}

#[derive(Clone, Copy)]
pub(crate) struct TokCursor<'a> {
    pub blob: &'a [u8],
    strings: &'a [u8],
    struct_off: usize,
    /// Where the structure block ends in the blob.
    struct_end: usize,
    /// The next token's offset in the structure block.
    pub cursor: usize,
    name: &'a [u8],
    /// The scan reached `FDT_END`: the tree was read whole.
    pub whole: bool,
}

impl<'a> TokCursor<'a> {
    pub(crate) fn new(blob: &'a [u8], strings: &'a [u8], struct_off: usize, struct_end: usize) -> Self {
        Self { blob, strings, struct_off, struct_end, cursor: 0, name: &[], whole: false }
    }

    pub(crate) fn rewind(&mut self) {
        self.cursor = 0;
    }

    fn u32_at_cursor(&mut self) -> Option<u32> {
        let off = self.struct_off.checked_add(self.cursor)?;
        let v = be32_at(self.blob.get(..self.struct_end)?, off)?;
        self.cursor += 4;
        Some(v)
    }

    /// `None` at `FDT_END` and where the block is damaged.
    pub(crate) fn next(&mut self) -> Option<Tok> {
        match self.u32_at_cursor()? {
            FDT_BEGIN_NODE => {
                let rest = self.blob.get(self.struct_off.checked_add(self.cursor)?..self.struct_end)?;
                let len = rest.iter().position(|&b| b == 0)?;
                self.name = &rest[..len];
                self.cursor = self.cursor.checked_add(align4_checked(len + 1)?)?;
                Some(Tok::Begin)
            }
            FDT_END_NODE => Some(Tok::End),
            FDT_PROP => {
                let len = self.u32_at_cursor()? as usize;
                let nameoff = self.u32_at_cursor()?;
                let data_off = self.struct_off.checked_add(self.cursor)?;
                if data_off.checked_add(len)? > self.struct_end {
                    return None;
                }
                self.cursor = self.cursor.checked_add(align4_checked(len)?)?;
                Some(Tok::Prop(nameoff, data_off, len))
            }
            FDT_NOP => Some(Tok::Nop),
            tok => {
                self.whole = tok == FDT_END;
                None
            }
        }
    }

    /// The name of the node the last `Tok::Begin` opened (no NUL).
    pub(crate) fn node_name(&self) -> &'a [u8] {
        self.name
    }

    /// The bytes of the structure block from offset `from` up to the next token.
    pub(crate) fn raw(&self, from: usize) -> &'a [u8] {
        self.blob.get(self.struct_off.saturating_add(from)..self.struct_off.saturating_add(self.cursor)).unwrap_or(&[])
    }

    pub(crate) fn strings(&self) -> &'a [u8] {
        self.strings
    }

    /// The property name at `nameoff` (no NUL). `None`: not a string of the strings block.
    pub(crate) fn prop_name(&self, nameoff: u32) -> Option<&'a [u8]> {
        let rest = self.strings.get(nameoff as usize..)?;
        rest.iter().position(|&b| b == 0).map(|n| &rest[..n])
    }

    pub(crate) fn name_is(&self, nameoff: u32, needle: &[u8]) -> bool {
        let rest = self.strings.get(nameoff as usize..).unwrap_or(&[]);
        rest.strip_prefix(needle).is_some_and(|r| r.first() == Some(&0))
    }

    /// Cell `index` of the payload at `data_off`, which the caller has seen to be that long.
    pub(crate) fn be32(&self, data_off: usize, index: usize) -> u32 {
        be32_at(self.blob, data_off + 4 * index).unwrap_or(0)
    }

    pub(crate) fn be64(&self, data_off: usize) -> u64 {
        be64_at(self.blob, data_off).unwrap_or(0)
    }

    pub(crate) fn bytes(&self, data_off: usize, len: usize) -> &'a [u8] {
        self.blob.get(data_off..data_off.saturating_add(len)).unwrap_or(&[])
    }
}
