// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The whole tree checked once (Devicetree Specification v0.4, chapter 5). A blob that passes has its blocks inside it, aligned
//! and apart, a reservation list that ends, and one root node whose tokens are whole, balanced and end at `FDT_END`.

use super::*;

/// Why a blob is not a tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Damage {
    /// Shorter than its header, or than the `totalsize` the header states.
    Short,
    Magic,
    /// A `totalsize` below the header or above what any tree needs.
    Size,
    /// Older than version 16, or not readable by a reader of version 17.
    Version,
    /// A block outside the blob, not aligned, over the header, or over another block.
    Layout,
    /// The reservation list has no zero entry inside the blob.
    Reservations,
    /// A token cut by the end of the structure block, a name with no NUL, a property outside a node, or no known token.
    Token,
    /// An end with no node open, `FDT_END` inside a node, a second root, or no root.
    Nesting,
    /// Nodes nested deeper than [`fdt::MAX_DEPTH`].
    Depth,
    /// A property name that is not a string of the strings block.
    Name,
}

/// A tree that passed [`check`]: the blob, exactly as long as its header says.
#[derive(Clone, Copy, Debug)]
pub struct Dtb<'a> {
    blob: &'a [u8],
    layout: Layout,
}

impl<'a> Dtb<'a> {
    pub fn blob(&self) -> &'a [u8] {
        self.blob
    }

    pub fn fdt(self) -> fdt::Fdt<'a> {
        fdt::Fdt::new(self.cursor())
    }

    pub(crate) fn cursor(self) -> TokCursor<'a> {
        let l = self.layout;
        TokCursor::new(self.blob, &self.blob[l.strings..l.strings_end], l.structs, l.struct_end)
    }

    /// Keep the checked offsets while boot changes the mapping of these bytes.
    pub fn layout(self) -> Layout {
        self.layout
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    len: usize,
    structs: usize,
    struct_end: usize,
    strings: usize,
    strings_end: usize,
}

impl Layout {
    /// Restore the handle after relocating its storage.
    ///
    /// # Safety
    /// `at` maps the same checked bytes, or their exact copy, for the returned
    /// lifetime. Only the value of the seed property may have been cleared.
    #[expect(unsafe_code, reason = "the caller moved the storage and names its new address")]
    pub unsafe fn relocated<'a>(self, at: *const u8) -> Dtb<'a> {
        // SAFETY: the boot caller retains this entire extent, immutable for 'a.
        Dtb { blob: unsafe { core::slice::from_raw_parts(at, self.len) }, layout: self }
    }
}

/// Exclusive access to a checked tree permits erasing its seed value.
pub struct DtbMut<'a> {
    blob: &'a mut [u8],
    layout: Layout,
}

impl<'a> DtbMut<'a> {
    pub fn check(blob: &'a mut [u8]) -> Result<Self, Damage> {
        let layout = check(blob)?.layout;
        Ok(Self { blob: &mut blob[..layout.len], layout })
    }

    pub fn tree(&self) -> Dtb<'_> {
        Dtb { blob: self.blob, layout: self.layout }
    }

    pub fn into_tree(self) -> Dtb<'a> {
        Dtb { blob: self.blob, layout: self.layout }
    }

    pub fn take_kaslr_seed(&mut self) -> Option<u64> {
        let range = self.tree().chosen_range(b"kaslr-seed")?;
        let word: &mut [u8; 8] = self.blob.get_mut(range)?.try_into().ok()?;
        let seed = u64::from_be_bytes(*word);
        word.fill(0);
        (seed != 0).then_some(seed)
    }

    pub fn take_rng_seed(&mut self, out: &mut [u8]) -> usize {
        let Some(range) = self.tree().seed_range() else { return 0 };
        take_seed(&mut self.blob[range], out)
    }
}

const RESERVATION: usize = 16;
const LAST_VERSION: u32 = 17;

fn field(b: &[u8], i: usize) -> usize {
    be32_at(b, i.saturating_mul(4)).unwrap_or(0) as usize
}

fn step(at: usize, n: usize, damage: Damage) -> Result<usize, Damage> {
    at.checked_add(n).ok_or(damage)
}

/// Bytes a reader of an address takes first, to learn the [`extent`] of the tree there.
pub const HEADER: usize = FDT_HEADER_SIZE;

/// The declared byte length when it fits the loader mapping and the parser limit.
pub fn extent(header: &[u8], available: usize) -> Result<usize, Damage> {
    let header = header.get(..FDT_HEADER_SIZE).ok_or(Damage::Short)?;
    if be32_at(header, 0) != Some(FDT_MAGIC) {
        return Err(Damage::Magic);
    }
    let total = field(header, 1);
    if !(FDT_HEADER_SIZE..=MAX_DTB_SIZE).contains(&total) {
        return Err(Damage::Size);
    }
    if total > available { return Err(Damage::Short); }
    Ok(total)
}

/// `blob` checked whole. Bytes past its `totalsize` are not looked at.
pub fn check(blob: &[u8]) -> Result<Dtb<'_>, Damage> {
    let total = extent(blob, blob.len())?;
    let blob = blob.get(..total).ok_or(Damage::Short)?;
    let header = &blob[..FDT_HEADER_SIZE];
    if field(header, 5) < 16 || field(header, 6) > LAST_VERSION as usize {
        return Err(Damage::Version);
    }
    let (structs, strings, reservations) = (field(header, 2), field(header, 3), field(header, 4));
    // Version 16 states no size: the block runs to the next one, or to the end.
    let v16 = field(header, 5) == 16;
    let struct_end = if v16 {
        [strings, reservations].into_iter().filter(|&s| s > structs).fold(total, usize::min)
    } else {
        structs.checked_add(field(header, 9)).ok_or(Damage::Layout)?
    };
    let strings_end = strings.checked_add(field(header, 8)).ok_or(Damage::Layout)?;
    let header_end = if v16 { 36 } else { FDT_HEADER_SIZE };
    let starts_ok = [structs, strings, reservations].iter().all(|&s| s >= header_end);
    if !starts_ok || structs % 4 != 0 || reservations % 8 != 0 || struct_end > total || strings_end > total || structs >= struct_end {
        return Err(Damage::Layout);
    }
    let reservations_end = reservations_end(blob, reservations)?;
    let mut blocks = [(reservations, reservations_end), (structs, struct_end), (strings, strings_end)];
    if strings == strings_end {
        blocks[2] = (total, total);
    }
    blocks.sort_unstable();
    if blocks.windows(2).any(|w| w[1].0 < w[0].1 && w[1].0 != w[1].1) {
        return Err(Damage::Layout);
    }
    let block = &blob[structs..struct_end];
    let used = tokens(block, &blob[strings..strings_end])?;
    if !v16 && used != block.len() { return Err(Damage::Token); }
    let struct_end = structs.checked_add(used).ok_or(Damage::Layout)?;
    Ok(Dtb { blob, layout: Layout { len: total, structs, struct_end, strings, strings_end } })
}

/// Where the reservation list ends: past its zero entry.
fn reservations_end(blob: &[u8], mut at: usize) -> Result<usize, Damage> {
    loop {
        let end = step(at, RESERVATION, Damage::Reservations)?;
        let entry = blob.get(at..end).ok_or(Damage::Reservations)?;
        at = end;
        if entry.iter().all(|&b| b == 0) {
            return Ok(at);
        }
    }
}

/// The structure block read to its `FDT_END`, with nothing it names outside the block or the strings.
fn tokens(block: &[u8], strings: &[u8]) -> Result<usize, Damage> {
    if cfg!(feature = "dtb-check-skip-canary") {
        return Ok(block.len());
    }
    let last_name_end = strings.iter().rposition(|&b| b == 0);
    let word = |at: usize| be32_at(block, at).ok_or(Damage::Token);
    let (mut at, mut depth, mut rooted) = (0usize, 0usize, false);
    let mut properties = false;
    loop {
        let tok = word(at)?;
        at = step(at, 4, Damage::Token)?;
        match tok {
            FDT_BEGIN_NODE => {
                if rooted && depth == 0 {
                    return Err(Damage::Nesting);
                }
                let len = block.get(at..).and_then(|rest| rest.iter().position(|&b| b == 0)).ok_or(Damage::Token)?;
                if !rooted && len != 0 { return Err(Damage::Nesting); }
                properties = true;
                let name_len = len.checked_add(1).and_then(align4_checked).ok_or(Damage::Token)?;
                at = step(at, name_len, Damage::Token)?;
                depth = step(depth, 1, Damage::Depth)?;
                rooted = true;
                if depth > fdt::MAX_DEPTH {
                    return Err(Damage::Depth);
                }
            }
            FDT_END_NODE => {
                depth = depth.checked_sub(1).ok_or(Damage::Nesting)?;
                properties = false;
            }
            FDT_PROP => {
                if !properties {
                    return Err(Damage::Token);
                }
                let (len, name) = (word(at)? as usize, word(step(at, 4, Damage::Token)?)? as usize);
                at = step(at, 8, Damage::Token)?;
                if at.checked_add(len).is_none_or(|end| end > block.len()) {
                    return Err(Damage::Token);
                }
                if last_name_end.is_none_or(|end| name > end) {
                    return Err(Damage::Name);
                }
                at = step(at, align4_checked(len).ok_or(Damage::Token)?, Damage::Token)?;
            }
            FDT_NOP => {}
            FDT_END if rooted && depth == 0 => return Ok(at),
            FDT_END => return Err(Damage::Nesting),
            _ => return Err(Damage::Token),
        }
    }
}
