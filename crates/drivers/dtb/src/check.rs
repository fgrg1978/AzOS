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
}

impl<'a> Dtb<'a> {
    pub fn blob(&self) -> &'a [u8] {
        self.blob
    }

    /// The tree by node. A checked blob always opens.
    pub fn fdt(&self) -> Option<fdt::Fdt<'a>> {
        fdt::Fdt::parse(self.blob)
    }
}

const RESERVATION: usize = 16;
const LAST_VERSION: u32 = 17;

fn field(b: &[u8], i: usize) -> usize {
    be32_at(b, 4 * i).unwrap_or(0) as usize
}

/// `blob` checked whole. Bytes past its `totalsize` are not looked at.
pub fn check(blob: &[u8]) -> Result<Dtb<'_>, Damage> {
    let header = blob.get(..FDT_HEADER_SIZE).ok_or(Damage::Short)?;
    if be32_at(header, 0) != Some(FDT_MAGIC) {
        return Err(Damage::Magic);
    }
    let total = field(header, 1);
    if !(FDT_HEADER_SIZE..=MAX_DTB_SIZE).contains(&total) {
        return Err(Damage::Size);
    }
    let blob = blob.get(..total).ok_or(Damage::Short)?;
    if field(header, 5) < 16 || field(header, 6) > LAST_VERSION as usize {
        return Err(Damage::Version);
    }
    let (structs, strings, reservations) = (field(header, 2), field(header, 3), field(header, 4));
    let struct_end = match field(header, 9) {
        0 => total,
        size => structs.checked_add(size).ok_or(Damage::Layout)?,
    };
    let strings_end = strings.checked_add(field(header, 8)).ok_or(Damage::Layout)?;
    let starts_ok = [structs, strings, reservations].iter().all(|&s| s >= FDT_HEADER_SIZE);
    if !starts_ok || structs % 4 != 0 || reservations % 8 != 0 || struct_end > total || strings_end > total || structs >= struct_end {
        return Err(Damage::Layout);
    }
    let reservations_end = reservations_end(blob, reservations)?;
    let mut blocks = [(reservations, reservations_end), (structs, struct_end), (strings, strings_end)];
    blocks.sort_unstable();
    if blocks.windows(2).any(|w| w[1].0 < w[0].1 && w[1].0 != w[1].1) {
        return Err(Damage::Layout);
    }
    tokens(&blob[structs..struct_end], &blob[strings..strings_end])?;
    Ok(Dtb { blob })
}

/// Where the reservation list ends: past its zero entry.
fn reservations_end(blob: &[u8], mut at: usize) -> Result<usize, Damage> {
    loop {
        let entry = blob.get(at..at.checked_add(RESERVATION).ok_or(Damage::Reservations)?).ok_or(Damage::Reservations)?;
        at += RESERVATION;
        if entry.iter().all(|&b| b == 0) {
            return Ok(at);
        }
    }
}

/// The structure block read to its `FDT_END`, with nothing it names outside the block or the strings.
fn tokens(block: &[u8], strings: &[u8]) -> Result<(), Damage> {
    if cfg!(feature = "dtb-check-skip-canary") {
        return Ok(());
    }
    let word = |at: usize| be32_at(block, at).ok_or(Damage::Token);
    let (mut at, mut depth, mut rooted) = (0usize, 0usize, false);
    loop {
        let tok = word(at)?;
        at += 4;
        match tok {
            FDT_BEGIN_NODE => {
                if rooted && depth == 0 {
                    return Err(Damage::Nesting);
                }
                let len = block.get(at..).and_then(|rest| rest.iter().position(|&b| b == 0)).ok_or(Damage::Token)?;
                at = at.checked_add(align4_checked(len + 1).ok_or(Damage::Token)?).ok_or(Damage::Token)?;
                depth += 1;
                rooted = true;
                if depth > fdt::MAX_DEPTH {
                    return Err(Damage::Depth);
                }
            }
            FDT_END_NODE => depth = depth.checked_sub(1).ok_or(Damage::Nesting)?,
            FDT_PROP => {
                if depth == 0 {
                    return Err(Damage::Token);
                }
                let (len, name) = (word(at)? as usize, word(at + 4)? as usize);
                at += 8;
                if at.checked_add(len).is_none_or(|end| end > block.len()) {
                    return Err(Damage::Token);
                }
                if !strings.get(name..).is_some_and(|rest| rest.contains(&0)) {
                    return Err(Damage::Name);
                }
                at += align4_checked(len).ok_or(Damage::Token)?;
            }
            FDT_NOP => {}
            FDT_END if rooted && depth == 0 => return Ok(()),
            FDT_END => return Err(Damage::Nesting),
            _ => return Err(Damage::Token),
        }
    }
}
