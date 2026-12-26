// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The start of an image's file. One too large for the exec buffer is judged by it before the rest is read.

use super::*;

/// The bytes read of a file before anything is known of it. The build holds the headers and the notes of its programs to them
/// (`tools/image/sysimage_pack.py`, `tools/lint/elf_relocs.py`), so they load whatever `EXEC_BOUNCE_KB` is.
pub const HEAD_BYTES: usize = 4096;

/// How many bytes from the start of a file of `file_len` hold its headers and its notes; `head` is the first of them. A note that
/// ends past the file or past `most` adds nothing: [`SegWalk`] refuses the image by the note it cannot read.
pub fn head_len(head: &[u8], machine: u16, file_len: usize, most: usize) -> usize {
    let Some(hdr) = parse_header(head, machine) else { return head.len() };
    let most = most.min(file_len) as u64;
    (0..hdr.phnum)
        .map_while(|i| ph_at(head, hdr, i))
        .filter(|&ph| matches!(rd32(head, ph), PT_NOTE | PT_GNU_PROPERTY))
        .filter_map(|ph| rd64(head, ph + 8).checked_add(rd64(head, ph + 32)))
        .filter(|&end| end <= most)
        .fold(head.len(), |need, end| need.max(end as usize))
}

/// Puts the head an image was judged by over what a later read of its file gave from byte `off` on. The digest then covers the bytes
/// that were judged, and those are the ones loaded.
pub fn lay_head(head: &[u8], off: usize, read: &mut [u8]) {
    let judged = head.get(off..).unwrap_or(&[]);
    let n = judged.len().min(read.len());
    read[..n].copy_from_slice(&judged[..n]);
}

impl core::fmt::Display for WalkReject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WalkReject::ProgramTable => f.write_str("its program headers do not read"),
            WalkReject::Note { end, read } => write!(f, "a note ends at byte {end:#x} of the file, past the {read:#x} it is judged by"),
            WalkReject::Isa(r) => core::fmt::Display::fmt(r, f),
            WalkReject::Abi(r) => core::fmt::Display::fmt(r, f),
            WalkReject::SysImage(r) => core::fmt::Display::fmt(r, f),
            WalkReject::UnknownNote(t) => write!(f, "a critical AZOS note of unknown type {t:#x}"),
            WalkReject::Segment(r) => core::fmt::Display::fmt(r, f),
        }
    }
}

impl core::fmt::Display for SegReject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SegReject::NullGuard => "a segment lies below the addresses of a program",
            SegReject::StartAboveLowMax => "a segment starts above the addresses of a program",
            SegReject::EndOutOfRange => "a segment ends above the addresses of a program",
            SegReject::FileSizeOverMemSize => "a segment has more bytes in the file than in memory",
            SegReject::FileRangeOutOfBlob => "a segment lies past the end of the file",
            SegReject::Descending => "its segments are not in ascending order",
            SegReject::UnderAligned => "a segment is aligned below this kernel's page",
            SegReject::SharedPageMixedPerms => "two segments of different permissions share a page",
            SegReject::ExecMapsHeaders => "an executable segment covers the file's headers",
            SegReject::Span => "it does not fit where it would be loaded",
        })
    }
}
