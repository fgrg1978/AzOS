// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sectors a mount gave up and could not move, listed on the medium: the next mount names their files and does not read what the
//! device still holds there.

use super::*;
use core::fmt::Write as _;

/// The volume's own sector of the list, reserved and past the journal.
pub(super) const LIST_SECTOR: u32 = 10;
const MAGIC: [u8; 4] = *b"UNSV";
const ENTRIES_OFF: usize = 8;
/// A sector and [`print_of`] what the device holds there, or [`UNREAD`].
const ENTRY_SIZE: usize = 16;
/// The device did not read the sector when the list was written: whatever it holds later may be the old bytes.
const UNREAD: u64 = 0;
const CHECK_OFF: usize = SECTOR_SIZE - 8;
const _: () = assert!(ENTRIES_OFF + NOTED_SLOTS * ENTRY_SIZE <= CHECK_OFF);

/// FNV-1a. It tells changed bytes, not hostile ones: who can write the medium can lose its own files.
fn print_of(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3))
}

fn u64_at(buf: &[u8; SECTOR_SIZE], off: usize) -> u64 {
    buf[off..].first_chunk().map_or(0, |b| u64::from_le_bytes(*b))
}

/// What the device holds in `lba`, whether or not its bytes were given up.
fn held_print(v: &'static Vol, lba: u64) -> Option<u64> {
    let mut held = [0u8; SECTOR_SIZE];
    pi_io_probe();
    v.dev().read_quiet(dev_lba(v, lba), 1, &mut held).ok().map(|()| print_of(&held))
}

/// Gives up again each listed sector, unless it holds other bytes than it held then: those are a later write,
/// maybe from another system. One that does not read now may still hold the old ones. A list sector that is neither empty nor a list is
/// somebody else's, and is left alone.
pub(super) fn load(v: &'static Vol) {
    let Some((at, volume)) = v.given_up.list_place() else { return };
    let mut buf = [0u8; SECTOR_SIZE];
    let read = read_sector_with(v, at, &mut buf, false).is_ok();
    if !read || (buf[..4] != MAGIC && buf.iter().any(|&b| b != 0)) {
        v.given_up.place_list(0, 0);
        return;
    }
    if buf[4..8] != volume.to_le_bytes() || u64_at(&buf, CHECK_OFF) != print_of(&buf[..CHECK_OFF]) { return; }
    let mut listed = [0u64; NOTED_SLOTS];
    for (i, slot) in listed.iter_mut().enumerate() {
        let off = ENTRIES_OFF + i * ENTRY_SIZE;
        *slot = u64_at(&buf, off);
        let then = u64_at(&buf, off + 8);
        let written_since = || held_print(v, *slot).is_some_and(|now| then != UNREAD && now != then);
        if *slot != 0 && Spot::of(v, *slot).is_ok() && !written_since() {
            v.given_up.note_unsaved(*slot);
        }
    }
    v.given_up.set_listed(listed);
}

/// Says whose the sectors of [`load`] are.
pub(super) fn tell(v: &'static Vol, turn: Turn) {
    fat32_unsaved_on(v, turn, |path, sector| match path {
        Some(path) => azos_records::kwarn!("[FAT32] {}: sector {} was not saved and does not read until it is written again", path, sector),
        None => azos_records::kwarn!("[FAT32] sector {} was not saved and does not read until it is written again: its file could not be named", sector),
    });
}

/// The medium has another list than the one there is now, and may be given it.
pub(super) fn owed(v: &'static Vol) -> bool {
    v.given_up.sectors() != v.given_up.listed() && !writers_wait(v) && v.given_up.list_place().is_some()
}

/// The list as it is now, if the medium has another. `true` when it was written: a flush is owed. The caller holds no claim, and what
/// the sectors were written with is already flushed.
pub(super) fn save(v: &'static Vol) -> bool {
    if !owed(v) { return false; }
    let _m = mutation_claim(v);
    write_list(v, &wb_claim(v))
}

/// [`save`], whatever the medium has. The write-back claim keeps an older list from landing over a newer one: a write-back pass that ends
/// the volume's writes has no other.
pub(super) fn write_list(v: &'static Vol, _claim: &WbClaim) -> bool {
    let Some((at, volume)) = v.given_up.list_place() else { return false };
    let now = v.given_up.sectors();
    let mut buf = [0u8; SECTOR_SIZE];
    buf[..4].copy_from_slice(&MAGIC);
    buf[4..8].copy_from_slice(&volume.to_le_bytes());
    for (i, &lba) in now.iter().enumerate().filter(|e| *e.1 != 0) {
        let print = held_print(v, lba).unwrap_or(UNREAD);
        let off = ENTRIES_OFF + i * ENTRY_SIZE;
        buf[off..off + 8].copy_from_slice(&lba.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&print.to_le_bytes());
    }
    let check = print_of(&buf[..CHECK_OFF]);
    buf[CHECK_OFF..].copy_from_slice(&check.to_le_bytes());
    // Not tried again until the set changes.
    v.given_up.set_listed(now);
    let written = write_sector_direct(v, at, &buf).is_ok();
    if !written { azos_records::kwarn!("[FAT32] the list of sectors not saved cannot be written: the next mount will not know them"); }
    written
}

#[inline]
pub fn fat32_unsaved(f: impl FnMut(Option<&str>, u64)) {
    fat32_unsaved_on(&BOOT, &|| true, f)
}

/// `f(path, sector)` for each sector of a file an earlier mount could not save, nothing written there since. `None`: the files over it
/// could not all be read, or are more than a sound volume has. Nothing more is told once `turn` ends it.
pub fn fat32_unsaved_on(v: &'static Vol, turn: Turn, mut f: impl FnMut(Option<&str>, u64)) {
    let told = v.given_up.sectors().map(|s| if v.given_up.bytes_of(s).is_none() { s } else { 0 });
    let over = told.map(|s| if s == 0 { 0 } else { Spot::of(v, s).map_or(0, |at| at.cluster) });
    let mut named = 0;
    if name_files(v, &over, &mut named, turn, |i, path| f(Some(path), told[i])).is_ok() || !turn() { return; }
    for (i, &lba) in told.iter().enumerate().filter(|t| *t.1 != 0) {
        if named & (1 << i) == 0 { f(None, lba); }
    }
}

/// Directories one inside the other, past any path another system makes.
const DEPTH_MAX: usize = 128;

/// Where the medium has an entry: its sector, and the offset there.
type Slot = (u32, u16);

/// A directory to look in: its first cluster, its own entry, and how many directories are above it.
struct Dir {
    first: u32,
    at: Slot,
    depth: u16,
}

/// `f(i, path)` for the first file whose chain reaches the cluster `over[i]`, 0 for none, with bit `i` set in `named`. One walk of the
/// tree for all of them. `Err`: it could not reach its end.
fn name_files(
    v: &'static Vol, over: &[u32; NOTED_SLOTS], named: &mut u32, turn: Turn, mut f: impl FnMut(usize, &str),
) -> Result<(), ()> {
    let all = (0..over.len()).filter(|&i| over[i] != 0).fold(0u32, |all, i| all | (1 << i));
    let root = v.fat32.lock().root_cluster;
    let left = Budget::for_volume(v, turn);
    let mut dirs = alloc::vec::Vec::new();
    // The entries of the directories from the root's child down to this one.
    let mut above = alloc::vec::Vec::new();
    above.try_reserve_exact(DEPTH_MAX).map_err(|_| ())?;
    if all != 0 { wait_turn(&mut dirs, Dir { first: root, at: (0, 0), depth: 0 })?; }
    while let Some(dir) = dirs.pop() {
        if let Some(parents) = usize::from(dir.depth).checked_sub(1) {
            above.truncate(parents);
            above.push(dir.at);
        }
        for_each_child(v, dir.first, &left, |sector, off, first, is_dir| {
            if *named == all { return Ok(()); }
            if is_dir {
                if usize::from(dir.depth) >= DEPTH_MAX { return Err(()); }
                return wait_turn(&mut dirs, Dir { first, at: (sector, off), depth: dir.depth + 1 });
            }
            let mut met = *named;
            let walked = chain_any(v, first, &left, |c| {
                for (i, _) in over.iter().enumerate().filter(|o| *o.1 == c) { met |= 1 << i; }
                met == all
            });
            if met != *named {
                let path = path_of(v, &above, (sector, off))?;
                for i in (0..over.len()).filter(|i| (met & !*named) & (1 << i) != 0) { f(i, &path); }
                *named = met;
            }
            walked.map(|_| ())
        })?;
        if *named == all { break; }
    }
    Ok(())
}

/// `NAME.EXT` for the console. A byte a terminal could act on is shown as `?`.
pub(super) struct ShortName<'a>(pub(super) &'a [u8; 11]);

impl core::fmt::Display for ShortName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (name, len) = format_83_name(self.0);
        name[..len].iter().try_for_each(|&b| f.write_char(if b.is_ascii() && short_name_byte_ok(b) { b as char } else { '?' }))
    }
}

/// `/DIR/NAME.EXT`, in short names.
fn path_of(v: &'static Vol, above: &[Slot], file: Slot) -> Result<alloc::string::String, ()> {
    const NAME_MAX: usize = "/12345678.123".len();
    let mut path = alloc::string::String::new();
    path.try_reserve_exact((above.len() + 1) * NAME_MAX).map_err(|_| ())?;
    for &(sector, off) in above.iter().chain([&file]) {
        let mut buf = [0u8; SECTOR_SIZE];
        read_sector(v, sector, &mut buf)?;
        let name = buf[off as usize..].first_chunk().ok_or(())?;
        write!(path, "/{}", ShortName(name)).map_err(|_| ())?;
    }
    Ok(path)
}
