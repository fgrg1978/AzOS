// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a mount makes of the journal record it finds. The record comes off a medium another system may have had, or written, since: it is
//! replayed only onto the entry it was written for, and it frees nothing. The check that follows every record gives a lost chain back.

use super::*;

/// Why a record stays on the medium.
pub(super) enum Kept {
    /// It could not be read, replayed or cleared: the next mount tries again.
    Failed,
    /// A mount may not ask enough to know its data for its own, and maybe only the record names it: the next mount ends the same way.
    Limited,
}

impl From<()> for Kept {
    fn from((): ()) -> Kept { Kept::Failed }
}

/// First cluster of the dirent at `(sector, off)`, `None` when that spot is outside the data region. `Err`: it could not be read.
/// Journal fields come off an attacker-writable volume.
fn dirent_first_cluster_at(v: &'static Vol, sector: u32, off: u16) -> Result<Option<(u32, [u8; SECTOR_SIZE])>, ()> {
    let (data_start, data_clusters, spc) = {
        let fv = v.fat32.lock();
        (fv.data_start, fv.data_clusters, fv.secs_per_clus.max(1))
    };
    let data_end = data_start.saturating_add(data_clusters.saturating_mul(spc));
    let off = off as usize;
    if sector < data_start || sector >= data_end || off + DIRENT_SIZE > SECTOR_SIZE
        || (off % DIRENT_SIZE != 0 && !cfg!(feature = "fat-low-hardening-canary"))
    {
        return Ok(None);
    }
    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, sector, &mut buf)?;
    let hi = u16::from_le_bytes([buf[off + DIRENT_OFF_FST_CLUS_HI], buf[off + DIRENT_OFF_FST_CLUS_HI + 1]]);
    let lo = u16::from_le_bytes([buf[off + DIRENT_OFF_FST_CLUS_LO], buf[off + DIRENT_OFF_FST_CLUS_LO + 1]]);
    Ok(Some((((hi as u32) << 16) | lo as u32, buf)))
}

fn size_at(buf: &[u8; SECTOR_SIZE], off: u16) -> u32 {
    buf[off as usize + DIRENT_OFF_FILE_SIZE..].first_chunk().map_or(0, |b| u32::from_le_bytes(*b))
}

/// The record's slot still holds its name, over the old chain (before the first step) or the new one (after it), and the new chain holds
/// the file.
enum Fit {
    No,
    /// The slot has this first cluster and size.
    Yes(u32, u32),
    /// The slot fits, with this first cluster and size, and the new chain is past the limit.
    Unknown(u32, u32),
}

/// `Err`: something could not be read, which says nothing, so the record stays.
fn replay_fits(v: &'static Vol, entry: &JournalEntry, left: &Budget) -> Result<Fit, ()> {
    let Some((first, buf)) = dirent_first_cluster_at(v, entry.dir_sector, entry.dir_offset)? else { return Ok(Fit::No) };
    let name = &buf[entry.dir_offset as usize..][..11];
    let fits = *name == entry._reserved[JOURNAL_SLOT_NAME]
        && !matches!(name[0], DIRENT_MARK_END | DIRENT_MARK_DELETED)
        && (first == entry.fat_value || first == entry.cluster);
    if !fits { return Ok(Fit::No); }
    let size = size_at(&buf, entry.dir_offset);
    // A slot that has the new chain may have been written by another system since, which made the file longer or shorter.
    let holds = if first == entry.cluster { size } else { entry.size };
    match chain_holds(v, entry.cluster, holds, left) {
        Ok(holds) => Ok(if holds { Fit::Yes(first, size) } else { Fit::No }),
        Err(()) if left.asked_out() => Ok(Fit::Unknown(first, size)),
        Err(()) => Err(()),
    }
}

/// Another system wrote to the old file since the cut, and the slot still has it: the record would take those bytes away.
fn old_file_written(v: &'static Vol, entry: &JournalEntry) -> Result<bool, ()> {
    let Some((first, buf)) = dirent_first_cluster_at(v, entry.dir_sector, entry.dir_offset)? else { return Ok(false) };
    let stamp = &entry._reserved[JOURNAL_OLD_STAMP];
    Ok(first != entry.cluster && stamp[0] == 1 && *stamp != old_stamp(&buf, entry.dir_offset))
}

/// No name reaches the new chain yet, so another system may have freed it and given it to a file since. Does one have it? `None`: the
/// tree could not be walked to its end.
fn taken(v: &'static Vol, entry: &JournalEntry, first: u32, left: &Budget) -> Option<bool> {
    if first == entry.cluster || entry.cluster == 0 { return Some(false); }
    let mut marks = Marks::of(v)?;
    let walked = mark_tree(v, &mut marks, left, &mut MountReport::new());
    if marks.get(entry.cluster) { return Some(true); }
    walked.is_ok().then_some(false)
}

/// Why nobody knows whether the new chain is the file's.
fn unsure_why(left: &Budget) -> &'static str {
    if left.asked_out() {
        "to follow its new data takes more requests than one record may make"
    } else {
        "the volume could not be read to its end, or the memory for it is short"
    }
}

/// `first` starts a chain that ends and has room for `size` bytes, or is 0 for none. A cut leaves a sound tail past a size, so a longer
/// chain is one too. `Err`: a sector of the FAT does not read, there is no memory for a run of them, or `left` has no request more.
fn chain_holds(v: &'static Vol, first: u32, size: u32, left: &Budget) -> Result<bool, ()> {
    if first == 0 { return Ok(size == 0); }
    let (bytes_per_clus, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.bytes_per_clus, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    let mut fat = FatRun::new().ok_or(())?;
    let (mut cluster, mut room) = (first, 0u64);
    loop {
        let inside = cluster >= FAT32_FIRST_DATA_CLUSTER && cluster - FAT32_FIRST_DATA_CLUSTER < data_clusters;
        if !inside || !walk.visit(cluster) { return Ok(false); }
        room += u64::from(bytes_per_clus);
        // A free cluster reads 0, which is outside.
        cluster = fat.next(v, cluster, left)?;
        if cluster >= FAT32_EOC { return Ok(room >= u64::from(size)); }
    }
}

/// What the console says of a rename that is [`Kept::Limited`].
struct Stuck {
    from: [u8; 11],
    to: [u8; 11],
    cluster: u32,
    asks: u32,
}

impl core::fmt::Display for Stuck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (from, to) = (unsaved::ShortName(&self.from), unsaved::ShortName(&self.to));
        write!(f, "the rename of {from} to {to} was cut, and to know that its data, from cluster {} on, is whole and still its own takes more \
            than a mount may ask (limit: {} requests to the disk). {to} has its old contents, and the volume stays read-only. To write to it \
            again: {SAVE_AND_FORMAT}", self.cluster, self.asks)
    }
}

/// Each step writes a recorded state once, so a second pass changes nothing.
/// `Ok` once the record may go: replayed and ordered on the medium, or discarded because the medium does not hold what it says.
fn replay_rename(v: &'static Vol, entry: &JournalEntry, left: &Budget) -> Result<(), Kept> {
    let src_sector = u32::from_le_bytes([entry._reserved[0], entry._reserved[1], entry._reserved[2], entry._reserved[3]]);
    let src_off = u16::from_le_bytes([entry._reserved[4], entry._reserved[5]]);
    let mut src_name = [0u8; 11];
    src_name.copy_from_slice(&entry._reserved[6..17]);
    if (src_sector, src_off) == (entry.dir_sector, entry.dir_offset) {
        // A crafted one: to delete the source would be to delete the file.
        azos_records::kwarn!("[FAT32] Journal recovery: RENAME entry of a file onto itself, discarded");
        return Ok(());
    }
    let src = dirent_first_cluster_at(v, src_sector, src_off)?;
    // Before the delete: the source's name and chain. After it: a deleted slot.
    let (named, deleted, src_size) = src.map_or((false, false, 0), |(c, buf)| {
        let o = src_off as usize;
        (buf[o..o + 11] == src_name && c == entry.cluster, buf[o] == DIRENT_MARK_DELETED, size_at(&buf, src_off))
    });
    let stuck = || {
        let mut to = [0u8; 11];
        to.copy_from_slice(&entry._reserved[JOURNAL_SLOT_NAME]);
        let stuck = Stuck { from: src_name, to, cluster: entry.cluster, asks: replay_asks(v) };
        azos_records::kwarn!("[FAT32] Journal recovery: {}", stuck);
        Kept::Limited
    };
    let written = old_file_written(v, entry)?;
    let fit = replay_fits(v, entry, left)?;
    let arrived = matches!(fit, Fit::Yes(first, _) | Fit::Unknown(first, _) if first == entry.cluster);
    let goes_on = match fit {
        Fit::No => false,
        Fit::Yes(first, _) if deleted => match taken(v, entry, first, left) {
            // Both the old file and the new data are wanted, and only the record names the new.
            Some(false) if written && removable(v) => return Err(Kept::Failed),
            Some(taken) => !taken,
            // Another system may have moved the source and used its clusters since. The target would lose its old file to them.
            None if left.asked_out() => return Err(stuck()),
            // Damage, or no memory: the check makes the volume read-only for either, and the record waits until it is gone.
            None if removable(v) => return Err(Kept::Failed),
            // Unsure, it goes on: with the source deleted, the file has no other name, and an internal volume may be too large to be walked.
            None => true,
        },
        // A source of another size was written since, and only it says how long the file is: it keeps its name. So does the source of a target
        // that was written: neither file is lost.
        Fit::Yes(_, size) => named && !written && (src_size == entry.size || (arrived && src_size == size)),
        Fit::Unknown(_, size) => {
            if !(named || arrived) {
                return Err(stuck());
            }
            // Two entries name one file, and are the same but for the name: the source goes, as in any rename.
            let twice = named && arrived
                && [size, src_size] == [entry.size; 2];
            if !twice {
                azos_records::kwarn!("[FAT32] Journal recovery: RENAME entry discarded, the file keeps the name it has: {}", unsure_why(left));
                return Ok(());
            }
            true
        }
    };
    if !goes_on {
        azos_records::kwarn!("[FAT32] Journal recovery: RENAME entry does not match the volume, discarded");
        return Ok(());
    }
    azos_records::kprintln!("[FAT32] Journal recovery: completing rename (clus={}, old_clus={})",
        entry.cluster, entry.fat_value);
    rename_apply(v, entry.dir_sector, entry.dir_offset, src_sector, src_off, &src_name,
        (!arrived).then_some((entry.cluster, entry.size)))?;
    Ok(journal_barrier_or_unsupported(v)?)
}

/// The record is on disk only after the new chain is written and before the old file is touched. A second pass changes nothing.
fn replay_overwrite(v: &'static Vol, entry: &JournalEntry, left: &Budget) -> Result<(), ()> {
    if old_file_written(v, entry)? {
        azos_records::kwarn!("[FAT32] Journal recovery: OVERWRITE entry discarded: the file was written since, and stays as it is");
        return Ok(());
    }
    let mut arrived = false;
    let taken = match replay_fits(v, entry, left)? {
        Fit::No => Some(true),
        Fit::Yes(first, _) => {
            arrived = first == entry.cluster;
            taken(v, entry, first, left)
        }
        Fit::Unknown(..) => None,
    };
    // Unsure, it is discarded: the old file is whole, or the entry has the new one already.
    if taken != Some(false) {
        let why = if taken.is_none() { unsure_why(left) } else { "it does not match the volume" };
        azos_records::kwarn!("[FAT32] Journal recovery: OVERWRITE entry discarded, the file stays as it is: {}", why);
        return Ok(());
    }
    azos_records::kprintln!("[FAT32] Journal recovery: completing overwrite (new_clus={}, old_clus={})",
        entry.cluster, entry.fat_value);
    // An entry that has the new chain has the later size too.
    if !arrived {
        fat32_update_dirent_clus_size(v, entry.dir_sector, entry.dir_offset, entry.cluster, entry.size)?;
    }
    journal_barrier_or_unsupported(v)
}

/// `Err`: a record that could not be read, replayed or cleared is still there, for the next mount.
pub(super) fn fat32_journal_recover(v: &'static Vol) -> Result<(), Kept> {
    let entry = fat32_journal_read(v)?;
    if entry.magic != JOURNAL_MAGIC { return Ok(()); }
    let left = replay_budget(v);
    match (entry.state, entry.op_type) {
        (JOURNAL_PENDING, JOURNAL_OP_OVERWRITE) => replay_overwrite(v, &entry, &left)?,
        (JOURNAL_PENDING, JOURNAL_OP_RENAME) => replay_rename(v, &entry, &left)?,
        // `WRITE_DIR` and `UNLINK`: nothing was touched yet.
        (JOURNAL_PENDING, op) => azos_records::kprintln!("[FAT32] Journal recovery: discarded pending op={}", op),
        (JOURNAL_COMMITTED, _) => azos_records::kprintln!("[FAT32] Journal recovery: cleared committed entry"),
        // Empty or unknown.
        _ => return Ok(()),
    }
    Ok(fat32_journal_clear(v)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Mutant** `fat-record-limit-untold`.
    #[test]
    fn limit_is_named_as_such() {
        assert!(unsure_why(&Budget::asking(0, &|| true)).contains("requests"));
        assert!(!unsure_why(&Budget::asking(1, &|| true)).contains("requests"));
    }

    /// The limit, the file and the way out. A name off the medium moves no cursor.
    ///
    /// **Mutants** `fat-stuck-rename-no-limit`, `fat-stuck-rename-raw-name`.
    #[test]
    fn stuck_rename_names_remedy() {
        let said = alloc::format!("{}", Stuck { from: *b"OLD     TXT", to: *b"N\x1bW     TXT", cluster: 77, asks: 8192 });
        for part in ["OLD.TXT to N?W.TXT", "cluster 77", "8192 requests", "copy everything to another disk", "format"] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}
