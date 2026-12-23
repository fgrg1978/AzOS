// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a mount makes of the journal record it finds. The record comes off a medium another system may have had, or written, since: it is
//! replayed only onto the entry it was written for, and it frees nothing. The check that follows every record gives a lost chain back.

use super::*;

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

/// The record's slot still holds its name, over the old chain (before the first step) or the new one (after it), and the new chain holds
/// the file. Then the first cluster in the slot. `Err`: something could not be read, which says nothing, so the record stays.
fn replay_fits(v: &'static Vol, entry: &JournalEntry) -> Result<Option<u32>, ()> {
    let Some((first, buf)) = dirent_first_cluster_at(v, entry.dir_sector, entry.dir_offset)? else { return Ok(None) };
    let name = &buf[entry.dir_offset as usize..][..11];
    let fits = *name == entry._reserved[JOURNAL_SLOT_NAME]
        && !matches!(name[0], DIRENT_MARK_END | DIRENT_MARK_DELETED)
        && (first == entry.fat_value || first == entry.cluster)
        && chain_holds(v, entry.cluster, entry.size)?;
    Ok(fits.then_some(first))
}

/// No name reaches the new chain yet, so another system may have freed it and given it to a file since. Does one have it? `unsure` is the
/// answer when the tree cannot be walked to its end.
fn taken(v: &'static Vol, entry: &JournalEntry, first: u32, unsure: bool) -> bool {
    if first == entry.cluster || entry.cluster == 0 { return false; }
    let Some(mut marks) = Marks::new(v.fat32.lock().data_clusters) else { return unsure };
    let walked = mark_tree(v, &mut marks, &mut MountReport::new());
    marks.get(entry.cluster) || (walked.is_err() && unsure)
}

/// `first` starts a chain that ends and has room for `size` bytes, or is 0 for none. A cut leaves a sound tail past a size, so a longer
/// chain is one too.
fn chain_holds(v: &'static Vol, first: u32, size: u32) -> Result<bool, ()> {
    if first == 0 { return Ok(size == 0); }
    let (bytes_per_clus, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.bytes_per_clus, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    let (mut cluster, mut room) = (first, 0u64);
    loop {
        let inside = cluster >= FAT32_FIRST_DATA_CLUSTER && cluster - FAT32_FIRST_DATA_CLUSTER < data_clusters;
        if !inside || !walk.visit(cluster) { return Ok(false); }
        room += u64::from(bytes_per_clus);
        // A free cluster reads 0, which is outside.
        cluster = fat32_next_cluster(v, cluster)?;
        if cluster >= FAT32_EOC { return Ok(room >= u64::from(size)); }
    }
}

/// Each step writes a recorded state, so a second pass writes the same bytes.
/// `Ok` once the record may go: replayed and ordered on the medium, or discarded because the medium does not hold what it says.
fn replay_rename(v: &'static Vol, entry: &JournalEntry) -> Result<(), ()> {
    let src_sector = u32::from_le_bytes([entry._reserved[0], entry._reserved[1], entry._reserved[2], entry._reserved[3]]);
    let src_off = u16::from_le_bytes([entry._reserved[4], entry._reserved[5]]);
    let mut src_name = [0u8; 11];
    src_name.copy_from_slice(&entry._reserved[6..17]);
    let src = dirent_first_cluster_at(v, src_sector, src_off)?;
    // Before the delete: the source's name and chain. After it: a deleted slot.
    let (named, deleted) = src.map_or((false, false), |(c, buf)| {
        let o = src_off as usize;
        (buf[o..o + 11] == src_name && c == entry.cluster, buf[o] == DIRENT_MARK_DELETED)
    });
    let fits = replay_fits(v, entry)?;
    // Unsure, it goes on: with the source deleted, the file has no other name.
    if !(named || deleted) || fits.is_none_or(|first| deleted && taken(v, entry, first, false)) {
        azos_records::kwarn!("[FAT32] Journal recovery: RENAME entry does not match the volume, discarded");
        return Ok(());
    }
    azos_records::kprintln!("[FAT32] Journal recovery: completing rename (clus={}, old_clus={})",
        entry.cluster, entry.fat_value);
    rename_apply(v, entry.dir_sector, entry.dir_offset, src_sector, src_off, &src_name, entry.cluster, entry.size)?;
    journal_barrier_or_unsupported(v)
}

/// The record is on disk only after the new chain is written and before the old file is touched. A second pass writes the same bytes.
fn replay_overwrite(v: &'static Vol, entry: &JournalEntry) -> Result<(), ()> {
    // Unsure, it is discarded: the old file is whole.
    if replay_fits(v, entry)?.is_none_or(|first| taken(v, entry, first, true)) {
        azos_records::kwarn!("[FAT32] Journal recovery: OVERWRITE entry does not match the volume, discarded");
        return Ok(());
    }
    azos_records::kprintln!("[FAT32] Journal recovery: completing overwrite (new_clus={}, old_clus={})",
        entry.cluster, entry.fat_value);
    fat32_update_dirent_clus_size(v, entry.dir_sector, entry.dir_offset, entry.cluster, entry.size)?;
    journal_barrier_or_unsupported(v)
}

/// `Err`: a record that could not be read, replayed or cleared is still there, for the next mount.
pub(super) fn fat32_journal_recover(v: &'static Vol) -> Result<(), ()> {
    let entry = fat32_journal_read(v)?;
    if entry.magic != JOURNAL_MAGIC { return Ok(()); }
    match (entry.state, entry.op_type) {
        (JOURNAL_PENDING, JOURNAL_OP_OVERWRITE) => replay_overwrite(v, &entry)?,
        (JOURNAL_PENDING, JOURNAL_OP_RENAME) => replay_rename(v, &entry)?,
        // `WRITE_DIR` and `UNLINK`: nothing was touched yet.
        (JOURNAL_PENDING, op) => azos_records::kprintln!("[FAT32] Journal recovery: discarded pending op={}", op),
        (JOURNAL_COMMITTED, _) => azos_records::kprintln!("[FAT32] Journal recovery: cleared committed entry"),
        // Empty or unknown.
        _ => return Ok(()),
    }
    fat32_journal_clear(v)
}
