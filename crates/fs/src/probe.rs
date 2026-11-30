// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the first blocks say a partition holds. The bytes decide; a blank partition is `Unknown`.

#[cfg(feature = "fs-inode-probe")]
use crate::vfs;

use super::azvol::layout::{Superblock, SB_SLOTS};
use super::azvol::{Error, BLOCK_SIZE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeKind {
    /// Size in blocks, and the generation of the newest copy that checks out.
    Azvol { blocks: u64, generation: u64 },
    /// Magic matched, but no copy is usable: damaged, or a feature this build does not have.
    AzvolRefused(Error),
    Fat32,
    /// Blank, or something else.
    Unknown,
}

/// 0x55AA, a power-of-two sector and cluster size in range, no fixed root, and a 32-bit FAT size. FAT12/16 and exFAT use those fields differently.
fn looks_like_fat32(s: &[u8]) -> bool {
    if s.len() < 512 || s[510] != 0x55 || s[511] != 0xAA {
        return false;
    }
    let bps = u16::from_le_bytes([s[11], s[12]]);
    let spc = s[13];
    let root_entries = u16::from_le_bytes([s[17], s[18]]);
    let fat16 = u16::from_le_bytes([s[22], s[23]]);
    let fat32 = u32::from_le_bytes([s[36], s[37], s[38], s[39]]);
    matches!(bps, 512 | 1024 | 2048 | 4096)
        && spc.is_power_of_two()
        && spc <= 128
        && root_entries == 0
        && fat16 == 0
        && fat32 != 0
}

/// `read` fetches one 4096-byte block by number and says whether it could.
pub fn probe_volume(read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> VolumeKind {
    let mut buf = alloc::vec![0u8; BLOCK_SIZE];
    let mut best: Option<Superblock> = None;
    let mut refused: Option<Error> = None;
    let mut fat = false;
    for (i, slot) in SB_SLOTS.iter().enumerate() {
        if !read(*slot, &mut buf) {
            continue;
        }
        if i == 0 {
            fat = looks_like_fat32(&buf);
        }
        match Superblock::decode(&buf) {
            Ok(sb) => {
                if best.is_none_or(|b| sb.generation >= b.generation) {
                    best = Some(sb);
                }
            }
            Err(Error::BadMagic) => {}
            Err(e) => refused = Some(e),
        }
    }
    match (best, refused) {
        (Some(sb), _) => VolumeKind::Azvol { blocks: sb.geo.block_count, generation: sb.generation },
        (None, Some(e)) => VolumeKind::AzvolRefused(e),
        (None, None) if fat => VolumeKind::Fat32,
        (None, None) => VolumeKind::Unknown,
    }
}

#[cfg(not(feature = "fs-inode-probe"))]
pub fn inode_leak_probe() {}

#[cfg(feature = "fs-inode-probe")]
pub fn inode_leak_probe() {
    let mut t = vfs::ScratchFds::new();
    let mut completed = 0usize;
    let total = vfs::MAX_FILES + 1;

    for i in 0..total {
        let path = alloc::format!("/probe{i}");

        let fd = vfs::vfs_open(&mut t, path.as_bytes(), vfs::O_WRONLY | vfs::O_CREAT);
        if fd < 0 {
            azos_records::kprintln!(
                "[FS] inode probe: OPEN FAILED at cycle {} of {} — inode leak reproduced",
                i, total,
            );
            return;
        }
        vfs::vfs_close(&mut t, fd);

        if vfs::vfs_unlink(path.as_bytes()).is_err() {
            azos_records::kprintln!(
                "[FS] inode probe: UNLINK FAILED at cycle {} of {}",
                i, total,
            );
            return;
        }
        completed += 1;
    }

    azos_records::kprintln!(
        "[FS] inode probe: {} cycles, open still succeeds", completed,
    );
}
