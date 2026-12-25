// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AHCI boot disk's queue self-test: it needs the FAT32 file system, which the block driver crate sits below.

use crate::kprintln;

/// Boot self-test (`BOOT_SELFTESTS`), from task context once the disk is the block device. A default boot leaves the disk's files alone.
/// A read of four commands from sector 0 (started together), then a scratch file written, synced, removed and synced. The sync is a FUA write where `blkdev::fua_commit` says so (write then flush otherwise), and the removed chain is discarded (`BLK_DISCARD`) where the disk TRIMs.
pub(crate) fn ahci_queue_selftest() {
    use azos_fs::{FileSystem as _, FAT32_FS};
    const NAME: &[u8] = b"AHCIQTST.TMP";
    let n = (4 * azos_drv_block::ahci::XFER_SECTORS as u64).min(azos_drv_block::blkdev::capacity_sectors()) as u32;
    let (idle, _) = azos_drv_block::ahci::irq_counts();
    let mut big = alloc::vec![0u8; n as usize * 512];
    let rd = azos_drv_block::blkdev::read_quiet(0, n, &mut big).is_ok();
    let data = alloc::vec![0x5Au8; 64 * 1024];
    let key = FAT32_FS.key_for(NAME);
    let wr = key.as_ref().is_some_and(|k| FAT32_FS.write_all(k, &data).is_ok()) && azos_fs::fat32_sync().is_ok();
    let rm = key.as_ref().is_some_and(|k| FAT32_FS.unlink(k).is_ok()) && azos_fs::fat32_sync().is_ok();
    let (slots, deepest, fua, trims) = azos_drv_block::ahci::queue_counts();
    kprintln!("[AHCI] by interrupt, busy: {} taken", azos_drv_block::ahci::irq_counts().0.wrapping_sub(idle));
    kprintln!(
        "[AHCI] queue: {} slot(s), {} in the disk at once (read of {} sectors {}); fua commit {} ({} FUA writes); {} TRIMs; scratch file write {} remove {}",
        slots,
        deepest,
        n,
        if rd { "ok" } else { "FAILED" },
        if azos_drv_block::blkdev::fua_commit() { "y" } else { "n" },
        fua,
        trims,
        if wr { "ok" } else { "FAILED" },
        if rm { "ok" } else { "FAILED" }
    );
}
