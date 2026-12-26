// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_limits`. The real crate's `build.rs` parses `.config` and pulls `azos-config` and `sha2`. This path-only suite cannot take that network dependency.

/// `MAX_FDS` only sets the machine-wide `FdTable` width. Tests open through `ScratchFds` (`SCRATCH_FDS` is 8), so nothing asserts this number. Same order of magnitude as shipped, so the table stays cheap to allocate.
pub const MAX_FDS: usize = 16;

pub const MITIGATION_SPECTRE_V1_INDEX: bool = true;
#[path = "../../../../../../crates/core/limits/core/src/nospec.rs"]
pub mod nospec;

pub const VFS_MAX_FILES: usize = 128;
// Includes the independent mock volumes mounted by the host suites.
pub const VFS_MAX_MOUNTS: usize = 16;
pub const TMPFS_MAX_FILES: usize = 64;
pub const TMPFS_MAX_KB: usize = 2048;
pub const TMPFS_TOTAL_KB: usize = 4096;
/// `FS_BLOCK_CACHE_KB`, fat32's sector cache: embedded's 64, the smallest shipped cache that is not the 4 KiB legacy one. It holds the fixture volume's working set, so "served from RAM" is asserted at a size a 16 MiB board ships with.
pub const FS_BLOCK_CACHE_KB: usize = 64;
/// Embedded's, the smallest shipped heap: a FAT32 check may hold 64 pages of bits.
pub const KERNEL_HEAP_SIZE_BYTES: usize = 512 * 1024;
pub const USB_VOLUME_CACHE_KB: usize = 16;
pub const FS_WRITEBACK: bool = true;
pub const FS_WRITEBACK_RUN_KB: usize = 16;
pub const FS_WRITEBACK_WATERMARK_PCT: usize = 25;
pub const FS_WRITEBACK_MAX_AGE_MS: usize = 1000;
pub const FAT32_WRITE_RUN_KB: usize = 4;
pub const FS_DEFERRED_FREE: bool = true;
pub const FS_DEFERRED_FREE_SLOTS: usize = 8;
pub const BLK_DISCARD_OFF: bool = false;
pub const BLK_DISCARD_ONLINE: bool = false;
pub const BLK_DISCARD_BATCHED: bool = true;
pub const BLK_FUA: bool = !cfg!(feature = "blk-fua-off");
pub const FS_DISCARD_RUNS: usize = 16;
pub const FS_MAX_HOLE_KB: usize = 1024;
pub const FS_CHECK_FAILED_READ_ONLY: bool = !FS_CHECK_FAILED_REFUSE;
pub const FS_CHECK_FAILED_REFUSE: bool = cfg!(feature = "check-failed-refuse");
pub const USB_VOLUME_REPAIR: bool = false;
pub const FAT32_SECTOR_CLAIM_SLOTS: usize = 64;
pub const FAT_PI_IO_SITES: usize = 8;
pub const FILE_CENSUS_EVERY: usize = 20;
