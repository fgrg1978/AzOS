// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Volumes the kernel mounts, one `volume.<n>` endpoint each. The badge names the volume, and a request names none.
//! `volume.0` is the boot volume (FAT32, `/fat`). `volume.<n>` is the topology's `n`-th `[volume.NAME]` row, from 1. [`Volume::check`] counts and writes nothing.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

/// Interface id, ASCII "VOLU".
pub const VOLUME_ID: u32 = 0x564F_4C55;

/// The boot volume plus the most `[volume.NAME]` rows a topology can declare (Kconfig `TOPOLOGY_MAX_VOLUMES`).
pub const VOLUMES: u32 = 17;

/// Badge of volume `n` (0 the boot volume, then the rows in the topology's order): `n + 1`, so an unbadged capability names none.
pub const fn badge(n: u32) -> u32 {
    n + 1
}

/// [`Report::flags`]: the walk reached the whole volume.
pub const FLAG_COMPLETE: u32 = 1 << 0;
/// [`Report::flags`]: served read-only because the mount-time check found damage (Kconfig `FS_CHECK_FAILED_READ_ONLY`).
pub const FLAG_READ_ONLY: u32 = 1 << 1;

/// What a check found (`azos_fs::FsCheck`, the same fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// A chain or tree that leaves the volume, two owners of one block, a record that names what is not there, or a walk stopped by a read error. 0 on a sound volume.
    pub problems: u32,
    /// Allocated space nothing names. FAT32's lost clusters. azvol reports only that there is some (1).
    pub leaked: u64,
    /// Redundant copies that differ (FAT32's FAT copies).
    pub mismatched: u32,
    /// Files and directories the walk accounted for. 0 means not counted.
    pub items: u64,
    /// Data blocks read against their checksum.
    pub scrubbed: u64,
    /// [`FLAG_COMPLETE`] | [`FLAG_READ_ONLY`].
    pub flags: u32,
}

impl Wire for Report {
    const WORDS: usize = 6;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.problems.put(w);
        self.leaked.put(w);
        self.mismatched.put(w);
        self.items.put(w);
        self.scrubbed.put(w);
        self.flags.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let problems = u32::get(r);
        let leaked = u64::get(r);
        let mismatched = u32::get(r);
        let items = u64::get(r);
        let scrubbed = u64::get(r);
        Report { problems, leaked, mismatched, items, scrubbed, flags: u32::get(r) }
    }
}

#[azos_interface(id = 0x564F_4C55, level = 1)]
pub trait Volume {
    /// Check the endpoint's volume, counting only. `scrub` also reads every data block against its checksum where the format has them (azvol). Needs `WRITE`, and holds the volume for the walk.
    /// `OK` with the [`Report`]. `DENIED` without `WRITE`. `NO_RESOURCE` when the badge's volume is not mounted. `BUSY` while an azvol volume holds an open transaction (committing it belongs to its owner). `UNSUPPORTED` when the kernel has no check. `FAULT` when the walk could not read the volume.
    #[idempotent]
    fn check(&mut self, scrub: bool) -> Out<Report>;
}
