// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `fsck [-s] [VOLUME...]` checks a mounted volume by hand. It never repairs.
//!
//! A volume is a number (`azos_devif::volume`): 0 is the boot volume, `n` is
//! the topology's `n`-th `[volume.NAME]` row. With no number, every volume the
//! row grants (`volume.<n>`). The kernel walks it (`Volume::check`): FAT32
//! chains from the root and every directory, the FAT copies, lost clusters;
//! azvol's trees, free-space map, inode list and directories. `-s` also
//! checks every data block against its checksum. Repairs belong to mount,
//! and only after a volume was not shut down cleanly.
//!
//! Exit status follows fsck: 0 clean, 4 problems left as found, 8 the check
//! could not finish (no endpoint, no such volume, a walk that could not read
//! or did not cover the volume), 16 bad arguments. The text is here and
//! makes no system call. `main.rs` `fsck()` does the calls.

use azos_devif::volume::{FLAG_COMPLETE, FLAG_READ_ONLY};
use azos_devif::VolumeReport;
use core::fmt::{self, Write};

/// Clean.
pub const EXIT_CLEAN: i32 = 0;
/// Problems found, left in place.
pub const EXIT_PROBLEMS: i32 = 4;
/// The check did not finish.
pub const EXIT_ERROR: i32 = 8;
/// Bad arguments.
pub const EXIT_USAGE: i32 = 16;

/// One line: volume, verdict, counts.
pub fn write_report(w: &mut dyn Write, volume: u32, r: &VolumeReport) -> fmt::Result {
    write!(w, "volume {}: ", volume)?;
    if r.problems == 0 {
        w.write_str("clean")?;
    } else {
        write!(w, "{} problem(s)", r.problems)?;
    }
    if r.leaked != 0 {
        write!(w, ", {} leaked", r.leaked)?;
    }
    if r.mismatched != 0 {
        write!(w, ", {} FAT sector(s) differ from copy 0", r.mismatched)?;
    }
    if r.items != 0 {
        write!(w, ", {} file(s) and directories", r.items)?;
    }
    if r.scrubbed != 0 {
        write!(w, ", {} block(s) scrubbed", r.scrubbed)?;
    }
    if r.flags & FLAG_COMPLETE == 0 {
        w.write_str(", walk incomplete")?;
    }
    if r.flags & FLAG_READ_ONLY != 0 {
        w.write_str(", served read-only (its mount-time check failed)")?;
    }
    w.write_char('\n')
}

/// Problems outrank anything else. A zero problem count on an incomplete walk is still an error.
pub fn status(r: &VolumeReport) -> i32 {
    if r.problems != 0 {
        EXIT_PROBLEMS
    } else if r.flags & FLAG_COMPLETE == 0 {
        EXIT_ERROR
    } else {
        EXIT_CLEAN
    }
}
