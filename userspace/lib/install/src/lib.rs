// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the installer does to a disk, and in which order ([`install`]). The reads, the writes and the questions are a [`Machine`]'s.

#![no_std]
#![forbid(unsafe_code)]

mod flow;
mod gpt;

pub use flow::{install, Machine, Source, Step, Stop, CHUNK};
pub use gpt::{Ids, Layout, Part, RECORDS_SECTORS};

use azos_devif::block::{BlankDisk, BLANK_ID_SERIAL};
use azos_drv_api::block::{DiskId, DiskTag};

/// A disk in the words of the kernel's question about it, so that a person knows it again there.
pub struct Said<'a>(pub &'a BlankDisk);

impl core::fmt::Display for Said<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "disk {}", DiskTag(self.0.name))?;
        id_of(self.0).map_or(Ok(()), |id| write!(f, ", {id}"))
    }
}

/// What the person is told after an installation from a medium built with (`packages`) or without a package volume: the disk
/// gets the system, its swap and its records ([`Layout`]) and no volume for packages, which nothing on the machine can make.
pub const fn afterwards(packages: bool) -> &'static str {
    if packages {
        "The disk has no package volume: the system on it installs no packages."
    } else {
        ""
    }
}

fn id_of(d: &BlankDisk) -> Option<DiskId> {
    if d.id_kind == BLANK_ID_SERIAL { DiskId::serial(&d.id) } else { DiskId::wwn(d.id.get(..d.id_len as usize)?) }
}
