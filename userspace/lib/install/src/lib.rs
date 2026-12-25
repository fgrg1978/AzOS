// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the installer does to a disk, and in which order ([`install`]). The reads, the writes and the questions are a [`Machine`]'s.

#![no_std]
#![forbid(unsafe_code)]

mod flow;
mod gpt;

pub use flow::{install, Machine, Source, Step, Stop, CHUNK};
pub use gpt::{Ids, Layout, Part, RECORDS_SECTORS};

use azos_devif::block::{BlankDisk, BLANK_AT_MMIO, BLANK_ID_SERIAL};
use azos_drv_api::block::{DiskId, DiskName, DiskPath};

/// The disk's name as the kernel shows it to the person. `None` for one this program does not know how to say.
pub fn name_of(d: &BlankDisk) -> Option<DiskName> {
    let path = match d.at {
        at if at & BLANK_AT_MMIO != 0 => DiskPath::Mmio(at & !BLANK_AT_MMIO),
        at if at >> 41 == 0 => DiskPath::Pci { function: at as u32, port: ((at >> 32) as u16).checked_sub(1).map(|p| p as u8) },
        _ => return None,
    };
    let id = if d.id_kind == BLANK_ID_SERIAL { DiskId::serial(&d.id) } else { DiskId::wwn(d.id.get(..d.id_len as usize)?) }?;
    Some(DiskName { path, id })
}
