// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`crate::repair`] for a volume of the VFS, with what this start holds: its keys, its record, the TPM's floors.

use azos_fs::usbvol;
use azos_fs::vfs::{self, FileSystem};

use crate::pure::RepairRefusal;
use crate::repair::{self, At, KeyChain, Medium, Refused, Repaired, Volume};
use crate::update::IoErr;
use crate::vfs_store::{Bundle, VfsStore};
use crate::{floor, floor_anchor, key_floor, slots};

/// The signed system set the recovery medium carries, beside its own kernel.
pub const SET_PATH: &[u8] = b"/fat/SYSTEM.AZU";

impl Volume for VfsStore<'_> {
    fn settle(&mut self) -> Result<(), IoErr> {
        usbvol::check(&|| true);
        // One with damage stays mounted, for readers alone.
        if usbvol::mounted() && !azos_fs::fat32::fat32_read_only_on(&usbvol::USB) { Ok(()) } else { Err(IoErr::Io) }
    }
    fn replace(&mut self, from: &[u8], to: &[u8]) -> Result<(), IoErr> {
        vfs::vfs_rename(from, to).map_err(|_| IoErr::Io)?;
        self.sync()
    }
}

/// Is this start a recovery medium's: the recovery image, carried by the application the firmware started, with a set beside it?
#[must_use]
pub fn ota_can_repair() -> bool {
    slots::ota_runs_recovery() && slots::own_kernel_digest().is_some() && Bundle::open(SET_PATH).is_some()
}

#[cfg(feature = "key-rotation")]
use crate::keyset_dev::with_chain_in_force;

/// This build follows no records: a disk or a TPM that counts one is not repaired with it.
#[cfg(not(feature = "key-rotation"))]
fn with_chain_in_force<T>(f: impl FnOnce(KeyChain<'_, 1>) -> T) -> Option<T> {
    let key = &crate::secure_boot::SECURE_BOOT_PUBKEY;
    Some(f(KeyChain::none(azos_crypto::keyset::KeySet::anchor(key, &[0; azos_crypto::sig::KEY_LEN]))))
}

/// Does the TPM vouch for the floors of the volume `fs`, mounted at `root`?
#[must_use]
pub fn ota_volume_vouched(fs: &dyn FileSystem, root: &[u8]) -> bool {
    let Some(anchor) = floor_anchor::anchor().filter(|a| *a != [0; 32]) else { return false };
    repair::vouched(&mut At::new(&mut VfsStore::new(fs), root), &anchor).is_some()
}

/// Repair the system of the volume `fs`, mounted at `root`. `elsewhere`: the TPM vouches for another disk of this machine
/// ([`ota_volume_vouched`]). `clock` is the wall clock in UTC seconds, 0 without one. `buf` is what every copy goes through.
pub fn ota_repair_volume(fs: &dyn FileSystem, root: &[u8], elsewhere: bool, clock: u32, buf: &mut [u8]) -> Result<Repaired, Refused> {
    let keys = crate::trusted_keys();
    let kernel = slots::own_kernel_digest().filter(|_| slots::ota_runs_recovery()).ok_or(RepairRefusal::NotRecovery)?;
    let mut set = Bundle::open(SET_PATH).ok_or(RepairRefusal::OtherSystem)?;
    let mut work = slots::UPDATE_WORK.try_acquire().ok_or(RepairRefusal::Storage)?;
    with_chain_in_force(|key_chain| {
        let medium = Medium {
            keys: &keys,
            kernel,
            record: slots::ota_read_boot_meta(),
            sec_epoch: floor::lift(0),
            key_floors: key_floor::keys(),
            key_chain,
            anchor: floor_anchor::backend(),
            vouches_elsewhere: elsewhere || slots::held_floors_vouched(),
            floor_unknown: floor::updates_refused(),
            platform: crate::ota_current_platform(),
            clock,
        };
        let mut volume = VfsStore::new(fs);
        repair::repair(&mut At::new(&mut volume, root), &mut set, &medium, &mut work, buf)
    })
    // The medium's files changed since its start, or a record is being applied to it.
    .unwrap_or(Err(RepairRefusal::KeyRecords.into()))
}
