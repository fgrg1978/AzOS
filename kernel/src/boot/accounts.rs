// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The account record beside the topology counter floor (`azos_topology::accounts`): read and completed once the topology is in, erased from only when the boot is confirmed.

use azos_crypto::ct::secure_zero;
use azos_drv_api::block::Durability;
use azos_topology::accounts::{Accounts, Record};
use azos_topology::first_user;

use crate::kprintln;

const SECTOR: u32 = azos_limits::TOPOLOGY_FLOOR_SECTOR as u32;

/// The one way to write the floor sector (`reserved_tail::write` does not name it): the other record's bytes stay.
pub(super) fn rewrite_sector(change: impl FnOnce(&mut [u8; 512])) -> Durability {
    if !super::config_auth::tail_writable() {
        return Durability::Failed;
    }
    crate::reserved_tail::rewrite_floor_sector(change)
}

/// `None` without a store that reads.
fn read() -> Option<Record> {
    let mut sector = [0u8; 512];
    if !super::config_auth::tail_writable() || crate::reserved_tail::read(SECTOR, &mut sector).is_err() {
        return None;
    }
    let r = Accounts::decode(&sector);
    secure_zero(&mut sector);
    Some(r)
}

fn draw(secret: &mut [u8; azos_topology::accounts::SECRET_LEN]) -> bool {
    azos_crypto::entropy::seeded() && azos_crypto::entropy::fill(secret)
}

/// The account first: a record that names no account opens nothing, and the person asks again.
fn keep_first_user(accounts: &Accounts, record: &[u8; first_user::LEN]) -> bool {
    if rewrite_sector(|s| accounts.encode(s)) == Durability::Failed {
        return false;
    }
    let Some(mut sector) = super::config_auth::read_device_sector() else { return false };
    first_user::into_sector(&mut sector, record);
    let wrote = crate::reserved_tail::write(crate::reserved_tail::Whole::Device, &sector).is_ok();
    let kept = wrote && Durability::of(true, azos_drv_block::blkdev::flush()) != Durability::Failed;
    if kept {
        kprintln!("[ACCOUNTS] the device's first user was made on the console");
    } else {
        azos_records::kerr!("[ACCOUNTS] the first user could not be written: nobody was made");
    }
    kept
}

/// A console nobody can use says why. After [`settle`]: the user's account counts.
pub(super) fn say_console_shut() {
    if !azos_limits::CONSOLE_FIRST_USER || azos_topology::get().is_none_or(|t| !t.logins().is_empty()) {
        return;
    }
    if !azos_topology::builder::LOGIND_ROW {
        kprintln!("[ACCOUNTS] nobody is enrolled and this image has no login service: the console stays shut");
    } else if !azos_syscall::first_user::is_vouched() {
        kprintln!("[ACCOUNTS] nobody is enrolled and the record of the first user is missing, changed or of another board: the \
                   console stays shut until tools/sign/companion_pin_provision.py writes it");
    }
}

/// Give the accounts the signed topology names their entries, and hand the record to the keystore.
/// The topology is installed and the entropy pool is up.
pub(super) fn settle() {
    let Some(topo) = azos_topology::get() else { return };
    if azos_limits::CONSOLE_FIRST_USER {
        let record = super::config_auth::read_device_sector().map_or([0; first_user::LEN], |s| first_user::of_sector(&s));
        azos_syscall::first_user::install(record, keep_first_user);
    } else if topo.logins().is_empty() && topo.erased_logins().is_empty() {
        return;
    }
    let held = match read() {
        Some(Record::Whole(a)) => a,
        Some(Record::Absent) => Accounts::new(),
        Some(Record::Damaged) => {
            azos_records::kerr!("[ACCOUNTS] the record in reserved sector {} is damaged: users log in and get no \
                       persistent key until tools/sign/device_provision.py --clear-accounts starts it again", SECTOR);
            return;
        }
        None => {
            azos_records::kwarn!("[ACCOUNTS] no records store: users log in and get no persistent key");
            return;
        }
    };
    let write = |next: &Accounts| match rewrite_sector(|s| next.encode(s)) {
        Durability::Failed => {
            azos_records::kerr!("[ACCOUNTS] the record could not be written: the new accounts do not log in");
            false
        }
        Durability::Durable => true,
        Durability::Unconfirmed => {
            azos_records::kwarn!("[ACCOUNTS] new accounts written, durability unconfirmed");
            true
        }
    };
    let (held, settled) = held.at_boot(topo.logins(), topo.erased_logins(), draw, write);
    for (row, why) in topo.logins().iter().zip(settled.refused) {
        if let Some(why) = why {
            azos_records::kerr!("[ACCOUNTS] login {} (id {}) refused: {:?}; a new account takes an id above {}",
                       row.name.as_str(), row.id, why, held.last_id());
        }
    }
    azos_syscall::keys::install_accounts(held);
    if !cfg!(feature = "boot-slots") {
        erase_retired();
    }
}

/// Destroy the secrets of the accounts the topology lists as erased. Called when the boot is confirmed: a topology that never
/// reaches it destroys nothing, so the one before still finds its users' keys.
pub(super) fn erase_retired() {
    let Some(topo) = azos_topology::get().filter(|t| !t.erased_logins().is_empty()) else { return };
    let Some(Record::Whole(mut held)) = read() else { return };
    let n = held.erase(topo.erased_logins());
    if n == 0 {
        return;
    }
    match rewrite_sector(|s| held.encode(s)) {
        Durability::Durable => kprintln!("[ACCOUNTS] {} account(s) erased: their persistent keys cannot be made again", n),
        Durability::Unconfirmed => azos_records::kwarn!("[ACCOUNTS] {} account(s) erased, durability unconfirmed", n),
        Durability::Failed => azos_records::kerr!("[ACCOUNTS] {} account(s) NOT erased: the record could not be written", n),
    }
}
