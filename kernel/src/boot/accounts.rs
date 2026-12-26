// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The account record beside the topology counter floor (`azos_topology::accounts`): read and completed once the topology is in, erased from only when the boot is confirmed.

use azos_decision::numbers::KeyAct;
use azos_drv_api::block::Durability;
use azos_topology::accounts::{Accounts, Record, Refused, MAX_HELD};
use azos_topology::device_record::DeviceRecord;
use azos_topology::first_user::{self, Made};
use azos_topology::paired::{Fault, Flush};
use azos_topology::ssh_key;

use crate::kprintln;
use super::record_pair::{finish_pair, make_first_user, read_pair, records, rewrite_claimed, write_ssh_key, Paired};

/// `None` without a store that reads.
fn read() -> Option<Record> {
    match read_pair(Paired::TopologyFloor) {
        Ok(cur) => Some(Accounts::decode(&cur.sector)),
        Err(Fault::Damaged | Fault::Conflict) => Some(Record::Damaged),
        Err(Fault::Unreadable) => None,
    }
}

fn draw(secret: &mut [u8; azos_topology::accounts::SECRET_LEN]) -> bool {
    azos_crypto::entropy::seeded() && azos_crypto::entropy::fill(secret)
}

/// The accounts handed back hold no entry the topology erases: the medium keeps it until the boot is confirmed, the keystore not.
fn keep_first_user(add: &mut dyn FnMut(&mut Accounts) -> Option<[u8; first_user::LEN]>) -> Made {
    let mut made = make_first_user(add);
    if matches!(made, Made::Now(_) | Made::NextBoot) {
        super::identity::user_made();
    }
    match &mut made {
        Made::Now(held) => {
            if let Some(topo) = azos_topology::get() {
                held.erase(topo.erased_logins());
            }
            kprintln!("[ACCOUNTS] the device's first user was made on the console");
        }
        Made::NextBoot => azos_records::kwarn!("[ACCOUNTS] the first user was written, durability unconfirmed: it logs in from \
                                                the next boot"),
        Made::Not => azos_records::kerr!("[ACCOUNTS] the first user could not be written: nobody was made"),
        Made::Busy => {}
    }
    made
}

/// `end`: `None` before the change, then whether it was made.
fn tell_ssh_change(act: KeyAct, user: u32, key: u64, end: Option<bool>) -> bool {
    use azos_actuation::logger::{key_change_begin, key_change_end, KeyChange};
    let change = KeyChange { act, subject: user, key };
    if let Some(made) = end {
        key_change_end(&change, made);
        return true;
    }
    let kept = key_change_begin(&change);
    if !kept {
        azos_records::kerr!("[ACCOUNTS] the recorder cannot keep that the first user's SSH key is about to change: {}",
                            if act == KeyAct::SshKeyRemoved { "it is removed all the same" } else { "refused, and nothing changed" });
    }
    kept
}

fn keep_ssh_key(change: &mut dyn FnMut(ssh_key::Put<'_>) -> Flush) -> Option<Flush> {
    let (mut what, mut asked) = ("written", false);
    let kept = write_ssh_key(&mut |put| {
        change(&mut |records| {
            asked = true;
            what = if *records == ssh_key::NONE { "removed" } else { "written" };
            put(records)
        })
    })?;
    match kept {
        _ if !asked => azos_records::kerr!("[ACCOUNTS] the first user's SSH key was not written: the disk holds what it held"),
        Flush::Durable => {
            kprintln!("[ACCOUNTS] the first user's SSH key was {}", what);
            if what == "written" && !azos_syscall::first_user::counts_changes() {
                azos_records::kwarn!("[ACCOUNTS] no TPM counts the changes of that key: once removed, an old copy of this disk \
                                      brings it back");
            }
        }
        Flush::Unconfirmed => azos_records::kwarn!("[ACCOUNTS] the first user's SSH key was {}, durability unconfirmed: none is listed \
                                                    before the next boot", what),
        Flush::Failed => azos_records::kerr!("[ACCOUNTS] the first user's SSH key is not known to be {}: what the disk holds may count \
                                              from the next boot, so do it again", what),
    }
    Some(kept)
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
    finish_cut_erase();
    settle_rows();
    if !cfg!(feature = "boot-slots") {
        erase_retired();
    }
}

/// An erase cut between its two writes left the secret in the older copy. A confirmed boot ordered it, so this boot finishes it,
/// whatever the topology says now.
fn finish_cut_erase() {
    if matches!(read(), Some(Record::Whole(_))) && finish_pair(Paired::TopologyFloor) == Durability::Failed {
        azos_records::kerr!("[ACCOUNTS] the older copy of the record could not be written over: it may hold the secret of an \
                             erased account until a boot can");
    }
}

fn settle_rows() {
    let Some(topo) = azos_topology::get() else { return };
    if azos_limits::CONSOLE_FIRST_USER {
        let device = read_pair(Paired::Device).ok();
        let record = device.as_ref().map_or([0; first_user::LEN], |cur| first_user::of_sector(&cur.sector));
        azos_syscall::first_user::install(record, keep_first_user);
        if let Some((cur, named)) = device.as_ref().and_then(|cur| Some((cur, DeviceRecord::decode(&cur.sector)?))) {
            azos_syscall::first_user::install_ssh_change(tell_ssh_change);
            azos_syscall::first_user::install_ssh(ssh_key::of_sector(&cur.sector), named.device_id, keep_ssh_key);
        }
    } else if topo.logins().is_empty() && topo.erased_logins().is_empty() {
        return;
    }
    let writing = records();
    let held = match read() {
        Some(Record::Whole(a)) => a,
        Some(Record::Absent) => Accounts::new(),
        Some(Record::Damaged) => {
            azos_records::kerr!("[ACCOUNTS] the record beside the topology floor is damaged in both copies: users log in and get no \
                       persistent key until tools/sign/device_provision.py --clear-accounts starts it again");
            return;
        }
        None => {
            azos_records::kwarn!("[ACCOUNTS] no records store: users log in and get no persistent key");
            return;
        }
    };
    let write = |next: &Accounts| match rewrite_claimed(&writing, Paired::TopologyFloor, false, |s| next.encode(s)) {
        Durability::Failed => {
            azos_records::kerr!("[ACCOUNTS] the record could not be written: the new accounts do not log in");
            false
        }
        Durability::Durable => true,
        // A secret the medium may still lose must not key anything yet: the next boot reads it back and uses it.
        Durability::Unconfirmed => {
            azos_records::kwarn!("[ACCOUNTS] new accounts written, durability unconfirmed: they log in from the next boot");
            false
        }
    };
    let (held, settled) = held.at_boot(topo.logins(), topo.erased_logins(), draw, write);
    drop(writing);
    for (row, why) in topo.logins().iter().zip(settled.refused) {
        match why {
            Some(Refused::Full) => azos_records::kerr!(
                "[ACCOUNTS] login {} (id {}) refused: the record holds {} accounts and the new ones enter together or not at \
                 all; only an erased row frees an entry (the ids no row names follow)", row.name.as_str(), row.id, MAX_HELD),
            Some(why) => azos_records::kerr!("[ACCOUNTS] login {} (id {}) refused: {:?}; a new account takes an id above {}",
                                             row.name.as_str(), row.id, why, held.last_id()),
            None => {}
        }
    }
    held.unnamed(topo.logins(), topo.erased_logins(), |id, name| {
        azos_records::kwarn!("[ACCOUNTS] id {} ({}) is held and no row names it: its keys stay derivable; a row with this name \
                              and another id is a mistyped id; [login.{}] with id = {} and erased = true in the signed \
                              topology frees its entry and destroys its keys for good", id, name, name, id);
    });
    azos_syscall::keys::install_accounts(held);
}

/// Destroy the secrets of the accounts the topology lists as erased, and give the new accounts that found the record full at
/// boot the room of those. Called when the boot is confirmed: a topology that never reaches it destroys nothing, so the one
/// before still finds its users' keys.
pub(super) fn erase_retired() {
    let Some(topo) = azos_topology::get() else { return };
    let writing = records();
    let Some(Record::Whole(mut held)) = read() else { return };
    for row in topo.erased_logins().iter().filter(|r| held.held_by_other_name(r)) {
        azos_records::kerr!("[ACCOUNTS] erase of {}: id {} is held under another name: NOT erased", row.name.as_str(), row.id);
    }
    let done = held.at_confirm(topo.logins(), topo.erased_logins(), draw);
    if done.full {
        azos_records::kerr!("[ACCOUNTS] the new accounts still find the record full: none was added");
    }
    if !done.changed() {
        return;
    }
    let n = done.erased;
    let durable = match rewrite_claimed(&writing, Paired::TopologyFloor, true, |s| held.encode(s)) {
        Durability::Durable => {
            if n > 0 {
                kprintln!("[ACCOUNTS] {} account(s) erased: their persistent keys cannot be made again", n);
            }
            true
        }
        Durability::Unconfirmed => {
            azos_records::kwarn!("[ACCOUNTS] {} account(s) erased, {} added, durability unconfirmed: the added ones \
                                  log in from the next boot", n, done.added);
            false
        }
        Durability::Failed if n > 0 && matches!(read(), Some(Record::Whole(now)) if now.none_held(topo.erased_logins())) => {
            azos_records::kerr!("[ACCOUNTS] {} account(s) erased in the current copy; the older copy could not be written over: \
                                 the next boot finishes it", n);
            return;
        }
        Durability::Failed => {
            azos_records::kerr!("[ACCOUNTS] {} account(s) NOT erased: the record could not be written", n);
            return;
        }
    };
    if done.added > 0 && durable {
        kprintln!("[ACCOUNTS] {} new account(s) written once the boot was confirmed: they log in", done.added);
        azos_syscall::keys::install_accounts(held);
    }
}
