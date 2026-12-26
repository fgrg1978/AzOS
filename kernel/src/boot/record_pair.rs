// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The records of the reserved tail that are kept twice (`azos_topology::paired` holds the rules).

use azos_drv_api::block::Durability;
use azos_topology::accounts::Accounts;
use azos_topology::first_user;
use azos_topology::paired::{self, Claim, Claimed, Current, Fault, Flush};
use azos_topology::ssh_key;

use crate::reserved_tail;

/// The writer of both pairs: the console's first user changes the two, and every other change reads what it rewrites.
static RECORDS: Claim = Claim::new();

/// The claim of both pairs, sleeping while the console's first user holds it (no lock is held across a write of the medium).
/// The claim is free until userspace runs, so a boot that cannot sleep yet never waits.
pub(crate) fn records() -> Claimed<'static> {
    RECORDS.take(|| azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 100)))
}

/// The records kept twice. They are read and written through the functions of this file alone.
#[derive(Clone, Copy)]
pub(crate) enum Paired {
    /// The device record and the boot counter.
    Device,
    /// The topology counter floor and the accounts.
    TopologyFloor,
}

impl Paired {
    fn sector(self, copy: usize) -> u32 {
        match (self, copy) {
            (Paired::Device, 0) => reserved_tail::DEVICE,
            (Paired::Device, _) => reserved_tail::DEVICE_COPY,
            (Paired::TopologyFloor, 0) => reserved_tail::FLOOR_SECTOR,
            (Paired::TopologyFloor, _) => reserved_tail::FLOOR_COPY,
        }
    }
}

impl paired::Medium for Paired {
    fn read(&self, copy: usize, out: &mut [u8; 512]) -> bool {
        reserved_tail::read(self.sector(copy), out).is_ok()
    }

    fn write(&self, copy: usize, data: &[u8; 512]) -> bool {
        reserved_tail::write_copy(self.sector(copy), data).is_ok()
    }

    fn flush(&self) -> Flush {
        match Durability::of(true, azos_drv_block::blkdev::flush()) {
            Durability::Durable => Flush::Durable,
            Durability::Unconfirmed => Flush::Unconfirmed,
            Durability::Failed => Flush::Failed,
        }
    }
}

/// The current copy of `p`. `Err(Unreadable)` as well when the store is not ours.
pub(crate) fn read_pair(p: Paired) -> Result<Current, Fault> {
    paired::read(&p)
}

/// Whether both copies of `p` hold the same thing.
pub(crate) fn pair_agrees(p: Paired) -> bool {
    paired::agrees(&p)
}

/// Write the current copy of `p` over the older one if they differ (a change of both was cut half-way).
pub(crate) fn finish_pair(p: Paired) -> Durability {
    let _writing = records();
    durability(paired::finish(&p))
}

/// Change `p`: the state before or the state after survives a power cut. With `both`, what `change` removed is in neither copy.
pub(crate) fn rewrite_pair(p: Paired, both: bool, change: impl FnOnce(&mut [u8; 512])) -> Durability {
    rewrite_claimed(&records(), p, both, change)
}

/// [`rewrite_pair`] for a writer that holds the claim since it read what it changes.
pub(crate) fn rewrite_claimed(_: &Claimed<'_>, p: Paired, both: bool, change: impl FnOnce(&mut [u8; 512])) -> Durability {
    durability(if both { paired::rewrite_both(&p, change) } else { paired::rewrite(&p, change) })
}

/// Zero both copies of a pair with no whole copy, before it is written anew. Whatever reads is left as it is.
pub(super) fn blank_damaged(p: Paired) {
    let _writing = records();
    if read_pair(p).is_err_and(|why| why == Fault::Damaged) {
        for copy in 0..2 {
            let _ = paired::Medium::write(&p, copy, &[0; 512]);
        }
    }
}

/// Add the first user to the accounts as the medium holds them, and write its record (`azos_topology::first_user::make`).
pub(crate) fn make_first_user(add: &mut dyn FnMut(&mut Accounts) -> Option<[u8; first_user::LEN]>) -> first_user::Made {
    first_user::make(&Paired::TopologyFloor, &Paired::Device, &RECORDS, add)
}

/// Let `change` write the first user's SSH key records. `None`: another writer holds the sector.
pub(crate) fn write_ssh_key(change: &mut dyn FnMut(ssh_key::Put<'_>) -> Flush) -> Option<Flush> {
    ssh_key::write(&Paired::Device, &RECORDS, change)
}

fn durability(flushed: Flush) -> Durability {
    match flushed {
        Flush::Durable => Durability::Durable,
        Flush::Unconfirmed => Durability::Unconfirmed,
        Flush::Failed => Durability::Failed,
    }
}
