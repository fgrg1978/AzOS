// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device's update key set (Kconfig `KEY_ROTATION`, cargo feature
//! `key-rotation`): the set the record chain on the volume leads to, what
//! verifies against it, and the one way a record is applied. The pure side
//! (replay, apply, the chain's bound) is `trust.rs`; the design is
//! `Documentation/design/key-rotation.md`.
//!
//! The chain is `/KEYSET.REC` at the volume root: the records applied, back to
//! back. The boot replays it ([`key_set_load`]) before anything is verified; a
//! record applied later ([`key_set_apply`]) is checked against the set in force,
//! appended to the file, then raises BOOTMETA's `min_key_epoch`, in that order:
//! a cut leaves the chain ahead of the floor, never the floor ahead of the chain.
//! Every outcome goes to the caller's `each`, which writes the decision record
//! (this crate does not link the decision log).

use crate::secure_boot::{ROOT_PUBKEY, SECURE_BOOT_PUBKEY};
use crate::trust::{self, CHAIN_MAX};
use azos_crypto::keyset::{KeySet, Outcome, Refusal};
use azos_sync::claim::Claim;
use azos_sync::spinlock::SpinLock;

/// Entries the set holds at most (Kconfig `KEY_SET_MAX`).
pub const KEY_SET_N: usize = azos_limits::KEY_SET_MAX;

type Set = KeySet<KEY_SET_N>;

/// The chain file as the volume's root names it, and as the VFS does.
const CHAIN_PATH: &[u8] = b"/KEYSET.REC";
const CHAIN_VFS_PATH: &[u8] = b"/fat/KEYSET.REC";

/// The set in force; `None` until the boot has replayed the chain, in which
/// case the embedded key alone is trusted.
static SET: SpinLock<Option<Set>> = SpinLock::new(None);
/// The chain's bytes while one is read or written: one user at a time, refused
/// rather than waited for.
static CHAIN: Claim<[u8; CHAIN_MAX]> = Claim::new([0; CHAIN_MAX]);

/// The keys that may sign this device's updates now.
#[must_use]
pub fn trusted_keys() -> impl azos_crypto::sig::TrustedKeys {
    let held = *SET.lock();
    held.unwrap_or_else(|| Set::anchor(&SECURE_BOOT_PUBKEY, &ROOT_PUBKEY))
}

/// The chain file's bytes into `out`: how many, `0` for none or no volume.
fn read_chain(out: &mut [u8]) -> usize {
    use azos_fs::{fat32_close, fat32_mount_volume, fat32_open, fat32_read, open_flags};
    let Ok(vol) = fat32_mount_volume() else { return 0 };
    let Ok(file) = fat32_open(vol, CHAIN_PATH, open_flags::READ) else { return 0 };
    let mut n = 0;
    while n < out.len() {
        match fat32_read(file, &mut out[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let _ = fat32_close(file);
    n
}

/// What the boot's replay found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySetStatus {
    /// Records applied.
    pub applied: u32,
    /// Where the chain stopped being good (byte offset) and why.
    pub stopped: Option<(usize, Refusal)>,
    /// The key epoch floor in force.
    pub floor: u32,
    /// Keys that verify.
    pub verifying: usize,
    /// The last record applied.
    pub seq: u32,
}

fn status_of(set: &Set, applied: u32, stopped: Option<(usize, Refusal)>) -> KeySetStatus {
    KeySetStatus { applied, stopped, floor: set.floor(), verifying: set.verifying(), seq: set.seq() }
}

/// Replay the chain from the embedded key and make the result the set in force.
/// Runs at boot before the first verification; `each` sees every record's outcome.
pub fn key_set_load(each: &mut dyn FnMut(&Outcome)) -> KeySetStatus {
    let Some(mut chain) = CHAIN.try_acquire() else {
        return status_of(&Set::anchor(&SECURE_BOOT_PUBKEY, &ROOT_PUBKEY), 0, Some((0, Refusal::Busy)));
    };
    let n = read_chain(&mut chain[..]);
    let stored = crate::ota_read_boot_meta().min_key_epoch;
    let r = trust::replay::<KEY_SET_N>(&SECURE_BOOT_PUBKEY, &ROOT_PUBKEY, &chain[..n], stored, |o| each(o));
    *SET.lock() = Some(r.set);
    status_of(&r.set, r.applied, r.stopped)
}

/// The set in force, as [`key_set_load`] reports it.
#[must_use]
pub fn key_set_status() -> KeySetStatus {
    let held = *SET.lock();
    status_of(&held.unwrap_or_else(|| Set::anchor(&SECURE_BOOT_PUBKEY, &ROOT_PUBKEY)), 0, None)
}

/// Apply one record to the set in force and make it durable. The outcome says
/// what happened; the set and the files change only when it is `Ok`.
pub fn key_set_apply(rec: &[u8], each: &mut dyn FnMut(&Outcome)) -> Outcome {
    let mut set = { let held = *SET.lock(); held.unwrap_or_else(|| Set::anchor(&SECURE_BOOT_PUBKEY, &ROOT_PUBKEY)) };
    let refuse = |why: Refusal, set: &Set| Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(why) };
    let Some(mut chain) = CHAIN.try_acquire() else {
        let o = refuse(Refusal::Busy, &set);
        each(&o);
        return o;
    };
    let n = read_chain(&mut chain[..]);
    let mut o = trust::apply(&mut set, rec);
    if o.result.is_ok() {
        o.result = persist(&mut chain[..], n, rec);
    }
    if o.result.is_ok() {
        // In force as soon as the chain holds it: a floor that cannot be written
        // below leaves the chain ahead of BOOTMETA, the safe direction, and a
        // set that lagged the file would apply the next record at the same
        // sequence number again.
        *SET.lock() = Some(set);
        if crate::slots::ota_raise_min_key_epoch(set.floor()) < set.floor() {
            azos_drv_sys::kwarn!("[KEYS] BOOTMETA's key epoch floor was not raised to {}: the chain holds it", set.floor());
        }
    }
    o.floor = if o.result.is_ok() { set.floor() } else { o.floor };
    each(&o);
    o
}

/// The chain with `rec` appended, written whole.
fn persist(chain: &mut [u8], n: usize, rec: &[u8]) -> Result<(), Refusal> {
    if !trust::chain_has_room(n, rec.len()) {
        return Err(Refusal::Storage);
    }
    chain[n..n + rec.len()].copy_from_slice(rec);
    crate::slots::fs_replace_file(CHAIN_VFS_PATH, &chain[..n + rec.len()]).map_err(|_| Refusal::Storage)

}
