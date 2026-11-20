// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device's update key set (Kconfig `KEY_ROTATION`, cargo feature
//! `key-rotation`): the set the record chain on the volume leads to, what
//! verifies against it, and the one way a record is applied. The pure side
//! (replay, apply, the chain's bound) is `trust.rs`; the design is
//! `Documentation/design/key-rotation.md`.
//!
//! The chain is the records applied, back to back, in two mirrors at the volume
//! root, `/KEYSET.A` and `/KEYSET.B`. The boot replays it ([`key_set_load`]) before anything is verified; a
//! record applied later ([`key_set_apply`]) is checked against the set in force,
//! written to the mirror of the chain that was not kept, then raises BOOTMETA's `min_key_epoch` and `min_key_seq`, in that order:
//! a cut leaves the chain ahead of the floor, never the floor ahead of the chain.
//! Every outcome goes to the caller's `each`, which writes the decision record
//! (this crate does not link the decision log).

use crate::secure_boot::{MODULE_PUBKEY, ROOT_PUBKEY, SECURE_BOOT_PUBKEY};
use crate::trust::{self, InForce, CHAIN_MAX};
use azos_crypto::keyset::{KeySet, Outcome, Refusal, Role, RoleKeys};
use crate::trust::Judged;
use azos_sync::claim::Claim;
use azos_sync::spinlock::SpinLock;

/// Entries the set holds at most (Kconfig `KEY_SET_MAX`).
pub const KEY_SET_N: usize = azos_limits::KEY_SET_MAX;

type Set = KeySet<KEY_SET_N>;

/// The two mirrors of the chain as the volume's root names them, and as the VFS does. A record is written
/// whole to the mirror that was not kept, so no cut can touch the chain the device runs on.
const CHAIN_PATHS: [&[u8]; 2] = [b"/KEYSET.A", b"/KEYSET.B"];
const CHAIN_VFS_PATHS: [&[u8]; 2] = [b"/fat/KEYSET.A", b"/fat/KEYSET.B"];
/// The recovery slot's signature file.
const RECOVERY_SIG_PATH: &[u8] = b"/KERN_R.SIG";

/// The set in force; the embedded key alone until the boot has replayed the chain.
static SET: SpinLock<InForce<KEY_SET_N>> = SpinLock::new(InForce::Unloaded);
/// The mirrors' bytes while they are read or written: one user at a time, refused
/// rather than waited for.
static CHAIN: Claim<[[u8; CHAIN_MAX]; 2]> = Claim::new([[0; CHAIN_MAX]; 2]);

fn anchor() -> Set {
    Set::anchors(&SECURE_BOOT_PUBKEY, &MODULE_PUBKEY, &ROOT_PUBKEY)
}

/// The keys that may sign this device's updates now.
#[must_use]
pub fn trusted_keys() -> impl azos_crypto::sig::TrustedKeys {
    let held = *SET.lock();
    held.keys(anchor)
}

/// The keys that may sign a native driver module now: the set's module keys.
#[must_use]
pub fn module_keys() -> RoleKeys<KEY_SET_N> {
    let held = *SET.lock();
    held.keys(anchor).of(Role::Module)
}

/// The file at `path` (a root-relative name) into `out`: how many bytes, `0` for none or no volume.
fn read_file(path: &[u8], out: &mut [u8]) -> usize {
    use azos_fs::{fat32_close, fat32_mount_volume, fat32_open, fat32_read, open_flags};
    let Ok(vol) = fat32_mount_volume() else { return 0 };
    let Ok(file) = fat32_open(vol, path, open_flags::READ) else { return 0 };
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
    /// The chain is shorter than BOOTMETA remembers: no record is applied until it is restored.
    pub cut: bool,
    /// The first eight bytes of the genesis value, big endian: what the first record must link to
    /// (`keyset_record.py genesis` prints the same for the keys a signer names).
    pub genesis8: u64,
}

fn status_of(set: &Set, applied: u32, stopped: Option<(usize, Refusal)>, cut: bool) -> KeySetStatus {
    let g = *anchor().head();
    let genesis8 = u64::from_be_bytes([g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]]);
    KeySetStatus { applied, stopped, floor: set.floor(), verifying: set.verifying(), seq: set.seq(), cut, genesis8 }
}

/// Both mirrors replayed against BOOTMETA's floors and the recovery slot's rule; `with` gets the replay and the rule.
/// A refused BOOTMETA holds no floor this build can read: the chain alone says what it reaches, so the
/// signed recovery image still verifies (and the chain cannot be judged cut until BOOTMETA is repaired).
fn replay_both<T>(
    chain: &[[u8; CHAIN_MAX]; 2],
    lens: [usize; 2],
    each: impl FnMut(&Judged),
    with: impl FnOnce(trust::Mirrors<KEY_SET_N>, &trust::RecoveryRule<'_>) -> T,
) -> T {
    let meta = match crate::ota_read_boot_meta() {
        m if m.refused => crate::BootMeta::default(),
        m => m,
    };
    let mut r_sig = [0u8; azos_crypto::sig::RSIG_FILE_MAX];
    let n = read_file(RECOVERY_SIG_PATH, &mut r_sig);
    let rule = trust::RecoveryRule::new(&r_sig[..n], meta.min_key_seq, crate::secure_boot::secure_boot_enforced_at_compile_time());
    let mut m = trust::replay_mirrors::<KEY_SET_N>(
        &anchor(), [&chain[0][..lens[0]], &chain[1][..lens[1]]], meta.min_key_epoch, meta.min_key_seq, &rule, each,
    );
    m.replay.set.lift_floor_of(Role::Module, meta.min_mod_key_epoch);
    let out = with(m, &rule);
    if rule.passed_unprotected() {
        let why = if n == 0 { "KERN_R.SIG is missing" } else { "KERN_R.SIG names no key of the set" };
        azos_records::kwarn!("[KEYS] no recovery signature to protect ({}): a record that retires a key was applied unchecked", why);
    }
    out
}

/// Replay the chain from the embedded key and make the result the set in force. Runs at boot before the
/// first verification; `each` sees every record's outcome. A busy claim leaves the EMPTY set (nothing
/// verifies), not the embedded key. The floors the chain reaches are held in BOOTMETA.
pub fn key_set_load(each: &mut dyn FnMut(&Judged)) -> KeySetStatus {
    let Some(mut chain) = CHAIN.try_acquire() else {
        *SET.lock() = InForce::Busy;
        return status_of(&Set::empty(), 0, Some((0, Refusal::Busy)), false);
    };
    let lens = [read_file(CHAIN_PATHS[0], &mut chain[0]), read_file(CHAIN_PATHS[1], &mut chain[1])];
    let m = replay_both(&chain, lens, |o| each(o), |m, _| m);
    let held = trust::in_force_after_load(&m, crate::secure_boot::secure_boot_enforced_at_compile_time());
    *SET.lock() = held;
    if m.cut {
        each(&Judged::plain(Outcome { op: 0, seq: m.replay.set.seq(), key8: 0, floor: m.replay.set.floor(), result: Err(Refusal::Cut) }));
    } else {
        let (epoch, seq) = trust::floors_to_hold(&m.replay.set);
        crate::slots::ota_raise_key_floors(epoch, m.replay.set.floor_of(Role::Module), seq);
    }
    status_of(&held.keys(anchor), m.replay.applied, m.replay.stopped, m.cut)
}

/// The floors the chain on the volume reaches by itself, `(epoch, module epoch, seq)`: what a repair
/// of a refused BOOTMETA keeps. `None` when the chain is claimed.
#[must_use]
pub fn chain_floors() -> Option<(u32, u32, u32)> {
    let mut chain = CHAIN.try_acquire()?;
    let lens = [read_file(CHAIN_PATHS[0], &mut chain[0]), read_file(CHAIN_PATHS[1], &mut chain[1])];
    let m = replay_both(&chain, lens, |_| {}, |m, _| m);
    Some((m.replay.set.floor(), m.replay.set.floor_of(Role::Module), m.replay.set.seq()))
}

/// The set in force, as [`key_set_load`] reports it.
#[must_use]
pub fn key_set_status() -> KeySetStatus {
    let held = *SET.lock();
    status_of(&held.keys(anchor), 0, None, false)
}

/// Apply one record to the set in force and make it durable. The outcome says what happened; the set
/// and the files change only when it is `Ok`. Under the claim: the set is read after it is taken, the
/// mirrors are replayed and the set in force must be what they lead to (a volume that changed under us is
/// `Storage`; a boot that could not load the set is `Busy`), a cut chain takes nothing, and the recovery slot's rule judges the record as the replay does.
pub fn key_set_apply(rec: &[u8], each: &mut dyn FnMut(&Judged)) -> Outcome {
    let refuse = |why: Refusal, set: &Set| Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(why) };
    let Some(mut chain) = CHAIN.try_acquire() else {
        let o = refuse(Refusal::Busy, &anchor());
        each(&Judged::plain(o));
        return o;
    };
    let held = *SET.lock();
    if crate::ota_read_boot_meta().refused {
        let o = refuse(Refusal::Cut, &held.keys(anchor));
        each(&Judged::plain(o));
        return o;
    }
    let lens = [read_file(CHAIN_PATHS[0], &mut chain[0]), read_file(CHAIN_PATHS[1], &mut chain[1])];
    let (m, set, mut o, unchecked) = replay_both(&chain, lens, |_| {}, |m, rule| {
        let mut set = m.replay.set;
        let o = match trust::refused_before_apply(&held, &m) {
            Some(why) => refuse(why, &set),
            None => trust::apply(&mut set, rec, rule),
        };
        (m, set, o, rule.judged(o).recovery_unchecked)
    });
    if o.result.is_ok() {
        o.result = persist(&mut chain, &m, rec);
    }
    if o.result.is_ok() {
        // In force as soon as the chain holds it: a floor that cannot be written below leaves the
        // chain ahead of BOOTMETA, the safe direction.
        *SET.lock() = InForce::Set(set);
        let (epoch, seq) = trust::floors_to_hold(&set);
        let (held_epoch, held_seq) = crate::slots::ota_raise_key_floors(epoch, set.floor_of(Role::Module), seq);
        if held_epoch < epoch || held_seq < seq {
            azos_records::kwarn!("[KEYS] BOOTMETA's key floors were not raised to {}/{}: the chain holds them", epoch, seq);
        }
    }
    o.floor = if o.result.is_ok() { set.floor() } else { o.floor };
    each(&Judged { outcome: o, recovery_unchecked: unchecked && o.result.is_ok() });
    o
}

/// The kept mirror's good bytes and `rec`, written whole to the other mirror (`trust::persist_plan`).
fn persist(chain: &mut [[u8; CHAIN_MAX]; 2], m: &trust::Mirrors<KEY_SET_N>, rec: &[u8]) -> Result<(), Refusal> {
    let target = trust::persist_plan(m, rec.len()).ok_or(Refusal::Storage)?;
    let n = m.good_len;
    if target != m.source {
        let (a, b) = chain.split_at_mut(1);
        let (src, dst) = if m.source == 0 { (&a[0], &mut b[0]) } else { (&b[0], &mut a[0]) };
        dst[..n].copy_from_slice(&src[..n]);
    }
    chain[target][n..n + rec.len()].copy_from_slice(rec);
    crate::slots::fs_replace_file(CHAIN_VFS_PATHS[target], &chain[target][..n + rec.len()]).map_err(|_| Refusal::Storage)
}
