// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Persist the chain before raising BOOTMETA floors, so a cut cannot leave the floor ahead.

use crate::secure_boot::{MODULE_PUBKEY, ROOT_PUBKEY, SECURE_BOOT_PUBKEY};
use crate::trust::{self, InForce, CHAIN_MAX};
use azos_crypto::keyset::{KeySet, Outcome, Refusal, Role, RoleKeys};
use crate::key_floor::KeyFloors;
use crate::trust::Judged;
use azos_sync::claim::Claim;
use azos_sync::spinlock::SpinLock;

pub const KEY_SET_N: usize = azos_limits::KEY_SET_MAX;

type Set = KeySet<KEY_SET_N>;

/// `CHAIN_PATHS` are FAT-root relative; the VFS uses the `/fat` prefix.
/// Write the other mirror whole so a cut leaves the kept chain intact.
const CHAIN_PATHS: [&[u8]; 2] = [b"/KEYSET.A", b"/KEYSET.B"];
const CHAIN_VFS_PATHS: [&[u8]; 2] = [b"/fat/KEYSET.A", b"/fat/KEYSET.B"];
const RECOVERY_SIG_PATH: &[u8] = b"/KERN_R.SIG";

/// The embedded key is the only key in force until boot replays the chain.
static SET: SpinLock<InForce<KEY_SET_N>> = SpinLock::new(InForce::Unloaded);
/// One user at a time; a competing claim is refused.
static CHAIN: Claim<[[u8; CHAIN_MAX]; 2]> = Claim::new([[0; CHAIN_MAX]; 2]);

fn anchor() -> Set {
    Set::anchors(&SECURE_BOOT_PUBKEY, &MODULE_PUBKEY, &ROOT_PUBKEY)
}

#[must_use]
pub fn trusted_keys() -> impl azos_crypto::sig::TrustedKeys {
    let held = *SET.lock();
    held.keys(anchor)
}

#[must_use]
pub fn module_keys() -> RoleKeys<KEY_SET_N> {
    let held = *SET.lock();
    held.keys(anchor).of(Role::Module)
}

/// Read a root-relative file into `out`; return 0 for no file or volume.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySetStatus {
    pub applied: u32,
    /// Byte offset and reason at the first refused part of the chain.
    pub stopped: Option<(usize, Refusal)>,
    pub floor: u32,
    pub verifying: usize,
    pub seq: u32,
    /// The chain is shorter than BOOTMETA remembers: no record is applied until it is restored.
    pub cut: bool,
    /// First eight genesis bytes, big endian, to which the first record must link.
    pub genesis8: u64,
}

fn status_of(set: &Set, applied: u32, stopped: Option<(usize, Refusal)>, cut: bool) -> KeySetStatus {
    let g = *anchor().head();
    let genesis8 = u64::from_be_bytes([g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]]);
    KeySetStatus { applied, stopped, floor: set.floor(), verifying: set.verifying(), seq: set.seq(), cut, genesis8 }
}

/// Replay both mirrors; refused BOOTMETA supplies no floor and cannot establish a cut chain.
fn replay_both<T>(
    chain: &[[u8; CHAIN_MAX]; 2],
    lens: [usize; 2],
    each: impl FnMut(&Judged),
    with: impl FnOnce(trust::Mirrors<KEY_SET_N>, &trust::RecoveryRule<'_>, KeyFloors) -> T,
) -> T {
    let meta = match crate::ota_read_boot_meta() {
        m if m.refused => crate::BootMeta::default(),
        m => m,
    };
    let mut r_sig = [0u8; azos_crypto::sig::RSIG_FILE_MAX];
    let n = read_file(RECOVERY_SIG_PATH, &mut r_sig);
    let (m, rule, proven) = trust::replay_held::<KEY_SET_N>(
        &anchor(), [&chain[0][..lens[0]], &chain[1][..lens[1]]],
        [meta.min_key_epoch, meta.min_mod_key_epoch, meta.min_key_seq], crate::key_floor::keys(), &r_sig[..n],
        crate::REQUIRE_SIG, each,
    );
    let out = with(m, &rule, proven);
    if rule.passed_unprotected() {
        let why = if n == 0 { "KERN_R.SIG is missing" } else { "KERN_R.SIG names no key of the set" };
        azos_records::kwarn!("[KEYS] no recovery signature to protect ({}): a record that retires a key was applied unchecked", why);
    }
    out
}

/// Load before the first verification; a busy claim leaves no verifying keys.
/// `each` sees every outcome; floors reached by the chain are held in BOOTMETA.
pub fn key_set_load(each: &mut dyn FnMut(&Judged)) -> KeySetStatus {
    let Some(mut chain) = CHAIN.try_acquire() else {
        *SET.lock() = InForce::Busy;
        return status_of(&Set::empty(), 0, Some((0, Refusal::Busy)), false);
    };
    let lens = [read_file(CHAIN_PATHS[0], &mut chain[0]), read_file(CHAIN_PATHS[1], &mut chain[1])];
    let (m, proven) = replay_both(&chain, lens, |o| each(o), |m, _, proven| (m, proven));
    let held = trust::in_force_after_load(&m, crate::REQUIRE_SIG);
    *SET.lock() = held;
    if m.cut {
        each(&Judged::plain(Outcome { op: 0, seq: m.replay.set.seq(), key8: 0, floor: m.replay.set.floor(), result: Err(Refusal::Cut) }));
    } else {
        let (epoch, seq) = trust::floors_to_hold(&m.replay.set);
        if crate::slots::ota_raise_key_floors(epoch, m.replay.set.floor_of(Role::Module), seq).is_err() {
            azos_records::kwarn!("[KEYS] BOOTMETA key floors did not persist: the chain holds them");
        }
        crate::key_floor::commit_keys(proven);
    }
    status_of(&held.keys(anchor), m.replay.applied, m.replay.stopped, m.cut)
}

/// Chain floors `(epoch, module epoch, seq)` for BOOTMETA repair; `None` if claimed.
#[must_use]
pub fn chain_floors() -> Option<(u32, u32, u32)> {
    let mut chain = CHAIN.try_acquire()?;
    let lens = [read_file(CHAIN_PATHS[0], &mut chain[0]), read_file(CHAIN_PATHS[1], &mut chain[1])];
    let m = replay_both(&chain, lens, |_| {}, |m, _, _| m);
    Some((m.replay.set.floor(), m.replay.set.floor_of(Role::Module), m.replay.set.seq()))
}

#[must_use]
pub fn key_set_status() -> KeySetStatus {
    let held = *SET.lock();
    status_of(&held.keys(anchor), 0, None, false)
}

/// Claim before reading the live set. Mirrors must replay to that set or return `Storage`.
/// Apply the replay recovery rule and change files only on success; refuse busy or cut chains.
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
    let (m, set, mut o, unchecked, proven) = replay_both(&chain, lens, |_| {}, |m, rule, proven| {
        let mut set = m.replay.set;
        let o = match trust::refused_before_apply(&held, &m) {
            Some(why) => refuse(why, &set),
            None => trust::apply(&mut set, rec, rule),
        };
        (m, set, o, rule.judged(o).recovery_unchecked, trust::proven_after(proven, &m.replay.set, &set))
    });
    if o.result.is_ok() && !crate::key_floor::keys_fit(proven) {
        o.result = Err(Refusal::Epoch);
    }
    if o.result.is_ok() {
        o.result = persist(&mut chain, &m, rec);
    }
    if o.result.is_ok() {
        // Publish the set once its chain is durable so a failed floor write leaves the chain ahead.
        *SET.lock() = InForce::Set(set);
        let (epoch, seq) = trust::floors_to_hold(&set);
        if crate::slots::ota_raise_key_floors(epoch, set.floor_of(Role::Module), seq).is_err() {
            azos_records::kwarn!("[KEYS] BOOTMETA's key floors were not raised to {}/{}: the chain holds them", epoch, seq);
        }
        crate::key_floor::commit_keys(proven);
    }
    o.floor = if o.result.is_ok() { set.floor() } else { o.floor };
    each(&Judged { outcome: o, recovery_unchecked: unchecked && o.result.is_ok() });
    o
}

/// Write the kept mirror's good prefix plus `rec` to the other mirror, leaving the kept copy intact.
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
