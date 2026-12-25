// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Persist the chain before raising BOOTMETA floors, so a cut cannot leave the floor ahead.

use crate::secure_boot::{MODULE_PUBKEY, ROOT_PUBKEY, SECURE_BOOT_PUBKEY};
use crate::trust::{self, InForce, CHAIN_MAX};
use azos_crypto::keyset::{KeySet, Outcome, Refusal, Role, RoleKeys};
use crate::key_floor::KeyFloors;
use crate::pure::FileRead;
use crate::root_file::read_root_file;
use crate::trust::Judged;
use azos_sync::claim::Claim;
use azos_sync::spinlock::SpinLock;
use core::sync::atomic::{AtomicBool, Ordering};

pub const KEY_SET_N: usize = azos_limits::KEY_SET_MAX;

type Set = KeySet<KEY_SET_N>;

/// `CHAIN_PATHS` are FAT-root relative; the VFS uses the `/fat` prefix. Both hold the whole chain.
const CHAIN_PATHS: [&[u8]; 2] = [b"/KEYSET.A", b"/KEYSET.B"];
const CHAIN_VFS_PATHS: [&[u8]; 2] = [b"/fat/KEYSET.A", b"/fat/KEYSET.B"];
const RECOVERY_SIG_PATH: &[u8] = b"/KERN_R.SIG";

/// The embedded key is the only key in force until boot replays the chain.
static SET: SpinLock<InForce<KEY_SET_N>> = SpinLock::new(InForce::Unloaded);
/// The chain is in one mirror only, as the boot or the last record left it.
static ONE_MIRROR: AtomicBool = AtomicBool::new(false);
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

/// Both mirrors into `chain`, naming one that cannot be read.
fn read_chain(chain: &mut [[u8; CHAIN_MAX]; 2]) -> [FileRead; 2] {
    let [a, b] = chain;
    let reads = [read_root_file(CHAIN_PATHS[0], a), read_root_file(CHAIN_PATHS[1], b)];
    for (path, _) in CHAIN_VFS_PATHS.iter().zip(reads).filter(|(_, r)| *r == FileRead::Unreadable) {
        azos_records::kerr!("[KEYS] {}, a mirror of the record chain, cannot be read", core::str::from_utf8(path).unwrap_or("?"));
    }
    reads
}

fn read_len(r: FileRead) -> usize {
    if let FileRead::Read(n) = r { n } else { 0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySetStatus {
    pub applied: u32,
    /// Byte offset and reason at the first refused part of the chain.
    pub stopped: Option<(usize, Refusal)>,
    pub floor: u32,
    pub verifying: usize,
    pub seq: u32,
    /// The chain is shorter than BOOTMETA remembers or could not be read whole: no record is applied until it is restored.
    pub cut: bool,
    /// One mirror is lost or cannot be written: a record that adds trust may be refused, and one more fault loses the chain.
    pub one_mirror: bool,
    /// First eight genesis bytes, big endian, to which the first record must link.
    pub genesis8: u64,
}

fn status_of(set: &Set, applied: u32, stopped: Option<(usize, Refusal)>, cut: bool) -> KeySetStatus {
    let g = *anchor().head();
    let genesis8 = u64::from_be_bytes([g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]]);
    KeySetStatus { applied, stopped, floor: set.floor(), verifying: set.verifying(), seq: set.seq(), cut, one_mirror: ONE_MIRROR.load(Ordering::Relaxed), genesis8 }
}

/// Replay both mirrors. A refused BOOTMETA supplies no floor, so only a chain that reads and replays whole is then taken
/// for all of it; one mirror that cannot be read leaves the other to be judged by the floors.
fn replay_both<T>(
    chain: &[[u8; CHAIN_MAX]; 2],
    reads: [FileRead; 2],
    each: impl FnMut(&Judged),
    with: impl FnOnce(trust::Mirrors<KEY_SET_N>, &trust::RecoveryRule<'_>, KeyFloors) -> T,
) -> T {
    let stored = crate::ota_read_boot_meta();
    let floors_known = !stored.refused || crate::key_floor::keys_active();
    let meta = if stored.refused { crate::BootMeta::default() } else { stored };
    let mut r_sig = [0u8; azos_crypto::sig::RSIG_FILE_MAX];
    let r_read = read_root_file(RECOVERY_SIG_PATH, &mut r_sig);
    let n = read_len(r_read);
    let (mut m, rule, proven) = trust::replay_held::<KEY_SET_N>(
        &anchor(), [&chain[0][..read_len(reads[0])], &chain[1][..read_len(reads[1])]],
        [meta.min_key_epoch, meta.min_mod_key_epoch, meta.min_key_seq], crate::key_floor::keys(), &r_sig[..n],
        crate::REQUIRE_SIG, each,
    );
    m.cut |= trust::unproven(&m, reads.contains(&FileRead::Unreadable), floors_known);
    let out = with(m, &rule, proven);
    if rule.passed_unprotected() {
        let why = match r_read {
            FileRead::Unreadable => "KERN_R.SIG cannot be read",
            FileRead::Absent | FileRead::Read(0) => "KERN_R.SIG is missing",
            FileRead::Read(_) => "KERN_R.SIG names no key of the set",
        };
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
    let reads = read_chain(&mut chain);
    let (m, proven) = replay_both(&chain, reads, |o| each(o), |m, _, proven| (m, proven));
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
        if !level_mirrors(&chain, reads, &m) {
            ONE_MIRROR.store(true, Ordering::Relaxed);
            let set = &m.replay.set;
            let found = Judged::plain(Outcome { op: 0, seq: set.seq(), key8: 0, floor: set.floor(), result: Ok(()) });
            each(&Judged { one_mirror: true, ..found });
        }
    }
    status_of(&held.keys(anchor), m.replay.applied, m.replay.stopped, m.cut)
}

/// Chain floors `(epoch, module epoch, seq)` for BOOTMETA repair; `None` if claimed or if a mirror, which may hold higher
/// ones, cannot be read.
#[must_use]
pub fn chain_floors() -> Option<(u32, u32, u32)> {
    let mut chain = CHAIN.try_acquire()?;
    let reads = read_chain(&mut chain);
    if reads.contains(&FileRead::Unreadable) {
        return None;
    }
    let m = replay_both(&chain, reads, |_| {}, |m, _, _| m);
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
    if crate::ota_read_boot_meta().refused || crate::floor::updates_refused() {
        let o = refuse(Refusal::Cut, &held.keys(anchor));
        each(&Judged::plain(o));
        return o;
    }
    let reads = read_chain(&mut chain);
    let (m, set, mut o, unchecked, proven) = replay_both(&chain, reads, |_| {}, |m, rule, proven| {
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
        match trust::persist_mirrors(&mut chain, &m, rec, o.op, &mut VolumeMirrors) {
            Ok(both) => ONE_MIRROR.store(!both, Ordering::Relaxed),
            Err(why) => o.result = Err(why),
        }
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
    let applied = o.result.is_ok();
    each(&Judged { outcome: o, recovery_unchecked: unchecked && applied, one_mirror: applied && ONE_MIRROR.load(Ordering::Relaxed) });
    o
}

struct VolumeMirrors;

impl trust::MirrorFiles for VolumeMirrors {
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
        crate::slots::fs_replace_file(CHAIN_VFS_PATHS[i], bytes).is_ok()
    }
    fn append(&mut self, i: usize, at: usize, rec: &[u8]) -> bool {
        crate::slots::fs_write_at(CHAIN_VFS_PATHS[i], at, rec).is_ok()
    }
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
        match read_root_file(CHAIN_PATHS[i], out) {
            FileRead::Read(n) => Some(n),
            FileRead::Absent | FileRead::Unreadable => None,
        }
    }
}

/// Give a mirror left behind the chain the other one holds ([`trust::mirror_behind`]). `false` when a chain with records
/// is in one mirror only.
fn level_mirrors(chain: &[[u8; CHAIN_MAX]; 2], reads: [FileRead; 2], m: &trust::Mirrors<KEY_SET_N>) -> bool {
    let files = [&chain[0][..read_len(reads[0])], &chain[1][..read_len(reads[1])]];
    let floors_known = !crate::ota_read_boot_meta().refused;
    let unreadable = reads.contains(&FileRead::Unreadable);
    let Some(i) = trust::mirror_behind(m, files, unreadable, floors_known) else { return !unreadable || m.replay.set.seq() == 0 };
    let name = core::str::from_utf8(CHAIN_VFS_PATHS[i]).unwrap_or("?");
    let written = trust::MirrorFiles::write(&mut VolumeMirrors, i, &files[m.source][..m.good_len]);
    if written {
        azos_records::kprintln!("[KEYS] {} was behind the other mirror of the record chain: written again", name);
    } else {
        azos_records::kwarn!("[KEYS] {} is behind the other mirror of the record chain and cannot be written", name);
    }
    written
}
