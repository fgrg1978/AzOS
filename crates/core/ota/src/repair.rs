// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system of a machine's own disk, repaired from the recovery medium that started it (Kconfig `BLK_REPAIR_TARGET`).
//! The medium carries a signed system set ([`crate::update`]) of the kernel that runs. It goes into the slot that disk does not
//! start from, through the same stage and switch as an update; then that disk's boot record names the slot, and last one rename
//! puts the set's EFI application where the firmware looks. That application is what chooses the kernel, so until the rename the
//! disk starts as it did, and from it on it starts the new system.
//! It is judged by that disk's floors, never by the medium's alone: a record that cannot be read counts only when the TPM vouches
//! for the floors beside it. A whole record whose floors the TPM does not vouch for is an older image installed over the disk: that
//! disk starts nothing, so its floors begin again ([`Judged::anew`]) and the TPM vouches for them once the new system is there.
//! The new system trusts its keys by the records of the disk (`KEYSET.A`/`.B`), so the disk is given this start's ([`KeyChain`]):
//! after the application, because they may retire the key of the old system.
//! No I/O of its own; `tests/host/ota-tests` includes this file.

#![allow(clippy::indexing_slicing, reason = "SC-1..SC-10: indexing is behind a length check, or into a buffer the caller passed")]

use crate::floor_anchor::{self, FloorSet, Home};
use crate::key_floor::KeyFloors;
use crate::pure::{self, BootMeta, BootMetaRecord, FileRead, MetaFile, MetaLoss, RepairRefusal, SLOT_A, SLOT_B, SLOT_R};
use crate::trust::CHAIN_MAX;
use crate::update::{self, Apply, FileHandle, IoErr, Refusal, Store, SwitchError, Verified, NAME_BUF};
use azos_crypto::keyset::{KeySet, Refusal as KeyRefusal, Role};
use azos_crypto::sha256::Digest;
use azos_crypto::sig::{Rsig, TrustedKeys, RSIG_FILE_MAX};

/// What the firmware starts, and the name its next one has until it is whole.
pub const LOADER_PATH: &[u8] = b"/fat/EFI/BOOT/BOOTX64.EFI";
pub const LOADER_NEW: &[u8] = b"/fat/EFI/BOOT/BOOTX64.NEW";
const LOADER_DIR: &[u8] = b"/fat/EFI/BOOT";
const KEY_RECORDS: [&[u8]; 2] = [b"/fat/KEYSET.A", b"/fat/KEYSET.B"];
const MOUNT: &[u8] = b"/fat";

/// What the person who is asked about a disk reads as well when the TPM does not say its floors: on the screen, and on the serial
/// line. Whether the repair then goes on is Kconfig `TPM_ABSENT` and `OTA_FLOOR_UNREADABLE` ([`Medium::floor_unknown`]).
#[must_use]
pub const fn floor_warning(untold: bool) -> Option<[&'static str; 2]> {
    if !untold {
        return None;
    }
    Some(["WARNING: the rollback floor is not known", " WARNING: the TPM does not say which versions are too old, and this one may be."])
}

/// In the last number of the record: the person was told that the floors are not known. [`Refusal::code`] is below it.
pub const FLOOR_UNTOLD: u64 = 1 << 32;
/// As well: the TPM vouched for other floors, and vouches for this disk's now ([`Repaired::anew`]).
pub const FLOORS_ANEW: u64 = 1 << 33;

/// The last number of the record of a repair.
#[must_use]
pub fn record_detail(ended: &Result<Repaired, Refused>, floor_untold: bool) -> u64 {
    let (code, anew) = match ended {
        Ok(done) => (0, done.anew),
        Err(refused) => (refused.set.map_or(0, |r| r.code()), false),
    };
    code | if floor_untold { FLOOR_UNTOLD } else { 0 } | if anew { FLOORS_ANEW } else { 0 }
}

/// A repaired disk.
#[derive(Clone, Copy, Debug)]
pub struct Repaired {
    pub set: Verified,
    /// It was installed again from an older image: the TPM vouches for the floors it has now, no more for the ones before.
    pub anew: bool,
}

/// The file of `slot`'s kernel with the extension `ext`.
fn beside_kernel(slot: u8, ext: [u8; 3]) -> [u8; 15] {
    let mut path = *b"/fat/KERN_R.xxx";
    path[12..].copy_from_slice(&ext);
    match slot {
        SLOT_A => path[10] = b'A',
        SLOT_B => path[10] = b'B',
        _ => {}
    }
    path
}

/// A [`Store`] that can put a file in another's place.
pub trait Volume: Store {
    /// The disk is going to be written: finish what its mount left for later. Before it, a volume that was not left clean is
    /// read-only. `Err`: it takes no writes.
    fn settle(&mut self) -> Result<(), IoErr>;
    /// `from` is `to` from here on, durably. A cut leaves one of the two whole under `to`.
    fn replace(&mut self, from: &[u8], to: &[u8]) -> Result<(), IoErr>;
}

/// The volume mounted at `root`, by the names it has when it is the boot volume. So the update's own code writes it.
pub struct At<'a, V> {
    volume: &'a mut V,
    root: &'a [u8],
}

/// Room for a path below another root than [`MOUNT`].
const PATH: usize = update::PATH_MAX + 16;

impl<'a, V: Volume> At<'a, V> {
    pub fn new(volume: &'a mut V, root: &'a [u8]) -> Self {
        At { volume, root }
    }

    /// `f` with where `path` is. A path outside the boot volume's is nowhere.
    fn on<R>(&mut self, path: &[u8], f: impl FnOnce(&mut V, &[u8]) -> Result<R, IoErr>) -> Result<R, IoErr> {
        let rest = path.strip_prefix(MOUNT).ok_or(IoErr::Io)?;
        let (mut b, n) = ([0u8; PATH], self.root.len() + rest.len());
        let at = b.get_mut(..n).ok_or(IoErr::Io)?;
        at[..self.root.len()].copy_from_slice(self.root);
        at[self.root.len()..].copy_from_slice(rest);
        f(&mut *self.volume, at)
    }

    fn replace(&mut self, from: &[u8], to: &[u8]) -> Result<(), IoErr> {
        let (mut b, mut n) = ([0u8; PATH], 0);
        self.on(from, |_, p| {
            b[..p.len()].copy_from_slice(p);
            n = p.len();
            Ok(())
        })?;
        self.on(to, |v, to| v.replace(&b[..n], to))
    }

    /// The file `path` into `buf`, up to its length.
    fn load(&mut self, path: &[u8], buf: &mut [u8]) -> FileRead {
        let h = match self.open_read(path) {
            Ok(h) => h,
            Err(IoErr::Missing) => return FileRead::Absent,
            Err(IoErr::Io) => return FileRead::Unreadable,
        };
        let mut n = 0;
        let read = loop {
            if n == buf.len() {
                break Ok(());
            }
            match self.read(h, &mut buf[n..]) {
                Ok(0) => break Ok(()),
                Ok(k) => n += k,
                Err(e) => break Err(e),
            }
        };
        let _ = self.close(h);
        if read.is_ok() { FileRead::Read(n) } else { FileRead::Unreadable }
    }

    /// Replace the file `path` and read it back into `back`, which is no smaller.
    fn save(&mut self, path: &[u8], bytes: &[u8], back: &mut [u8]) -> Result<(), IoErr> {
        let h = self.open_write(path)?;
        let wrote = self.write(h, bytes);
        self.close(h).and(wrote)?;
        match self.load(path, back) {
            FileRead::Read(n) if back[..n] == *bytes => Ok(()),
            _ => Err(IoErr::Io),
        }
    }

    fn meta_file(&mut self, path: &[u8], buf: &mut [u8]) -> MetaFile {
        let read = self.load(path, buf);
        pure::boot_meta_file(read, buf)
    }
}

/// The floor files of the disk, and the TPM that vouches for them.
struct DiskFloors<'d, 'a, V> {
    disk: &'d mut At<'a, V>,
    tpm: &'static floor_anchor::Backend,
}

impl<V: Volume> Home for DiskFloors<'_, '_, V> {
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
        match self.disk.load(pure::OTA_FLOOR_PATHS[i], out) {
            FileRead::Read(n) => Some(n),
            FileRead::Absent | FileRead::Unreadable => None,
        }
    }
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
        self.disk.save(pure::OTA_FLOOR_PATHS[i], bytes, &mut [0; floor_anchor::FILE_MAX]).is_ok()
    }
    fn anchor(&mut self) -> Option<Digest> {
        (self.tpm.read)()
    }
    fn extend(&mut self, data: &Digest) -> bool {
        (self.tpm.extend)(data)
    }
    fn moved(&mut self) -> bool {
        (self.tpm.moved)()
    }
    fn renewable(&mut self) -> bool {
        (self.tpm.renewable)()
    }
    fn renew(&mut self, data: &Digest) -> bool {
        (self.tpm.renew)(data)
    }
}

/// The person at the machine said yes to this disk, and nothing else writes it: the task that asks here is its only user.
impl<V: Volume> Store for At<'_, V> {
    fn may_apply(&mut self, step: Apply, slot: u8) -> bool {
        self.volume.may_apply(step, slot)
    }
    fn floor_admits(&mut self, set: &Verified) -> bool {
        self.volume.floor_admits(set)
    }
    fn slot_is_free(&mut self, _slot: u8) -> bool {
        true
    }
    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.on(path, |v, p| v.open_read(p))
    }
    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr> {
        self.volume.read(h, buf)
    }
    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.on(path, |v, p| v.open_write(p))
    }
    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr> {
        self.volume.write(h, data)
    }
    fn close(&mut self, h: FileHandle) -> Result<(), IoErr> {
        self.volume.close(h)
    }
    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr> {
        self.on(path, |v, p| v.remove(p))
    }
    /// With the directories above it, which a disk that never had a set may lack.
    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr> {
        let ends = (MOUNT.len() + 1..path.len()).filter(|&i| path[i] == b'/').chain([path.len()]);
        ends.into_iter().try_for_each(|end| self.on(&path[..end], |v, p| v.ensure_dir(p)))
    }
    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
        self.on(dir, |v, p| v.entry(p, index, name))
    }
}

/// The records of key changes this start trusts its keys by. A disk is judged by them and given them.
#[derive(Clone, Copy)]
pub struct KeyChain<'a, const N: usize> {
    /// The embedded keys, which the first record follows.
    start: KeySet<N>,
    pub records: &'a [u8],
    /// The key floors and the count they reach.
    pub floors: KeyFloors,
}

impl<'a, const N: usize> KeyChain<'a, N> {
    /// Of a start that follows no records.
    #[must_use]
    pub fn none(start: KeySet<N>) -> Self {
        KeyChain { start, records: &[], floors: [0; 3] }
    }

    /// The records at the head of `file` that lead from `start` to the set `held`. `None`: they do not lead there.
    #[must_use]
    pub fn of(start: KeySet<N>, held: &KeySet<N>, file: &'a [u8]) -> Option<Self> {
        let there = |set: &KeySet<N>| set.head() == held.head();
        let r = KeySet::replay_from(start, file, 0, |before, _| if there(before) { Err(KeyRefusal::Sequence) } else { Ok(()) }, |_| {});
        there(&r.set).then(|| KeyChain {
            start,
            records: &file[..r.stopped.map_or(file.len(), |s| s.0)],
            floors: [r.set.floor(), r.set.floor_of(Role::Module), r.set.seq()],
        })
    }

    /// The records at the head of `file` that the root key signed one after the other, whoever has more of them. Not inlined, as
    /// [`KeyChain::knew`]: the key sets of a replay would be on the stack of every write.
    #[inline(never)]
    fn good<'f>(&self, file: &'f [u8]) -> &'f [u8] {
        let r = KeySet::replay_from(self.start, file, 0, |_, _| Ok(()), |_| {});
        &file[..r.stopped.map_or(file.len(), |s| s.0)]
    }

    /// Did any of these records, or none yet, leave the key that signed `sig` trusted?
    #[inline(never)]
    fn knew(&self, sig: &Rsig<'_>) -> bool {
        let mut known = false;
        let r = KeySet::replay_from(self.start, self.records, 0, |before, _| { known |= sig.names_key(before); Ok(()) }, |_| {});
        known || sig.names_key(&r.set)
    }
}

/// What this start knows and the disk does not say.
pub struct Medium<'a, K, const N: usize> {
    pub keys: &'a K,
    /// The kernel that runs: the set has to be of it.
    pub kernel: Digest,
    /// The medium's own record. A refused one adds no floor.
    pub record: BootMeta,
    /// The system epoch the TPM holds, 0 with none.
    pub sec_epoch: u32,
    /// The key floors the TPM holds, zeros with none.
    pub key_floors: KeyFloors,
    pub key_chain: KeyChain<'a, N>,
    /// The TPM's floor anchor. `None` where it keeps none.
    pub anchor: Option<&'static floor_anchor::Backend>,
    /// It vouches for another volume of this machine, which would start no more: the one this start is from, or another disk's.
    pub vouches_elsewhere: bool,
    /// The floors the TPM keeps are not known in this start, as far as it is known without asking it again.
    pub floor_unknown: bool,
    pub platform: u8,
    pub clock: u32,
}

/// Why nothing was repaired, and what the update's code said of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub why: RepairRefusal,
    pub set: Option<Refusal>,
}

impl From<RepairRefusal> for Refused {
    fn from(why: RepairRefusal) -> Self {
        Refused { why, set: None }
    }
}

impl From<Refusal> for Refused {
    fn from(r: Refusal) -> Self {
        let why = match r {
            Refusal::EpochFloor | Refusal::FwFloor => RepairRefusal::Older,
            Refusal::Io(update::Io::Dir | update::Io::Write | update::Io::Read) => RepairRefusal::Storage,
            _ => RepairRefusal::Set,
        };
        Refused { why, set: Some(r) }
    }
}

/// The disk's record with every floor that is known, on the slot it starts from.
struct Judged {
    meta: BootMeta,
    /// The number of the next record, and whether there is one now.
    seq: u32,
    replaces: bool,
    /// Which of the two files is written first: the one that is not in force.
    first: u8,
    /// The TPM vouches for other floors than this disk's.
    anew: bool,
}

const META: [&[u8]; 2] = [pure::OTA_META_PATH_A, pure::OTA_META_PATH_B];
type Text = [u8; pure::META_RECORD_MAX_BYTES];

/// Is a slot of the disk signed by a key this machine trusts, or did before its records retired it? An older image has such a one.
/// By the name in the signature: the image may be what is damaged.
fn same_owner<V: Volume, const N: usize>(disk: &mut At<'_, V>, chain: &KeyChain<'_, N>) -> bool {
    [SLOT_A, SLOT_B, SLOT_R].into_iter().any(|slot| {
        let mut sig = [0u8; RSIG_FILE_MAX];
        let FileRead::Read(n) = disk.load(&beside_kernel(slot, *b"SIG"), &mut sig) else { return false };
        Rsig::parse(&sig[..n]).is_some_and(|s| chain.knew(&s))
    })
}

/// The slot whose kernel the disk's application carries. A repaired disk has a copy of it in that slot's set; a delivered one has
/// none, and no update moves one. With one release in both slots it is the one the record names, as in a start
/// ([`pure::ota_own_kernel_slot_pure`]): a repair that was cut leaves the application in the set of a slot that starts nothing.
fn starts_from<V: Volume>(disk: &mut At<'_, V>, meta: &BootMeta, buf: &mut [u8]) -> u8 {
    let mut digest = |path: &[u8]| update::digest_file(disk, path, false, buf).ok().map(|(digest, _, _)| digest);
    let in_set = |slot, name: &[u8]| update::set_dir(slot).map(|dir| update::Path::join(dir, name));
    let last_good = if meta.last_good == SLOT_B { SLOT_B } else { SLOT_A };
    let app = digest(LOADER_PATH);
    let carried = [last_good, pure::ota_inactive_slot_pure(last_good)]
        .into_iter()
        .find(|&s| app.is_some() && in_set(s, update::LOADER_NAME).and_then(|p| digest(p.bytes())) == app);
    let Some(from) = carried else { return last_good };
    let kernel = in_set(from, update::KERNEL_NAME).and_then(|p| digest(p.bytes()));
    [meta.active_slot, SLOT_A, SLOT_B]
        .into_iter()
        .find(|&s| s != SLOT_R && kernel.is_some() && digest(&beside_kernel(s, *b"BIN")) == kernel)
        .unwrap_or(last_good)
}

/// The floors in the files of `disk` that `anchor` vouches for.
pub fn vouched<V: Volume>(disk: &mut At<'_, V>, anchor: &Digest) -> Option<FloorSet> {
    let mut file = [0u8; floor_anchor::FILE_MAX];
    pure::OTA_FLOOR_PATHS.into_iter().find_map(|path| {
        let FileRead::Read(n) = disk.load(path, &mut file) else { return None };
        floor_anchor::vouched(&file[..n], anchor).map(|(_, set)| set)
    })
}

/// May the disk be given the medium's key records? Not when its files, its record or the TPM know of one the medium lacks: a repair
/// never goes back. `lost`: the record that counted them is.
fn follows<V: Volume, K, const N: usize>(disk: &mut At<'_, V>, medium: &Medium<'_, K, N>, meta: &BootMeta, lost: bool, buf: &mut [u8]) -> Result<(), RepairRefusal> {
    let of_disk = [meta.min_key_epoch, meta.min_mod_key_epoch, meta.min_key_seq];
    let chain = &medium.key_chain;
    if (0..3).any(|i| of_disk[i].max(medium.key_floors[i]) > chain.floors[i]) {
        return Err(RepairRefusal::KeyRecords);
    }
    let file = buf.get_mut(..CHAIN_MAX).ok_or(RepairRefusal::Storage)?;
    let mut there = false;
    for path in KEY_RECORDS {
        there |= match disk.load(path, file) {
            FileRead::Read(n) if !chain.records.starts_with(chain.good(&file[..n])) => return Err(RepairRefusal::KeyRecords),
            FileRead::Read(n) => n != 0,
            FileRead::Absent => false,
            FileRead::Unreadable => true,
        };
    }
    // How many there were went with the record, and the files may be short of some.
    if lost && there && medium.key_floors[2] == 0 { Err(RepairRefusal::RecordLost) } else { Ok(()) }
}

fn judge<V: Volume, K, const N: usize>(disk: &mut At<'_, V>, medium: &Medium<'_, K, N>, text: &mut Text, buf: &mut [u8]) -> Result<Judged, RepairRefusal> {
    if medium.floor_unknown {
        return Err(RepairRefusal::FloorUnknown);
    }
    if !same_owner(disk, &medium.key_chain) {
        return Err(RepairRefusal::OtherKey);
    }
    let [a, b] = META.map(|path| disk.meta_file(path, text));
    let stored = pure::ota_stored_meta_pure(a, b, || {
        let plain = disk.load(pure::OTA_META_PATH, text);
        pure::ota_new_volume_pure(plain, text, false)
    });
    let anchor = match medium.anchor.map(|tpm| (tpm.read)()) {
        Some(None) => return Err(RepairRefusal::FloorUnknown),
        // Zeros: the TPM vouches for nothing yet.
        Some(Some(anchor)) if anchor != [0; 32] => Some(anchor),
        _ => None,
    };
    let vouched = anchor.and_then(|anchor| vouched(disk, &anchor));
    let anew = anchor.is_some() && vouched.is_none();
    let lost = stored.is_err();
    let mut meta = match stored {
        Ok(meta) => meta,
        Err(MetaLoss::Format) => return Err(RepairRefusal::OtherFormat),
        Err(_) if vouched.is_some() => BootMeta::default(),
        Err(_) => return Err(RepairRefusal::RecordLost),
    };
    // Asked before anything is written: the disk would not start with floors the TPM does not take, and it vouches for one disk.
    if anew && (medium.vouches_elsewhere || medium.anchor.is_some_and(|tpm| (tpm.moved)() && !(tpm.renewable)())) {
        return Err(RepairRefusal::NotVouched);
    }
    if let Some(set) = &vouched {
        set.each(|name, floor| meta.lift_floor(name, floor));
    }
    let own = if medium.record.refused { BootMeta::default() } else { medium.record };
    meta.min_sec_epoch = meta.min_sec_epoch.max(medium.sec_epoch).max(own.min_sec_epoch);
    meta.min_fw_version = meta.min_fw_version.max(own.min_fw_version);
    meta.min_issued = meta.min_issued.max(own.min_issued);
    for f in own.mod_floors.iter().filter(|f| !f.name().is_empty()) {
        meta.raise_mod_floor(f.name(), f.epoch).map_err(|_| RepairRefusal::Storage)?;
    }
    follows(disk, medium, &meta, lost, buf)?;
    let slot = starts_from(disk, &meta, buf);
    (meta.active_slot, meta.last_good, meta.boot_count, meta.undone) = (slot, slot, 0, None);
    // A volume that was in use, whatever its floors.
    meta.good = meta.good.max(1);
    let first = pure::ota_meta_write_target(a, b).ok_or(RepairRefusal::OtherFormat)?;
    let current = pure::ota_pick_boot_meta_record(a.record(), b.record());
    Ok(Judged { meta, seq: pure::ota_next_seq(current), replaces: current.is_some(), first, anew })
}

/// The record into both files, the one that is not in force first, then the plain one. The lines this build does not know go along.
fn write_record<V: Volume>(disk: &mut At<'_, V>, judged: &Judged, text: &mut Text) -> Result<(), IoErr> {
    let kept = if judged.replaces {
        let FileRead::Read(n) = disk.load(META[usize::from(1 - judged.first)], text) else { return Err(IoErr::Io) };
        n
    } else {
        0
    };
    let (mut out, mut back) = ([0u8; pure::META_RECORD_MAX_BYTES], [0u8; pure::META_RECORD_MAX_BYTES]);
    let rec = BootMetaRecord { meta: judged.meta, seq: judged.seq };
    let n = pure::serialize_boot_meta_record(&rec, &text[..kept], &mut out);
    if pure::read_boot_meta_file(&out[..n]) != MetaFile::Record(rec) {
        return Err(IoErr::Io);
    }
    for file in [judged.first, 1 - judged.first] {
        disk.save(META[usize::from(file)], &out[..n], &mut back)?;
    }
    let n = pure::serialize_boot_meta(&judged.meta, &text[..kept], &mut out);
    disk.save(pure::OTA_META_PATH, &out[..n], &mut back)
}

/// The records of `chain` in both files of the disk, read back whole. The file with fewer of them is written first, so a cut leaves
/// those that were there.
fn give_records<V: Volume, const N: usize>(disk: &mut At<'_, V>, chain: &KeyChain<'_, N>, buf: &mut [u8]) -> Result<(), IoErr> {
    if chain.records.is_empty() {
        return Ok(());
    }
    let has = KEY_RECORDS.map(|path| match disk.load(path, buf) {
        FileRead::Read(n) => (chain.good(&buf[..n.min(CHAIN_MAX)]).len(), buf[..n] == *chain.records),
        FileRead::Absent | FileRead::Unreadable => (0, false),
    });
    let order = if has[0].0 > has[1].0 { [1, 0] } else { [0, 1] };
    order.into_iter().filter(|&i| !has[i].1).try_for_each(|i| disk.save(KEY_RECORDS[i], chain.records, buf))
}

/// Count the records of `chain` in the disk's record, once they are there: the first start of the new system then takes them as
/// admitted, whatever the disk's own recovery system is signed with (Kconfig `KEY_RETIRE_JUDGED_EACH_BOOT`).
fn count_records<V: Volume, const N: usize>(disk: &mut At<'_, V>, chain: &KeyChain<'_, N>, judged: &mut Judged, text: &mut Text) -> Result<(), IoErr> {
    let before = judged.meta;
    let m = &mut judged.meta;
    let [epoch, mod_epoch, seq] = chain.floors;
    m.min_key_epoch = m.min_key_epoch.max(epoch);
    m.min_mod_key_epoch = m.min_mod_key_epoch.max(mod_epoch);
    m.min_key_seq = m.min_key_seq.max(seq);
    if judged.meta == before {
        return Ok(());
    }
    judged.seq = pure::ota_next_seq(Some(BootMetaRecord { meta: before, seq: judged.seq }));
    judged.replaces = true;
    write_record(disk, judged, text)
}

/// Have the TPM vouch for the floors of `meta`, in the disk's files. Not inlined: its buffers would be on the stack of every write.
#[inline(never)]
fn vouch<V: Volume>(disk: &mut At<'_, V>, tpm: &'static floor_anchor::Backend, meta: &BootMeta) -> bool {
    FloorSet::of_record(meta).is_some_and(|set| floor_anchor::commit(&mut DiskFloors { disk, tpm }, &set).is_some())
}

/// Repair the system of `disk` with the set `src` that `medium` carries. An `Err` before the record leaves the disk as it was but
/// for its idle slot; after it, the disk still starts from the slot it did, and the same repair can be made again.
/// Once the application is there, a new system signed by a key of later records waits for them, and one whose floors begin again for
/// the TPM's step, the last one: what was cut is repaired again, and at no moment does the older system start.
/// **Canary:** `update-canary-repair-loader-first` puts the application in place before the record.
pub fn repair<V: Volume, R: update::Source, K: TrustedKeys, const N: usize>(
    disk: &mut At<'_, V>,
    src: &mut R,
    medium: &Medium<'_, K, N>,
    w: &mut update::Work,
    buf: &mut [u8],
) -> Result<Repaired, Refused> {
    let mut text = [0u8; pure::META_RECORD_MAX_BYTES];
    judge(disk, medium, &mut text, buf)?;
    let (kernel, loader) = update::carried(src, medium.keys, w)?;
    let loader = loader.filter(|_| kernel.sha256 == medium.kernel).ok_or(RepairRefusal::OtherSystem)?;
    disk.volume.settle().map_err(|_| RepairRefusal::Volume)?;
    // Its check may have changed a file.
    let mut judged = judge(disk, medium, &mut text, buf)?;

    let dev = update::Device { platform: Some(medium.platform), meta: judged.meta, max_kernel_size: u32::MAX, clock: medium.clock };
    let staged = update::stage(disk, src, &dev, medium.keys, w, buf)?;
    let slot = staged.slot;
    // Read again: the medium's copy may have changed since.
    if staged.kernel.sha256 != medium.kernel {
        let _ = update::unstage(disk, slot);
        return Err(RepairRefusal::OtherSystem.into());
    }
    let (kernel, kernel_sig) = (beside_kernel(slot, *b"BIN"), beside_kernel(slot, *b"SIG"));
    let v = update::switch(disk, &dev, medium.keys, &update::BootPaths { kernel: &kernel, kernel_sig: &kernel_sig }, w, buf).map_err(|e| match e {
        SwitchError::Refused(r) => Refused::from(r),
        SwitchError::FloorUnknown => RepairRefusal::FloorUnknown.into(),
        SwitchError::Promote | SwitchError::PromotedHash => RepairRefusal::Storage.into(),
    })?;

    let storage = |_| Refused::from(RepairRefusal::Storage);
    disk.ensure_dir(LOADER_DIR).map_err(storage)?;
    let from = update::set_dir(slot).map(|dir| update::Path::join(dir, update::LOADER_NAME)).ok_or(RepairRefusal::Storage)?;
    update::promote(disk, from.bytes(), LOADER_NEW, buf).map_err(storage)?;
    let is_whole = |disk: &mut At<'_, V>, path: &[u8], buf: &mut [u8]| {
        matches!(update::digest_file(disk, path, false, buf), Ok((digest, _, _)) if digest == loader.sha256)
    };
    if !is_whole(disk, LOADER_NEW, buf) {
        return Err(RepairRefusal::Storage.into());
    }

    pure::ota_switch_pure(&mut judged.meta, slot, &v.set()).map_err(update::refusal_of)?;
    if judged.anew {
        // Which floor was there is not known: nothing older than this set starts from here on.
        judged.meta.min_fw_version = judged.meta.min_fw_version.max(v.fw_version);
    }
    let early = cfg!(feature = "update-canary-repair-loader-first");
    if early {
        disk.replace(LOADER_NEW, LOADER_PATH).map_err(storage)?;
    }
    write_record(disk, &judged, &mut text).map_err(storage)?;
    if !early {
        disk.replace(LOADER_NEW, LOADER_PATH).map_err(storage)?;
    }
    give_records(disk, &medium.key_chain, buf).map_err(storage)?;
    count_records(disk, &medium.key_chain, &mut judged, &mut text).map_err(storage)?;
    let kept = is_whole(disk, LOADER_PATH, buf)
        && (!judged.anew || medium.anchor.is_some_and(|tpm| vouch(disk, tpm, &judged.meta)));
    if kept { Ok(Repaired { set: v, anew: judged.anew }) } else { Err(RepairRefusal::Storage.into()) }
}
