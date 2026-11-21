// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device's key set (Kconfig `KEY_ROTATION`): the embedded keys plus keys added
//! by signed records, with a key epoch floor and revocation. Each key has a
//! [`Role`]: the update key (kernels, manifests, livepatches) or the module key
//! (native `.az` modules). A role's keys never verify for the other, each role
//! has its own floor, and a record changes the keys of the one role it names.
//!
//! Records are signed by the **root key** alone: an offline key embedded in the
//! build beside the update key and never used to sign an update. A verifying
//! key cannot change the set; a build with no root key accepts no record.
//!
//! A key verifies when it is not revoked and its epoch is at or above its
//! role's floor. A record (`KSET`) adds a key, adds one and raises the floor (the
//! rotation), revokes one by id, or raises the floor; it is signed by a key
//! that verifies in the set it changes, carries the next sequence number, and
//! can never leave the set with no verifying key. The design is
//! `Documentation/design/key-rotation.md`; the wire layout is repeated here.
//!
//! Each record signs the hash of the one before it (`prev`: SHA-256 of the whole
//! previous record, signature included; for the first record, [`genesis`], which
//! binds the embedded update key, the embedded module key and the root key). A
//! record is therefore bound to its place in one chain: it cannot be spliced into
//! another device's or another chain's, and the records cannot be reordered.
//!
//! ```text
//!  0   4  magic "KSET"
//!  4   2  algorithm id
//!  6   2  sig_len
//!  8  32  signer: the key id of the root key
//! 40   4  seq     previous + 1
//! 44   1  op      1 ADD, 2 ROTATE, 3 REVOKE, 4 RAISE
//! 45   1  role    0 update, 1 module
//! 46   2  format  1: this layout; any other value (0 too) is refused
//! 48   4  epoch   ADD: the key's; ROTATE, RAISE: the role's new floor; REVOKE: 0
//! 52  32  prev    hash of the previous record, or the genesis value
//! 84   n  operand ADD, ROTATE: the public key; REVOKE: a key id; RAISE: none
//! 84+n sig_len  signature over RECORD_DOMAIN || bytes 0 .. 84+n
//! ```

use crate::ct::ct_eq;
use crate::sha256::{sha256, Digest, Sha256};
use crate::sig::{key_id, SigAlg, TrustedKeys, KEY_LEN, SIG_LEN};

/// `KSET`.
pub const RECORD_MAGIC: [u8; 4] = *b"KSET";
/// Bytes of a record before its operand.
pub const RECORD_FIXED_LEN: usize = 84;
/// Domain tag of the signed message: no other signature of the update key is one over a record.
pub const RECORD_DOMAIN: [u8; 16] = *b"azos-kset-v1\0\0\0\0";
/// Domain tag of the genesis value a first record binds.
pub const GENESIS_DOMAIN: [u8; 16] = *b"azos-kset-gen-v1";
/// The record layout this build reads (bytes 46..48). Never 0, so a zeroed field is no layout; a
/// later layout takes another value, so a device refuses it before it reads a length from it.
pub const RECORD_FORMAT: u16 = 1;
/// The longest record of the configured algorithm.
pub const RECORD_MAX_LEN: usize = RECORD_FIXED_LEN + KEY_LEN + SIG_LEN;
/// Entries a set may hold at most (Kconfig `KEY_SET_MAX` ranges up to it).
pub const KEY_SET_HARD_MAX: usize = 8;

/// What a key signs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    /// Kernel images, update manifests, livepatches, microcode.
    Update = 0,
    /// Native driver modules (`.az`).
    Module = 1,
}

/// Roles a set holds keys of.
pub const ROLES: usize = 2;

impl Role {
    /// The role a record's byte names.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Role::Update),
            1 => Some(Role::Module),
            _ => None,
        }
    }
}

/// What a record does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    /// Add a key at an epoch at or above the floor.
    Add = 1,
    /// Add a key and raise the floor to its epoch: the rotation.
    Rotate = 2,
    /// The key with this id no longer verifies.
    Revoke = 3,
    /// Raise the floor.
    Raise = 4,
}

impl Op {
    /// The op a record's byte names.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Op::Add),
            2 => Some(Op::Rotate),
            3 => Some(Op::Revoke),
            4 => Some(Op::Raise),
            _ => None,
        }
    }

    /// Bytes of the operand.
    pub const fn operand_len(self) -> usize {
        match self {
            Op::Add | Op::Rotate => KEY_LEN,
            Op::Revoke => 32,
            Op::Raise => 0,
        }
    }
}

/// Why a record was refused. The set is unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Key rotation is not built in (Kconfig `KEY_ROTATION` off): the one embedded key is the trust.
    Disabled = 1,
    /// Not a record: magic, a reserved field, an unknown op, a signature length the algorithm lacks, trailing bytes.
    Format = 2,
    /// Cut short.
    Truncated = 3,
    /// An algorithm this device does not accept.
    Algorithm = 4,
    /// Not the next sequence number: a replay or a gap.
    Sequence = 5,
    /// Its signer is not a verifying key of the set.
    Signer = 6,
    /// The signature does not hold.
    Signature = 7,
    /// An epoch the op does not allow (below the floor, or not above it).
    Epoch = 8,
    /// The key is already in the set, revoked or not.
    Duplicate = 9,
    /// No free slot.
    Full = 10,
    /// The id is not in the set.
    Unknown = 11,
    /// The record would leave no verifying key.
    LastKey = 12,
    /// Another record is being applied.
    Busy = 13,
    /// The record chain could not be written (or would outgrow its file).
    Storage = 14,
    /// The record chain on the volume is shorter than BOOTMETA remembers (it was cut): no record
    /// is applied until the chain is restored.
    Cut = 15,
    /// The recovery slot's signature names a key the record would retire: re-sign it first.
    RecoverySlot = 16,
    /// Its `prev` is not the hash of the last record applied (or of the genesis value): it belongs
    /// to another chain, or to another place in this one.
    Prev = 17,
}

impl Refusal {
    /// The number a decision record carries.
    pub const fn code(self) -> u64 {
        self as u64
    }
}

#[derive(Clone, Copy)]
struct Entry {
    key: [u8; KEY_LEN],
    id: Digest,
    epoch: u32,
    revoked: bool,
    role: Role,
}

/// What a record did, or why it did not: one decision record's worth.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outcome {
    /// The record's op byte (0 when it did not parse that far).
    pub op: u8,
    /// Its sequence number (0 when unknown).
    pub seq: u32,
    /// The first eight bytes of the key id it concerns (the added or revoked key; 0 for a raise).
    pub key8: u64,
    /// The floor after it (accepted), or in force (refused).
    pub floor: u32,
    /// Accepted, or why not.
    pub result: Result<(), Refusal>,
}

impl Outcome {
    /// The three numbers of the decision record: op, key, then the floor (accepted) or the refusal's code.
    pub fn numbers(&self) -> [u64; 3] {
        [u64::from(self.op), self.key8, self.result.map_or_else(Refusal::code, |()| u64::from(self.floor))]
    }
}

/// A parsed record, borrowed.
struct Record<'a> {
    op: Op,
    role: Role,
    signer: &'a [u8; 32],
    seq: u32,
    epoch: u32,
    prev: &'a [u8; 32],
    operand: &'a [u8],
    body: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Record<'a> {
    fn parse(b: &'a [u8]) -> Result<Self, Refusal> {
        let total = wire_len(b)?;
        if b.len() < total {
            return Err(Refusal::Truncated);
        }
        if b.len() > total {
            return Err(Refusal::Format);
        }
        let op = Op::from_u8(b[44]).ok_or(Refusal::Format)?;
        let role = Role::from_u8(b[45]).ok_or(Refusal::Format)?;
        let body = RECORD_FIXED_LEN + op.operand_len();
        Ok(Record {
            op,
            role,
            signer: b[8..40].try_into().map_err(|_| Refusal::Format)?,
            seq: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            epoch: u32::from_le_bytes([b[48], b[49], b[50], b[51]]),
            prev: b[52..84].try_into().map_err(|_| Refusal::Format)?,
            operand: &b[RECORD_FIXED_LEN..body],
            body: &b[..body],
            signature: &b[body..],
        })
    }
}

/// The `prev` of a chain's first record: it binds the embedded update key, the embedded module key
/// (all zero: none) and the root key, in that order, so a record signed for one device's anchors is
/// not the first record of another's. **Canary:** `keyset-canary-genesis-module` leaves the module
/// key out.
pub fn genesis(update: &[u8; KEY_LEN], module: &[u8; KEY_LEN], root: &[u8; KEY_LEN]) -> Digest {
    let mut h = Sha256::new();
    h.update(&GENESIS_DOMAIN);
    h.update(&SigAlg::CONFIGURED.id().to_le_bytes());
    h.update(update);
    if !cfg!(feature = "keyset-canary-genesis-module") {
        h.update(module);
    }
    h.update(root);
    h.finalize()
}

/// What the record after `rec` carries as its `prev`.
pub fn record_hash(rec: &[u8]) -> Digest {
    sha256(rec)
}

/// Bytes the record that starts `head` takes, from its first [`RECORD_FIXED_LEN`] bytes: where the
/// next one starts in a chain.
pub fn wire_len(head: &[u8]) -> Result<usize, Refusal> {
    if head.len() < RECORD_FIXED_LEN {
        return Err(Refusal::Truncated);
    }
    let format_ok = u16::from_le_bytes([head[46], head[47]]) == RECORD_FORMAT || cfg!(feature = "keyset-canary-format-ignored");
    if head[..4] != RECORD_MAGIC || Role::from_u8(head[45]).is_none() || !format_ok {
        return Err(Refusal::Format);
    }
    let alg = SigAlg::accepted(u16::from_le_bytes([head[4], head[5]])).ok_or(Refusal::Algorithm)?;
    if u16::from_le_bytes([head[6], head[7]]) as usize != alg.sig_len() {
        return Err(Refusal::Format);
    }
    let op = Op::from_u8(head[44]).ok_or(Refusal::Format)?;
    Ok(RECORD_FIXED_LEN + op.operand_len() + alg.sig_len())
}

/// The keys of a device that can rotate: at most `N` entries (live and revoked) of every role, the
/// floor of each role and the sequence number of the last record applied.
#[derive(Clone, Copy)]
pub struct KeySet<const N: usize> {
    slots: [Option<Entry>; N],
    floors: [u32; ROLES],
    seq: u32,
    /// What the next record's `prev` must be: the hash of the last record applied, the genesis value before any.
    head: Digest,
    /// The only key a record may be signed by (all zero: none, no record is accepted).
    root: [u8; KEY_LEN],
}

impl<const N: usize> KeySet<N> {
    const _CAP: () = assert!(N >= 1 && N <= KEY_SET_HARD_MAX);

    /// A set that trusts nothing.
    pub const fn empty() -> Self {
        let () = Self::_CAP;
        KeySet { slots: [None; N], floors: [0; ROLES], seq: 0, head: [0; 32], root: [0; KEY_LEN] }
    }

    /// The set of a device that has applied no record and embeds no module key: the embedded update
    /// key at epoch 0 (none, when it is all zero).
    pub fn anchor(key: &[u8; KEY_LEN], root: &[u8; KEY_LEN]) -> Self {
        Self::anchors(key, &[0; KEY_LEN], root)
    }

    /// [`KeySet::anchor`] with the embedded module key beside it, at epoch 0. A module key that is
    /// all zero, the update key's bytes, or one a set of a single entry has no room for is none: no
    /// key serves two roles. The genesis value binds the module key the set holds (zero: none), so
    /// two builds whose sets agree share it.
    pub fn anchors(update: &[u8; KEY_LEN], module: &[u8; KEY_LEN], root: &[u8; KEY_LEN]) -> Self {
        let held = !TrustedKeys::is_empty(module) && !ct_eq(module, update) && N > 1;
        let module = if held || cfg!(feature = "keyset-canary-genesis-raw") { module } else { &[0; KEY_LEN] };
        let mut s = Self::empty();
        s.root = *root;
        s.head = genesis(update, module, root);
        if !TrustedKeys::is_empty(update) {
            s.slots[0] = Some(Entry { key: *update, id: key_id(SigAlg::CONFIGURED.id(), update), epoch: 0, revoked: false, role: Role::Update });
        }
        if held {
            s.slots[1] = Some(Entry { key: *module, id: key_id(SigAlg::CONFIGURED.id(), module), epoch: 0, revoked: false, role: Role::Module });
        }
        s
    }

    /// The update keys' epoch floor.
    pub const fn floor(&self) -> u32 {
        self.floors[Role::Update as usize]
    }

    /// The epoch floor of `role`'s keys.
    pub const fn floor_of(&self, role: Role) -> u32 {
        self.floors[role as usize]
    }

    /// The sequence number of the last record applied.
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// The `prev` the next record must carry.
    pub const fn head(&self) -> &Digest {
        &self.head
    }

    fn verifies(&self, e: &Entry) -> bool {
        (!e.revoked || cfg!(feature = "keyset-canary-revoked-accepted"))
            && (e.epoch >= self.floors[e.role as usize] || cfg!(feature = "keyset-canary-epoch-ignored"))
    }

    /// Does `e` verify for `role`? **Canary:** `keyset-canary-role-ignored` lets a key of either role
    /// verify for both.
    fn verifies_as(&self, e: &Entry, role: Role) -> bool {
        (e.role == role || cfg!(feature = "keyset-canary-role-ignored")) && self.verifies(e)
    }

    /// Update keys that verify now.
    pub fn verifying(&self) -> usize {
        self.verifying_of(Role::Update)
    }

    /// Keys of `role` that verify now.
    pub fn verifying_of(&self, role: Role) -> usize {
        self.slots.iter().flatten().filter(|e| e.role == role && self.verifies(e)).count()
    }

    fn raise(&mut self, role: Role, to: u32) {
        self.floors[role as usize] = to;
        for s in &mut self.slots {
            if s.is_some_and(|e| e.role == role && e.epoch < to) && !cfg!(feature = "keyset-canary-epoch-ignored") {
                *s = None;
            }
        }
    }

    /// Hold the update keys' floor at least at `stored`, the volume's raise-only `min_key_epoch`: a
    /// chain that was cut cannot bring a retired key back. A key added at or above the floor before
    /// the cut still verifies.
    pub fn lift_floor(&mut self, stored: u32) {
        self.lift_floor_of(Role::Update, stored);
    }

    /// [`KeySet::lift_floor`] for the keys of `role`.
    pub fn lift_floor_of(&mut self, role: Role, stored: u32) {
        if stored > self.floors[role as usize] && !cfg!(feature = "keyset-canary-bootmeta-floor") {
            self.raise(role, stored);
        }
    }

    /// The keys of `role`, as a trust anchor: what a verifier of that role's signatures is handed.
    pub const fn of(self, role: Role) -> RoleKeys<N> {
        RoleKeys { set: self, role }
    }

    fn find(&self, id: &[u8; 32]) -> Option<usize> {
        let mut at = None;
        for (i, s) in self.slots.iter().enumerate() {
            if s.is_some_and(|e| ct_eq(&e.id, id)) && at.is_none() {
                at = Some(i);
            }
        }
        at
    }

    fn insert(&mut self, key: &[u8; KEY_LEN], epoch: u32, role: Role) -> Result<(), Refusal> {
        let id = key_id(SigAlg::CONFIGURED.id(), key);
        let free = self.slots.iter().position(Option::is_none).ok_or(Refusal::Full)?;
        self.slots[free] = Some(Entry { key: *key, id, epoch, revoked: false, role });
        Ok(())
    }

    /// Apply one record. The set changes only when the result is `Ok`.
    pub fn apply(&mut self, rec: &[u8]) -> Outcome {
        self.apply_admitting(rec, |_, _| Ok(()))
    }

    /// Apply one record that `admit` also accepts: it sees the set before and the set the record
    /// leads to, once every rule of the set holds, and its refusal is the record's.
    pub fn apply_admitting(&mut self, rec: &[u8], admit: impl FnMut(&Self, &Self) -> Result<(), Refusal>) -> Outcome {
        let mut out = Outcome { op: 0, seq: 0, key8: 0, floor: self.floor(), result: Ok(()) };
        let role = rec.get(45).copied().and_then(Role::from_u8).unwrap_or(Role::Update);
        out.result = self.apply_inner(rec, &mut out, admit);
        out.floor = self.floor_of(role);
        out
    }

    fn apply_inner(&mut self, rec: &[u8], out: &mut Outcome, mut admit: impl FnMut(&Self, &Self) -> Result<(), Refusal>) -> Result<(), Refusal> {
        let r = Record::parse(rec)?;
        out.op = r.op as u8;
        out.seq = r.seq;
        out.key8 = match r.op {
            Op::Add | Op::Rotate => id8(&key_id(SigAlg::CONFIGURED.id(), r.operand)),
            Op::Revoke => id8(r.operand),
            Op::Raise => 0,
        };
        if !cfg!(feature = "keyset-canary-seq-ignored") && r.seq != self.seq.wrapping_add(1) {
            return Err(Refusal::Sequence);
        }
        // Canary: a verifying key may sign records too (the state before the root key).
        let signer = if !TrustedKeys::is_empty(&self.root) && ct_eq(r.signer, &key_id(SigAlg::CONFIGURED.id(), &self.root)) {
            self.root
        } else if cfg!(feature = "keyset-canary-root-only") {
            self.find_verifying(r.signer).ok_or(Refusal::Signer)?
        } else {
            return Err(Refusal::Signer);
        };
        let mut msg = [0u8; RECORD_DOMAIN.len() + RECORD_FIXED_LEN + KEY_LEN];
        let n = RECORD_DOMAIN.len() + r.body.len();
        msg[..RECORD_DOMAIN.len()].copy_from_slice(&RECORD_DOMAIN);
        msg[RECORD_DOMAIN.len()..n].copy_from_slice(r.body);
        if !cfg!(feature = "keyset-canary-record-signature") && !SigAlg::CONFIGURED.verify(&signer, &msg[..n], r.signature) {
            return Err(Refusal::Signature);
        }

        if !cfg!(feature = "keyset-canary-prev-ignored") && !ct_eq(r.prev, &self.head) {
            return Err(Refusal::Prev);
        }

        let mut next = *self;
        let key = |o: &[u8]| -> Result<[u8; KEY_LEN], Refusal> { o.try_into().map_err(|_| Refusal::Format) };
        let floor = next.floor_of(r.role);
        match r.op {
            Op::Add | Op::Rotate => {
                let k = key(r.operand)?;
                let ok_epoch = if r.op == Op::Add { r.epoch >= floor } else { r.epoch > floor };
                if !ok_epoch {
                    return Err(Refusal::Epoch);
                }
                // A rotation raises first: a tombstone the new floor drops no longer
                // makes its key a duplicate.
                if r.op == Op::Rotate && !cfg!(feature = "keyset-canary-rotate-order") {
                    next.raise(r.role, r.epoch);
                }
                // Across roles: one key's bytes serve one role.
                if next.find(&key_id(SigAlg::CONFIGURED.id(), &k)).is_some() {
                    return Err(Refusal::Duplicate);
                }
                if r.op == Op::Rotate && cfg!(feature = "keyset-canary-rotate-order") {
                    next.raise(r.role, r.epoch);
                }
                next.insert(&k, r.epoch, r.role)?;
            }
            Op::Revoke => {
                let id: [u8; 32] = r.operand.try_into().map_err(|_| Refusal::Format)?;
                if r.epoch != 0 {
                    return Err(Refusal::Epoch);
                }
                let at = next.find(&id).ok_or(Refusal::Unknown)?;
                match next.slots[at].as_mut() {
                    Some(e) if !e.revoked && e.role == r.role => e.revoked = true,
                    _ => return Err(Refusal::Unknown),
                }
            }
            Op::Raise => {
                if r.epoch <= floor {
                    return Err(Refusal::Epoch);
                }
                next.raise(r.role, r.epoch);
            }
        }
        // The device must stay updatable; a module role with no key admits no module, the safe side.
        if next.verifying() == 0 && !cfg!(feature = "keyset-canary-last-key") {
            return Err(Refusal::LastKey);
        }
        next.seq = r.seq;
        next.head = record_hash(rec);
        admit(self, &next)?;
        *self = next;
        Ok(())
    }

    /// Does every update key that verifies in `before` still verify here?
    pub fn keeps_every_key_of(&self, before: &Self) -> bool {
        before.slots.iter().flatten().filter(|e| before.verifies_as(e, Role::Update)).all(|e| self.find_verifying(&e.id).is_some())
    }

    fn find_verifying(&self, id: &[u8; 32]) -> Option<[u8; KEY_LEN]> {
        TrustedKeys::key_by_id(self, id).copied()
    }

    /// The set a chain of records leads to from `anchor`, and how it ended: every record is
    /// applied in order, the first refusal ends the replay (the set stands at the last good record).
    /// `each` sees every outcome, the refusal too.
    pub fn replay(anchor: &[u8; KEY_LEN], root: &[u8; KEY_LEN], chain: &[u8], stored_floor: u32, each: impl FnMut(&Outcome)) -> Replay<N> {
        Self::replay_admitting(anchor, root, chain, stored_floor, |_, _| Ok(()), each)
    }

    /// [`KeySet::replay`], every record applied through [`KeySet::apply_admitting`] with `admit`.
    pub fn replay_admitting(
        anchor: &[u8; KEY_LEN],
        root: &[u8; KEY_LEN],
        chain: &[u8],
        stored_floor: u32,
        admit: impl FnMut(&Self, &Self) -> Result<(), Refusal>,
        each: impl FnMut(&Outcome),
    ) -> Replay<N> {
        Self::replay_from(Self::anchor(anchor, root), chain, stored_floor, admit, each)
    }

    /// [`KeySet::replay_admitting`] from the set `start` (the embedded keys, [`KeySet::anchors`]).
    pub fn replay_from(
        start: Self,
        chain: &[u8],
        stored_floor: u32,
        mut admit: impl FnMut(&Self, &Self) -> Result<(), Refusal>,
        mut each: impl FnMut(&Outcome),
    ) -> Replay<N> {
        let mut set = start;
        let (mut at, mut applied) = (0usize, 0u32);
        let mut stopped = None;
        while at < chain.len() {
            let len = match wire_len(&chain[at..]) {
                Ok(l) if at + l <= chain.len() => l,
                Ok(_) | Err(Refusal::Truncated) => {
                    let o = Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(Refusal::Truncated) };
                    each(&o);
                    stopped = Some((at, Refusal::Truncated));
                    break;
                }
                Err(why) => {
                    let o = Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(why) };
                    each(&o);
                    stopped = Some((at, why));
                    break;
                }
            };
            let o = set.apply_admitting(&chain[at..at + len], &mut admit);
            each(&o);
            if let Err(why) = o.result {
                stopped = Some((at, why));
                break;
            }
            applied += 1;
            at += len;
        }
        set.lift_floor(stored_floor);
        Replay { set, applied, stopped }
    }
}

/// The result of [`KeySet::replay`].
#[derive(Clone, Copy)]
pub struct Replay<const N: usize> {
    /// The set the good records lead to, the volume's floor applied.
    pub set: KeySet<N>,
    /// Records applied.
    pub applied: u32,
    /// Where the chain stopped being good (byte offset) and why; `None` when all of it was.
    pub stopped: Option<(usize, Refusal)>,
}

fn id8(id: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = id.len().min(8);
    b[..n].copy_from_slice(&id[..n]);
    u64::from_le_bytes(b)
}

impl<const N: usize> KeySet<N> {
    fn key_by_id_as(&self, role: Role, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]> {
        let mut found = None;
        for s in &self.slots {
            if let Some(e) = s {
                let hit = ct_eq(id, &e.id) & self.verifies_as(e, role);
                if hit && found.is_none() {
                    found = Some(&e.key);
                }
            }
        }
        found
    }

    fn verify_any_as(&self, role: Role, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        let mut ok = false;
        for e in self.slots.iter().flatten() {
            ok |= self.verifies_as(e, role) & alg.verify(&e.key, msg, sig);
        }
        ok
    }
}

/// The set as a trust anchor is its update keys: a module key verifies no kernel, manifest or livepatch.
impl<const N: usize> TrustedKeys for KeySet<N> {
    fn key_by_id(&self, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]> {
        self.key_by_id_as(Role::Update, id)
    }

    fn verify_any(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_any_as(Role::Update, alg, msg, sig)
    }

    fn is_empty(&self) -> bool {
        self.verifying() == 0
    }
}

/// The keys of one role of a set ([`KeySet::of`]).
#[derive(Clone, Copy)]
pub struct RoleKeys<const N: usize> {
    set: KeySet<N>,
    role: Role,
}

impl<const N: usize> TrustedKeys for RoleKeys<N> {
    fn key_by_id(&self, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]> {
        self.set.key_by_id_as(self.role, id)
    }

    fn verify_any(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        self.set.verify_any_as(self.role, alg, msg, sig)
    }

    fn is_empty(&self) -> bool {
        self.set.verifying_of(self.role) == 0
    }
}
