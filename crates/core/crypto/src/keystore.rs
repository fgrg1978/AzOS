// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A [`Policy`] is checked before the secret is touched. One purpose per key, so two uses do not share a strength. `owner_root` 0 is the system.
//! Refusals run [`Reason::NotOwner`], then [`Reason::Expired`], [`Reason::NotAllowed`], [`Reason::Exhausted`]. [`siv_seal`] is SIV (RFC 5297): HMAC-SHA256 cut to 16 bytes, ChaCha20 nonce is the tag's first 12 bytes.

use crate::chachapoly;
use crate::ct::{ct_eq, secure_zero};
use crate::ed25519;
use crate::hkdf;
use crate::sha256::Sha256;
use crate::sig::SigAlg;

/// Bytes of every secret: an Ed25519 seed or a 256-bit symmetric key.
pub const KEY_LEN: usize = 32;
/// Bytes of a sealed block: 32 of data and a 16-byte tag.
pub const SEALED_LEN: usize = KEY_LEN + 16;
pub const NAME_LEN: usize = 16;
/// Most live handles a table holds (a handle names its slot in 8 bits).
pub const SLOTS_MAX: usize = 255;

/// What a key computes, by the id of the keys contract. A signing id is the [`SigAlg`] id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum Alg {
    /// [`SigAlg::Ed25519`] from a 32-byte seed.
    Ed25519 = 1,
    /// [`siv_seal`] of 32-byte blocks: seals data, or wraps keys.
    SivChaCha20HmacSha256 = 0x8001,
    /// [`derive_child`].
    HkdfSha256 = 0x8002,
}

/// Why an algorithm id is not one the keystore computes. No refused id is read as another algorithm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlgRefusal {
    /// Id 0: a policy of the shape before keys named their algorithm.
    Unnamed,
    /// Another id: a scheme the keystore does not compute (reserved, such as ML-DSA-65, or unknown).
    Unserved(u16),
}

impl Alg {
    pub const SERVED: [Alg; 3] = [Alg::Ed25519, Alg::SivChaCha20HmacSha256, Alg::HkdfSha256];

    pub const fn from_id(id: u16) -> Result<Alg, AlgRefusal> {
        match id {
            0 if cfg!(feature = "key-alg-unnamed-canary") => Ok(Alg::Ed25519),
            0 => Err(AlgRefusal::Unnamed),
            1 => Ok(Alg::Ed25519),
            0x8001 => Ok(Alg::SivChaCha20HmacSha256),
            0x8002 => Ok(Alg::HkdfSha256),
            other => Err(AlgRefusal::Unserved(other)),
        }
    }

    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Is this the algorithm of a key of `purpose`? Each purpose has one, so the purpose keeps two algorithms' keys apart in [`derive_persistent`].
    pub const fn serves(self, purpose: u8) -> bool {
        match self {
            Alg::Ed25519 => purpose == purpose::SIGN,
            Alg::SivChaCha20HmacSha256 => purpose == purpose::SEAL || purpose == purpose::WRAP,
            Alg::HkdfSha256 => purpose == purpose::DERIVE,
        }
    }

    pub const fn sig_alg(self) -> Option<SigAlg> {
        match self {
            Alg::Ed25519 => Some(SigAlg::Ed25519),
            Alg::SivChaCha20HmacSha256 | Alg::HkdfSha256 => None,
        }
    }

    /// Bytes of a signature; 0 for an algorithm that does not sign.
    pub const fn sig_len(self) -> usize {
        match self.sig_alg() {
            Some(s) => s.sig_len(),
            None => 0,
        }
    }

    /// Bytes of a public key; 0 for a symmetric algorithm.
    pub const fn public_len(self) -> usize {
        match self.sig_alg() {
            Some(s) => s.key_len(),
            None => 0,
        }
    }
}

const fn most(sig: bool) -> usize {
    let mut most = 0;
    let mut i = 0;
    while i < Alg::SERVED.len() {
        let n = if sig { Alg::SERVED[i].sig_len() } else { Alg::SERVED[i].public_len() };
        if n > most {
            most = n;
        }
        i += 1;
    }
    most
}

/// Longest signature of a served algorithm.
pub const SIG_MAX: usize = most(true);
/// Longest public key of a served algorithm.
pub const PUBLIC_MAX: usize = most(false);

/// The purposes. A key has exactly one.
pub mod purpose {
    /// An Ed25519 seed.
    pub const SIGN: u8 = 1;
    /// A symmetric key: seals and opens 32-byte blocks.
    pub const SEAL: u8 = 2;
    /// A symmetric key children are derived from.
    pub const DERIVE: u8 = 4;
    /// A symmetric key that wraps other keys.
    pub const WRAP: u8 = 8;
    /// Every bit that means a purpose.
    pub const ALL: u8 = SIGN | SEAL | DERIVE | WRAP;
}

/// What `need` means for a key that is about to be wrapped.
pub const NEED_WRAPPABLE: u8 = 0;

/// Who may use a key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Envelope {
    /// Any task of the key's owner.
    Owner = 0,
    /// The tasks of the key's owner that run the image that made it.
    Image = 1,
}

impl Envelope {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Envelope::Owner),
            1 => Some(Envelope::Image),
            _ => None,
        }
    }
}

/// Where a key's secret comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Backend {
    /// Drawn at random when the key is made, kept in RAM, gone at reset.
    Volatile = 0,
    /// Derived from the board seed in BOOTMETA's reserved sector.
    Boot = 1,
    /// Derived from a secret held in a TPM NV index.
    TpmNv = 2,
    /// Derived from a secret held in a file on a sealed volume.
    Volume = 3,
    /// Held by a device that computes with it and gives it to nobody: no bytes here, no copy anywhere, nothing in its place when the device fails.
    Device = 4,
}

/// The backends that derive, with a root each.
pub const ROOTS: usize = 3;

impl Backend {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Backend::Volatile),
            1 => Some(Backend::Boot),
            2 => Some(Backend::TpmNv),
            3 => Some(Backend::Volume),
            4 => Some(Backend::Device),
            _ => None,
        }
    }

    /// The index of the root a deriving backend reads; `None` for `Volatile` and `Device`.
    pub const fn root_index(self) -> Option<usize> {
        match self {
            Backend::Volatile | Backend::Device => None,
            Backend::Boot => Some(0),
            Backend::TpmNv => Some(1),
            Backend::Volume => Some(2),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// One of [`purpose`].
    pub purpose: u8,
    /// One that [`Alg::serves`] the purpose.
    pub alg: Alg,
    pub envelope: Envelope,
    pub backend: Backend,
    /// May leave the keystore, wrapped under a [`purpose::WRAP`] key.
    pub wrappable: bool,
    /// Uses the handle serves; 0 is no limit.
    pub max_uses: u32,
    /// Seconds the handle lives; 0 is no expiry.
    pub ttl_s: u32,
}

impl Policy {
    /// One purpose, and an algorithm of it.
    pub const fn purpose_ok(&self) -> bool {
        self.purpose & purpose::ALL == self.purpose && self.purpose.count_ones() == 1 && self.alg.serves(self.purpose)
    }

    /// What a device may hold: a signing key that never leaves it, wrapped or not.
    pub const fn device_ok(&self) -> bool {
        matches!(self.backend, Backend::Device)
            && self.purpose == purpose::SIGN
            && (!self.wrappable || cfg!(feature = "device-key-wrappable-canary"))
    }
}

/// Who is asking: the caller's Domain owner, and its image measurement (zeros if the loader did not measure it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Principal {
    /// The principal: the account whose session the Domain is of, 0 the system. Opaque, compared for equality only.
    pub owner_root: u64,
    pub measurement: [u8; 32],
}

/// The `op` field of a `key-use` record: 1 sign, 2 decrypt, 3 derive, 4 wrap, 5 export.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    Sign = 1,
    Crypt = 2,
    Derive = 3,
    Wrap = 4,
    /// Taking the public part (or a wrapped form) out.
    Export = 5,
}

/// The `reason` field of a `key-use` record. 0 is allowed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Reason {
    Allowed = 0,
    /// The key does not allow the op (another purpose, not wrappable).
    NotAllowed = 1,
    /// The key belongs to another owner, or to another image.
    NotOwner = 2,
    /// The key's uses are used up.
    Exhausted = 3,
    /// The key's time to live is over.
    Expired = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// No live handle of that name (never made, destroyed, or its slot was reused).
    NoKey,
    Refused(Reason),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MakeError {
    BadPolicy,
    /// The table has no free slot, or the owner has used its share.
    Full,
    /// A key of that name exists with another policy.
    Mismatch,
}

#[derive(Clone, Copy)]
enum Held {
    Bytes([u8; KEY_LEN]),
    /// The public key is the one the device gave when the key was enrolled, so a device cannot change it later.
    Device { store: u16, slot: u32, public: [u8; PUBLIC_MAX] },
}

impl Held {
    const NONE: Held = Held::Bytes([0; KEY_LEN]);

    fn forget(&mut self) {
        if let Held::Bytes(b) = self {
            secure_zero(b);
        }
        *self = Held::NONE;
    }
}

/// Where an admitted key is: its bytes, or a device to ask. Never both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place<'a> {
    Bytes(&'a [u8; KEY_LEN]),
    Device { store: u16, slot: u32 },
}

/// What admission answers: a copy of the secret, wiped on drop, or the device that holds it; and the policy it was admitted under.
pub struct Admit {
    held: Held,
    pub policy: Policy,
    pub expires_s: u64,
    pub handle: u32,
}

impl Admit {
    pub fn place(&self) -> Place<'_> {
        match &self.held {
            Held::Bytes(b) => Place::Bytes(b),
            Held::Device { store, slot, .. } => Place::Device { store: *store, slot: *slot },
        }
    }

    /// The bytes of a key the keystore holds. `None` for a device key: nobody reads those.
    pub fn secret(&self) -> Option<&[u8; KEY_LEN]> {
        match &self.held {
            Held::Bytes(b) => Some(b),
            Held::Device { .. } => None,
        }
    }
}

impl Drop for Admit {
    fn drop(&mut self) {
        self.held.forget();
    }
}

#[derive(Clone, Copy)]
struct Slot {
    /// Generation of the occupant, 1..=0xFF_FFFF; 0 when the slot is free.
    gen: u32,
    owner: u64,
    measurement: [u8; 32],
    policy: Policy,
    name: [u8; NAME_LEN],
    held: Held,
    /// Second at which the handle expires; 0 never.
    expires_s: u64,
    uses: u32,
    expired: bool,
}

const POLICY_NONE: Policy = Policy {
    purpose: 0,
    alg: Alg::Ed25519,
    envelope: Envelope::Owner,
    backend: Backend::Volatile,
    wrappable: false,
    max_uses: 0,
    ttl_s: 0,
};

impl Slot {
    const EMPTY: Slot = Slot {
        gen: 0,
        owner: 0,
        measurement: [0; 32],
        policy: POLICY_NONE,
        name: [0; NAME_LEN],
        held: Held::NONE,
        expires_s: 0,
        uses: 0,
        expired: false,
    };

    fn is_free(&self) -> bool {
        self.gen == 0
    }

    /// The secret goes and the slot stays, so the next use still says expired to its owner and not-yours to anyone else.
    fn wipe(&mut self) {
        self.held.forget();
        self.expired = true;
    }

    fn lapsed(&self, now_s: u64) -> bool {
        self.expired || (self.expires_s != 0 && now_s >= self.expires_s)
    }

    fn belongs_to(&self, who: &Principal) -> bool {
        self.owner == who.owner_root
            && match self.policy.envelope {
                Envelope::Owner => true,
                Envelope::Image => self.measurement == who.measurement,
            }
    }
}

/// The table: `N` slots, `per_owner` of them at most for one owner.
pub struct Keystore<const N: usize> {
    slots: [Slot; N],
    next_gen: u32,
    per_owner: usize,
}

impl<const N: usize> Keystore<N> {
    pub const fn new(per_owner: usize) -> Self {
        assert!(N >= 1 && N <= SLOTS_MAX, "a handle names its slot in 8 bits");
        assert!(per_owner >= 1);
        Keystore { slots: [Slot::EMPTY; N], next_gen: 1, per_owner }
    }

    fn handle_of(&self, idx: usize, gen: u32) -> u32 {
        gen << 8 | (idx as u32 + 1)
    }

    fn index_of(&self, handle: u32) -> Option<usize> {
        let idx = (handle & 0xFF) as usize;
        let gen = handle >> 8;
        let i = idx.checked_sub(1)?;
        let s = self.slots.get(i)?;
        (gen != 0 && s.gen == gen).then_some(i)
    }

    fn sweep(&mut self, now_s: u64) {
        for s in self.slots.iter_mut() {
            if !s.is_free() && s.lapsed(now_s) {
                s.held.forget();
                *s = Slot::EMPTY;
            }
        }
    }

    pub fn count_of(&self, owner: u64) -> usize {
        self.slots.iter().filter(|s| !s.is_free() && !s.expired && s.owner == owner).count()
    }

    fn find_named(&self, who: &Principal, name: &[u8; NAME_LEN], policy: &Policy, now_s: u64) -> Option<(usize, bool)> {
        self.slots.iter().position(|s| {
            !s.is_free() && !s.lapsed(now_s) && s.name == *name && s.owner == who.owner_root && s.policy.purpose == policy.purpose
                && s.policy.backend == policy.backend
                && (s.policy.envelope != Envelope::Image || s.measurement == who.measurement)
                && s.policy.envelope == policy.envelope
        })
        .map(|i| (i, self.slots[i].policy == *policy))
    }

    /// Store `secret` and return the handle. A volatile key has a zero name. A named key is persistent.
    /// The same name and policy returns the first handle and does not store again. Another policy is [`MakeError::Mismatch`].
    pub fn insert(
        &mut self,
        who: &Principal,
        now_s: u64,
        policy: Policy,
        name: &[u8; NAME_LEN],
        secret: &[u8; KEY_LEN],
    ) -> Result<u32, MakeError> {
        self.insert_before(who, now_s, policy, name, secret, 0)
    }

    /// Insert under an inherited absolute expiry (zero for an independent key). A device key has no bytes to give: [`Keystore::insert_device`].
    pub fn insert_before(
        &mut self, who: &Principal, now_s: u64, policy: Policy,
        name: &[u8; NAME_LEN], secret: &[u8; KEY_LEN], parent_expires: u64,
    ) -> Result<u32, MakeError> {
        if policy.backend == Backend::Device {
            return Err(MakeError::BadPolicy);
        }
        let mut held = Held::Bytes(*secret);
        let r = self.place(who, now_s, policy, name, &held, parent_expires);
        held.forget();
        r
    }

    /// Name the key `slot` of device `store`, whose public key `public` the device gave when it made the key. It is named, so it is the same key at every boot.
    /// [`MakeError::BadPolicy`] unless [`Policy::device_ok`] and `public` has the length of the algorithm's keys.
    pub fn insert_device(
        &mut self, who: &Principal, now_s: u64, policy: Policy,
        name: &[u8; NAME_LEN], store: u16, slot: u32, public: &[u8],
    ) -> Result<u32, MakeError> {
        let n = policy.alg.public_len();
        if !policy.device_ok() || n == 0 || public.len() != n {
            return Err(MakeError::BadPolicy);
        }
        let mut pinned = [0u8; PUBLIC_MAX];
        pinned[..n].copy_from_slice(public);
        self.place(who, now_s, policy, name, &Held::Device { store, slot, public: pinned }, 0)
    }

    fn place(
        &mut self, who: &Principal, now_s: u64, policy: Policy,
        name: &[u8; NAME_LEN], held: &Held, parent_expires: u64,
    ) -> Result<u32, MakeError> {
        if !policy.purpose_ok() {
            return Err(MakeError::BadPolicy);
        }
        let named = *name != [0u8; NAME_LEN];
        if named == (policy.backend == Backend::Volatile) {
            // A name is a key that stays the same. A volatile key is drawn anew and has none.
            return Err(MakeError::BadPolicy);
        }
        self.sweep(now_s);
        if named {
            if let Some((i, same)) = self.find_named(who, name, &policy, now_s) {
                if !same {
                    return Err(MakeError::Mismatch);
                }
                return Ok(self.handle_of(i, self.slots[i].gen));
            }
        }
        if self.count_of(who.owner_root) >= self.per_owner {
            return Err(MakeError::Full);
        }
        let Some(i) = self.slots.iter().position(Slot::is_free) else { return Err(MakeError::Full) };
        let gen = self.next_gen;
        self.next_gen = if gen >= 0xFF_FFFF { 1 } else { gen + 1 };
        self.slots[i] = Slot {
            gen,
            owner: who.owner_root,
            measurement: if policy.envelope == Envelope::Image { who.measurement } else { [0; 32] },
            policy,
            name: *name,
            held: *held,
            expires_s: match (policy.ttl_s, parent_expires) {
                (0, deadline) => deadline,
                (ttl, 0) => now_s.saturating_add(u64::from(ttl)),
                (ttl, deadline) => now_s.saturating_add(u64::from(ttl)).min(deadline),
            },
            uses: 0,
            expired: false,
        };
        Ok(self.handle_of(i, gen))
    }

    /// Copy the secret if `who` may use `handle` for `need` (`purpose::*`, or [`NEED_WRAPPABLE`]).
    /// `counts` charges `max_uses`. Taking the public key does not.
    pub fn admit(&mut self, who: &Principal, now_s: u64, handle: u32, need: u8, counts: bool) -> Result<Admit, Refusal> {
        let i = self.index_of(handle).ok_or(Refusal::NoKey)?;
        let s = &mut self.slots[i];
        if !s.belongs_to(who) {
            return Err(Refusal::Refused(Reason::NotOwner));
        }
        if s.lapsed(now_s) {
            s.wipe();
            return Err(Refusal::Refused(Reason::Expired));
        }
        let allowed = if need == NEED_WRAPPABLE { s.policy.wrappable } else { s.policy.purpose == need };
        if !allowed {
            return Err(Refusal::Refused(Reason::NotAllowed));
        }
        if counts {
            if s.policy.max_uses != 0 && s.uses >= s.policy.max_uses {
                return Err(Refusal::Refused(Reason::Exhausted));
            }
            s.uses = s.uses.saturating_add(1);
        }
        Ok(Admit { held: s.held, policy: s.policy, expires_s: s.expires_s, handle })
    }

    /// Seconds a live handle has left (0: it does not expire), so a child cannot outlive its parent. `None` when `admit` would not find the handle.
    pub fn remaining_s(&self, handle: u32, now_s: u64) -> Option<u64> {
        let s = &self.slots[self.index_of(handle)?];
        if s.expires_s == 0 {
            return Some(0);
        }
        Some(s.expires_s.saturating_sub(now_s).max(1))
    }

    /// Wipe the secret and free the slot. Only the owner may, and the image too when the key is image-bound.
    pub fn destroy(&mut self, who: &Principal, handle: u32) -> Result<(), Refusal> {
        let i = self.index_of(handle).ok_or(Refusal::NoKey)?;
        if !self.slots[i].belongs_to(who) {
            return Err(Refusal::Refused(Reason::NotOwner));
        }
        self.slots[i].held.forget();
        self.slots[i] = Slot::EMPTY;
        Ok(())
    }
}

/// A store that holds keys and computes with them. Nothing in it gives a key out.
pub trait KeyDevice {
    /// The `store` its keys name.
    fn id(&self) -> u16;
    /// Sign `msg` with the key in `slot` into the start of `out`; the answer is the length.
    fn sign(&self, slot: u32, msg: &[u8], out: &mut [u8; SIG_MAX]) -> Result<usize, DeviceFault>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceFault;

/// Why a signing use of an admitted key gave nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UseError {
    /// Not a signing key.
    NotSigner,
    /// No device of the key's store answers. Nothing else signs in its place.
    NoDevice,
    /// The device failed, or answered a length its algorithm does not have.
    DeviceFault,
    /// The device's signature does not verify under the key enrolled: it is not let out, since a faulty signature can reveal the key.
    Unverified,
}

fn signer(adm: &Admit) -> Result<SigAlg, UseError> {
    if adm.policy.purpose != purpose::SIGN {
        return Err(UseError::NotSigner);
    }
    adm.policy.alg.sig_alg().ok_or(UseError::NotSigner)
}

/// The public key of an admitted signing key into the start of `out`; the answer is its length. A device key's is the one enrolled.
pub fn public_of(adm: &Admit, out: &mut [u8; PUBLIC_MAX]) -> Result<usize, UseError> {
    let alg = signer(adm)?;
    let n = alg.key_len();
    match (&adm.held, alg) {
        (Held::Bytes(seed), SigAlg::Ed25519) => out[..n].copy_from_slice(&ed25519::public_from_seed(seed)),
        (Held::Device { public, .. }, _) => out[..n].copy_from_slice(&public[..n]),
    }
    Ok(n)
}

/// Sign `msg` with an admitted key into the start of `out`; the answer is the length. A device key is signed by its device or not at all.
pub fn sign_with(adm: &Admit, dev: Option<&dyn KeyDevice>, msg: &[u8], out: &mut [u8; SIG_MAX]) -> Result<usize, UseError> {
    let alg = signer(adm)?;
    let n = alg.sig_len();
    match (&adm.held, alg) {
        (Held::Bytes(seed), SigAlg::Ed25519) => {
            out[..n].copy_from_slice(&ed25519::sign_message(seed, msg));
            Ok(n)
        }
        (Held::Device { store, slot, public }, _) => {
            let d = dev.filter(|d| d.id() == *store).ok_or(UseError::NoDevice)?;
            let got = d.sign(*slot, msg, out);
            let why = match got {
                Ok(len) if len != n => UseError::DeviceFault,
                Ok(_) if cfg!(feature = "device-signature-unverified-canary") => return Ok(n),
                Ok(_) if alg.verify(&public[..alg.key_len()], msg, &out[..n]) => return Ok(n),
                Ok(_) => UseError::Unverified,
                Err(DeviceFault) => UseError::DeviceFault,
            };
            secure_zero(out);
            Err(why)
        }
    }
}

/// Salt every persistent key is derived under ([`derive_persistent`]).
pub const ROOT_INFO: &[u8] = b"azos keystore key v1";
const CHILD_INFO: &[u8] = b"azos keystore derive v1";

/// `HKDF-SHA256` with the root as input key material. An in-kernel root computes it here.
/// A root the resident monitor keeps out of reach (VIRT_SPLIT) is asked, and the kernel never holds its bytes.
pub trait RootKdf {
    /// Does the board hold a root (not the all-zero one)?
    fn is_set(&self) -> bool;
    /// `HKDF-SHA256(salt, ikm = root, info)` into `out`; false when refused.
    fn kdf(&self, salt: &[u8], info: &[u8], out: &mut [u8; KEY_LEN]) -> bool;
}

impl RootKdf for [u8; KEY_LEN] {
    fn is_set(&self) -> bool {
        self.iter().any(|&b| b != 0)
    }

    fn kdf(&self, salt: &[u8], info: &[u8], out: &mut [u8; KEY_LEN]) -> bool {
        hkdf::hkdf(salt, self, info, out)
    }
}

/// `HKDF-SHA256(salt = ROOT_INFO, ikm = root, info = owner || purpose || envelope || image || name)`.
/// The image is the measurement for an image-bound key and zeros otherwise. `None` if the root is all zeros or the backend derives nothing (volatile, device).
pub fn derive_persistent<R: RootKdf + ?Sized>(
    root: &R,
    who: &Principal,
    policy: &Policy,
    name: &[u8; NAME_LEN],
) -> Option<[u8; KEY_LEN]> {
    if policy.backend.root_index().is_none() || !root.is_set() {
        return None;
    }
    let mut info = [0u8; 8 + 1 + 1 + 32 + NAME_LEN];
    let (n, rest) = put_owner(&mut info, who.owner_root);
    rest[0] = policy.purpose;
    rest[1] = policy.envelope as u8;
    if policy.envelope == Envelope::Image {
        rest[2..34].copy_from_slice(&who.measurement);
    }
    rest[34..34 + NAME_LEN].copy_from_slice(name);
    let mut out = [0u8; KEY_LEN];
    root.kdf(ROOT_INFO, &info[..n + 34 + NAME_LEN], &mut out).then_some(out)
}

/// `owner` at the start of a derivation's info, big-endian: 4 bytes when it fits them, else 8. What follows has one length for each
/// use, so no two owners give the same info. Answers how many, and the bytes after.
fn put_owner(info: &mut [u8], owner: u64) -> (usize, &mut [u8]) {
    let bytes = owner.to_be_bytes();
    let bytes = if owner >> 32 == 0 { &bytes[4..] } else { &bytes[..] };
    let (head, rest) = info.split_at_mut(bytes.len());
    head.copy_from_slice(bytes);
    (bytes.len(), rest)
}

const ACCOUNT_INFO: &[u8] = b"azos account key v1";

/// Bind a user's persistent key to the account's own secret: `HKDF-SHA256(salt = secret, ikm = key, info = ACCOUNT_INFO)`.
/// With the secret destroyed the root alone does not give the key back.
pub fn bind_account(key: &mut [u8; KEY_LEN], secret: &[u8; KEY_LEN]) {
    let mut out = [0u8; KEY_LEN];
    // 32 bytes is far below the HKDF limit: this cannot fail.
    let ok = hkdf::hkdf(secret, key, ACCOUNT_INFO, &mut out);
    debug_assert!(ok);
    key.copy_from_slice(&out);
    secure_zero(&mut out);
}

/// `HKDF-SHA256(salt = label, ikm = parent, info = CHILD_INFO || purpose)`.
pub fn derive_child(parent: &[u8; KEY_LEN], label: &[u8; NAME_LEN], child_purpose: u8) -> [u8; KEY_LEN] {
    let mut info = [0u8; CHILD_INFO.len() + 1];
    info[..CHILD_INFO.len()].copy_from_slice(CHILD_INFO);
    info[CHILD_INFO.len()] = child_purpose;
    let mut prk = hkdf::extract(label, parent);
    let mut out = [0u8; KEY_LEN];
    // 32 bytes is far below the HKDF limit: this cannot fail.
    let ok = hkdf::expand(&prk, &info, &mut out);
    debug_assert!(ok);
    secure_zero(&mut prk);
    out
}

/// Salt of the console login key. A handle's keys come from [`ROOT_INFO`], so a `keys` holder cannot name this one.
const LOGIN_USER_LABEL: &[u8] = b"azos console login user v1";
const LOGIN_SEED_LABEL: &[u8] = b"azos console login seed v1";

/// Verifier the topology lists for login `name`: `HKDF(salt = LOGIN_USER_LABEL, ikm = root, info = owner_root || name)`, then `HKDF(salt = credential, ikm = record key, info = LOGIN_SEED_LABEL)`.
/// The board secret sits under the credential, so a guess cannot be checked alone. Neither key is kept. `None` if the root is all zeros.
pub fn login_public<R: RootKdf + ?Sized>(
    root: &R,
    owner_root: u64,
    name: &[u8; NAME_LEN],
    credential: &[u8; KEY_LEN],
) -> Option<[u8; 32]> {
    if !root.is_set() {
        return None;
    }
    let mut info = [0u8; 8 + NAME_LEN];
    let (n, rest) = put_owner(&mut info, owner_root);
    rest[..NAME_LEN].copy_from_slice(name);
    let mut record = [0u8; KEY_LEN];
    let mut seed = [0u8; KEY_LEN];
    // 32 bytes is far below the HKDF limit: only a root that refuses can fail.
    if !root.kdf(LOGIN_USER_LABEL, &info[..n + NAME_LEN], &mut record) {
        secure_zero(&mut record);
        return None;
    }
    let b = hkdf::hkdf(credential, &record, LOGIN_SEED_LABEL, &mut seed);
    debug_assert!(b);
    let public = public_key(&seed);
    secure_zero(&mut record);
    secure_zero(&mut seed);
    Some(public)
}

const FIRST_USER_LABEL: &[u8] = b"azos first user v1";
/// [`first_user_key`]: what seals the record of the first user.
pub const FIRST_USER_SEAL: &[u8] = b"seal";
/// Seals which files of its medium an installed machine took over.
pub const ADOPTED_SEAL: &[u8] = b"adopted";
/// Seals the SSH key of the first user.
pub const SSH_KEY_SEAL: &[u8] = b"ssh key";
const FIRST_USER_CODE: &[u8] = b"code";
/// Bits of the device's code: twelve characters of five.
pub const FIRST_USER_CODE_BITS: u32 = 60;

/// `HKDF-SHA256(salt = FIRST_USER_LABEL, ikm = root, info)`. `None` if the root is all zeros or refuses.
pub fn first_user_key<R: RootKdf + ?Sized>(root: &R, info: &[u8]) -> Option<[u8; KEY_LEN]> {
    let mut out = [0u8; KEY_LEN];
    (root.is_set() && root.kdf(FIRST_USER_LABEL, info, &mut out)).then_some(out)
}

/// The code on the device's label, which lets whoever holds the device make its first user
/// (`tools/sign/companion_pin_provision.py --user-code-out` prints it).
pub fn first_user_code<R: RootKdf + ?Sized>(root: &R) -> Option<u64> {
    let mut key = first_user_key(root, FIRST_USER_CODE)?;
    let mut top = [0u8; 8];
    top.copy_from_slice(&key[..8]);
    secure_zero(&mut key);
    Some(u64::from_be_bytes(top) >> (64 - FIRST_USER_CODE_BITS))
}

/// `code` as a person reads and types it: `XXXX-XXXX-XXXX`, in Crockford's base 32.
pub fn first_user_code_text(code: u64) -> [u8; 14] {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    core::array::from_fn(|i| match i {
        4 | 9 => b'-',
        _ => ALPHABET[(code >> (55 - 5 * (i - i / 5)) & 31) as usize],
    })
}

/// Child policy when `req` may derive from `parent` (`parent_left_s` 0: no expiry).
/// The child is volatile (it lives while the parent's secret does), its envelope is not wider, and it does not outlive the parent.
pub fn child_policy(parent: &Policy, parent_left_s: u64, req: &Policy) -> Option<Policy> {
    if !req.purpose_ok() || req.backend != Backend::Volatile || req.envelope < parent.envelope {
        return None;
    }
    let ttl = match (parent_left_s, req.ttl_s) {
        (0, t) => u64::from(t),
        (left, 0) => left,
        (left, t) => left.min(u64::from(t)),
    };
    Some(Policy { ttl_s: ttl.min(u64::from(u32::MAX)) as u32, ..*req })
}

pub fn public_key(seed: &[u8; KEY_LEN]) -> [u8; 32] {
    ed25519::public_from_seed(seed)
}

pub fn sign(seed: &[u8; KEY_LEN], msg: &[u8]) -> [u8; SigAlg::Ed25519.sig_len()] {
    ed25519::sign_message(seed, msg)
}

fn siv_keys(key: &[u8; KEY_LEN]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut mac = [0u8; KEY_LEN];
    let mut enc = [0u8; KEY_LEN];
    // 32 bytes is far below the HKDF limit: neither can fail.
    let a = hkdf::hkdf(b"azos keystore siv", key, b"mac", &mut mac);
    let b = hkdf::hkdf(b"azos keystore siv", key, b"enc", &mut enc);
    debug_assert!(a && b);
    (mac, enc)
}

/// Seal 32 bytes under `key`, bound to `aad`: ciphertext, then the 16-byte tag.
pub fn siv_seal(key: &[u8; KEY_LEN], aad: u8, data: &[u8; KEY_LEN]) -> [u8; SEALED_LEN] {
    siv_seal_bound(key, &[aad], data)
}

fn siv_seal_bound(key: &[u8; KEY_LEN], aad: &[u8], data: &[u8; KEY_LEN]) -> [u8; SEALED_LEN] {
    let (mut mac, mut enc) = siv_keys(key);
    let t = hkdf::hmac_sha256(&mac, &[aad, data]);
    let mut nonce = [0u8; chachapoly::NONCE_LEN];
    nonce.copy_from_slice(&t[..chachapoly::NONCE_LEN]);
    let mut body = *data;
    // 32 bytes never wrap the block counter.
    let ok = chachapoly::chacha20_xor(&enc, 1, &nonce, &mut body);
    debug_assert!(ok);
    let mut out = [0u8; SEALED_LEN];
    out[..KEY_LEN].copy_from_slice(&body);
    out[KEY_LEN..].copy_from_slice(&t[..16]);
    secure_zero(&mut mac);
    secure_zero(&mut enc);
    secure_zero(&mut body);
    out
}

/// Open a [`siv_seal`] block. `None` for another key, another `aad`, or other bytes.
pub fn siv_open(key: &[u8; KEY_LEN], aad: u8, sealed: &[u8; SEALED_LEN]) -> Option<[u8; KEY_LEN]> {
    siv_open_bound(key, &[aad], sealed)
}

fn siv_open_bound(key: &[u8; KEY_LEN], aad: &[u8], sealed: &[u8; SEALED_LEN]) -> Option<[u8; KEY_LEN]> {
    let (mut mac, mut enc) = siv_keys(key);
    let mut nonce = [0u8; chachapoly::NONCE_LEN];
    nonce.copy_from_slice(&sealed[KEY_LEN..KEY_LEN + chachapoly::NONCE_LEN]);
    let mut body = [0u8; KEY_LEN];
    body.copy_from_slice(&sealed[..KEY_LEN]);
    let ok = chachapoly::chacha20_xor(&enc, 1, &nonce, &mut body);
    let mut t = hkdf::hmac_sha256(&mac, &[aad, &body]);
    let good = ok && ct_eq(&t[..16], &sealed[KEY_LEN..]);
    secure_zero(&mut mac);
    secure_zero(&mut enc);
    secure_zero(&mut t);
    if good {
        Some(body)
    } else {
        secure_zero(&mut body);
        None
    }
}

const WRAP_TAG: u8 = b'K';
const PURPOSES: [u8; 4] = [purpose::SIGN, purpose::SEAL, purpose::DERIVE, purpose::WRAP];

/// The associated data of a wrapped key: its purpose and algorithm. Its length is not the one byte a block wrapped before had.
fn wrap_aad(purpose: u8, alg: Alg) -> [u8; 4] {
    let [lo, hi] = alg.id().to_le_bytes();
    [WRAP_TAG, purpose, lo, hi]
}

/// `secret`, of a key of `policy`, sealed under the [`purpose::WRAP`] key `wrapping`, bound to its purpose and algorithm.
pub fn wrap_key(wrapping: &[u8; KEY_LEN], policy: &Policy, secret: &[u8; KEY_LEN]) -> [u8; SEALED_LEN] {
    siv_seal_bound(wrapping, &wrap_aad(policy.purpose, policy.alg), secret)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnwrapRefusal {
    /// Not a key wrapped under this key.
    NotOpen,
    /// A key wrapped before keys named their algorithm. Its secret is not let out.
    OldShape,
}

/// A [`wrap_key`] block brought back: its purpose, algorithm and secret.
pub fn unwrap_key(wrapping: &[u8; KEY_LEN], sealed: &[u8; SEALED_LEN]) -> Result<(u8, Alg, [u8; KEY_LEN]), UnwrapRefusal> {
    for alg in Alg::SERVED {
        for p in PURPOSES.into_iter().filter(|&p| alg.serves(p)) {
            if let Some(secret) = siv_open_bound(wrapping, &wrap_aad(p, alg), sealed) {
                return Ok((p, alg, secret));
            }
        }
    }
    for p in PURPOSES {
        if let Some(mut old) = siv_open(wrapping, p, sealed) {
            secure_zero(&mut old);
            return Err(UnwrapRefusal::OldShape);
        }
    }
    Err(UnwrapRefusal::NotOpen)
}

/// What names one order between the passphrase given for it and its start: `image`, and the `words` after the tool's own name.
pub fn order_mark(image: &[u8], words: &[&[u8]]) -> [u64; 2] {
    let mut h = Sha256::new();
    let mut take = |part: &[u8]| {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    };
    take(image);
    words.iter().for_each(|&word| take(word));
    let d = h.finalize();
    [0, 8].map(|at| d[at..at + 8].iter().rev().fold(0u64, |word, b| word << 8 | u64::from(*b)))
}

/// The `aad` of the sealed form of data sealed by a [`purpose::SEAL`] key.
pub const AAD_DATA: u8 = 0;
