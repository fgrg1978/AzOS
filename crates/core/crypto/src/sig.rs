// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only [`SigAlg::CONFIGURED`] is accepted. Ids 2 and 3 are reserved for ML-DSA-65 and SLH-DSA-SHA2-128s.
//! Both containers start with their four-byte magic, a u16 algorithm id and a u16 signature length.
//! All integers are little-endian. In `DSIG`, the signature follows immediately and covers the file's exact bytes.
//! In `RSIG`, the 32-byte [`key_id`], u32 payload size and u32 firmware version precede the signature.
//! The signature covers [`manifest_message`], which places the version before the size.

use crate::ct::ct_eq;
use crate::sha256::{Digest, Sha256};

/// Longest public key a signed format may declare (an ML-DSA-87 key is 2592).
pub const KEY_LEN_MAX: usize = 4096;
/// Longest signature a signed format may declare (an SLH-DSA-SHA2-128s signature is 7856).
pub const SIG_LEN_MAX: usize = 8192;

/// A signature algorithm, by the id the formats carry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032), strict verification: 32-byte key, 64-byte signature.
    Ed25519 = 1,
}

impl SigAlg {
    /// The one name for this device's trust-anchor algorithm. Slots and parsers follow it.
    pub const CONFIGURED: SigAlg = SigAlg::Ed25519;

    /// Known algorithm for `id`. Reserved and unknown ids are `None`.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(SigAlg::Ed25519),
            _ => None,
        }
    }

    /// [`SigAlg::CONFIGURED`] when `id` names it, else `None`. Parsers refuse any other algorithm first.
    pub const fn accepted(id: u16) -> Option<Self> {
        match Self::from_id(id) {
            Some(a) if a as u16 == Self::CONFIGURED as u16 => Some(a),
            _ => None,
        }
    }

    /// The id the formats carry.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Bytes of a public key.
    pub const fn key_len(self) -> usize {
        match self {
            SigAlg::Ed25519 => crate::ed25519::ED25519_PUBLIC_KEY_SIZE,
        }
    }

    /// Bytes of a signature.
    pub const fn sig_len(self) -> usize {
        match self {
            SigAlg::Ed25519 => crate::ed25519::ED25519_SIGNATURE_SIZE,
        }
    }

    /// Whether `sig` is valid over `msg` under `key`. A wrong length fails; it does not panic.
    pub fn verify(self, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if key.len() != self.key_len() || sig.len() != self.sig_len() {
            return false;
        }
        match self {
            SigAlg::Ed25519 => {
                let (Ok(k), Ok(s)) = (key.try_into(), sig.try_into()) else { return false };
                crate::ed25519::sig_verify_message(k, s, msg)
            }
        }
    }
}

const _: () = assert!(SigAlg::CONFIGURED.key_len() <= KEY_LEN_MAX && SigAlg::CONFIGURED.sig_len() <= SIG_LEN_MAX);

/// Public-key size of [`SigAlg::CONFIGURED`]: the size of every embedded trust anchor.
pub const KEY_LEN: usize = SigAlg::CONFIGURED.key_len();
/// Signature size of [`SigAlg::CONFIGURED`]: the size of every signature slot.
pub const SIG_LEN: usize = SigAlg::CONFIGURED.sig_len();

/// Trust anchor a build script embeds in a [`KEY_LEN`] array. Empty `bytes` is no key and verifies nothing.
pub const fn key_array(bytes: &[u8]) -> [u8; KEY_LEN] {
    assert!(bytes.is_empty() || bytes.len() == KEY_LEN, "the embedded public key is not a key of the configured algorithm");
    let mut out = [0u8; KEY_LEN];
    let mut i = 0;
    while i < bytes.len() {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// `sha256(alg_le16 || key)`, with `alg_id` as stored in the file, known or not.
pub fn key_id(alg_id: u16, key: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(&alg_id.to_le_bytes());
    h.update(key);
    h.finalize()
}

/// Keys trusted to sign updates: one embedded [`KEY_LEN`] key, or a [`crate::keyset::KeySet`] under `KEY_ROTATION`.
pub trait TrustedKeys {
    /// Trusted key for `id`. Compare ids in constant time and scan every key even after a match.
    fn key_by_id(&self, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]>;
    /// Whether any trusted key signed `msg`. For formats that do not name a signer.
    fn verify_any(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool;
    /// Is no key trusted (the build embeds none)?
    fn is_empty(&self) -> bool;
}

// `#[inline]` so a build with no embedded key sees `is_empty` as a constant and does not link those update paths.
impl TrustedKeys for [u8; KEY_LEN] {
    #[inline]
    fn key_by_id(&self, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]> {
        (!TrustedKeys::is_empty(self) && ct_eq(id, &key_id(SigAlg::CONFIGURED.id(), self))).then_some(self)
    }
    #[inline]
    fn verify_any(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        !TrustedKeys::is_empty(self) && alg.verify(self, msg, sig)
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

impl<T: TrustedKeys + ?Sized> TrustedKeys for &T {
    #[inline]
    fn key_by_id(&self, id: &[u8; 32]) -> Option<&[u8; KEY_LEN]> {
        (**self).key_by_id(id)
    }
    #[inline]
    fn verify_any(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        (**self).verify_any(alg, msg, sig)
    }
    #[inline]
    fn is_empty(&self) -> bool {
        (**self).is_empty()
    }
}

/// `RSIG`.
pub const RSIG_MAGIC: [u8; 4] = *b"RSIG";
/// Bytes of an `RSIG` before the signature.
pub const RSIG_FIXED_LEN: usize = 48;
/// The largest `RSIG` file of the configured algorithm.
pub const RSIG_FILE_MAX: usize = RSIG_FIXED_LEN + SIG_LEN;
/// Bytes of a domain tag ([`RsigKind::domain`]).
pub const RSIG_DOMAIN_LEN: usize = 16;
/// Bytes of the signed manifest ([`manifest_message`]).
pub const MANIFEST_MESSAGE_LEN: usize = RSIG_DOMAIN_LEN + 2 + 4 + 4 + 32;

/// Payload kind. Each domain tag keeps a signature from verifying as another kind; `fw_version` follows the kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsigKind {
    /// A kernel image. `fw_version` is the firmware version.
    Kernel,
    /// A kernel image that may start as the recovery system, and only as that.
    Recovery,
    /// A livepatch blob; `fw_version` is its `sec_epoch`.
    Livepatch,
    /// An x86 microcode update; `fw_version` is unused (zero).
    Microcode,
    /// A native driver module. `fw_version` is the module's rollback epoch.
    Module,
}

impl RsigKind {
    /// The domain tag the signed manifest starts with.
    pub const fn domain(self) -> &'static [u8; RSIG_DOMAIN_LEN] {
        match self {
            RsigKind::Kernel => b"azos-rsig-kern-1",
            RsigKind::Recovery => b"azos-rsig-reco-1",
            RsigKind::Livepatch => b"azos-rsig-lpat-1",
            RsigKind::Microcode => b"azos-rsig-ucod-1",
            RsigKind::Module => b"azos-rsig-amod-1",
        }
    }
}

/// Bytes an `RSIG` signs. The algorithm id is included so a signature cannot be replayed under another id.
pub fn manifest_message(
    kind: RsigKind,
    alg: SigAlg,
    fw_version: u32,
    payload_size: u32,
    digest: &Digest,
) -> [u8; MANIFEST_MESSAGE_LEN] {
    let mut m = [0u8; MANIFEST_MESSAGE_LEN];
    m[..RSIG_DOMAIN_LEN].copy_from_slice(kind.domain());
    m[16..18].copy_from_slice(&alg.id().to_le_bytes());
    m[18..22].copy_from_slice(&fw_version.to_le_bytes());
    m[22..26].copy_from_slice(&payload_size.to_le_bytes());
    m[26..].copy_from_slice(digest);
    m
}

/// A parsed `RSIG`, borrowed from the bytes it was read from.
#[derive(Clone, Copy, Debug)]
pub struct Rsig<'a> {
    /// The algorithm: always [`SigAlg::CONFIGURED`].
    pub alg: SigAlg,
    /// The id of the key that signed ([`key_id`]).
    pub key_id: &'a [u8; 32],
    /// Size of the payload the signature covers. Signed.
    pub payload_size: u32,
    /// Signed version. Meaning depends on [`RsigKind`].
    pub fw_version: u32,
    /// The signature.
    pub signature: &'a [u8],
}

impl<'a> Rsig<'a> {
    /// Parse an `RSIG` prefix of `data`. Bytes after the signature are ignored.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < RSIG_FIXED_LEN || data[..4] != RSIG_MAGIC {
            return None;
        }
        let alg = SigAlg::accepted(u16::from_le_bytes([data[4], data[5]]))?;
        let sig_len = u16::from_le_bytes([data[6], data[7]]) as usize;
        if sig_len != alg.sig_len() || data.len() < RSIG_FIXED_LEN + sig_len {
            return None;
        }
        Some(Rsig {
            alg,
            key_id: data[8..40].try_into().ok()?,
            payload_size: u32::from_le_bytes([data[40], data[41], data[42], data[43]]),
            fw_version: u32::from_le_bytes([data[44], data[45], data[46], data[47]]),
            signature: &data[RSIG_FIXED_LEN..RSIG_FIXED_LEN + sig_len],
        })
    }

    /// On-wire length. A following payload starts at this offset.
    pub fn wire_len(&self) -> usize {
        RSIG_FIXED_LEN + self.signature.len()
    }

    /// Whether [`TrustedKeys::key_by_id`] finds a trusted signer for this id.
    pub fn names_key<K: TrustedKeys + ?Sized>(&self, keys: &K) -> bool {
        keys.key_by_id(self.key_id).is_some()
    }

    /// Whether a trusted key signed `digest` as `kind`. The signer id is checked before the signature.
    pub fn verify<K: TrustedKeys + ?Sized>(&self, keys: &K, kind: RsigKind, digest: &Digest) -> bool {
        // Canary (tests/host/crypto-tests): every kind is checked as a kernel image.
        let kind = if cfg!(feature = "rsig-canary-kind-ignored") { RsigKind::Kernel } else { kind };
        keys.key_by_id(self.key_id).is_some_and(|key| {
            self.alg.verify(key, &manifest_message(kind, self.alg, self.fw_version, self.payload_size, digest), self.signature)
        })
    }
}

/// `DSIG`.
pub const DSIG_MAGIC: [u8; 4] = *b"DSIG";
/// Bytes of a `DSIG` before the signature.
pub const DSIG_FIXED_LEN: usize = 8;
/// The largest `DSIG` file of the configured algorithm.
pub const DSIG_FILE_MAX: usize = DSIG_FIXED_LEN + SIG_LEN;

/// Signature bytes when `file` is exactly one `DSIG`. Nothing may follow the signature.
pub fn dsig_signature(file: &[u8]) -> Option<&[u8]> {
    if file.len() < DSIG_FIXED_LEN || file[..4] != DSIG_MAGIC {
        return None;
    }
    let alg = SigAlg::accepted(u16::from_le_bytes([file[4], file[5]]))?;
    let sig_len = u16::from_le_bytes([file[6], file[7]]) as usize;
    (sig_len == alg.sig_len() && file.len() == DSIG_FIXED_LEN + sig_len).then(|| &file[DSIG_FIXED_LEN..])
}
