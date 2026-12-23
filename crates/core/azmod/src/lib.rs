// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native driver modules (`.az`): an `RSIG` of kind [`RsigKind::Module`], the [`binding`] record, then one ELF64 `ET_REL` for ring 3.
//! The kernel checks the signature ([`kernel_verdict`] in `DOMAIN_MODULE_VERIFY`) before it parses a byte. It then grants the one-shot token that makes the text executable.

#![no_std]
#![forbid(unsafe_code)]

use azos_crypto::ct::ct_eq;
use azos_crypto::sha256::Digest;
use azos_crypto::sig::{Rsig, RsigKind, TrustedKeys, KEY_LEN};

pub mod binding;
pub mod starting;

#[cfg(feature = "host")]
mod admit;
#[cfg(feature = "host")]
pub mod stubs;
#[cfg(feature = "host")]
mod host;
#[cfg(feature = "host")]
pub use admit::{admit, bind_slot, load, place, Admitted};
#[cfg(feature = "host")]
pub use host::{defences, Host, Platform, Running, GRANTS_MAX, SLOTS};
#[cfg(feature = "host")]
pub use azos_relobj::Isa;
#[cfg(feature = "host")]
pub mod ring0;
#[cfg(feature = "host")]
mod placement;
#[cfg(feature = "host")]
pub use placement::auto;

/// The level of this crate's public surface (tools/lint/api_surface.py).
pub const API_LEVEL: u16 = 4;

/// Suffix of a module file on a volume. 8.3 names, as in `INA219.AZ`.
pub const SUFFIX: &[u8] = b".AZ";

/// Why a module was not loaded. That decision is final for those bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No `RSIG` header, an algorithm this device rejects, or a payload size other than the rest of the file.
    Unsigned,
    /// The signature does not verify as a module under a trusted key.
    BadSignature,
    /// Signed by another role's key (topology or update). A module key is a role of its own.
    KeyRole,
    /// The kernel refused the module (`DOMAIN_MODULE_VERIFY`).
    KernelRefused,
    /// Not a relocatable object for this ISA, or the loader refused a section, symbol, or relocation.
    Object,
    /// No `.note.azos.module`, or a malformed one.
    Note,
    /// The file name is not the note's name plus [`SUFFIX`]. A module signed for one driver was renamed to stand in for another.
    Name,
    /// The note does not allow this placement: `(class, placements)`.
    Placement(u8, u8),
    /// Built for another kit ABI major: `(module's, host's)`.
    KitMajor(u16, u16),
    /// Built for a later kit minor than the host serves: `(module's, host's)`.
    KitMinor(u16, u16),
    /// An import the kit table does not have, or one newer than the minor the module declared.
    UnknownImport,
    /// A kit import whose grant the note does not declare.
    UndeclaredGrant(u32),
    /// The note asks for a grant the host does not hold.
    NotGranted(u32),
    /// These `az::hardening` bits are missing, and the host requires them.
    Hardening(u8),
    /// The module does not fit its slot of the module window.
    Window,
    /// No binding record, a record for a different placement or page size, or text that does not hash to the record's digest.
    Binding,
    /// The module's epoch is below the rollback floor of its name: `(epoch, floor)`.
    Rollback(u32, u32),
    /// There is no boot record to judge the module's epoch by: no boot volume, or a lost BOOTMETA. A module needs a floor to
    /// be judged, so none is loaded.
    FloorUnknown,
    /// The rollback-floor store is full, so this name cannot take a new floor. A module above epoch 0 is not loaded.
    FloorsFull,
    /// A module is already running. Load wants an idle host; replace swaps it.
    Busy,
    /// Nothing is running. Unload and replace both need a module.
    Idle,
    /// The host could not map or make executable the module's regions.
    Map,
    /// The module has no entry, or its entry returned non-zero.
    Entry,
    /// The module started, but the posture refuses a module whose rollback floor was not kept, and the floor store failed.
    Floor,
}

/// `RSIG` header and payload of `file`. The frame is checked; the signature is not. `Unsigned` unless the header is a module signature whose size is the rest of the file.
pub fn split(file: &[u8]) -> Result<(Rsig<'_>, &[u8]), Refusal> {
    let sig = Rsig::parse(file).ok_or(Refusal::Unsigned)?;
    let payload = file.get(sig.wire_len()..).ok_or(Refusal::Unsigned)?;
    if sig.payload_size as usize != payload.len() {
        return Err(Refusal::Unsigned);
    }
    Ok((sig, payload))
}

/// Who may sign a module: this device's module keys. A key of another role (`others`: the topology key, the update key) may not sign one, even when the module keys also hold its bytes.
pub struct Trust<'a, K: TrustedKeys + ?Sized> {
    pub modules: &'a K,
    pub others: [&'a [u8; KEY_LEN]; 2],
}

impl<K: TrustedKeys + ?Sized> Trust<'_, K> {
    fn other_role(&self, sig: &Rsig<'_>) -> Option<&[u8; KEY_LEN]> {
        let mut found = None;
        for k in self.others {
            if k.key_by_id(sig.key_id).is_some() && found.is_none() {
                found = Some(k);
            }
        }
        found
    }
}

/// Epoch (`fw_version`) when `head` (at least the `RSIG`), `len`, and `digest` are a module signed by a module key of `trust` and by no other role.
/// The kernel hashes the payload itself and does not hold the whole file.
pub fn kernel_verdict<K: TrustedKeys + ?Sized>(head: &[u8], len: u64, digest: &Digest, trust: &Trust<'_, K>) -> Result<u32, Refusal> {
    let sig = Rsig::parse(head).ok_or(Refusal::Unsigned)?;
    if (sig.wire_len() as u64).checked_add(sig.payload_size as u64) != Some(len) {
        return Err(Refusal::Unsigned);
    }
    // Canary: the other roles' keys sign modules too.
    if cfg!(feature = "key-role-canary") {
        if let Some(k) = trust.other_role(&sig) {
            return if sig.verify(k, RsigKind::Module, digest) { Ok(sig.fw_version) } else { Err(Refusal::BadSignature) };
        }
    } else if trust.other_role(&sig).is_some() {
        return Err(Refusal::KeyRole);
    }
    let checked = !cfg!(feature = "signature-unchecked-canary");
    if trust.modules.is_empty() || (checked && !sig.verify(trust.modules, RsigKind::Module, digest)) {
        return Err(Refusal::BadSignature);
    }
    let signer = trust.modules.key_by_id(sig.key_id);
    if checked && signer.is_some_and(|k| trust.others.iter().any(|o| ct_eq(k, *o))) {
        return Err(Refusal::KeyRole);
    }
    Ok(sig.fw_version)
}

/// [`kernel_verdict`] over a whole file. `(epoch, payload)` when a module key of `trust` signed it.
pub fn verify<'a, K: TrustedKeys + ?Sized>(file: &'a [u8], trust: &Trust<'_, K>) -> Result<(u32, &'a [u8]), Refusal> {
    let (sig, payload) = split(file)?;
    let epoch = kernel_verdict(&file[..sig.wire_len()], file.len() as u64, &azos_crypto::sha256::sha256(payload), trust)?;
    Ok((epoch, payload))
}

/// `true` only when `epoch` is at or above `floor`. **Canary:** `floor-ignored-canary` lets any epoch run.
pub fn floor_admits(floor: u32, epoch: u32) -> bool {
    epoch >= floor || cfg!(feature = "floor-ignored-canary")
}

/// The floor a store without a record gives for every name.
pub const FLOOR_UNKNOWN: u32 = u32::MAX;

/// Judge `epoch` by what the floor store says of the module's name; `None` is a store with no room for a new name.
pub fn judge_floor(floor: Option<u32>, epoch: u32) -> Result<(), Refusal> {
    match floor {
        Some(FLOOR_UNKNOWN) => Err(Refusal::FloorUnknown),
        Some(floor) if !floor_admits(floor, epoch) => Err(Refusal::Rollback(epoch, floor)),
        None if epoch > 0 => Err(Refusal::FloorsFull),
        _ => Ok(()),
    }
}

/// Binding record, then the object bytes that follow it.
pub fn bound(payload: &[u8]) -> Result<(binding::Binding, &[u8]), Refusal> {
    let b = binding::Binding::decode(payload).ok_or(Refusal::Binding)?;
    Ok((b, &payload[binding::LEN..]))
}

/// `name` is a module file name when its stem is non-empty and it ends in [`SUFFIX`].
pub fn is_module_name(name: &[u8]) -> bool {
    name.len() > SUFFIX.len() && name.ends_with(SUFFIX)
}
