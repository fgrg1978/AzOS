// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native driver modules (`.az`).
//!
//! A `.az` file is an `RSIG` of kind [`RsigKind::Module`] followed by its
//! payload: the [`binding`] record, then one ELF64 `ET_REL` object built for
//! ring 3. The signature is the
//! module's only root of trust: the kernel checks it ([`kernel_verdict`]) in
//! `DOMAIN_MODULE_VERIFY` before it grants the one-shot token that lets the
//! host make the module's text executable, so a new or changed module needs
//! no kernel rebuild. Nothing of a module is ever parsed before that check.
//!
//! The ring-3 host's half (feature `host`) is [`admit`] (the note, the kit
//! ABI, the imports and the grants), [`load`] (relocation against the kit's
//! table only) and [`Host`], the lifecycle a module goes through while the
//! host runs: load, unload and replace. A kernel that loads the same file
//! into ring 0 runs that host on [`ring0::Ring0`].

#![no_std]
#![forbid(unsafe_code)]

use azos_crypto::ct::ct_eq;
use azos_crypto::sha256::Digest;
use azos_crypto::sig::{Rsig, RsigKind, TrustedKeys, KEY_LEN};

pub mod binding;

#[cfg(feature = "host")]
mod admit;
#[cfg(feature = "host")]
pub mod stubs;
#[cfg(feature = "host")]
mod host;
#[cfg(feature = "host")]
pub use admit::{admit, bind_slot, load, place, Admitted};
#[cfg(feature = "host")]
pub use host::{Host, Platform, Running, GRANTS_MAX, SLOTS};
#[cfg(feature = "host")]
pub use azos_lx_loader::Isa;
#[cfg(feature = "host")]
pub mod ring0;
#[cfg(feature = "host")]
mod placement;
#[cfg(feature = "host")]
pub use placement::auto;

/// The level of this crate's public surface (tools/lint/api/azmod.tsv).
pub const API_LEVEL: u16 = 1;

/// The file name suffix of a module on a volume (8.3: `INA219.AZ`).
pub const SUFFIX: &[u8] = b".AZ";

/// Why a module was not loaded. Every refusal is final for those bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No `RSIG` header, an algorithm this device does not accept, or a
    /// payload size that is not the rest of the file.
    Unsigned,
    /// The signature does not verify as a module's under a trusted key.
    BadSignature,
    /// The signer is a key of another role (the topology or the update key): a module key is a key
    /// of its own, and a module signed with any other key is refused.
    KeyRole,
    /// The kernel refused the module (`DOMAIN_MODULE_VERIFY`).
    KernelRefused,
    /// The payload is not a relocatable object for this ISA, or the loader
    /// refused one of its sections, symbols or relocations.
    Object,
    /// No `.note.azos.module`, or a malformed one.
    Note,
    /// The file's name is not the note's name with [`SUFFIX`].
    /// The file's name is not the note's name with [`SUFFIX`]: a module
    /// signed for one driver, renamed to stand in for another.
    Name,
    /// The note does not allow this placement: `(class, placements)`.
    Placement(u8, u8),
    /// Built for another kit ABI major: `(module's, host's)`.
    KitMajor(u16, u16),
    /// Built for a later kit minor than the host serves: `(module's, host's)`.
    KitMinor(u16, u16),
    /// An import that is not in the kit's table (or is newer than the
    /// module's declared minor).
    UnknownImport,
    /// An import of a kit function whose grant the note does not declare.
    UndeclaredGrant(u32),
    /// The note asks for a grant the host does not hold.
    NotGranted(u32),
    /// The object lacks these `az::hardening` bits the host requires.
    Hardening(u8),
    /// The module does not fit its slot of the module window.
    Window,
    /// No binding record, or one that does not name this slot's placement
    /// and page size, or text that does not hash to the record's digest.
    Binding,
    /// The module's epoch is below the rollback floor of its name:
    /// `(epoch, floor)`.
    Rollback(u32, u32),
    /// No rollback floor can be kept for the module's name (the store is
    /// full), so a module above epoch 0 is not loaded under it.
    FloorsFull,
    /// A module is already running where a load wants one (replace instead).
    Busy,
    /// No module is running where an unload or replace wants one.
    Idle,
    /// The host could not map or make executable the module's regions.
    Map,
    /// The module has no entry, or its entry returned non-zero.
    Entry,
}

/// The `RSIG` and payload of `file`, framing checked, nothing verified: the
/// header must be a module signature whose size is exactly the rest of the
/// file.
pub fn split(file: &[u8]) -> Result<(Rsig<'_>, &[u8]), Refusal> {
    let sig = Rsig::parse(file).ok_or(Refusal::Unsigned)?;
    let payload = file.get(sig.wire_len()..).ok_or(Refusal::Unsigned)?;
    if sig.payload_size as usize != payload.len() {
        return Err(Refusal::Unsigned);
    }
    Ok((sig, payload))
}

/// Who may sign a module: the module keys of this device, and never a key of
/// another role (`others`: the topology key, the update key), even when the
/// module keys hold its bytes.
pub struct Trust<'a, K: TrustedKeys + ?Sized> {
    pub modules: &'a K,
    pub others: [&'a [u8; KEY_LEN]; 2],
}

impl<K: TrustedKeys + ?Sized> Trust<'_, K> {
    /// The key whose id `sig` names, among the other roles' keys.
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

/// The kernel's verdict on a module whose first bytes are `head` (at least
/// the `RSIG`), `len` bytes in all, and whose payload hashes to `digest`:
/// is it a module signed by a module key of `trust`, and by no key of another
/// role? Its epoch (`fw_version`) when it is. The kernel hashes the payload
/// from the caller's memory itself, so it never holds the whole file.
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

/// [`kernel_verdict`] over a whole file in memory: the epoch and the payload,
/// when the file is a module signed by a module key of `trust`. What a host
/// test and a tool check a module with.
pub fn verify<'a, K: TrustedKeys + ?Sized>(file: &'a [u8], trust: &Trust<'_, K>) -> Result<(u32, &'a [u8]), Refusal> {
    let (sig, payload) = split(file)?;
    let epoch = kernel_verdict(&file[..sig.wire_len()], file.len() as u64, &azos_crypto::sha256::sha256(payload), trust)?;
    Ok((epoch, payload))
}

/// May a module of `epoch` run under a name whose rollback floor is `floor`?
/// Only at or above it. **Canary:** `floor-ignored-canary` lets any epoch run.
pub fn floor_admits(floor: u32, epoch: u32) -> bool {
    epoch >= floor || cfg!(feature = "floor-ignored-canary")
}

/// The binding record and the object of a module's payload.
pub fn bound(payload: &[u8]) -> Result<(binding::Binding, &[u8]), Refusal> {
    let b = binding::Binding::decode(payload).ok_or(Refusal::Binding)?;
    Ok((b, &payload[binding::LEN..]))
}

/// Is `name` a module's file name (non-empty stem, [`SUFFIX`])?
pub fn is_module_name(name: &[u8]) -> bool {
    name.len() > SUFFIX.len() && name.ends_with(SUFFIX)
}
