// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native driver modules (`.az`).
//!
//! A `.az` file is an `RSIG` of kind [`RsigKind::Module`] followed by its
//! payload, one ELF64 `ET_REL` object built for ring 3. The signature is the
//! module's only root of trust: the kernel checks it ([`kernel_verdict`]) in
//! `DOMAIN_MODULE_VERIFY` before it grants the one-shot token that lets the
//! host make the module's text executable, so a new or changed module needs
//! no kernel rebuild. Nothing of a module is ever parsed before that check.
//!
//! The ring-3 host's half (feature `host`) is [`admit`] (the note, the kit
//! ABI, the imports and the grants), [`load`] (relocation against the kit's
//! table only) and [`Host`], the lifecycle a module goes through while the
//! host runs: load, unload and replace.

#![no_std]
#![forbid(unsafe_code)]

use azos_crypto::sha256::Digest;
use azos_crypto::sig::{Rsig, RsigKind, TrustedKeys};

#[cfg(feature = "host")]
mod admit;
#[cfg(feature = "host")]
mod host;
#[cfg(feature = "host")]
pub use admit::{admit, load, Admitted};
#[cfg(feature = "host")]
pub use host::{Host, Platform, Running, SLOTS};
#[cfg(feature = "host")]
mod placement;
#[cfg(feature = "host")]
pub use placement::auto;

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
    /// The kernel refused the module (`DOMAIN_MODULE_VERIFY`).
    KernelRefused,
    /// The payload is not a relocatable object for this ISA, or the loader
    /// refused one of its sections, symbols or relocations.
    Object,
    /// No `.note.azos.module`, or a malformed one.
    Note,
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
    /// The module does not fit its slot of the module window.
    Window,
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

/// The kernel's verdict on a module whose first bytes are `head` (at least
/// the `RSIG`), `len` bytes in all, and whose payload hashes to `digest`:
/// is it a module signed by a key in `keys`? The kernel hashes the payload
/// from the caller's memory itself, so it never holds the whole file.
pub fn kernel_verdict<K: TrustedKeys + ?Sized>(head: &[u8], len: u64, digest: &Digest, keys: &K) -> Result<(), Refusal> {
    let sig = Rsig::parse(head).ok_or(Refusal::Unsigned)?;
    if (sig.wire_len() as u64).checked_add(sig.payload_size as u64) != Some(len) {
        return Err(Refusal::Unsigned);
    }
    let checked = !cfg!(feature = "signature-unchecked-canary");
    if keys.is_empty() || (checked && !sig.verify(keys, RsigKind::Module, digest)) {
        return Err(Refusal::BadSignature);
    }
    Ok(())
}

/// [`kernel_verdict`] over a whole file in memory: the payload, when the
/// file is a module signed by a key in `keys`. What a host test and a tool
/// check a module with.
pub fn verify<'a, K: TrustedKeys + ?Sized>(file: &'a [u8], keys: &K) -> Result<&'a [u8], Refusal> {
    let (sig, payload) = split(file)?;
    kernel_verdict(&file[..sig.wire_len()], file.len() as u64, &azos_crypto::sha256::sha256(payload), keys)?;
    Ok(payload)
}

/// Is `name` a module's file name (non-empty stem, [`SUFFIX`])?
pub fn is_module_name(name: &[u8]) -> bool {
    name.len() > SUFFIX.len() && name.ends_with(SUFFIX)
}
