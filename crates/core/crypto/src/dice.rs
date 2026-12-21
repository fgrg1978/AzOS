// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two identities from the board seed's DICE-use key, on separate labels.
//!
//! The **link identity** ([`LinkIdentity`]) has no stages. It is the key peers
//! pin, so it must not move when the kernel, the configuration, the topology
//! or an OTA update does, and it must not depend on the topology that carries
//! the pins (`CAPS.TOM` is a measured stage, and holds every `noise_pk`):
//!
//! ```text
//! node_static_key = HKDF-SHA256(salt = service name, ikm = DICE-use key,
//!                               info = "azos-dice node static key v2")
//! ```
//!
//! The **measured chain** ([`Cdi`]) starts from an independent root and takes
//! one layer per measured boot stage. It is for attestation and sealing
//! ([`Cdi::key_for`]), never for the pinned key: another kernel, configuration
//! or topology is another chain, so a value derived from it identifies a boot,
//! not a node.
//!
//! The **service name** is the shipped image's row name; for a packaged image
//! the kernel hashes the package owner and row name under a distinct label. A new version of a service (another image digest under the same
//! name) keeps its key, so the `noise_pk` a topology pins in a `[peer.NAME]`
//! row survives an update; another service gets another key. Which images may
//! ask is the caller's check (`link_key.rs`: the image digest must be bound to
//! a row). The holder of `READ` on the `linkkey` endpoint is handed a
//! Diffie-Hellman result under the key of its own service, never the key.
//!
//! An empty name has no identity: [`LinkIdentity::node_static_key`] refuses it rather than
//! derive the key every unnamed image would share.

use crate::board_seed::{self, Use};
use crate::ct::secure_zero;
use crate::hkdf;

pub const KEY_LEN: usize = 32;
/// Label of the link identity's per-service key. No stage and no chain value is ever an input to it.
pub const LINK_KEY_INFO: &[u8] = b"azos-dice node static key v2";
const CHAIN_ROOT_INFO: &[u8] = b"azos-dice measured chain root v1";
const CDI_INFO: &[u8] = b"azos-dice cdi v1";
const ATTESTATION_INFO: &[u8] = b"azos-dice attestation key v1";
const SEALING_INFO: &[u8] = b"azos-dice sealing key v1";

/// `how` of the kernel stage: the build ID the linker embeds.
pub const HOW_BUILD_ID: u64 = 0;
/// `how` of the kernel stage: a hash of the live text.
pub const HOW_LIVE_TEXT: u64 = 1;
/// `how` of the kernel stage: the image ID stamped after the link.
pub const HOW_IMAGE_ID: u64 = 2;

/// What the kernel stage measures, and how it was chosen: the stamped image ID, else the build ID, else the live text.
pub fn kernel_measurement(
    image_id: [u8; KEY_LEN],
    build_id: impl FnOnce() -> Option<[u8; KEY_LEN]>,
    text_hash: impl FnOnce() -> [u8; KEY_LEN],
) -> ([u8; KEY_LEN], u64) {
    if image_id != [0; KEY_LEN] {
        (image_id, HOW_IMAGE_ID)
    } else if let Some(id) = build_id() {
        (id, HOW_BUILD_ID)
    } else {
        (text_hash(), HOW_LIVE_TEXT)
    }
}

/// One measured stage in execution order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasureEvent {
    /// The one-byte layer ID appended verbatim to the CDI label.
    pub stage: u8,
    /// Full SHA-256 measurement. All zeros denotes a missing measurement.
    pub digest: [u8; KEY_LEN],
    /// Stage-specific measurement method from the boot log. Informational only.
    pub how: u64,
}

/// What a key derived from the measured chain is for. Each role has its own label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainRole {
    /// Evidence of which boot this is.
    Attestation,
    /// A key only this boot's measured state can derive again.
    Sealing,
}

impl ChainRole {
    const fn info(self) -> &'static [u8] {
        match self {
            ChainRole::Attestation => ATTESTATION_INFO,
            ChainRole::Sealing => SEALING_INFO,
        }
    }
}

/// The key peers pin: the board seed's DICE-use key, with no stage. Wiped on drop.
pub struct LinkIdentity([u8; KEY_LEN]);

impl Drop for LinkIdentity {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

impl LinkIdentity {
    /// From the provisioned board seed; `None` without one.
    pub fn from_board_seed(seed: &[u8; KEY_LEN]) -> Option<Self> {
        let mut dice_key = board_seed::derive(seed, Use::Dice)?;
        let identity = Self(dice_key);
        secure_zero(&mut dice_key);
        Some(identity)
    }

    /// The static X25519 private key of the service `service`; `None` for an empty name.
    pub fn node_static_key(&self, service: &[u8]) -> Option<[u8; KEY_LEN]> {
        if service.is_empty() {
            return None;
        }
        let mut key = Self([0; KEY_LEN]);
        hkdf::hkdf(service, &self.0, LINK_KEY_INFO, &mut key.0).then_some(())?;
        Some(key.0)
    }
}

/// Secret chain state. Replacing a layer or dropping the chain erases its CDI.
pub struct Cdi([u8; KEY_LEN]);

impl Drop for Cdi {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

impl Cdi {
    /// Layer zero of the measured chain, independent of the link identity.
    pub fn chain_root(seed: &[u8; KEY_LEN]) -> Option<Self> {
        let mut dice_key = board_seed::derive(seed, Use::Dice)?;
        let mut root = Self([0; KEY_LEN]);
        let ok = hkdf::hkdf(&[], &dice_key, CHAIN_ROOT_INFO, &mut root.0);
        secure_zero(&mut dice_key);
        ok.then_some(root)
    }

    /// Borrow the current CDI for verification. The value is secret at every layer.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn derive_into(&self, salt: &[u8], info: &[u8], out: &mut Self) -> Option<()> {
        hkdf::hkdf(salt, &self.0, info, &mut out.0).then_some(())
    }

    /// Advance one measured stage. A missing measurement leaves the current CDI intact.
    pub fn extend(&mut self, event: &MeasureEvent) -> Option<()> {
        if event.digest == [0; KEY_LEN] {
            return None;
        }
        let mut info = [0; CDI_INFO.len() + 1];
        info[..CDI_INFO.len()].copy_from_slice(CDI_INFO);
        info[CDI_INFO.len()] = event.stage;
        let mut next = Self([0; KEY_LEN]);
        self.derive_into(&event.digest, &info, &mut next)?;
        secure_zero(&mut self.0);
        self.0.copy_from_slice(&next.0);
        Some(())
    }

    /// A key for `role` bound to `context` (what it is used for) and to every stage so far. An empty `context` has none.
    pub fn key_for(&self, role: ChainRole, context: &[u8]) -> Option<[u8; KEY_LEN]> {
        if context.is_empty() {
            return None;
        }
        let mut key = Self([0; KEY_LEN]);
        self.derive_into(context, role.info(), &mut key)?;
        Some(key.0)
    }
}

/// Replay the log from the raw board seed. An empty log returns the chain root.
pub fn chain_replay(events: &[MeasureEvent], seed: &[u8; KEY_LEN]) -> Option<Cdi> {
    let mut cdi = Cdi::chain_root(seed)?;
    for event in events {
        cdi.extend(event)?;
    }
    Some(cdi)
}

/// The kernel link-key endpoint already holds the board seed's DICE-use key.
/// A missing key or an empty service name yields no identity.
pub fn node_static_key(dice_key: &[u8; KEY_LEN], service: &[u8]) -> Option<[u8; KEY_LEN]> {
    if *dice_key == [0; KEY_LEN] {
        return None;
    }
    LinkIdentity(*dice_key).node_static_key(service)
}
