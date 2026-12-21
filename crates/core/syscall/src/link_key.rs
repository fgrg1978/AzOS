// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 door onto the companion link's static keys. The key is a reserved tail sector a USB mass-storage export never reports, and the seed stays in the kernel. Refused unless the caller holds an endpoint capability with `READ` that the signed topology granted.
//! `reserved_tail::read` lives in `kernel/src`, above this crate, so the kernel installs the read hook at boot.
//! Every op needs `READ`. `OP_MASK` (`azos_caps::cap::caveat::OP_MASK`, held by `khost::admit` before this server runs) tells holders apart. Unmasked `READ` may call [`Server::link_dh`]: a Diffie-Hellman result, from which neither the seed nor the static private key can be recovered. `READ` masked to [`azos_devif::linkkey::NODE_DH_OPS`] may call only [`Server::node_dh`].
//! The ops are `READ`, not `WRITE`, so containment does not stop them. There is no write path. The key is provisioned at image build, never by a running task. A network-facing task never holds the seed that every node key and every keystore `boot` key derives from.
//! Every consumer gets the seed's key for its own use ([`seed_key`], `azos_crypto::board_seed`), never the seed.
//! The key of [`Server::node_dh`] is `HKDF(the board seed's DICE-use key, name of the caller's service)` (`azos_crypto::dice::LinkIdentity`); neither it nor the seed reaches ring 3 through any op. No boot stage is an input: the topology stage hashes the file that holds the pins, and a pinned key must survive a kernel, configuration, topology or OTA update. The measured chain ([`set_measured_chain`]) gates the op instead: it answers only while the boot's chain is complete. The service is the row the build or an applied package binds the caller's image digest to (a package's, together with its signer and package name), so every version of a service has one key and a pinned `noise_pk` is one service on one board. No recorded measurement is `NOT_READY`; a measurement bound to no row is `DENIED`.

use azos_abi::cap::CapPerms;
use azos_crypto::dice::{Cdi, LinkIdentity};
pub use azos_crypto::board_seed::{self, Use};
use azos_devif::linkkey::KEY_WORDS;
use azos_devif::{outcome, Out};
use azos_sync::SpinLock;
use azos_topology::get as topology;

use crate::khost::Caller;

/// Companion-link PSK length, the same 32 bytes as `azos_crypto::secure_channel::PSK_BYTES` and the reserved-sector record. Restated here because this crate cannot depend on `azos_behavior`.
pub const LINK_KEY_BYTES: usize = 32;

/// Fails closed. A missing hook and a missing or malformed key both return false, and a caller must not tell them apart. Either way the wire is plaintext.
static LINK_KEY_READ_HOOK: SpinLock<Option<fn(&mut [u8; LINK_KEY_BYTES]) -> bool>> =
    SpinLock::new(None);

/// Install the reserved-sector reader. Once, at boot.
pub fn set_link_key_read_hook(f: fn(&mut [u8; LINK_KEY_BYTES]) -> bool) {
    *LINK_KEY_READ_HOOK.lock() = Some(f);
}

/// Swap in `f` and return the previous reader, so a test can put the boot hook back.
pub fn replace_link_key_read_hook(
    f: Option<fn(&mut [u8; LINK_KEY_BYTES]) -> bool>,
) -> Option<fn(&mut [u8; LINK_KEY_BYTES]) -> bool> {
    core::mem::replace(&mut *LINK_KEY_READ_HOOK.lock(), f)
}

/// `false` when no reader is installed. Copy the hook out and drop the lock before it runs. The read waits on the device.
fn read_key_via_hook(key: &mut [u8; LINK_KEY_BYTES]) -> bool {
    let hook = *LINK_KEY_READ_HOOK.lock();
    match hook {
        Some(f) => f(key),
        None => false,
    }
}

/// Final CDI of the measured boot chain from the raw board seed; `None` when the chain is incomplete.
pub type MeasuredChain = fn(&[u8; LINK_KEY_BYTES]) -> Option<Cdi>;

static MEASURED_CHAIN: SpinLock<Option<MeasuredChain>> = SpinLock::new(None);

/// Install the boot chain's CDI source. Once, at boot. Without it, or while it has no complete chain, [`Server::node_dh`] is `NOT_READY`; the chain keys nothing there.
pub fn set_measured_chain(f: MeasuredChain) {
    *MEASURED_CHAIN.lock() = Some(f);
}

/// Run `f` on the raw board seed, wiped afterwards; `None` without a readable seed.
fn with_seed<T>(f: impl FnOnce(&[u8; LINK_KEY_BYTES]) -> Option<T>) -> Option<T> {
    let mut seed = [0u8; LINK_KEY_BYTES];
    let out = if read_key_via_hook(&mut seed) { f(&seed) } else { None };
    wipe(&mut seed);
    out
}

/// The board seed's key for `u`; `None` without a provisioned seed.
pub fn seed_key(u: Use) -> Option<[u8; LINK_KEY_BYTES]> {
    with_seed(|seed| board_seed::derive(seed, u))
}

/// Clear the hooks so a later test sees the uninstalled reader and chain.
#[cfg(test)]
pub fn __link_key_read_hook_clear_for_tests() {
    *LINK_KEY_READ_HOOK.lock() = None;
    *MEASURED_CHAIN.lock() = None;
}

pub struct Server(pub Caller);

impl azos_devif::LinkKey for Server {
    /// `READ` first (a refusal is recorded and nothing is read), then the caller's Domain measurement, then the service its digest is bound to, then the seed and the measured chain. No Domain, no recorded measurement, a missing hook, an absent key, or no complete measured chain is `NOT_READY`; a measurement bound to no row is `DENIED`. The seed and the derived key are wiped before the reply, which is `X25519(key, peer)` only; a low-order `peer` is `BAD_ARGUMENT`.
    fn node_dh(&mut self, peer: [u64; KEY_WORDS]) -> Out<[u64; KEY_WORDS]> {
        if !self.require_read() {
            return Out::err(outcome::DENIED);
        }
        let Some(measurement) = caller_measurement(self.0.tid) else {
            return Out::err(outcome::NOT_READY);
        };
        let Some(profile) = azos_caps::seccomp::image_for_digest(&measurement) else {
            return Out::err(outcome::DENIED);
        };
        let packaged;
        let label: &[u8] = if cfg!(feature = "node-key-by-image-canary") {
            &measurement
        } else if let Some(owner) = azos_caps::seccomp::package_owner(&measurement) {
            packaged = package_service_label(&owner, profile.image);
            &packaged
        } else {
            profile.image.as_bytes()
        };
        let chain = *MEASURED_CHAIN.lock();
        let node_key = |seed: &[u8; LINK_KEY_BYTES]| {
            chain.and_then(|measured| measured(seed))?;
            LinkIdentity::from_board_seed(seed)?.node_static_key(label)
        };
        dh_by(peer, node_key, cfg!(feature = "linkkey-export-canary"))
    }

    /// As [`Server::node_dh`], with the link's static key (derived from the board seed, the same for every caller) and no measurement to ask for.
    fn link_dh(&mut self, peer: [u64; KEY_WORDS]) -> Out<[u64; KEY_WORDS]> {
        if !self.require_read() {
            return Out::err(outcome::DENIED);
        }
        dh_by(peer, |seed| board_seed::derive(seed, Use::RobotStatic), cfg!(feature = "link-key-raw-canary"))
    }

    fn peer_pk(&mut self, node: u32) -> Out<[u64; KEY_WORDS]> {
        if !self.require_read() {
            return Out::err(outcome::DENIED);
        }
        let pin = topology().and_then(|t| t.signed_peer_pin(node));
        pin.map_or_else(|| Out::err(outcome::NO_RESOURCE), |pk| Out::ok(words(pk)))
    }

    /// `READ`, then the key the signed topology's `[peer.companion]` row pins (`Topology::companion_noise_pk`). No topology, no such row, or a row without a key is `NO_RESOURCE`: nothing is pinned and the link does not start. A public key, so nothing to wipe.
    fn companion_pk(&mut self) -> Out<[u64; KEY_WORDS]> {
        if !self.require_read() {
            return Out::err(outcome::DENIED);
        }
        match topology().and_then(|t| t.companion_noise_pk()) {
            Some(pk) => Out::ok(words(&pk)),
            None => Out::err(outcome::NO_RESOURCE),
        }
    }
}

impl Server {
    /// `false` after recording the refusal when the capability lacks `READ`.
    fn require_read(&mut self) -> bool {
        let ok = self.0.allows(CapPerms::READ);
        if !ok {
            self.0.deny(CapPerms::READ);
        }
        ok
    }
}

/// `X25519(key, peer)` for the key `key_of` derives from the raw seed; the seed and the derived key are wiped before the reply. `leak` is the gate canaries' way to hand the key out instead.
fn dh_by(peer: [u64; KEY_WORDS], key_of: impl FnOnce(&[u8; LINK_KEY_BYTES]) -> Option<[u8; LINK_KEY_BYTES]>, leak: bool) -> Out<[u64; KEY_WORDS]> {
    let Some(mut sk) = with_seed(key_of) else {
        return Out::err(outcome::NOT_READY);
    };
    let shared = if leak { Some(sk) } else { azos_crypto::x25519::x25519_checked(&sk, &bytes(&peer)) };
    wipe(&mut sk);
    let Some(mut shared) = shared else {
        return Out::err(outcome::BAD_ARGUMENT);
    };
    let out = words(&shared);
    wipe(&mut shared);
    Out::ok(out)
}

/// The label of a package program's service: its owner (`azos_pkg::service_owner`) and row name, hashed. A name a package gave up is another service under another signer or package name.
pub(crate) fn package_service_label(owner: &[u8; LINK_KEY_BYTES], name: &str) -> [u8; LINK_KEY_BYTES] {
    let mut h = azos_crypto::sha256::Sha256::new();
    h.update(b"azos package service");
    h.update(owner);
    h.update(name.as_bytes());
    h.finalize()
}

/// Record the spawned image's digest so [`Server::node_dh`] can look up the service that owns its node key.
pub fn record_image_measurement(tid: u32, digest: [u8; LINK_KEY_BYTES]) {
    if cfg!(feature = "spawn-measure-skip-canary") {
        return;
    }
    if let Some(key) = azos_sched::tid_domain(tid) {
        azos_sched::domain::set_measurement(key, digest);
    }
}

/// Measurement of the Domain task `tid` runs in. `None` for a task with none, and for a measurement that was never recorded (all zeros).
fn caller_measurement(tid: u32) -> Option<[u8; LINK_KEY_BYTES]> {
    azos_sched::domain::measurement(azos_sched::tid_domain(tid)?).filter(|m| m.iter().any(|&b| b != 0))
}

fn bytes(w: &[u64; KEY_WORDS]) -> [u8; LINK_KEY_BYTES] {
    let mut out = [0u8; LINK_KEY_BYTES];
    for (c, x) in out.chunks_exact_mut(8).zip(w) {
        c.copy_from_slice(&x.to_le_bytes());
    }
    out
}

fn words(key: &[u8; LINK_KEY_BYTES]) -> [u64; KEY_WORDS] {
    let mut out = [0u64; KEY_WORDS];
    for (o, c) in out.iter_mut().zip(key.chunks_exact(8)) {
        *o = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
    }
    out
}

/// Zero key material so the stack does not keep it.
fn wipe(key: &mut [u8; LINK_KEY_BYTES]) {
    for b in key.iter_mut() {
        // SAFETY: `b` is a valid, aligned `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}
