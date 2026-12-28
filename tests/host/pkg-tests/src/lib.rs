// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of signed application packages (`crates/core/pkg`, plan D14).
//!
//! Three buckets, as everywhere in this tree. Tests that DISCRIMINATE a check
//! say which canary turns them red (`Cargo.toml` lists the features); tests
//! that do not discriminate one (shape, round trips) say nothing.

#![cfg(test)]

#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

use azos_pkg::container::{key_id, HEADER_LEN};
use azos_pkg::{admit, verify, Device, HwClass, Refusal, SigAlg};
use azos_topology::emit::{emit_caps, emit_sched};
use azos_topology::{parse_caps, parse_sched, Binding, Topology};
use ed25519_dalek::{Signer, SigningKey};

extern crate alloc;

#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;
mod api;
mod auditor;
mod required;
mod row_keys;
mod step_registry;
#[macro_use]
#[path = "../../fs-tests/src/blk_units.rs"]
mod blk_units;
mod apply;
mod azvol_mount;
mod binding;
mod build;
mod calls;
mod cases;
mod deferred;
mod format;
mod fuzz_entry;
mod index;
mod loader_admit;
mod python;
mod refusal_table;
mod rows_version;
mod service;
mod service_owner;
mod set_rows;
mod tftp_source;
mod tool;
mod update;
mod upgrade;
mod volume_key;

pub use build::*;

/// The signing key of the package author the device admits.
pub fn author() -> SigningKey {
    SigningKey::from_bytes(&[0xA1; 32])
}

/// A key the device does not admit.
pub fn stranger() -> SigningKey {
    SigningKey::from_bytes(&[0xB2; 32])
}

/// The topology key (the device owner's): signs CAPS.TOM, so the signer table.
pub fn owner() -> SigningKey {
    SigningKey::from_bytes(&[0x5a; 32])
}

/// The path, on the installer's volume, of the index slot of the signer holding `key`.
pub fn slot_path(key: &SigningKey) -> Vec<u8> {
    let id = key_id(SigAlg::Ed25519 as u16, key.verifying_key().as_bytes());
    [&b"/fat/PKG/"[..], &azos_pkg::index::slot_name(&id)[..]].concat()
}

/// A `.SIG` sidecar (the `DSIG` of `azos_crypto::sig`) signing `msg` with `key`.
pub fn dsig(key: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let mut v = b"DSIG".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&key.sign(msg).to_bytes());
    v
}

/// `[signer.acme]` for `key`, with a ceiling.
pub fn signer_text(name: &str, key: &SigningKey, extra: &str) -> String {
    let id = key_id(SigAlg::Ed25519 as u16, key.verifying_key().as_bytes());
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("[signer.{name}]\nkey_id = \"{hex}\"\n{extra}")
}

/// The ceiling the well-behaved fixtures run under.
pub const CEILING: &str = "mem_pages_max = 64\nwarrants = [\"endpoint:endpoint.acme\", \"memobj:stream.\"]\n";

/// The device's text: the built-in topology as CAPS.TOM + SCHED.TOM, the first
/// with `signers` appended. Owned by the test, so rows and signers borrow it.
pub struct Device0 {
    pub caps: String,
    pub sched: String,
}

impl Device0 {
    pub fn with_signers(signers: &str) -> Self {
        Self::bound(signers, None, None)
    }

    /// [`Device0::with_signers`], the topology bound to `device` and numbered `counter`.
    pub fn bound(signers: &str, device: Option<[u8; 16]>, counter: Option<u64>) -> Self {
        let mut t = Box::new(Topology::empty());
        azos_topology::fill_default_minimal(&mut t);
        let mut sched = String::new();
        emit_sched(&t, &mut sched).unwrap();
        let mut b = Binding { sched_sha256: Some(azos_crypto::sha256::sha256(sched.as_bytes())), ..Binding::default() };
        if device.is_some() || counter.is_some() {
            b.format = azos_topology::emit::EMIT_FORMAT;
            b.device = device;
            b.counter = counter;
        }
        let mut caps = String::new();
        emit_caps(&t, &b, &mut caps).unwrap();
        caps.push('\n');
        caps.push_str(signers);
        Self { caps, sched }
    }

    /// The device as the installer sees it: the topology its signed files hold.
    pub fn topology(&self) -> Box<Topology<'_>> {
        let mut t = Box::new(Topology::empty());
        parse_sched(self.sched.as_bytes(), &mut t).expect("SCHED.TOM");
        parse_caps(self.caps.as_bytes(), &mut t).expect("CAPS.TOM");
        t
    }
}

/// The interfaces this fixture device serves.
pub const API: &[(&str, u32)] = &[("Names", 1), ("Decisions", 2)];

pub fn device() -> Device<'static> {
    Device { hwclass: HwClass::Sbc, abi: azos_abi::ABI_VERSION, epoch_floor: 0, api: API, floor: None }
}

/// Verify then admit, as the installer does, returning the first refusal.
pub fn install(bytes: &[u8], dev0: &Device0) -> Result<azos_pkg::Admitted, Refusal> {
    let mut topo = dev0.topology();
    let v = verify(bytes, &topo)?;
    admit(&v, v.pkg.rows, &mut topo, &device())
}

/// The reserved tail in RAM, with a write budget: after `budget` sector writes the
/// next one fails (a power cut), landing only `tear` bytes of itself when set.
pub struct RamTail {
    pub sectors: std::cell::RefCell<Vec<[u8; 512]>>,
    pub budget: std::cell::Cell<Option<usize>>,
    pub tear: std::cell::Cell<Option<usize>>,
    pub unreadable: std::cell::RefCell<Vec<usize>>,
    pub flush_fails: std::cell::Cell<bool>,
    pub no_store: std::cell::Cell<bool>,
    pub provisioned: std::cell::Cell<bool>,
}

impl RamTail {
    pub fn new(sectors: usize) -> Self {
        RamTail {
            sectors: std::cell::RefCell::new(vec![[0u8; 512]; sectors]),
            budget: Default::default(),
            tear: Default::default(),
            unreadable: Default::default(),
            flush_fails: Default::default(),
            no_store: Default::default(),
            provisioned: Default::default(),
        }
    }
}

impl azos_pkg::index::Tail for &RamTail {
    fn writable(&self) -> bool {
        !self.no_store.get()
    }
    fn read(&self, sector: usize, out: &mut [u8; 512]) -> bool {
        if self.unreadable.borrow().contains(&sector) {
            return false;
        }
        *out = self.sectors.borrow()[sector];
        true
    }
    fn write(&self, sector: usize, data: &[u8; 512]) -> bool {
        match self.budget.get() {
            Some(0) => {
                if let Some(k) = self.tear.get() {
                    self.sectors.borrow_mut()[sector][..k].copy_from_slice(&data[..k]);
                }
                false
            }
            b => {
                self.budget.set(b.map(|n| n - 1));
                self.sectors.borrow_mut()[sector] = *data;
                true
            }
        }
    }
    fn flush(&self) -> bool {
        !self.flush_fails.get()
    }
    fn provisioned(&self) -> bool {
        self.provisioned.get()
    }
}
