// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lifecycle of a module in its ring-3 host: load, unload, replace.
//!
//! The host's module window is split into [`SLOTS`] equal slots; a running
//! module holds one, and a replacement is prepared in the other while the old
//! one still runs. Every failure leaves nothing of the failed module mapped
//! and nothing of it granted, and a failed replace leaves the old module
//! running untouched.

use azos_drvkit::az::{self, Grant};
use azos_lx_loader::Isa;

use crate::binding::text_matches;
use crate::{admit, load, place, split, Refusal};

/// Slots of the module window: the running module's and its replacement's.
pub const SLOTS: usize = crate::binding::SLOTS;
/// Most grants one module is bound.
pub const GRANTS_MAX: usize = 4;
/// Most exports a host looks up in one module besides its entry.
pub const EXPORTS_MAX: usize = 8;

/// What the host process provides: the kernel's two module calls, its own
/// memory, its kit functions and the grants of its topology row.
pub trait Platform {
    /// `DOMAIN_MODULE_VERIFY`: the kernel's one-shot token for these file
    /// bytes, or `None` when the kernel refused them.
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Option<u64>;
    /// Map `len` bytes of fresh read-write memory at exactly `at`.
    fn map(&mut self, at: u64, len: u64) -> bool;
    /// The mapped text and data regions `(base, len)`, to copy into.
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])>;
    /// `DOMAIN_MODULE_MAP_X`: `[at, at + len)` read-write to read-execute.
    fn map_x(&mut self, token: u64, at: u64, len: u64) -> bool;
    /// Unmap and free `[at, at + len)`.
    fn unmap(&mut self, at: u64, len: u64);
    /// The host's address of the kit function `name`.
    fn kit(&mut self, name: &[u8]) -> Option<u64>;
    /// Bind the grants `caps` asks for, writing them to `out`: their count,
    /// or `None` when one cannot be bound now.
    fn bind(&mut self, caps: u32, out: &mut [Grant; GRANTS_MAX]) -> Option<usize>;
    /// Take back the grants `caps`: the device is quiesced and no handle of
    /// them reaches it any more.
    fn revoke(&mut self, caps: u32);
    /// Call the module's entry at `addr` with `grants`.
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32;
}

/// The module a host runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub note: az::Note,
    pub slot: usize,
    pub text: (u64, u64),
    pub data: (u64, u64),
    pub entry: u64,
    exports: [u64; EXPORTS_MAX],
}

impl Running {
    /// The address of the `i`th export the load asked for.
    pub fn export(&self, i: usize) -> Option<u64> {
        self.exports.get(i).copied().filter(|&a| a != 0)
    }
}

/// A ring-3 host of one module at a time.
pub struct Host<P: Platform> {
    pub platform: P,
    isa: Isa,
    held: u32,
    window: (u64, u64, u64),
    running: Option<Running>,
}

impl<P: Platform> Host<P> {
    /// A host on `platform` for modules of `isa`, holding the grants `held`,
    /// with the module window `[base, base + size)` of `page`-byte pages.
    pub const fn new(platform: P, isa: Isa, held: u32, base: u64, size: u64, page: u64) -> Self {
        Host { platform, isa, held, window: (base, size, page), running: None }
    }

    /// The module running now.
    pub fn running(&self) -> Option<&Running> {
        self.running.as_ref()
    }

    /// Load `file` (named `name`) into an idle host and enter it. `exports`
    /// are the symbols the host calls besides the entry; a module that lacks
    /// one is refused.
    pub fn load(&mut self, file: &[u8], name: &[u8], exports: &[&[u8]]) -> Result<&Running, Refusal> {
        if self.running.is_some() {
            return Err(Refusal::Busy);
        }
        let r = self.prepare(file, name, 0, exports)?;
        self.activate(r)
    }

    /// Unload the running module: its grants are taken back first, then its
    /// regions are unmapped and freed.
    pub fn unload(&mut self) -> Result<(), Refusal> {
        let r = self.running.take().ok_or(Refusal::Idle)?;
        self.platform.revoke(r.note.caps);
        self.teardown(&r);
        Ok(())
    }

    /// Replace the running module with `file`: the new one is verified,
    /// admitted, relocated and made executable in the other slot while the
    /// old one still runs; only then is the old one unloaded and the new one
    /// entered. A refusal up to that point leaves the old module running.
    pub fn replace(&mut self, file: &[u8], name: &[u8], exports: &[&[u8]]) -> Result<&Running, Refusal> {
        let old = self.running.ok_or(Refusal::Idle)?;
        if cfg!(feature = "replace-unloads-first-canary") {
            self.unload()?;
        }
        let new = self.prepare(file, name, (old.slot + 1) % SLOTS, exports)?;
        if self.running.is_some() {
            self.unload()?;
        }
        self.activate(new)
    }

    fn prepare(&mut self, file: &[u8], name: &[u8], slot: usize, exports: &[&[u8]]) -> Result<Running, Refusal> {
        if exports.len() > EXPORTS_MAX {
            return Err(Refusal::Entry);
        }
        // The kernel judges the bytes before this process parses any of them.
        let token = self.platform.verify(file, name).ok_or(Refusal::KernelRefused)?;
        let (_, payload) = split(file)?;
        let (binding, obj) = crate::bound(payload)?;
        let adm = admit(obj, self.isa, az::place::RING3, self.held)?;
        let stem = name.strip_suffix(crate::SUFFIX);
        if stem != Some(adm.note.name()) || stem != Some(binding.name()) {
            return Err(Refusal::Name);
        }
        // The kernel makes executable only the text the record names for this
        // slot; a module bound for another window or page size stops here.
        let (text, data) = place(&adm, self.window, slot)?;
        let bound = binding.slots[slot];
        if u64::from(binding.page) != self.window.2 || (bound.text, bound.text_len, bound.data) != (text.0, text.1, data.0) {
            return Err(Refusal::Binding);
        }
        let mut r = Running { note: adm.note, slot, text, data, entry: 0, exports: [0; EXPORTS_MAX] };
        if text.1 != 0 && !self.platform.map(text.0, text.1) {
            return Err(Refusal::Map);
        }
        if !self.platform.map(data.0, data.1) {
            self.unmap(text);
            return Err(Refusal::Map);
        }
        let mut kit = [0u64; az::SYMBOLS.len()];
        for (a, s) in kit.iter_mut().zip(az::SYMBOLS) {
            *a = self.platform.kit(s.name.as_bytes()).unwrap_or(0);
        }
        let mut resolve = |n: &[u8]| az::SYMBOLS.iter().position(|s| s.name.as_bytes() == n).map(|i| kit[i]).filter(|&a| a != 0);
        let loaded = match self.platform.regions(text, data) {
            Some((t, d)) => load(&adm, &mut *t, text.0, d, data.0, &mut resolve)
                .and_then(|l| if text_matches(&bound, &azos_crypto::sha256::sha256(t)) { Ok(l) } else { Err(Refusal::Binding) }),
            None => Err(Refusal::Map),
        };
        let found = loaded.and_then(|(l, entry)| {
            r.entry = entry;
            for (slot, name) in r.exports.iter_mut().zip(exports) {
                *slot = l.symbol(name).ok_or(Refusal::Entry)?;
            }
            Ok(())
        });
        let executable = found.and_then(|()| {
            if text.1 == 0 || self.platform.map_x(token, text.0, text.1) { Ok(()) } else { Err(Refusal::Map) }
        });
        if let Err(e) = executable {
            self.teardown(&r);
            return Err(e);
        }
        Ok(r)
    }

    fn activate(&mut self, r: Running) -> Result<&Running, Refusal> {
        let mut grants = [Grant { kind: 0, handle: 0 }; GRANTS_MAX];
        let Some(n) = self.platform.bind(r.note.caps, &mut grants) else {
            self.teardown(&r);
            return Err(Refusal::NotGranted(r.note.caps));
        };
        if self.platform.enter(r.entry, &grants[..n.min(GRANTS_MAX)]) != 0 {
            self.platform.revoke(r.note.caps);
            self.teardown(&r);
            return Err(Refusal::Entry);
        }
        Ok(self.running.insert(r))
    }

    fn unmap(&mut self, (at, len): (u64, u64)) {
        if len != 0 {
            self.platform.unmap(at, len);
        }
    }

    fn teardown(&mut self, r: &Running) {
        self.unmap(r.text);
        if !cfg!(feature = "unload-keeps-data-canary") {
            self.unmap(r.data);
        }
    }
}
