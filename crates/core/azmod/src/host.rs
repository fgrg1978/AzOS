// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 load, unload, and replace. A replacement is prepared in the spare slot while the old module still runs.
//! A failed prepare is unmapped and left ungranted. If replace fails before the swap, the old module keeps running.

use azos_drvkit::az::{self, Grant};
use azos_relobj::Isa;

use crate::binding::text_matches;
use crate::{admit, load, place, split, stubs, Refusal};

/// Slots of the module window: the running module's and its replacement's.
pub const SLOTS: usize = crate::binding::SLOTS;
/// Most grants one module is bound.
pub const GRANTS_MAX: usize = 4;
/// Most exports a host looks up in one module besides its entry.
pub const EXPORTS_MAX: usize = 8;

/// The [`az::hardening`] bits for a build that has landing pads (`pads`), signed returns (`ret_signed`) and retpolines (`thunk`).
/// riscv64 has only the first, aarch64 the first two, x86_64 the first and the last.
pub const fn defences(pads: bool, ret_signed: bool, thunk: bool) -> u8 {
    (pads as u8) * az::hardening::LANDING_PADS
        | (ret_signed as u8) * az::hardening::RETURN_SIGNED
        | (thunk as u8) * az::hardening::INDIRECT_THUNK
}

/// Kernel support for one module: calls, memory, the kit, and the grants on its topology row.
pub trait Platform {
    /// `DOMAIN_MODULE_VERIFY`: a one-shot token for these file bytes, or `None` if the kernel refused them.
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Option<u64>;
    /// Map `len` bytes of fresh read-write memory at exactly `at`.
    fn map(&mut self, at: u64, len: u64) -> bool;
    /// Mapped text and data, each `(base, len)`, to copy the module into.
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])>;
    /// `DOMAIN_MODULE_MAP_X`: `[at, at + len)` read-write to read-execute.
    fn map_x(&mut self, token: u64, at: u64, len: u64) -> bool;
    /// Unmap and free `[at, at + len)`.
    fn unmap(&mut self, at: u64, len: u64);
    fn kit(&mut self, name: &[u8]) -> Option<u64>;
    /// Bind the grants `caps` asks for into `out`. Returns how many, or `None` if one cannot be bound now.
    fn bind(&mut self, caps: u32, out: &mut [Grant; GRANTS_MAX]) -> Option<usize>;
    /// Take back the grants `caps`. The device is quiesced, and no handle of them still reaches it.
    fn revoke(&mut self, caps: u32);
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32;
    /// Where slot `slot` runs: `span` bytes of text and data from the returned address. The record binds the text at `text`.
    /// Ring 3 maps that window and returns `text`. The kernel pool cannot, so it returns its own base.
    /// The bytes match the record only when relocations are relative to the text and its data. The module runs only if they hash to the digest.
    fn base(&mut self, slot: usize, text: u64, span: u64) -> Option<u64> {
        let _ = (slot, span);
        Some(text)
    }
    /// [`az::hardening`] bits a module needs here ([`defences`]): the defences the host's own build has.
    fn hardening(&self) -> u8 {
        0
    }
    /// The entry of the module made executable at `text` returned success: its rollback floor is admitted now, never before, and rises at the boot-good mark. `false` when the floor could not be kept.
    fn started(&mut self, text: u64) -> bool;
    /// Whether a module whose floor could not be kept is stopped (`true`), or runs with a record and a sticky mark.
    fn strict_floor(&self) -> bool;
    /// Whether kit stubs are rewritten as direct branches ([`stubs::direct`]) to [`Platform::kit`], once the text matches its record.
    /// Ring 0 does this, so the jump does not go through a pointer in a writable word.
    fn direct(&self) -> bool {
        false
    }
}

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
    /// Address of export `i` from the load, if the module defined one.
    pub fn export(&self, i: usize) -> Option<u64> {
        self.exports.get(i).copied().filter(|&a| a != 0)
    }
}

/// Host of one module at a time, in ring 3 or in the kernel (`placement`, [`az::place`]).
pub struct Host<P: Platform> {
    pub platform: P,
    isa: Isa,
    placement: u8,
    held: u32,
    window: (u64, u64, u64),
    running: Option<Running>,
    floor_unkept: bool,
}

impl<P: Platform> Host<P> {
    /// Host on `platform` for `isa` modules at `placement` ([`az::place::RING3`] or [`az::place::KERNEL`]), holding grants `held`.
    /// Binding records are computed for the window `[base, base + size)`, in pages of `page` bytes.
    pub const fn new(platform: P, isa: Isa, placement: u8, held: u32, base: u64, size: u64, page: u64) -> Self {
        Host { platform, isa, placement, held, window: (base, size, page), running: None, floor_unkept: false }
    }

    pub fn running(&self) -> Option<&Running> {
        self.running.as_ref()
    }

    /// Set once a module ran whose rollback floor could not be kept, and never cleared: an image that went on past a failed floor store says so until it reboots.
    pub fn floor_unkept(&self) -> bool {
        self.floor_unkept
    }

    /// Load `file` (named `name`) into an idle host and enter it.
    /// `exports` are symbols the host calls besides the entry. A module that lacks one is refused.
    pub fn load(&mut self, file: &[u8], name: &[u8], exports: &[&[u8]]) -> Result<&Running, Refusal> {
        if self.running.is_some() {
            return Err(Refusal::Busy);
        }
        let r = self.prepare(file, name, 0, exports)?;
        self.activate(r)
    }

    /// Unload the running module. Take its grants back first, then unmap and free its regions.
    pub fn unload(&mut self) -> Result<(), Refusal> {
        let r = self.running.take().ok_or(Refusal::Idle)?;
        self.platform.revoke(r.note.caps);
        self.teardown(&r);
        Ok(())
    }

    /// Replace the running module with `file`. The new one is verified, admitted, relocated, and made executable in the other slot while the old one still runs. Only then is the old one unloaded and the new one entered.
    /// A refusal before that swap leaves the old module running.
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
        // The kernel accepts or refuses these bytes before this process parses them.
        let token = self.platform.verify(file, name).ok_or(Refusal::KernelRefused)?;
        let (_, payload) = split(file)?;
        let (binding, obj) = crate::bound(payload)?;
        let adm = admit(obj, self.isa, self.placement, self.held)?;
        let missing = self.platform.hardening() & !adm.note.hardening;
        if missing != 0 && !cfg!(feature = "hardening-ignored-canary") {
            return Err(Refusal::Hardening(missing));
        }
        let stem = name.strip_suffix(crate::SUFFIX);
        if stem != Some(adm.note.name()) || stem != Some(binding.name()) {
            return Err(Refusal::Name);
        }
        // The kernel will execute only the text the record names for this slot. A different window or page size stops here.
        let (bt, bd) = place(&adm, self.window, slot)?;
        let bound = binding.slots[slot];
        if u64::from(binding.page) != self.window.2 || (bound.text, bound.text_len, bound.data) != (bt.0, bt.1, bd.0) {
            return Err(Refusal::Binding);
        }
        let at = self.platform.base(slot, bt.0, bd.0 + bd.1 - bt.0).ok_or(Refusal::Window)?;
        let (text, data) = ((at, bt.1), (at + (bd.0 - bt.0), bd.1));
        let mut r = Running { note: adm.note, slot, text, data, entry: 0, exports: [0; EXPORTS_MAX] };
        if text.1 != 0 && !self.platform.map(text.0, text.1) {
            return Err(Refusal::Map);
        }
        if !self.platform.map(data.0, data.1) {
            self.unmap(text);
            return Err(Refusal::Map);
        }
        let syms = adm.stubs();
        let mut kit = [0u64; crate::admit::TABLE.len()];
        for (a, s) in kit.iter_mut().zip(syms) {
            *a = self.platform.kit(s.name.as_bytes()).unwrap_or(0);
        }
        let mut resolve = |n: &[u8]| syms.iter().position(|s| s.name.as_bytes() == n).map(|i| kit[i]).filter(|&a| a != 0);
        let (isa, ring0, direct) = (self.isa, self.placement == az::place::KERNEL, self.platform.direct());
        let thunked = self.platform.hardening() & az::hardening::INDIRECT_THUNK != 0;
        let found = match self.platform.regions(text, data) {
            Some((t, d)) => load(&adm, &mut *t, text.0, d, data.0, &mut resolve).and_then(|(l, entry)| {
                if !text_matches(&bound, &azos_crypto::sha256::sha256(t)) {
                    return Err(Refusal::Binding);
                }
                r.entry = entry;
                for (slot, name) in r.exports.iter_mut().zip(exports) {
                    *slot = l.symbol(name).ok_or(Refusal::Entry)?;
                }
                // The kernel enters these with an indirect call, so each needs a landing pad.
                let pad = |a: u64| a.checked_sub(text.0).and_then(|o| t.get(o as usize..)).is_some_and(|c| stubs::landing_pad(isa, c));
                if ring0 && !(pad(r.entry) && r.exports[..exports.len()].iter().all(|&a| pad(a))) {
                    return Err(Refusal::Entry);
                }
                if direct {
                    let retpoline = l.symbol(stubs::RETPOLINE_R11);
                    for (i, &target) in kit[..syms.len()].iter().enumerate().filter(|(_, &a)| a != 0) {
                        let off = adm.stub_offset(i).ok_or(Refusal::Window)?;
                        if let Some(code) = stubs::direct(isa, text.0 + off, target, retpoline) {
                            if thunked && stubs::branches_indirectly(isa, &code) {
                                return Err(Refusal::Hardening(az::hardening::INDIRECT_THUNK));
                            }
                            t[off as usize..(off + stubs::STUB_LEN) as usize].copy_from_slice(&code);
                        }
                    }
                }
                Ok(())
            }),
            None => Err(Refusal::Map),
        };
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
        // Canary: the floor rises before the entry runs.
        if cfg!(feature = "floor-before-entry-canary") && r.text.1 != 0 {
            let _ = self.platform.started(r.text.0);
        }
        if self.platform.enter(r.entry, &grants[..n.min(GRANTS_MAX)]) != 0 {
            self.platform.revoke(r.note.caps);
            self.teardown(&r);
            return Err(Refusal::Entry);
        }
        // The floor rises only now, on a started module; a crash before this line leaves it as it was.
        if r.text.1 != 0 && !self.platform.started(r.text.0) && !cfg!(feature = "unkept-floor-ignored-canary") {
            if self.platform.strict_floor() {
                self.platform.revoke(r.note.caps);
                self.teardown(&r);
                return Err(Refusal::Floor);
            }
            self.floor_unkept = true;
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
