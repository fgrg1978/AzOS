// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-0 [`Platform`] (placement `d`). The kernel's verdict on the file comes before any parse, then the same checks as ring 3. Relocated text matches the binding byte for byte, and the kit stubs become direct branches.
//! W^X: a slot stays read-write, and not executable, until [`Kernel::seal`]. Nothing is written after that until unseal at unload, and unseal waits until the grants are back.

use azos_drvkit::az::{Grant, NAME_MAX};

use crate::host::{Platform, GRANTS_MAX, SLOTS};
use crate::Refusal;

pub trait Kernel {
    /// Epoch from `DOMAIN_MODULE_VERIFY` on `file` named `name`. A module key, not another role's key, and an epoch at or above the rollback floor. A refusal is recorded here.
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Result<u32, Refusal>;
    /// Raise the rollback floor of `name` to `epoch`, once this module's entry has returned success. `false` when the store could not keep it: the kernel records that.
    fn raise_floor(&mut self, name: &[u8], epoch: u32) -> bool;
    /// Pool slot `slot`. Mapped read-write and not executable while nothing in it is sealed.
    fn slot(&mut self, slot: usize) -> Option<(u64, u64)>;
    /// Text and data `(base, len)` to write. `None` if either range is sealed or falls outside the pool.
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])>;
    /// `[at, at + len)` from read-write to read-execute. Every CPU's TLB and instruction fetch have to see the new mapping.
    fn seal(&mut self, at: u64, len: u64) -> bool;
    /// `[at, at + len)` back to read-write and not executable. Every CPU's TLB has to see it.
    fn unseal(&mut self, at: u64, len: u64);
    /// Zero `[at, at + len)`. The range is already unsealed.
    fn clear(&mut self, at: u64, len: u64);
    fn kit(&mut self, name: &[u8]) -> Option<u64>;
    /// Bind the grants `caps` asks for into `out`, and return their count.
    fn bind(&mut self, caps: u32, out: &mut [Grant; GRANTS_MAX]) -> Option<usize>;
    /// Take back the grants `caps`. After this, no kit call from the module reaches the device.
    fn revoke(&mut self, caps: u32);
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32;
    /// Hardening bits the kernel has. A module loaded here needs the same bits.
    fn hardening(&self) -> u8;
    /// Whether a module whose floor could not be kept is stopped (the posture), or runs with a record and a sticky mark.
    fn strict_floor(&self) -> bool;
}

pub struct Ring0<K: Kernel> {
    pub kernel: K,
    token: u64,
    /// Name and epoch from verify, held until this text is sealed.
    pending: Option<([u8; NAME_MAX], usize, u32)>,
    sealed: [Option<(u64, u64)>; SLOTS],
    /// The name and epoch of each sealed text whose entry has not returned success yet, by sealed slot.
    awaiting: [Option<([u8; NAME_MAX], usize, u32)>; SLOTS],
    /// The host maps text, then data, so the next `map` is the text.
    next_is_text: bool,
}

impl<K: Kernel> Ring0<K> {
    pub const fn new(kernel: K) -> Self {
        Ring0 { kernel, token: 0, pending: None, sealed: [None; SLOTS], awaiting: [None; SLOTS], next_is_text: false }
    }

    pub fn any_sealed(&self) -> bool {
        self.sealed.iter().any(Option::is_some)
    }

    fn in_pool(&mut self, at: u64, len: u64) -> bool {
        (0..SLOTS).any(|i| self.kernel.slot(i).is_some_and(|(b, n)| at >= b && at.checked_add(len).is_some_and(|e| e <= b + n)))
    }
}

impl<K: Kernel> Platform for Ring0<K> {
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Option<u64> {
        let epoch = self.kernel.verify(file, name).ok()?;
        let stem = name.strip_suffix(crate::SUFFIX)?;
        let mut n = [0u8; NAME_MAX];
        n.get_mut(..stem.len())?.copy_from_slice(stem);
        self.token = self.token.wrapping_add(1).max(1);
        self.pending = Some((n, stem.len(), epoch));
        self.next_is_text = true;
        Some(self.token)
    }

    fn base(&mut self, slot: usize, text: u64, span: u64) -> Option<u64> {
        let (at, len) = self.kernel.slot(slot)?;
        // Canary: the module is placed where the record binds it, not in the pool.
        if cfg!(feature = "ring0-bound-base-canary") {
            return Some(text);
        }
        (span <= len).then_some(at)
    }

    fn map(&mut self, at: u64, len: u64) -> bool {
        let text = core::mem::replace(&mut self.next_is_text, false);
        // Canary: the text is executable before it is written.
        if text && cfg!(feature = "ring0-exec-early-canary") {
            return self.kernel.seal(at, len);
        }
        self.in_pool(at, len)
    }

    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])> {
        self.kernel.regions(text, data)
    }

    fn map_x(&mut self, token: u64, at: u64, len: u64) -> bool {
        let Some((name, n, epoch)) = self.pending.take().filter(|_| token == self.token && token != 0) else {
            return false;
        };
        let Some(free) = self.sealed.iter().position(Option::is_none) else { return false };
        if !self.in_pool(at, len) || !self.kernel.seal(at, len) {
            return false;
        }
        self.sealed[free] = Some((at, len));
        self.awaiting[free] = Some((name, n, epoch));
        true
    }

    fn started(&mut self, text: u64) -> bool {
        let Some(i) = self.sealed.iter().position(|s| s.is_some_and(|(at, _)| at == text)) else { return false };
        let Some((name, n, epoch)) = self.awaiting[i].take() else { return false };
        self.kernel.raise_floor(&name[..n], epoch)
    }

    fn strict_floor(&self) -> bool {
        self.kernel.strict_floor()
    }

    fn unmap(&mut self, at: u64, len: u64) {
        if let Some(i) = self.sealed.iter().position(|s| *s == Some((at, len))) {
            self.kernel.unseal(at, len);
            self.sealed[i] = None;
            self.awaiting[i] = None;
        }
        self.kernel.clear(at, len);
    }

    fn kit(&mut self, name: &[u8]) -> Option<u64> {
        self.kernel.kit(name)
    }

    fn bind(&mut self, caps: u32, out: &mut [Grant; GRANTS_MAX]) -> Option<usize> {
        self.kernel.bind(caps, out)
    }

    fn revoke(&mut self, caps: u32) {
        // Canary: an unload leaves the module's grants bound.
        if !cfg!(feature = "ring0-unload-keeps-grant-canary") {
            self.kernel.revoke(caps);
        }
    }

    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32 {
        self.kernel.enter(addr, grants)
    }

    fn direct(&self) -> bool {
        true
    }

    fn hardening(&self) -> u8 {
        self.kernel.hardening()
    }
}
