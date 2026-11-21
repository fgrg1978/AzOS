// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A module loaded into the kernel (Kconfig placement `d`): the [`Platform`]
//! a ring-0 [`crate::Host`] runs on.
//!
//! The same `.az` as in ring 3 and the same checks: the kernel's verdict on
//! the file bytes (module key, key role, rollback floor) before any byte of
//! it is parsed, then the note, the kit ABI, the imports and the grants
//! ([`crate::admit`] at [`place::KERNEL`]). The module runs in a slot of the
//! kernel's module pool with its text and data as far apart as the record
//! binds them, so the relocated text is the bound one byte for byte, and its
//! kit stubs then become direct branches to the kernel's kit functions.
//!
//! W^X: the slot is read-write and never executable while the text is
//! relocated and its stubs written; only then is the text flipped to
//! read-execute ([`Kernel::seal`]), and no byte of it is written again until
//! it is unsealed at unload, after its grants were taken back.
//!
//! [`place::KERNEL`]: azos_drvkit::az::place::KERNEL

use azos_drvkit::az::{Grant, NAME_MAX};

use crate::host::{Platform, GRANTS_MAX, SLOTS};
use crate::Refusal;

/// What the kernel gives a ring-0 module host.
pub trait Kernel {
    /// The verdict `DOMAIN_MODULE_VERIFY` gives the bytes of `file` named
    /// `name` (signature by a module key, no other role's key, the rollback
    /// floor of its signed name): its epoch. A refusal is recorded here.
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Result<u32, Refusal>;
    /// Raise the floor of `name` to `epoch`, now that it runs.
    fn raise_floor(&mut self, name: &[u8], epoch: u32) -> bool;
    /// Slot `slot` of the module pool: its address and bytes, mapped
    /// read-write and not executable while nothing in it is sealed.
    fn slot(&mut self, slot: usize) -> Option<(u64, u64)>;
    /// The text and data regions `(base, len)` of a slot, to write into;
    /// `None` when either is sealed or outside the pool.
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])>;
    /// `[at, at + len)` from read-write to read-execute, every CPU's TLB and
    /// instruction fetch made to see it.
    fn seal(&mut self, at: u64, len: u64) -> bool;
    /// `[at, at + len)` back to read-write and not executable, every CPU's
    /// TLB made to see it.
    fn unseal(&mut self, at: u64, len: u64);
    /// Zero `[at, at + len)` (unsealed).
    fn clear(&mut self, at: u64, len: u64);
    /// The address of the kernel's kit function `name`.
    fn kit(&mut self, name: &[u8]) -> Option<u64>;
    /// Bind the grants `caps` asks for into `out`: their count.
    fn bind(&mut self, caps: u32, out: &mut [Grant; GRANTS_MAX]) -> Option<usize>;
    /// Take back the grants `caps`: no kit call of the module reaches the
    /// device any more.
    fn revoke(&mut self, caps: u32);
    /// Call the entry at `addr` with `grants`.
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32;
    /// The build defences the kernel has, which its modules must have too.
    fn hardening(&self) -> u8;
}

/// The ring-0 platform over `K`.
pub struct Ring0<K: Kernel> {
    pub kernel: K,
    token: u64,
    /// The verified module's name and epoch, until its text is sealed.
    pending: Option<([u8; NAME_MAX], usize, u32)>,
    /// The text ranges sealed now.
    sealed: [Option<(u64, u64)>; SLOTS],
    /// The next `map` is a text region (the host maps text, then data).
    next_is_text: bool,
}

impl<K: Kernel> Ring0<K> {
    pub const fn new(kernel: K) -> Self {
        Ring0 { kernel, token: 0, pending: None, sealed: [None; SLOTS], next_is_text: false }
    }

    /// Is any text sealed (executable) now?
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
        // The floor rises once the text runs, as MAP_X raises it in ring 3.
        let _ = self.kernel.raise_floor(&name[..n], epoch);
        true
    }

    fn unmap(&mut self, at: u64, len: u64) {
        if let Some(s) = self.sealed.iter_mut().find(|s| **s == Some((at, len))) {
            self.kernel.unseal(at, len);
            *s = None;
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
