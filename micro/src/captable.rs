// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task's capability table, carved from its grant. A handle is checked for occupancy, generation, kind, then rights. A freed slot keeps its generation. A slot parked at the last generation restarts at once: no warrant names another table's slot. The extension word is the v2 badge. Nothing here writes it.

use azos_abi::cap::{slot_word, CapHandle, CapPerms, CapType};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct CapSlot {
    /// Kind, rights, generation, resource.
    pub hot: u64,
    /// v2 call badge. Unwritten here.
    pub ext: u64,
}

const _: () = assert!(core::mem::size_of::<CapSlot>() == 16, "a capability slot is 128 bits");
const _: () = assert!(core::mem::align_of::<CapSlot>() == 8);

impl CapSlot {
    /// A free slot that has never been granted.
    pub const EMPTY: Self = Self { hot: 0, ext: 0 };
}

/// Why a handle did not resolve.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapError {
    /// No live slot has this handle (null, out of range, freed, or reissued).
    Stale,
    /// The slot holds another kind.
    WrongKind,
    /// The slot lacks a right asked for.
    MissingPerms,
}

/// The table: the slots, borrowed.
pub struct CapTable<'a> {
    slots: &'a mut [CapSlot],
}

impl<'a> CapTable<'a> {
    /// Over `slots`, which the caller has cleared (a fresh grant).
    pub fn new(slots: &'a mut [CapSlot]) -> Self {
        Self { slots }
    }

    /// Mint a capability into a free slot; its handle, or `None` when the
    /// table is full.
    pub fn install(&mut self, kind: CapType, perms: CapPerms, resource: u32) -> Option<CapHandle> {
        let idx = self.slots.iter().position(|s| !slot_word::occupied(s.hot))?;
        let generation = slot_word::next_generation(self.slots[idx].hot).unwrap_or(1);
        self.slots[idx].hot = slot_word::encode(kind, perms, generation, resource);
        Some(CapHandle::pack(kind, generation, idx as u16))
    }

    /// The slot `h` names and its word, checked for `kind` (`None`: any) and
    /// the rights `need`.
    fn checked(&self, h: CapHandle, kind: Option<CapType>, need: CapPerms) -> Result<(usize, u64), CapError> {
        if h.is_null() {
            return Err(CapError::Stale);
        }
        let idx = h.slot() as usize;
        let w = self.slots.get(idx).ok_or(CapError::Stale)?.hot;
        match slot_word::check(w, h.generation(), kind, need) {
            Ok(()) => Ok((idx, w)),
            Err(slot_word::Refusal::Stale) => Err(CapError::Stale),
            Err(slot_word::Refusal::WrongKind) => Err(CapError::WrongKind),
            Err(slot_word::Refusal::MissingPerms) => Err(CapError::MissingPerms),
        }
    }

    /// The resource `h` names, if it is live, of kind `kind`, with the rights
    /// `need`.
    pub fn resolve(&self, h: CapHandle, kind: CapType, need: CapPerms) -> Result<u32, CapError> {
        Ok(slot_word::resource(self.checked(h, Some(kind), need)?.1))
    }

    /// What `h` names, if it is live: any kind, any rights.
    pub fn resolve_any(&self, h: CapHandle) -> Result<(CapType, CapPerms, u32), CapError> {
        let (_, w) = self.checked(h, None, CapPerms::NONE)?;
        Ok((slot_word::ty(w), slot_word::perms(w), slot_word::resource(w)))
    }

    /// Free the slot `h` names (any kind, any rights): the handle and every
    /// copy of it go stale. What it named, for the caller to tear down.
    pub fn close(&mut self, h: CapHandle) -> Result<(CapType, CapPerms, u32), CapError> {
        let (idx, w) = self.checked(h, None, CapPerms::NONE)?;
        self.slots[idx].hot = slot_word::cleared(w);
        self.slots[idx].ext = 0;
        Ok((slot_word::ty(w), slot_word::perms(w), slot_word::resource(w)))
    }

    /// The handle of the live capability of `kind` naming `resource` (the
    /// caller's own table: a lookup that invented a handle would be a mint).
    pub fn lookup(&self, kind: CapType, resource: u32) -> Option<CapHandle> {
        self.slots.iter().enumerate().find_map(|(i, s)| {
            let w = s.hot;
            (slot_word::ty_is(w, kind) && slot_word::resource(w) == resource).then(|| {
                CapHandle::pack(kind, slot_word::generation(w), i as u16)
            })
        })
    }

    /// Free every slot: a task that ends. Generations are kept, so a handle
    /// of the old task can never resolve against a new one's grant.
    pub fn clear_all(&mut self) {
        for s in self.slots.iter_mut() {
            s.hot = slot_word::cleared(s.hot);
            s.ext = 0;
        }
    }
}
