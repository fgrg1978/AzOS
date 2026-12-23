// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task's capability table, carved from its grant.
//! A handle is checked for occupancy, then generation, then kind, then rights.
//! A freed slot keeps its generation. A slot left on the last generation restarts at once: no warrant names a slot in some other table.
//! The extension word is the v2 badge. Nothing here writes it.

use azos_abi::cap::{slot_word, CapHandle, CapPerms, CapType};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct CapSlot {
    /// Packed kind, rights, generation, and resource.
    pub hot: u64,
    /// v2 call badge. Left unwritten.
    pub ext: u64,
}

const _: () = assert!(core::mem::size_of::<CapSlot>() == 16, "a capability slot is 128 bits");
const _: () = assert!(core::mem::align_of::<CapSlot>() == 8);

impl CapSlot {
    /// Free, and never granted. Its generation is still zero.
    pub const EMPTY: Self = Self { hot: 0, ext: 0 };
}

/// Why resolving a handle failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapError {
    /// No live slot has this handle. Null, out of range, freed, or reissued.
    Stale,
    /// The slot holds a different kind.
    WrongKind,
    /// A right the caller asked for is missing.
    MissingPerms,
}

/// One task's slots, borrowed.
pub struct CapTable<'a> {
    slots: &'a mut [CapSlot],
}

impl<'a> CapTable<'a> {
    /// `slots` is a fresh grant the caller has already cleared.
    pub fn new(slots: &'a mut [CapSlot]) -> Self {
        Self { slots }
    }

    /// Mint into a free slot. The handle, or `None` when the table is full.
    pub fn install(&mut self, kind: CapType, perms: CapPerms, resource: u32) -> Option<CapHandle> {
        let idx = self.slots.iter().position(|s| !slot_word::occupied(s.hot))?;
        let generation = slot_word::next_generation(self.slots[idx].hot).unwrap_or(1);
        let h = CapHandle::pack_checked(kind, u32::from(generation), idx as u32)?;
        self.slots[idx].hot = slot_word::encode(kind, perms, generation, resource);
        Some(h)
    }

    /// Slot `h` names, and its word. `kind` of `None` skips the kind check. `need` is the rights required.
    fn checked(&self, h: CapHandle, kind: Option<CapType>, need: CapPerms) -> Result<(usize, u64), CapError> {
        if h.is_null() {
            return Err(CapError::Stale);
        }
        let idx = h.slot() as usize;
        let w = self.slots.get(idx).ok_or(CapError::Stale)?.hot;
        match slot_word::check(w, u16::try_from(h.generation()).expect("slot generation fits"), kind, need) {
            Ok(()) => Ok((idx, w)),
            Err(slot_word::Refusal::Stale) => Err(CapError::Stale),
            Err(slot_word::Refusal::WrongKind) => Err(CapError::WrongKind),
            Err(slot_word::Refusal::MissingPerms) => Err(CapError::MissingPerms),
        }
    }

    /// Resource of a live `h` of kind `kind` that carries rights `need`.
    pub fn resolve(&self, h: CapHandle, kind: CapType, need: CapPerms) -> Result<u32, CapError> {
        Ok(slot_word::resource(self.checked(h, Some(kind), need)?.1))
    }

    /// Kind, rights, and resource of a live `h`. Kind and rights are not filtered.
    pub fn resolve_any(&self, h: CapHandle) -> Result<(CapType, CapPerms, u32), CapError> {
        let (_, w) = self.checked(h, None, CapPerms::NONE)?;
        Ok((slot_word::ty(w), slot_word::perms(w), slot_word::resource(w)))
    }

    /// Free the slot `h` names. Any kind, any rights. The handle and every copy of it go stale.
    /// Returns what the slot named, so the caller can tear it down.
    pub fn close(&mut self, h: CapHandle) -> Result<(CapType, CapPerms, u32), CapError> {
        let (idx, w) = self.checked(h, None, CapPerms::NONE)?;
        self.slots[idx].hot = slot_word::cleared(w);
        self.slots[idx].ext = 0;
        Ok((slot_word::ty(w), slot_word::perms(w), slot_word::resource(w)))
    }

    /// Handle of the live capability of `kind` naming `resource`, in this table.
    /// Inventing a handle here would mint one, so this only looks.
    pub fn lookup(&self, kind: CapType, resource: u32) -> Option<CapHandle> {
        self.slots.iter().enumerate().find_map(|(i, s)| {
            let w = s.hot;
            (slot_word::ty_is(w, kind) && slot_word::resource(w) == resource)
                .then(|| CapHandle::pack_checked(kind, u32::from(slot_word::generation(w)), i as u32))
                .flatten()
        })
    }

    /// Free every slot when a task ends.
    /// Generations are kept, so a handle from the old task cannot resolve against a reused grant.
    pub fn clear_all(&mut self) {
        for s in self.slots.iter_mut() {
            s.hot = slot_word::cleared(s.hot);
            s.ext = 0;
        }
    }
}
