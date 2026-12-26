// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What is made through a capability is its child: a file opened beneath a directory, a socket made through the network, a connection
//! a listener accepts. It keeps the deadline and the caveats, and a revoke of the capability, or of one above it, takes it back.
//!
//! The child begins in the table of its parent. The parent's mark says so (`META_LOCAL`), and a delete of the parent hangs such
//! children higher by itself: nobody sweeps for a program that opened files and ended. A child that leaves its parent's table marks
//! the parent as one with children anywhere (`META_KIDS`).

use core::sync::atomic::Ordering::Relaxed;

use super::{ty, Cap, CapError, CapHandle, CapPerms, CapSlotCell, CapTable, CapTarget, Free, MoveSource, Probe, META_KIDS, META_LOCAL};
use crate::cap_store::{below::{link_goes, link_gone, Went}, ending, net_scope::Under};

impl CapTable {
    /// The live capability at the slot `r` ([`azos_decision::warrant_ref`]) names, when that slot is of this table.
    fn local(&self, r: u64) -> Option<CapHandle> {
        let (slot, gen) = ((r >> 16) as u16, r as u16);
        let w = self.cell(slot.into())?.word();
        let named = CapSlotCell::w_occupied(w) && self.slot_ref(slot.into(), w)? == r;
        CapHandle::pack_checked(CapSlotCell::decode(w).ty, gen.into(), slot.into()).filter(|_| named)
    }

    /// The kind and the resource of `handle`, if its holder may copy it here ([`derive_copy`](Self::derive_copy)): live, with `DUP`, of
    /// a kind that [`copies`].
    pub fn copy_source(&self, handle: CapHandle) -> Result<(super::CapType, u32), CapError> {
        let (kind, perms, resource) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        if !copies(kind, resource) {
            return Err(CapError::WrongKind);
        }
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        if super::objref::being_swept(kind, resource) {
            return Err(CapError::Stale);
        }
        if perms.contains(CapPerms::DUP) { Ok((kind, resource)) } else { Err(CapError::MissingPerms) }
    }

    /// Does a slot but `i` name `resource` of `kind`? One that was revoked does until it is swept, and is asked then. One past its deadline
    /// does not: nothing sweeps it, and it would keep the object for a handle nobody can use.
    pub fn named_beside(&self, i: usize, kind: super::CapType, resource: u32) -> bool {
        self.others(i, kind, resource).any(|(j, w)| !self.past(j, w))
    }

    /// [`named_beside`](Self::named_beside), one past its deadline too: it would name here what is another's after a move.
    pub(crate) fn held_beside(&self, i: usize, kind: super::CapType, resource: u32) -> bool {
        self.others(i, kind, resource).next().is_some()
    }

    fn others(&self, i: usize, kind: super::CapType, resource: u32) -> impl Iterator<Item = (usize, u64)> + '_ {
        let named = move |w| CapSlotCell::w_occupied(w) && CapSlotCell::w_ty_is(w, kind) && CapSlotCell::w_resource(w) == resource;
        self.live().map(|(j, c)| (j, c.word())).filter(move |&(j, w)| j != i && named(w))
    }

    /// Was the live capability `handle`, or one it was made from, revoked? A sweep frees its slot. One past its deadline is not.
    pub fn taken_back(&self, handle: CapHandle) -> bool {
        let revoking = super::revocation_in_flight();
        self.peek_word(handle).is_some_and(|w| revoking && !self.chain_alive(handle.slot() as usize, w))
    }

    /// Is the occupant `w` of slot `i` past its deadline? Under the table's lock.
    fn past(&self, i: usize, w: u64) -> bool {
        let end = if CapSlotCell::w_expires(w) { self.warrant(i).expiry.load(Relaxed) } else { 0 };
        end != 0 && super::now_ns() >= end
    }

    fn is_local(&self, r: u64) -> bool {
        (r >> 32) as u32 == self.owner.load(Relaxed)
    }

    /// [`get_op`](Self::get_op) for an op of the network that names an address
    /// or a port or makes an object, and what of its warrant the caller must
    /// hold the address to and the object keeps. Every other resolve refuses an
    /// op that names an address on a capability with a scope. Under the table's
    /// lock. `contain` as in [`get`](CapTable::get).
    pub fn get_op_scoped<T: CapTarget>(
        &self, cap: Cap<T>, need: CapPerms, op: u16, contain: bool,
    ) -> Result<(u32, Under), CapError> {
        let w = self.resolve_word(cap, need, Probe::Scoped(op), contain)?;
        Ok((CapSlotCell::w_resource(w), self.under(cap.raw()).ok_or(CapError::Stale)?))
    }

    /// What is made through `handle` keeps, and that it hangs under it. `None` for a handle that names nothing live.
    pub(crate) fn under(&self, handle: CapHandle) -> Option<Under> {
        let (i, w) = (handle.slot() as usize, self.warrant_of(handle)?);
        Some(Under::of(&w).below(self.slot_ref(i, self.peek_word(handle)?)?, w.depth + 1))
    }

    /// [`under`](Self::under) for a thing that does not fall with `handle`: it hangs where `handle` does, so what `handle` was made
    /// from still reaches it.
    pub(crate) fn beside(&self, handle: CapHandle) -> Option<Under> {
        let w = self.warrant_of(handle)?;
        Some(Under { beside: true, ..Under::of(&w).below(w.parent, w.depth) })
    }

    /// Something is about to hang under `parent` (0: a root). `false` when that is a slot of this table and it is void or gone.
    pub(crate) fn hang(&self, parent: u64) -> bool {
        if parent == 0 || !self.is_local(parent) {
            return true;
        }
        if let Some(live) = self.anchored(parent, false) {
            return live;
        }
        let Some(h) = self.local(parent).filter(|&h| !self.is_void(h)) else { return false };
        self.warrant(h.slot() as usize).meta.fetch_or(META_LOCAL, Relaxed);
        true
    }

    /// Slot `i`, whose hot word is `w`, is about to go: where what hangs below it goes, and where it hung itself, is kept.
    pub(super) fn mark_below(&self, i: usize, w: u64, mode: Free) {
        let kind = CapSlotCell::decode(w).ty;
        let Some(link) = self.slot_ref(i, w).filter(|_| lists(kind)) else { return };
        let wc = self.warrant(i);
        let (up, meta) = (wc.parent.load(Relaxed), wc.meta.load(Relaxed));
        let kids = meta & META_KIDS != 0 || meta & META_LOCAL != 0 && (!is_file(w) || self.has_copy(link));
        link_goes(link, how(mode), up, kids, || self.heir(up, true));
    }

    /// Does a copy of the open file at `link` hang below it in this table? Its mappings do too, and nothing is listed for those.
    fn has_copy(&self, link: u64) -> bool {
        self.live().any(|(j, c)| CapSlotCell::w_occupied(c.word()) && is_file(c.word()) && self.warrant(j).parent.load(Relaxed) == link)
    }

    /// Slot `i`, whose hot word was `w`, was just freed: the calls that use it, and what it named, are listed. Before its warrant goes.
    pub(super) fn tell_below(&self, i: usize, w: u64, mode: Free) {
        let (kind, resource) = (CapSlotCell::decode(w).ty, CapSlotCell::w_resource(w));
        let Some(link) = self.slot_ref(i, w).filter(|_| lists(kind)) else { return };
        let (up, went) = (self.warrant(i).parent.load(Relaxed), how(mode));
        // A socket ends with the last handle its Domain has on it: the revoke of a copy leaves the one it was made from, and what is
        // another Domain's by now.
        let ends = went == Went::Swept || mode == Free::Lost;
        let object = if ends && !(kind.names_socket() && self.named_beside(i, kind, resource)) {
            ending::ends(kind, resource, self.owner.load(Relaxed))
        } else {
            None
        };
        link_gone(link, went, up, object, || self.heir(up, true));
    }

    /// A child of `parent`, or a copy of one, goes to another table. Caller holds this table's lock.
    pub(crate) fn child_leaves(&self, parent: u64) {
        if self.is_local(parent) && self.anchored(parent, true).is_some() {
            return;
        }
        if let Some(h) = self.is_local(parent).then(|| self.local(parent)).flatten() {
            self.note_child(h);
        }
    }
}

impl MoveSource<'_> {
    /// The capability goes to another table: what it hangs under hears of it.
    pub fn leaves(&self) {
        self.table.child_leaves(self.table.warrant(self.handle.slot() as usize).parent.load(Relaxed));
    }

    /// Is it of a type that [`lists`]?
    pub fn lists(&self) -> bool {
        self.table.peek_word(self.handle).is_some_and(|w| lists(CapSlotCell::decode(w).ty))
    }
}

/// Can a call use a capability of this type, or an open file or a socket hang below it?
pub(crate) fn lists(kind: super::CapType) -> bool {
    kind == ty::FILE || kind == ty::NET || kind.names_socket()
}

/// Can a holder have two capabilities to one object of this type, the second with fewer rights? A folder has a copy of its own kind
/// (`CapTable::mint_subtree`); what is not here ends with the first handle that is closed.
fn copies(kind: super::CapType, resource: u32) -> bool {
    kind == ty::DOMAIN || kind == ty::SHM || is_opened(kind, resource)
}

/// Does the hot word `w` name an open file?
pub(super) fn is_file(w: u64) -> bool {
    CapSlotCell::w_ty_is(w, ty::FILE) && is_opened(ty::FILE, CapSlotCell::w_resource(w))
}

fn how(mode: Free) -> Went {
    match mode {
        Free::Delete | Free::Lost => Went::Closed,
        Free::Move => Went::Moved,
        Free::Revoke => Went::Revoked,
        Free::Swept => Went::Swept,
    }
}

/// Is it an open file or a socket, whose end is more than its slot's?
pub(crate) fn is_opened(kind: super::CapType, resource: u32) -> bool {
    kind.names_socket() || kind == ty::FILE && !crate::file_cap::is_tree_resource(resource)
}
