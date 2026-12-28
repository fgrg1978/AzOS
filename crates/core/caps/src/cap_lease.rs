// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's leases on file capabilities: a `ty::FILE_MAP` slot is a warrant child of the `Cap<File>` a shared mapping was made from.

use super::*;

/// A mapping cannot discharge a quota or a receipt on each access.
fn bounded(w: &Warrant) -> bool {
    !cfg!(feature = "file-lease-bounded-cap-canary")
        && w.caveats.as_slice().iter().any(|c| matches!(c.kind, caveat::QUOTA | caveat::RECEIPT))
}

impl CapTable {
    /// Mint, in this table, the kernel's lease for a shared mapping made from the file
    /// capability `handle`: a child of it in the warrant tree, rights none, no
    /// caveat, never granted to ring 3. The second result is the first deadline (zero for none). `resource` names the mapping group.
    /// `WrongKind` for anything but a descriptor `Cap<File>`, `Revoked` for a source
    /// already void, `NoSpace` for a full table, `TooDeep` for a chain at its limit.
    /// Caller holds the table's lock.
    pub fn derive_lease(&self, owner_key: u32, handle: CapHandle, resource: u32) -> Result<(CapHandle, u64), CapError> {
        let (kind, _, src_resource) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        if kind != ty::FILE || crate::file_cap::is_tree_resource(src_resource) {
            return Err(CapError::WrongKind);
        }
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        let sw = self.warrant_of(handle).ok_or(CapError::Stale)?;
        if sw.depth as usize >= WARRANT_DEPTH_MAX {
            return Err(CapError::TooDeep);
        }
        if bounded(&sw) {
            return Err(CapError::MissingPerms);
        }
        let expiry = sw.caveats.as_slice().iter().filter(|c| c.kind == caveat::EXPIRY).map(|c| c.arg)
            .chain((sw.expiry_ns != 0).then_some(sw.expiry_ns)).min();
        if expiry.is_some_and(|end| now_ns() >= end) {
            return Err(CapError::Revoked);
        }
        let src_ref = azos_decision::warrant_ref(owner_key, u16::try_from(handle.slot()).expect("receipt slot fits"), u16::try_from(handle.generation()).expect("receipt generation fits"));
        let parent = if cfg!(feature = "file-lease-parent-lost-canary") { 0 } else { src_ref };
        let w = Warrant { parent, depth: sw.depth + 1, expiry_ns: expiry.unwrap_or(0), flags: sw.flags, caveats: Caveats::NONE };
        let h = self.grant_warranted(ty::FILE_MAP, CapPerms::NONE, resource, CapExt::NONE, w).ok_or(CapError::NoSpace)?;
        self.warrant(handle.slot() as usize).meta.fetch_or(META_LOCAL, core::sync::atomic::Ordering::Relaxed);
        Ok((h, w.expiry_ns))
    }

    /// The handle and warrant of the lease this table holds for the group `group`.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub fn lease_for(&self, group: u32) -> Option<(CapHandle, Warrant)> {
        self.live().find_map(|(i, cell)| {
            let w = cell.word();
            if !CapSlotCell::w_occupied(w) || !CapSlotCell::w_ty_is(w, ty::FILE_MAP) || CapSlotCell::w_resource(w) != group {
                return None;
            }
            let h = CapHandle::pack_checked(ty::FILE_MAP, u32::from(CapSlotCell::w_generation(w)), u32::try_from(i).expect("slot index fits")).expect("handle fields fit");
            Some((h, self.warrant_of(h)?))
        })
    }

    /// The warrant a copy of this table's lease for `group` takes: the lease's own, except that a lease
    /// hanging under `file` (the capability the group was made from) hangs under `file`'s parent instead,
    /// at `file`'s depth, so the copy outlives `file` and its table. `Stale` without a lease for `group`,
    /// `Revoked` for one already void. Caller holds the table's lock.
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    pub fn lease_warrant(&self, owner_key: u32, group: u32, file: Option<CapHandle>) -> Result<Warrant, CapError> {
        let (h, w) = self.lease_for(group).ok_or(CapError::Stale)?;
        if self.is_void(h) {
            return Err(CapError::Revoked);
        }
        let Some(file) = file.filter(|f| w.parent == azos_decision::warrant_ref(owner_key, u16::try_from(f.slot()).expect("receipt slot fits"), u16::try_from(f.generation()).expect("receipt generation fits"))) else {
            return Ok(w);
        };
        let fw = self.warrant_of(file).ok_or(CapError::Stale)?;
        Ok(Warrant { parent: fw.parent, depth: fw.depth, ..w })
    }

    /// Mint, in this table, a lease for `group` with the warrant `w`, unless it holds one. `NoSpace` for a
    /// full table or a chain at its depth limit. Caller holds the table's lock.
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    pub fn mint_lease(&self, w: Warrant, group: u32) -> Result<CapHandle, CapError> {
        if let Some((h, _)) = self.lease_for(group) {
            return Ok(h);
        }
        if w.depth as usize > WARRANT_DEPTH_MAX {
            return Err(CapError::TooDeep);
        }
        self.grant_warranted(ty::FILE_MAP, CapPerms::NONE, group, CapExt::NONE, w).ok_or(CapError::NoSpace)
    }

    /// Does a lease hang, or did one hang, under the capability `handle` names, an open file?
    pub fn has_leases(&self, handle: CapHandle) -> bool {
        let i = handle.slot() as usize;
        self.peek_word(handle).is_some_and(|w| CapSlotCell::w_ty_is(w, ty::FILE)) && self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & META_LOCAL != 0
    }

    /// Free the lease `handle` names; when it was the last under its source, the
    /// source's lease mark goes, so that capability moves again.
    pub(crate) fn close_lease_raw(&self, handle: CapHandle) {
        use core::sync::atomic::Ordering::Relaxed;
        let parent = self.warrant(handle.slot() as usize).parent.load(Relaxed);
        if !self.delete_raw(handle) || parent == 0 {
            return;
        }
        let src = (parent >> 16) as u16 as usize;
        let Some(cell) = self.cell(src) else { return };
        let w = cell.word();
        if !CapSlotCell::w_occupied(w) || CapSlotCell::w_generation(w) != parent as u16 {
            return;
        }
        let Some(me) = self.slot_ref(src, w) else { return };
        let more = self.live().any(|(j, c)| CapSlotCell::w_occupied(c.word()) && self.warrant(j).parent.load(Relaxed) == me);
        if !more {
            self.warrant(src).meta.fetch_and(!META_LOCAL, Relaxed);
        }
    }

    /// Slot `i` (hot word `w`) is being deleted: what hangs under it here hangs where [`heir`](Self::heir) says.
    pub(super) fn reparent_local(&self, i: usize, w: u64) {
        let Some(from) = self.slot_ref(i, w) else { return };
        let to = self.heir(self.warrant(i).parent.load(core::sync::atomic::Ordering::Relaxed), false);
        for (j, cell) in self.live() {
            if CapSlotCell::w_occupied(cell.word())
                && self.warrant(j).parent.load(core::sync::atomic::Ordering::Relaxed) == from
            {
                self.reparent_slot(j, to);
            }
        }
    }

    /// Hang slot `i` under the reference `to` (0: a root), keeping its rights, deadline and caveats.
    pub(super) fn reparent_slot(&self, i: usize, to: u64) {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let wc = &self.warrant(i);
        wc.parent.store(to, Relaxed);
        if to == 0 {
            // A root now: out of the table's count, and no links
            // below it.
            self.derived.store(self.derived.load(Relaxed).wrapping_sub(1), Release);
            wc.meta.fetch_and(!(0xf << META_DEPTH_SHIFT), Relaxed);
        } else if let Some(under) = crate::cap_store::ref_depth(to) {
            // Exactly one link below its new parent: a DELETE
            // lifts it a level (the parent is the grandparent), a
            // MOVE does not (the parent is the moved slot, as deep
            // as the one it left). Never raised: a bound, slots
            // below this one keep theirs (never lower than the
            // truth, only higher).
            let m = wc.meta.load(Relaxed);
            let now = ((m >> META_DEPTH_SHIFT) & 0xf) as u8;
            let want = if cfg!(feature = "move-lifts-depth-canary") {
                now.saturating_sub(1) // a move lifted like a delete: the old understatement
            } else {
                under.saturating_add(1).min(now)
            };
            if want != now {
                wc.meta.store(
                    (m & !(0xf << META_DEPTH_SHIFT)) | (want as u64) << META_DEPTH_SHIFT,
                    Relaxed,
                );
            }
        }
        // else: the target went between the lookup and here; the
        // depth stays as it was (never lower than the truth).
    }
}
