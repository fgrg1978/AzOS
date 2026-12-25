// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a directory capability carries: its classes ([`DirRights`]) are one word kept in two places of the slot, the rights every
//! kind has in the hot word and the rest in the extension word.

use super::*;

impl CapExt {
    /// The bits a capability of type `kind` may carry: a directory's are its classes, any other's are [`KNOWN`](Self::KNOWN).
    pub const fn known(kind: CapType) -> u8 {
        if kind.raw() == ty::FILE.raw() { DirRights::ABOVE_PERMS.above() } else { Self::KNOWN }
    }

    /// The word of a directory that gives `rights`.
    pub const fn of_dir(rights: DirRights) -> Self {
        CapExt { rights_hi: rights.above(), ..Self::NONE }
    }
}

impl CapTable {
    /// The classes the directory capability `handle` gives, a weak slot's cut to looking and reading. `None` for a handle that is
    /// not live or names no directory.
    pub fn dir_rights(&self, handle: CapHandle) -> Option<DirRights> {
        let w = self.peek_word(handle)?;
        if slot_word::ty(w) != ty::FILE || !crate::file_cap::is_tree_resource(CapSlotCell::w_resource(w)) {
            return None;
        }
        let held = DirRights::from_parts(CapSlotCell::w_perms(w), self.ext_of(handle)?.rights_hi);
        Some(if CapSlotCell::w_weak(w) { held.intersection(DirRights::VIEW) } else { held })
    }

    /// Mint, in this table, the capability for a subtree of the tree `handle`
    /// names: `resource` is the new tree (`azos_caps::file_cap::mint_tree`),
    /// `rights` a subset of the source's (`MissingPerms` otherwise, never
    /// masked), and the source its warrant parent ([`derive_warrant`]: its
    /// caveats and deadline are the copy's, its revocation reaches it).
    /// A quota is shared out
    /// as a copy's is (`MissingPerms` for a rate). Refused: a stale handle
    /// (`Stale`), one past its deadline (`Revoked`), one that is not a tree
    /// (`WrongKind`), a chain at its depth limit, no free slot, or a table that
    /// has its share of minted trees (`file_cap::MINT_SHARE`; `NoSpace`).
    /// Caller holds the table's lock.
    pub fn mint_subtree(
        &self,
        owner_key: u32,
        handle: CapHandle,
        resource: u32,
        rights: DirRights,
    ) -> Result<CapHandle, CapError> {
        let (kind, perms, _) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        let held = self.dir_rights(handle).ok_or(CapError::WrongKind)?;
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        if !held.allows(rights) {
            return Err(CapError::MissingPerms);
        }
        if self.minted_held() >= crate::file_cap::MINT_SHARE as usize && !cfg!(feature = "mint-share-ignored-canary") {
            return Err(CapError::NoSpace);
        }
        let sw = self.warrant_of(handle).ok_or(CapError::Stale)?;
        let src_ref = azos_decision::warrant_ref(owner_key, u16::try_from(handle.slot()).expect("receipt slot fits"), u16::try_from(handle.generation()).expect("receipt generation fits"));
        let spec = DeriveSpec { rights: Some(rights.perms()), ..DeriveSpec::SAME };
        let (granted, mut w) = derive_warrant(src_ref, perms, &sw, &spec)?;
        // Canary `subtree-root-warrant-canary`: the minted handle is a root of
        // its own, shedding the parent's caveats, deadline and revocation.
        if cfg!(feature = "subtree-root-warrant-canary") {
            w = Warrant::ROOT;
        }
        let (caveats, taken) = self.split_quota_for_copy(handle, w.caveats)?;
        w.caveats = caveats;
        let Some(h) = self.grant_warranted(kind, granted, resource, CapExt::of_dir(rights), w) else {
            self.refund_quota_copy(handle, &taken);
            return Err(CapError::NoSpace);
        };
        self.note_child(handle);
        Ok(h)
    }

    /// The extension word of a plain root: no badge, no caveat, no deadline or quota,
    /// not derived from another slot. It is [`CapExt::NONE`], or the classes of a directory. Weakness (a shadow table's) does not
    /// count. A copy that rebuilds a capability from its kind, rights,
    /// resource and this word (`azos_syscall::foreign_fork`) stands for it only when this holds;
    /// otherwise the copy would shed the badge or the caveats.
    pub fn plain_root(&self, handle: CapHandle) -> Option<CapExt> {
        let (w, e) = (self.warrant_of(handle)?, self.ext_of(handle)?);
        let bare = match self.dir_rights(handle) {
            Some(_) => CapExt { rights_hi: e.rights_hi, ..CapExt::NONE },
            None => CapExt::NONE,
        };
        (e == bare && Warrant { flags: w.flags & !Warrant::WEAK, ..w } == Warrant::ROOT).then_some(e)
    }
}
