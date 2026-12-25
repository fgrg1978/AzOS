// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a fork's template keeps of a capability a topology row minted, so a later fork grants it without running the minter
//! (`azos_syscall::foreign_fork`). It keeps what the words here can say and nothing less: a capability with a badge, a caveat (an op
//! mask, a peer or port a socket is limited to) or a deadline is [`RowEntry::Unknown`], and is minted again at every fork.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowEntry {
    /// The minter has to say.
    Unknown,
    /// The minter gave nothing.
    Nothing,
    /// A plain root: its kind, rights, a directory's classes above them, and resource.
    Plain { kind: CapType, perms: CapPerms, above: u8, resource: u32 },
}

impl RowEntry {
    /// The entry as one word, for a seal: no two entries have one.
    pub const fn word(self) -> u64 {
        match self {
            RowEntry::Unknown => 0,
            RowEntry::Nothing => 1,
            RowEntry::Plain { kind, perms, above, resource } => {
                2 | (kind.raw() as u64) << 8 | (perms.bits() as u64) << 16 | (above as u64) << 24 | (resource as u64) << 32
            }
        }
    }
}

impl CapTable {
    /// What a template may keep of the capability `handle` names.
    pub fn row_entry(&self, handle: CapHandle) -> RowEntry {
        match (self.plain_root(handle), self.peek_raw(handle)) {
            (Some(ext), Some((kind, perms, resource))) => RowEntry::Plain { kind, perms, above: ext.rights_hi, resource },
            _ => RowEntry::Unknown,
        }
    }
}
