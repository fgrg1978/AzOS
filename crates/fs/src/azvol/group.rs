// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Operations that become durable together or not at all.
//! One group at a time (`GroupOpen` otherwise). A power cut leaves `begin_group` or the whole group. Abort does not touch the device. Reads see the group's own writes.

use super::dev::BlockDev;
use super::volume::Volume;
use super::Error;

/// Superblock fields changed in place, and the inode generations the group's creates handed out. Abort cannot recover these from the engine.
#[derive(Clone, Debug)]
pub(super) struct GroupSaved {
    free_head: u64,
    inode_slots: u64,
    pub(super) created: alloc::vec::Vec<(u64, u32)>,
}

impl<D: BlockDev> Volume<D> {
    pub fn in_group(&self) -> bool {
        self.group.is_some()
    }

    /// Open a group. Uncommitted work is committed first, so an abort returns to that state.
    pub fn begin_group(&mut self) -> Result<(), Error> {
        self.begin()?;
        if self.group.is_some() {
            return Err(Error::GroupOpen);
        }
        self.commit()?;
        self.group = Some(GroupSaved {
            free_head: self.sb.free_head,
            inode_slots: self.sb.inode_slots,
            created: alloc::vec::Vec::new(),
        });
        self.core.undo = Some(alloc::vec::Vec::new());
        Ok(())
    }

    /// Make the group durable. A group that changed nothing commits nothing. A failure poisons the handle, as any commit.
    pub fn commit_group(&mut self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.group.take().is_none() {
            return Err(Error::NoGroup);
        }
        self.core.undo = None;
        self.commit()
    }

    /// Discard the group. The volume is as `begin_group` found it.
    /// A created slot is never handed out again under the generation the discarded file had. An open handle names it.
    pub fn abort_group(&mut self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let saved = self.group.take().ok_or(Error::NoGroup)?;
        if !cfg!(feature = "azvol-abort-igen-canary") {
            for (ino, igen) in saved.created {
                let floor = self.reissued.entry(ino).or_insert(igen);
                *floor = (*floor).max(igen);
            }
        }
        self.inodes.clear();
        self.sb.free_head = saved.free_head;
        self.sb.inode_slots = saved.inode_slots;
        self.core.rollback_txn();
        self.core.undo = None;
        Ok(())
    }
}
