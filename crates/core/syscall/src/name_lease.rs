// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The path names of one call: the caller's name and the paths it is joined into, 256 bytes each on the stack, and the leased 4 KiB
//! units of the Domain's path reserve for the rare longer one.
//!
//! The first buffer that does not fit the stack leases a unit for EVERY buffer of the call, in one step. Nothing is leased after that,
//! so a call never waits for a unit while it holds one. A name is copied once and only that copy is authorised and used: a name that
//! does not fit the stack is copied again, whole, into its unit, and the first copy is dropped.
//!
//! No unit is held while a file system works: [`Paths::give_back`] comes before it is called.

use azos_abi::error::Status;
use azos_abi::syscall_nr::{PATH_MAX_BYTES, READDIR_NAME_BYTES};
use azos_common::path::JoinError;
use azos_mm::path_reserve::{lease, LeaseError, PathCopy, SpillLease, RESERVE_UNITS, SPILL_BYTES};
use azos_sched::{current_task_tid, current_user_pt, UserCStr, UserSlice};

/// A one-component name fits whatever the path.
pub const NAME_SMALL: usize = READDIR_NAME_BYTES;
const _: () = assert!(NAME_SMALL < PATH_MAX_BYTES && PATH_MAX_BYTES <= SPILL_BYTES, "a unit holds the longest path");
const _: () = assert!(azos_common::path::MAX_PATH == PATH_MAX_BYTES, "the join and the copy refuse at one length");

/// Canary `name-small-limit-canary`: the stack buffer is a byte short, so a 255-byte name spills.
const SMALL_USED: usize = if cfg!(feature = "name-small-limit-canary") { NAME_SMALL - 1 } else { NAME_SMALL };

/// `N` buffers: number 0 holds the caller's name, the others a path it was joined into.
pub struct Paths<const N: usize> {
    small: [[u8; NAME_SMALL]; N],
    /// Bytes of the stack buffer that may be non-zero.
    dirty: [usize; N],
    len: [usize; N],
    /// The buffer is its unit of `units`, not its stack bytes.
    spilled: [bool; N],
    units: Option<SpillLease>,
    /// What a spilled buffer holds once the units are back.
    kept: [Option<PathCopy>; N],
}

/// The name and one joined path.
pub type NameAndPath = Paths<2>;
/// The name being copied and the two joined paths of a rename.
pub type NameAndTwoPaths = Paths<3>;

impl<const N: usize> Paths<N> {
    const LEASABLE: () = assert!(N > 0 && N <= RESERVE_UNITS, "one call's buffers fit the reserve");

    pub fn empty() -> Self {
        let () = Self::LEASABLE;
        Paths { small: [[0; NAME_SMALL]; N], dirty: [0; N], len: [0; N], spilled: [false; N], units: None, kept: [const { None }; N] }
    }

    /// The bytes of buffer `i`, without a NUL.
    pub fn get(&self, i: usize) -> &[u8] {
        match (&self.kept[i], &self.units) {
            (Some(copy), _) => copy.bytes(),
            (None, Some(units)) if self.spilled[i] => &units.unit(i)[..self.len[i]],
            _ => &self.small[i][..self.len[i]],
        }
    }

    /// The last step before a file system works on the paths: the call's units go back, or a volume that does not answer would keep
    /// them from every other long path of the Domain. The buffers from `from` on read the same, from memory of the call's own; the
    /// ones before it are dropped. Where that memory cannot be had the units stay, so a long path still never fails for memory.
    pub fn give_back(&mut self, from: usize) {
        for i in 0..from.min(N) {
            self.wipe(i);
        }
        if cfg!(feature = "openat-keeps-unit-canary") {
            return;
        }
        let Some(units) = &self.units else { return };
        for i in (from..N).filter(|&i| self.spilled[i]) {
            self.kept[i] = units.copy_out(i, self.len[i]);
            if self.kept[i].is_none() {
                self.kept = [const { None }; N];
                return;
            }
        }
        self.units = None;
    }

    /// The caller's name.
    pub fn name(&self) -> &[u8] {
        self.get(0)
    }

    #[cfg(test)]
    pub(crate) fn is_leased(&self) -> bool {
        self.units.is_some()
    }

    #[cfg(test)]
    pub(crate) fn stack_bytes(&self, i: usize) -> &[u8; NAME_SMALL] {
        &self.small[i]
    }

    fn lease_all(&mut self) -> Result<&mut SpillLease, i64> {
        if self.units.is_none() {
            // Canary `path-lease-one-canary`: the lease is a unit short, so the last buffer has none.
            let units = if cfg!(feature = "path-lease-one-canary") { N - 1 } else { N };
            self.units = Some(lease(azos_caps::cap_store::domain_key_of(current_task_tid()), units).map_err(refusal)?);
        }
        self.units.as_mut().ok_or(Status::NoMemory.to_syscall_ret())
    }

    fn wipe(&mut self, i: usize) {
        azos_crypto::ct::secure_zero(&mut self.small[i][..self.dirty[i]]);
        self.dirty[i] = 0;
        self.len[i] = 0;
        self.spilled[i] = false;
        self.kept[i] = None;
    }

    /// Copy the NUL-terminated name at `path_ptr` into buffer 0, in place of the one before. `NameTooLong` for readable bytes with no
    /// NUL within `PATH_MAX_BYTES`, `Fault` for a name the caller cannot read, the reserve's refusal when no units can be had.
    pub fn copy(&mut self, path_ptr: u64) -> Result<(), i64> {
        self.wipe(0);
        if current_user_pt() == 0 {
            let s = unsafe { crate::file_ops::cstr_to_bytes(path_ptr as *const u8) };
            if s.len() < SMALL_USED {
                self.small[0][..s.len()].copy_from_slice(s);
                self.dirty[0] = s.len();
            } else if s.len() < PATH_MAX_BYTES {
                self.lease_all()?.prefix_mut(0, s.len()).copy_from_slice(s);
                self.spilled[0] = true;
            } else {
                return Err(Status::NameTooLong.to_syscall_ret());
            }
            self.len[0] = s.len();
            return Ok(());
        }
        let user = UserCStr::new(path_ptr);
        self.dirty[0] = NAME_SMALL;
        if let Ok(len) = user.read_into(&mut self.small[0][..SMALL_USED]) {
            self.dirty[0] = len;
            self.len[0] = len;
            return Ok(());
        }
        // No NUL in the stack buffer: only a readable window is worth a unit (a bad pointer faults here, taking none).
        if UserSlice::<u8>::new(path_ptr, SMALL_USED).read_into(&mut self.small[0][..SMALL_USED]).is_err() {
            return Err(Status::Fault.to_syscall_ret());
        }
        self.wipe(0);
        let unit = self.lease_all()?.prefix_mut(0, PATH_MAX_BYTES);
        match user.read_into(unit) {
            Ok(len) => {
                self.len[0] = len;
                self.spilled[0] = true;
                Ok(())
            }
            Err(_) if UserSlice::<u8>::new(path_ptr, PATH_MAX_BYTES).read_into(unit).is_ok() => {
                Err(Status::NameTooLong.to_syscall_ret())
            }
            Err(_) => Err(Status::Fault.to_syscall_ret()),
        }
    }

    /// Write buffer `i` (not 0) from the name: `write` is given the name and at most `room` bytes for its result, whose length it answers.
    pub fn write_with(&mut self, i: usize, room: usize, write: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, i64>) -> Result<(), i64> {
        self.wipe(i);
        let spill = self.spilled[0] || room > SMALL_USED;
        if spill {
            self.lease_all()?;
        } else {
            self.dirty[i] = room;
        }
        let named = self.len[0];
        let (head, tail) = self.small.split_at_mut(i);
        let n = match &mut self.units {
            Some(units) if self.spilled[0] => {
                let (name, out) = units.unit_and_prefix_mut(0, i, room.min(PATH_MAX_BYTES));
                write(&name[..named], out)?
            }
            Some(units) if spill => write(&head[0][..named], units.prefix_mut(i, room.min(PATH_MAX_BYTES)))?,
            _ => write(&head[0][..named], &mut tail[0])?,
        };
        self.len[i] = n;
        self.spilled[i] = spill;
        Ok(())
    }

    /// Keep the name in buffer `i` (not 0) for [`recall`](Self::recall), so another can be copied.
    pub fn put_by(&mut self, i: usize) -> Result<(), i64> {
        let n = self.len[0];
        self.write_with(i, n, |name, out| {
            out[..n].copy_from_slice(name);
            Ok(n)
        })
    }

    /// The name [`put_by`](Self::put_by) kept in buffer `i` is the name again.
    pub fn recall(&mut self, i: usize) {
        self.wipe(0);
        let n = self.len[i];
        match &mut self.units {
            Some(units) if self.spilled[i] => units.copy_back(i, 0, n),
            _ => {
                let (head, tail) = self.small.split_at_mut(i);
                head[0][..n].copy_from_slice(&tail[0][..n]);
                self.dirty[0] = n;
            }
        }
        (self.len[0], self.spilled[0]) = (n, self.spilled[i]);
    }

    /// Join the name to `root` into buffer `i`. The name stays beneath: `Invalid` for an escape, `NameTooLong` past `PATH_MAX_BYTES`.
    pub fn join(&mut self, i: usize, root: &[u8]) -> Result<(), i64> {
        let room = root.len() + 1 + self.len[0];
        self.write_with(i, room, |name, out| join_status(azos_common::path::join_beneath(root, name, out)))
    }

    /// [`Self::join`] to the directory a call holds, and how many bytes of the result are its path. `CapStale` when it is no more.
    pub fn join_held(&mut self, i: usize, dir: &azos_caps::file_cap::Pin) -> Result<usize, i64> {
        let gone = Status::CapStale.to_syscall_ret();
        let len = dir.with_path(<[u8]>::len).ok_or(gone)?;
        let room = len + 1 + self.len[0];
        self.write_with(i, room, |name, out| {
            dir.with_path(|root| join_status(azos_common::path::join_beneath(root, name, out))).unwrap_or(Err(gone))
        })?;
        Ok(len)
    }

    /// The name as an absolute path, normal, into buffer `i`; a relative one starts at `/`. The refusals of [`Self::join`], and
    /// `Invalid` for a name of slashes alone or none at all.
    pub fn join_absolute(&mut self, i: usize) -> Result<(), i64> {
        let room = 1 + self.len[0];
        self.write_with(i, room, |name, out| {
            let below = name.iter().position(|&b| b != b'/').map_or(&[][..], |at| &name[at..]);
            join_status(azos_common::path::join_beneath(azos_common::path::ROOT_DIR, below, out))
        })
    }
}

impl<const N: usize> Drop for Paths<N> {
    fn drop(&mut self) {
        for i in 0..N {
            self.wipe(i);
        }
    }
}

fn join_status(r: Result<usize, JoinError>) -> Result<usize, i64> {
    r.map_err(|e| match e {
        JoinError::Invalid => Status::Invalid,
        JoinError::TooLong => Status::NameTooLong,
    }
    .to_syscall_ret())
}

fn refusal(e: LeaseError) -> i64 {
    match e {
        LeaseError::Interrupted => Status::Interrupted,
        LeaseError::TooMany => Status::Invalid,
        LeaseError::Unavailable => Status::NoMemory,
    }
    .to_syscall_ret()
}
