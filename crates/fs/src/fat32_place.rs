// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a name is, and whose bytes a chain has. A cluster number outlives what it named: the directory or the file goes, and the
//! number is another's. A change looks its names up under the claim ([`claim_name`]). A reader takes no claim, and looks again when a
//! chain was freed meanwhile ([`settled`]).

use super::*;
use crate::vfs::{FsErr, InodeKey};
use core::sync::atomic::Ordering::{AcqRel, Acquire};

/// Directory, 8.3 name, and the VFS key. The root is one directory among the rest.
#[derive(Clone, Copy)]
pub(super) struct FName {
    pub(super) dir: u32,
    pub(super) name: [u8; 11],
    pub(super) key: InodeKey,
}

impl FName {
    /// `NotFound` when a directory is missing, `WrongType` when one is a file. True while the claim is held, or inside [`settled`].
    pub(super) fn of_key(v: &'static Vol, key: &InodeKey) -> Result<FName, FsError> {
        let (dir, last) = resolve_parent(v, path_of(key))?;
        let name = component_to_83(last).ok_or(FsError::InvalidArg)?;
        Ok(FName { dir, name, key: *key })
    }

    pub(super) fn same(&self, other: &FName) -> bool {
        self.dir == other.dir && self.name == other.name
    }
}

pub(super) fn path_of(key: &InodeKey) -> &[u8] {
    key.bytes.split(|&b| b == 0).next().unwrap_or(&[])
}

/// The claim, and `key`'s place looked up under it: no directory above it goes until the claim ends.
pub(super) fn claim_name(v: &'static Vol, key: &InodeKey) -> Result<(MutationClaim, FName), FsError> {
    let claim = mutation_claim(v);
    let f = FName::of_key(v, key)?;
    Ok((claim, f))
}

/// A path's directory, its last name, and the entry it has there.
pub(super) struct Found {
    pub(super) dir: u32,
    pub(super) name: [u8; 11],
    pub(super) entry: Option<DirentLocation>,
}

/// Under the claim, or inside [`settled`].
pub(super) fn look_up(v: &'static Vol, path: &[u8]) -> Result<Found, FsError> {
    let (dir, last) = resolve_parent(v, path)?;
    let name = component_to_83(last).ok_or(FsError::InvalidArg)?;
    let entry = match dir_find_in(v, dir, &name) {
        Ok(at) => Some(at),
        Err(FsError::NotFound) => None,
        Err(e) => return Err(e),
    };
    Ok(Found { dir, name, entry })
}

/// The name of a chain is gone, and its clusters may be another's from here on. Before the first of them can be.
pub(super) fn chain_goes(v: &'static Vol) {
    v.chains_gone.fetch_add(1, AcqRel);
}

/// What had happened to a volume at one instant.
pub(super) struct Moment {
    gone: u64,
    pub(super) gen: u32,
}

impl Moment {
    pub(super) fn now(v: &'static Vol) -> Moment {
        // In this order: a chain goes after the write that took its name.
        let gone = v.chains_gone.load(Acquire);
        Moment { gone, gen: v.write_gen.load(Acquire) }
    }

    /// What was looked up and read since holds. `failed`: something did not read, which any write under way may explain.
    pub(super) fn holds(&self, v: &'static Vol, failed: bool) -> bool {
        v.chains_gone.load(Acquire) == self.gone && (!failed || v.write_gen.load(Acquire) == self.gen)
    }
}

/// Looks that others may spoil before one is made under the claim.
const LOOK_TRIES: usize = 8;

/// The answer of `look`, which goes from a name to its entry or its bytes and takes no claim: again while a chain was freed under it, or
/// while it failed with `io` beside a write. The last look is under the claim, where no name goes and so no named chain does.
/// The caller holds no claim.
pub(super) fn settled<R, E: PartialEq>(v: &'static Vol, io: E, mut look: impl FnMut() -> Result<R, E>) -> Result<R, E> {
    for _ in 0..LOOK_TRIES {
        let start = Moment::now(v);
        let r = look();
        if start.holds(v, r.as_ref().err() == Some(&io)) { return r; }
    }
    let _m = mutation_claim(v);
    look()
}

/// The entry `key` names now.
pub(super) fn entry_of(v: &'static Vol, key: &InodeKey) -> Result<RootEntry, FsErr> {
    settled(v, FsError::Io, || {
        let f = FName::of_key(v, key)?;
        lookup_entry(v, f.dir, &f.name)
    }).map_err(fs_err)
}

/// [`entry_of`], where a name no directory can hold is absent. A directory that cannot be read is not.
pub(super) fn entry_or_absent(v: &'static Vol, key: &InodeKey) -> Result<RootEntry, FsErr> {
    entry_of(v, key).map_err(|e| if e == FsErr::Io { e } else { FsErr::NotFound })
}

/// The file `key` names now, from `offset`.
pub(super) fn read_named(v: &'static Vol, key: &InodeKey, offset: u32, dst: &mut [u8], retain: bool) -> Result<usize, FsErr> {
    settled(v, FsErr::Io, || {
        let f = FName::of_key(v, key).map_err(fs_err)?;
        match lookup_entry(v, f.dir, &f.name) {
            Ok(e) if e.attr & ATTR_DIRECTORY != 0 => Err(FsErr::IsDir),
            Ok(e) => fat32_read_range_on(v, e.cluster, e.size, offset, dst, retain).map_err(fs_err),
            Err(FsError::NotFound) => Err(FsErr::Stale),
            Err(e) => Err(fs_err(e)),
        }
    })
}

/// All of the file `stat` told of, or the first `dst.len()` bytes. `Stale` when the name has another chain or size by now.
pub(super) fn read_stated(
    v: &'static Vol, key: &InodeKey, st: &crate::vfs::FileStat, dst: &mut [u8],
) -> Result<usize, FsErr> {
    let want = dst.len().min(usize::try_from(st.size).unwrap_or(usize::MAX));
    settled(v, FsErr::Io, || {
        let f = FName::of_key(v, key).map_err(fs_err)?;
        let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        if (e.cluster, u64::from(e.size)) != (st.cookie, st.size) { return Err(FsErr::Stale); }
        let n = fat32_read_chain_on(v, e.cluster, dst);
        if n < want { Err(FsErr::Io) } else { Ok(n) }
    })
}

/// The entries of `dir` from slot `at` on. A directory that may have gone is looked up again, and the listing goes on at its slot.
pub(super) fn list_each(v: &'static Vol, dir: &[u8], mut at: u64, each: crate::vfs::DirEach<'_>) -> Result<bool, FsErr> {
    let mut walk: Option<(Moment, Fat32DirIter)> = None;
    let mut ent = crate::vfs::DirEnt::new();
    loop {
        // A look that is made again has lost its walk with the entry it took.
        let next = settled(v, FsError::Io, || {
            let (since, mut it) = match walk.take().filter(|(since, _)| since.holds(v, false)) {
                Some(open) => open,
                None => {
                    let since = Moment::now(v);
                    let mut it = fat32_opendir_on(v, Volume { _private: () }, dir)?;
                    it.skip_to(at)?;
                    (since, it)
                }
            };
            Ok((it.next()?, since, it))
        });
        let e = match next {
            Ok((Some(e), since, it)) => {
                at = it.slot;
                walk = Some((since, it));
                e
            }
            Ok((None, ..)) => return Ok(true),
            Err(FsError::Io) if cfg!(feature = "fat-dir-error-empty-canary") => return Ok(true),
            Err(e) => return Err(fs_err(e)),
        };
        ent.set(&e.name[..e.name_len as usize], e.is_dir, u64::from(e.size));
        if !each(&ent, at) { return Ok(false); }
    }
}
