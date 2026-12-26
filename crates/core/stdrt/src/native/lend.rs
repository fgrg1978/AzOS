// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What this process can pass on to a child: a stream it was lent itself, and a directory beneath its own root.

use azos_abi::cap::{targets::Endpoint, DirRights, HandleWord};
use azos_abi::error::Status;
use azos_abi::invoke::NODE_SUBDIR;

use super::pipe::{self, End};
use crate::start::{cap, role, Lent, Role};
use crate::sys::{answer, invoke_name};

/// A stream of this process, as a child may be lent it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shared {
    /// Nothing: this process has none, or it is the terminal, which belongs to this process's job alone.
    Nothing,
    Console,
    /// The region of a pipe and the end this process holds. Both processes then hold that end.
    Pipe(HandleWord, End),
}

/// How a child can share what this process has as `from`. `Unsupported` for a file: the kernel moves a file handle, so this process would lose its own.
pub fn stream(from: Role) -> Result<Shared, Status> {
    let console = || match from {
        Role::Out | Role::Log => role(Role::Console),
        _ => None,
    };
    match role(from).or_else(console) {
        None => Ok(Shared::Nothing),
        Some(Lent::Console) => Ok(Shared::Console),
        Some(Lent::Pipe(end)) => {
            pipe::region_of(end).map(|(region, end)| Shared::Pipe(region, end)).map_err(|_| Status::BadHandle)
        }
        Some(Lent::Handle(_)) if cap::<Endpoint>(from).is_ok() => Ok(Shared::Nothing),
        Some(Lent::Handle(_)) => Err(Status::Unsupported),
    }
}

/// A handle on the directory `path` to lend as [`Role::Dir`], and the rights to lend it with: all it takes to work there, or to look where this process may change nothing, and to give it to children of its own. A refusal where this process may lend nothing.
/// This process's own root goes to look in, and no further, where its row grants the root itself; elsewhere `None`, and the child has what its row gives.
/// The child's names are beneath it. The caller closes the handle when no child took it.
pub fn directory(path: &[u8]) -> Result<Option<(HandleWord, DirRights)>, Status> {
    crate::fs::with_abs(path, |abs| {
        let (dir, name) = crate::fs::beneath(abs)?;
        let mint = |rights: DirRights| {
            answer(invoke_name::<NODE_SUBDIR>(dir, name, u64::from(rights.bits()), 0).0).map(|h| Some((h, rights)))
        };
        if abs == b"/\0" {
            return match mint(DirRights::VIEW | DirRights::LEND) {
                Ok(made) => Ok(made.map(|(h, _)| (h, DirRights::VIEW))),
                Err(Status::Invalid | Status::CapPerms | Status::Denied) => Ok(None),
                Err(e) => Err(e),
            };
        }
        match mint(DirRights::ALL) {
            Err(Status::Denied | Status::CapPerms) => mint(DirRights::VIEW | DirRights::LEND),
            made => made,
        }
    })
}
