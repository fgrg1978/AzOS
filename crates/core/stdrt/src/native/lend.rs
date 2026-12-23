// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What this process can pass on to a child: a stream it was lent itself, and a directory beneath its own root.

use azos_abi::cap::{targets::Endpoint, CapPerms, HandleWord};
use azos_abi::error::Status;
use azos_abi::invoke::NODE_SUBDIR;

use super::pipe::{self, End};
use crate::start::{cap, role, Lent, Role};
use crate::sys::{answer, invoke};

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

/// A handle on the directory `path` to lend as [`Role::Dir`], and the rights it carries: read and write, or read alone where this process holds no more. `None` for this process's own root, which every child of it can already be given by its row.
/// The child's names are beneath it. The caller closes the handle when no child took it.
pub fn directory(path: &[u8]) -> Result<Option<(HandleWord, CapPerms)>, Status> {
    crate::fs::with_abs(path, |abs| {
        if abs == b"/\0" {
            return Ok(None);
        }
        let (dir, name) = crate::fs::beneath(abs)?;
        let mint = |rights: CapPerms| {
            answer(invoke(dir, NODE_SUBDIR, [name.as_ptr() as u64, u64::from(rights.bits()), 0, 0]).0).map(|h| Some((h, rights)))
        };
        match mint(CapPerms::RW) {
            Err(Status::Denied | Status::CapPerms) => mint(CapPerms::READ),
            made => made,
        }
    })
}
