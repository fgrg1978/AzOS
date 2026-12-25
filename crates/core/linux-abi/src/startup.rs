// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A role becomes a descriptor ([`fd_of`], [`role_of`]). The console
//! lands on 1 and 2 when it was lent and no handle took the role, and on 0
//! when console input was lent (`SPAWN_F_CONSOLE_IN`). The in-kernel
//! personality and the ring-3 runtime both build their tables from this.
//! The native side never numbers a role.

use azos_abi::ushell::{role_entry, Role, RoleEntry, ROLE_GRANTS, SPAWN_F_CONSOLE_IN};

/// Descriptor numbers addressable by the role encoding, including sparse grants.
pub const STARTUP_FDS: usize = 3 + ROLE_GRANTS as usize;

/// A spawn counts entries, including the directory and the shared console.
pub struct MoveList<const MAX: usize> {
    entries: [azos_abi::ushell::Move; MAX],
    len: usize,
}

impl<const MAX: usize> MoveList<MAX> {
    pub fn new() -> Self {
        const { assert!(MAX <= STARTUP_FDS); }
        Self { entries: [azos_abi::ushell::Move::default(); MAX], len: 0 }
    }

    pub fn push(&mut self, entry: azos_abi::ushell::Move) -> Result<(), azos_abi::error::Status> {
        let slot = self.entries.get_mut(self.len).ok_or(azos_abi::error::Status::TableFull)?;
        *slot = entry;
        self.len += 1;
        Ok(())
    }

    pub fn as_slice(&self) -> &[azos_abi::ushell::Move] {
        &self.entries[..self.len]
    }
}

/// The descriptor a Linux task sees `role` as; `None` for the console and the directory, which are no descriptor. The one place a role becomes a number.
pub const fn fd_of(role: Role) -> Option<usize> {
    match role {
        Role::In => Some(0),
        Role::Out => Some(1),
        Role::Log => Some(2),
        Role::Console | Role::Dir => None,
        Role::Grant(n) => Some(3 + n as usize),
    }
}

/// The role lent as descriptor `fd` (the inverse of [`fd_of`]); `None` past `Grant(ROLE_GRANTS - 1)`.
pub const fn role_of(fd: usize) -> Option<Role> {
    match fd {
        0 => Some(Role::In),
        1 => Some(Role::Out),
        2 => Some(Role::Log),
        _ if fd < 3 + ROLE_GRANTS as usize => Some(Role::Grant((fd - 3) as u8)),
        _ => None,
    }
}

/// One of a Linux task's first descriptors, at the moment it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdSource {
    /// Not open.
    Closed,
    /// The console: its write op on 1 and 2, its line discipline on 0.
    Console,
    /// A capability handle in the task's own table (a file, a pipe region,
    /// a lent endpoint).
    Handle(azos_abi::cap::HandleWord),
}

/// Descriptors representable by the lent `roles` and the spawn flags `flags`.
pub fn fds_from_roles(roles: &[RoleEntry], flags: u32) -> [FdSource; STARTUP_FDS] {
    let console = role_entry(roles, Role::Console).is_some();
    let mut fds = [FdSource::Closed; STARTUP_FDS];
    for (fd, slot) in fds.iter_mut().enumerate() {
        let Some(role) = role_of(fd) else { continue };
        *slot = match role_entry(roles, role) {
            Some(e) => usize::try_from(e.handle).map_or(FdSource::Closed, FdSource::Handle),
            None => match role {
                Role::In if flags & SPAWN_F_CONSOLE_IN != 0 => FdSource::Console,
                Role::Out | Role::Log if console => FdSource::Console,
                _ => FdSource::Closed,
            },
        };
    }
    fds
}

/// Linux limits each string, including its NUL, to 32 pages.
pub fn string_count(bytes: &[u8], page_size: usize) -> Option<usize> {
    let max = page_size.checked_mul(32)?;
    let count = azos_abi::ushell::count_cstrs(bytes)?;
    bytes.split_inclusive(|&b| b == 0).all(|s| s.len() <= max).then_some(count)
}

/// A held directory covering a Linux cwd. The empty relative name denotes
/// the exact directory the parent itself inherited as a minted role.
pub struct CwdDir<'a> {
    pub handle: u64,
    pub rights: azos_abi::cap::DirRights,
    pub relative: &'a [u8],
}

/// Only the exact cwd travels, with the rights `mint` answers for the handle it made. At "/" the child uses its row's root.
pub fn cwd_move<'a, E>(
    cwd: &'a [u8],
    resolve: impl FnOnce(&'a [u8]) -> Result<CwdDir<'a>, E>,
    mint: impl FnOnce(&CwdDir<'_>) -> Result<(u64, azos_abi::cap::DirRights), E>,
) -> Result<Option<azos_abi::ushell::Move>, E> {
    if cwd == b"/\0" { return Ok(None); }
    let dir = resolve(cwd)?;
    let (handle, rights) = if dir.relative.is_empty() { (dir.handle, dir.rights) } else { mint(&dir)? };
    Ok(Some(azos_abi::ushell::Move::handle(Role::Dir, handle).with_dir_rights(rights)))
}
