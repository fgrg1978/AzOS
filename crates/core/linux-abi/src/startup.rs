// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A role becomes a descriptor. `In` is 0, `Out` is 1, `Log` is 2, and
//! `Grant(n)` is 3 + n (`azos_abi::ushell::Role::linux_fd`). The console
//! lands on 1 and 2 when it was lent and no handle took the role, and on 0
//! when console input was lent (`SPAWN_F_CONSOLE_IN`). The in-kernel
//! personality and the ring-3 runtime both build their tables from this.
//! The native side never numbers a role.

use azos_abi::ushell::{role_entry, Role, RoleEntry, SPAWN_F_CONSOLE_IN, STARTUP_ROLES};

/// Descriptors a spawn can hand a Linux task.
pub const STARTUP_FDS: usize = 8;

/// One of a Linux task's first descriptors, at the moment it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdSource {
    /// Not open.
    Closed,
    /// The console: its write op on 1 and 2, its line discipline on 0.
    Console,
    /// A capability handle in the task's own table (a file, a pipe region,
    /// a lent endpoint).
    Handle(u32),
}

/// Descriptors 0..=7 from the lent `roles` and the spawn flags `flags`.
pub fn fds_from_roles(roles: &[RoleEntry; STARTUP_ROLES], flags: u32) -> [FdSource; STARTUP_FDS] {
    let console = role_entry(roles, Role::Console).is_some();
    let mut fds = [FdSource::Closed; STARTUP_FDS];
    for (fd, slot) in fds.iter_mut().enumerate() {
        let Some(role) = Role::from_linux_fd(fd) else { continue };
        *slot = match role_entry(roles, role) {
            Some(e) => FdSource::Handle(e.handle),
            None => match role {
                Role::In if flags & SPAWN_F_CONSOLE_IN != 0 => FdSource::Console,
                Role::Out | Role::Log if console => FdSource::Console,
                _ => FdSource::Closed,
            },
        };
    }
    fds
}
