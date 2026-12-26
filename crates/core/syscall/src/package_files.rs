// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The program files of the applied packages that have no row of their own name, each with the row its bytes run under.
//! A file's name only picks the grant or the budget to ask for. An exec judges the bytes ([`crate::exec_grant::decide`]).

use azos_common::cell::SetOnce;

/// One program file of an applied package.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PackageFile {
    /// Its name in `APPS/`.
    pub file: &'static str,
    /// The row its bytes are bound to.
    pub row: &'static str,
}

static FILES: SetOnce<&'static [PackageFile]> = SetOnce::new();

/// Take the files of the programs the boot bound, before anything is started. `false` for a second table, which is dropped.
pub fn register(files: &'static [PackageFile]) -> bool {
    FILES.try_put(files).is_ok()
}

/// The row a file called `name` runs under: `name` itself, unless it is a program of a package's set. A shipped program or a row
/// called `name` keeps the name, so a package cannot stand between a caller and the grant it holds.
pub fn row_of_file(name: &[u8]) -> &[u8] {
    let Some(f) = FILES.get().and_then(|all| all.iter().find(|f| f.file.as_bytes() == name)) else { return name };
    let has_row = azos_caps::seccomp::profile_named(name).is_some()
        || azos_topology::get().is_some_and(|t| t.tasks().iter().any(|r| r.name.as_bytes() == name));
    if has_row { name } else { f.row.as_bytes() }
}
