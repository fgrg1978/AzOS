// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shell lends `DIR` as `Role::Dir`, read-only unless write was asked.
//! That directory is the child's libsys root, so absolute paths resolve under it.

use azos_abi::cap::DirRights;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jail<'a> {
    /// Directory as typed. Not resolved yet; still relative to the shell's place.
    pub dir: &'a [u8],
    pub rights: DirRights,
    /// Words that belong to `jail` itself. The command starts at this index.
    pub skip: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JailError {
    NoDir,
    NoCommand,
    BadOption,
}

impl JailError {
    pub fn message(self) -> &'static [u8] {
        match self {
            JailError::NoDir => b"usage: jail [-w] DIR command [args]",
            JailError::NoCommand => b"no command to run in the directory",
            JailError::BadOption => b"only -w is an option",
        }
    }
}

/// The places where the shell lends a directory to be changed: the volume and the scratch. The stick is the shell's alone to
/// change, by a redirection.
const LENT_FOR_WRITE: [&[u8]; 2] = [b"/fat", b"/tmp"];

/// May the shell lend `dir`, an absolute path, to be changed? The kernel still decides what the shell's own row covers.
pub fn lends_write(dir: &[u8]) -> bool {
    LENT_FOR_WRITE.iter().any(|&at| dir.strip_prefix(at).is_some_and(|rest| rest.is_empty() || rest[0] == b'/'))
}

/// The name of the absolute path `abs` (NUL-terminated) beneath the shell's root, as `NODE_SUBDIR` takes it: `.` for the root.
pub fn below_root(abs: &[u8]) -> &[u8] {
    let name = &abs[abs.iter().position(|&b| b != b'/').unwrap_or(abs.len())..];
    if matches!(name.first(), None | Some(0)) { b".\0" } else { name }
}

/// What a program working in `dir`, an absolute path, is lent of it with `rights`: also the right to lend it on to programs it
/// starts there, except at the root, which goes to that one program to look in.
/// Canary `sh-root-lent-on-canary`: the root as any other folder.
pub fn working_rights(dir: &[u8], rights: DirRights) -> DirRights {
    let root = !dir.is_empty() && dir.iter().all(|&b| b == b'/') && !cfg!(feature = "sh-root-lent-on-canary");
    if root { rights.intersection(DirRights::VIEW) } else { rights | DirRights::LEND }
}

/// Word 0 is `jail` and is not inspected here. It may look and read; `-w` lets it change files too. Neither lets it lend the directory on.
/// Canary `jail-writable-canary`: always both.
pub fn split<'a>(words: &[&'a [u8]]) -> Result<Jail<'a>, JailError> {
    let mut at = 1;
    let mut rights = DirRights::VIEW;
    if words.get(at) == Some(&&b"-w"[..]) {
        rights = DirRights::WORK;
        at += 1;
    } else if words.get(at).is_some_and(|w| w.first() == Some(&b'-') && w.len() > 1) {
        return Err(JailError::BadOption);
    }
    if cfg!(feature = "jail-writable-canary") {
        rights = DirRights::WORK;
    }
    let dir = *words.get(at).ok_or(JailError::NoDir)?;
    if words.len() <= at + 1 {
        return Err(JailError::NoCommand);
    }
    Ok(Jail { dir, rights, skip: at + 1 })
}
