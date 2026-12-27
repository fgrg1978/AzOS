// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Builtins, then applets, then images in the shell’s search directory.
//! The child's profile and topology are taken from the image bytes.

use azos_abi::cap::DirRights;

/// Longest absolute path the shell builds.
pub const PATH_MAX: usize = 128;
/// Multicall image for the small tools.
pub const TOOLBOX: &[u8] = b"/fat/TOOLBOX.ELF";
/// Basic utilities image (`azos_coreutils`).
pub const COREUTIL: &[u8] = b"/fat/COREUTIL.ELF";
/// The image of every command from uutils, where they share one (Kconfig `UUTILS_ONE`).
pub const UUTILS: &[u8] = b"/fat/UUTILS.ELF";
/// The package tool's image.
pub const AZPKG: &[u8] = b"/fat/AZPKG.ELF";
/// Image search directory of the native shell.
pub const IMAGE_DIR: &[u8] = b"/fat";

/// Names `TOOLBOX.ELF` dispatches from `argv[0]`. Core utilities come from `COREUTIL.ELF`.
pub const APPLETS: &[&[u8]] = &[
    b"args", b"beep", b"clock", b"echo", b"fsck", b"hold", b"host", b"input", b"inspect", b"log", b"ls", b"ntp", b"ps", b"sensors", b"sleep", b"spin", b"swapoff", b"swapon", b"vm", b"wc", b"window",
    b"yes",
];

/// The commands from uutils: the name, its own image (Kconfig `UUTILS_EACH`), and whether it opens files.
pub const COMMANDS: &[(&[u8], &[u8], bool)] = &[
    (b"basename", b"/fat/BASENAME.ELF", false),
    (b"cat", b"/fat/CAT.ELF", true),
    (b"dirname", b"/fat/DIRNAME.ELF", false),
    (b"false", b"/fat/FALSE.ELF", false),
    (b"pwd", b"/fat/PWD.ELF", false),
    (b"true", b"/fat/TRUE.ELF", false),
];

/// The image of a command from uutils, in the shape `one` says.
pub fn command_image(name: &[u8], one: bool) -> Option<&'static [u8]> {
    COMMANDS.iter().find(|c| c.0 == name).map(|c| if one { UUTILS } else { c.1 })
}

/// What a program started as `name` from `image` may do in the folder it is lent. `None`: it opens nothing, and is lent none.
pub fn folder_rights(image: &[u8], name: &[u8]) -> Option<DirRights> {
    let of_name = |c: &&(&[u8], &[u8], bool)| image == UUTILS && c.0 == name;
    match COMMANDS.iter().find(|c| c.1 == image || of_name(c)) {
        Some((_, _, false)) => None,
        _ if image == AZPKG => None,
        _ if image == COREUTIL => Some(DirRights::WORK),
        _ => Some(DirRights::VIEW),
    }
}

/// Is a program from `image` lent the root when it works there? The commands from uutils hold no folder of their own; every
/// other program that is lent a folder reads from `/` down by its row.
/// Canary `sh-root-unlent-canary`: none is.
pub fn lent_at_root(image: &[u8]) -> bool {
    !cfg!(feature = "sh-root-unlent-canary") && (image == UUTILS || COMMANDS.iter().any(|c| c.1 == image && c.2))
}

/// The place among `words` of the file the program started from `image` is to read: the shell opens it, and the program gets
/// that file as `Role::Grant` of the same number.
pub fn file_operand(image: &[u8], words: &[&[u8]]) -> Option<u8> {
    match words {
        [_, b"admit" | b"install" | b"update", _] if image == AZPKG => Some(2),
        _ => None,
    }
}

/// `pwd`, with nothing but the options that ask for the path itself: a program works in its folder as in its root, so only the
/// shell can say where that is.
pub fn asks_where(words: &[&[u8]]) -> bool {
    words.split_first().is_some_and(|(name, options)| *name == b"pwd" && options.iter().all(|o| asks_the_path(o)))
}

/// An option of `pwd` that asks for the path itself.
pub fn asks_the_path(option: &[u8]) -> bool {
    matches!(option, b"-L" | b"-P" | b"--logical" | b"--physical")
}

/// Image an applet runs from, or `None` when `name` is not an applet.
pub fn applet_image(name: &[u8]) -> Option<&'static [u8]> {
    if let Some(image) = command_image(name, azos_limits::UUTILS_ONE) {
        Some(image)
    } else if APPLETS.iter().any(|a| *a == name) {
        Some(TOOLBOX)
    } else if azos_coreutils::is_tool(name) {
        Some(COREUTIL)
    } else {
        None
    }
}

/// Why a name or path did not resolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// No file of that name in any image search directory.
    NotFound,
    /// More than 8 characters before `.ELF`. FAT names are 8.3.
    NameTooLong,
    /// Empty, or a character FAT will not store.
    BadName,
    /// Joined path longer than [`PATH_MAX`].
    TooLong,
}

impl PathError {
    /// Text the shell can print for this error.
    pub fn message(self) -> &'static [u8] {
        match self {
            PathError::NotFound => b"command not found",
            PathError::NameTooLong => b"name longer than 8 characters (FAT 8.3 names, no long names)",
            PathError::BadName => b"not a valid 8.3 name",
            PathError::TooLong => b"path too long",
        }
    }
}

/// FAT stores an uppercase 8.3 basename, so a stem past eight characters is refused before lookup.
/// A trailing `.elf`, either case, is stripped.
pub fn elf_name(name: &[u8], out: &mut [u8; 12]) -> Result<usize, PathError> {
    let base = if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".elf") {
        &name[..name.len() - 4]
    } else {
        name
    };
    if base.is_empty() {
        return Err(PathError::BadName);
    }
    if base.len() > 8 {
        return Err(PathError::NameTooLong);
    }
    for (i, &b) in base.iter().enumerate() {
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(PathError::BadName);
        }
        out[i] = b.to_ascii_uppercase();
    }
    out[base.len()..base.len() + 4].copy_from_slice(b".ELF");
    Ok(base.len() + 4)
}

/// Join `path` onto `cwd`. Repeated and trailing slashes collapse, except the root slash.
/// `.` is dropped. `..` at the root stays put, so the result cannot climb out.
pub fn join(cwd: &[u8], path: &[u8], out: &mut [u8; PATH_MAX]) -> Result<usize, PathError> {
    let mut n = 0usize;
    // Start offset of each component, so `..` can pop back to it.
    let mut starts = [0usize; PATH_MAX / 2];
    let mut depth = 0usize;
    let mut add = |part: &[u8], n: &mut usize, depth: &mut usize, out: &mut [u8; PATH_MAX]| {
        for comp in part.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    if *depth > 0 {
                        *depth -= 1;
                        *n = starts[*depth];
                    }
                }
                c => {
                    if *n + 1 + c.len() > PATH_MAX || *depth == starts.len() {
                        return Err(PathError::TooLong);
                    }
                    starts[*depth] = *n;
                    *depth += 1;
                    out[*n] = b'/';
                    out[*n + 1..*n + 1 + c.len()].copy_from_slice(c);
                    *n += 1 + c.len();
                }
            }
        }
        Ok(())
    };
    if path.first() != Some(&b'/') {
        add(cwd, &mut n, &mut depth, out)?;
    }
    add(path, &mut n, &mut depth, out)?;
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    Ok(n)
}

/// A name containing `/` is joined to `cwd`. A bare name is tried as `<dir>/<NAME>.ELF`, in the explicitly supplied search directories.
/// The caller resolves builtins and applets before this.
pub fn resolve(
    name: &[u8],
    cwd: &[u8],
    search_dirs: &[u8],
    exists: &mut dyn FnMut(&[u8]) -> bool,
    out: &mut [u8; PATH_MAX],
) -> Result<usize, PathError> {
    if name.contains(&b'/') {
        let n = join(cwd, name, out)?;
        return if exists(&out[..n]) { Ok(n) } else { Err(PathError::NotFound) };
    }
    let mut file = [0u8; 12];
    let flen = elf_name(name, &mut file)?;
    for dir in search_dirs.split(|&b| b == b':') {
        if dir.is_empty() {
            continue;
        }
        let mut cand = [0u8; PATH_MAX];
        let mut tail = [0u8; 13];
        tail[0] = b'/';
        tail[1..1 + flen].copy_from_slice(&file[..flen]);
        let d = join(cwd, dir, &mut cand)?;
        let mut full = [0u8; PATH_MAX];
        full[..d].copy_from_slice(&cand[..d]);
        let start = if d == 1 { 0 } else { d };
        if start + 1 + flen > PATH_MAX {
            return Err(PathError::TooLong);
        }
        full[start..start + 1 + flen].copy_from_slice(&tail[..1 + flen]);
        let len = start + 1 + flen;
        if exists(&full[..len]) {
            out[..len].copy_from_slice(&full[..len]);
            return Ok(len);
        }
    }
    Err(PathError::NotFound)
}
