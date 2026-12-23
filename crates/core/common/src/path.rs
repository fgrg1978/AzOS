// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One join of a directory and a name. The authority check and the open must not each define "beneath".

/// The directory the kernel opens its own files from. Ring 3 holds it only when its row grants a tree on `/`.
pub const ROOT_DIR: &[u8] = b"/";

/// Longest joined path. The kernel refuses a name at this length and so does every file system behind it
/// (`azos_abi::syscall_nr::PATH_MAX_BYTES`, held equal where both are in sight).
pub const MAX_PATH: usize = 4096;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum JoinError {
    /// An escape or a malformed input. The caller cannot tell which.
    Invalid,
    /// The result fits neither `out` nor [`MAX_PATH`].
    TooLong,
}

/// `root` is absolute and canonical. `rel` is relative, non-empty, with no leading `/` and no NUL.
/// `..` that would leave `root` is [`JoinError::Invalid`]. `a/..` yields `/` when `root` is `/`.
/// An `out` of `root.len() + 1 + rel.len()` bytes is always enough. On an error `out` holds no path.
pub fn join_beneath(root: &[u8], rel: &[u8], out: &mut [u8]) -> Result<usize, JoinError> {
    if root.first() != Some(&b'/') || rel.is_empty() || rel[0] == b'/' || rel.contains(&0) {
        return Err(JoinError::Invalid);
    }
    let mut n = 0usize;
    let room = out.len().min(MAX_PATH);
    let push = |out: &mut [u8], n: &mut usize, c: &[u8]| -> Result<(), JoinError> {
        let end = n.checked_add(1).and_then(|e| e.checked_add(c.len())).ok_or(JoinError::TooLong)?;
        if end > room { return Err(JoinError::TooLong); }
        out[*n] = b'/';
        out[*n + 1..end].copy_from_slice(c);
        *n = end;
        Ok(())
    };
    let root = match root.iter().position(|&b| b == 0) { Some(z) => &root[..z], None => root };
    for c in root.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if c == b"." || c == b".." { return Err(JoinError::Invalid); }
        push(out, &mut n, c)?;
    }
    let floor = n;
    for c in rel.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                if n == floor { return Err(JoinError::Invalid); }
                // Above `floor` the bytes are `/name` runs. Drop the last one.
                n = floor + out[floor..n].iter().rposition(|&b| b == b'/').unwrap_or(0);
            }
            _ => push(out, &mut n, c)?,
        }
    }
    if n == 0 {
        *out.first_mut().ok_or(JoinError::TooLong)? = b'/';
        n = 1;
    }
    Ok(n)
}

/// Whether `path` is what [`join_beneath`] answers for `root` or a name beneath it: absolute, no empty, `.` or `..` component, no NUL,
/// at most [`MAX_PATH`] bytes. The file system asks this of a path it is handed already joined.
pub fn is_beneath(root: &[u8], path: &[u8]) -> bool {
    let Some((b'/', rest)) = path.split_first() else { return false };
    let plain = |c: &[u8]| !matches!(c, b"" | b"." | b"..") && !c.contains(&0);
    if path.len() > MAX_PATH || !(rest.is_empty() || rest.split(|&b| b == b'/').all(plain)) {
        return false;
    }
    let root = match root.iter().position(|&b| b == 0) { Some(z) => &root[..z], None => root };
    let mut at = rest.split(|&b| b == b'/');
    root.first() == Some(&b'/') && root.split(|&b| b == b'/').filter(|c| !c.is_empty()).all(|c| at.next() == Some(c))
}
