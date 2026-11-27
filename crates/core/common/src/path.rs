// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One join of a directory and a name. The authority check and the open must not each define "beneath".

/// The directory the kernel opens its own files from. Ring 3 holds it only when its row grants a tree on `/`.
pub const ROOT_DIR: &[u8] = b"/";

pub const MAX_PATH: usize = 512;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum JoinError {
    /// An escape or a malformed input. The caller cannot tell which.
    Invalid,
    TooLong,
}

/// `root` is absolute and canonical. `rel` is relative, non-empty, with no leading `/` and no NUL.
/// `..` that would leave `root` is [`JoinError::Invalid`]. `a/..` yields `/` when `root` is `/`.
pub fn join_beneath(root: &[u8], rel: &[u8], out: &mut [u8; MAX_PATH]) -> Result<usize, JoinError> {
    if root.first() != Some(&b'/') || rel.is_empty() || rel[0] == b'/' || rel.contains(&0) {
        return Err(JoinError::Invalid);
    }
    let mut n = 0usize;
    let push = |out: &mut [u8; MAX_PATH], n: &mut usize, c: &[u8]| -> Result<(), JoinError> {
        let end = n.checked_add(1).and_then(|e| e.checked_add(c.len())).ok_or(JoinError::TooLong)?;
        if end > MAX_PATH { return Err(JoinError::TooLong); }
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
        out[0] = b'/';
        n = 1;
    }
    Ok(n)
}
