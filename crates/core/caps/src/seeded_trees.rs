// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Directory roots interned by the topology build and the kernel.

/// Distinct places, including the reserved root.
pub const MAX_TREES: usize = 32;

/// Longest root of a tree the topology grants, in bytes (after normalisation).
pub const TREE_PATH_MAX: usize = 64;
const _: () = assert!(TREE_PATH_MAX <= u8::MAX as usize, "a tree path length is stored in a byte");

#[derive(Debug, PartialEq, Eq)]
pub enum TreeError {
    Invalid,
    Full,
}

pub struct Trees {
    paths: [[u8; TREE_PATH_MAX]; MAX_TREES],
    lens:  [u8; MAX_TREES],
    count: usize,
}

impl Trees {
    pub const fn with_root() -> Self {
        let mut paths = [[0u8; TREE_PATH_MAX]; MAX_TREES];
        paths[0][0] = b'/';
        let mut lens = [0u8; MAX_TREES];
        lens[0] = 1;
        Trees { paths, lens, count: 1 }
    }

    pub fn root(&self, i: usize) -> Option<&[u8]> {
        (i < self.count).then(|| &self.paths[i][..self.lens[i] as usize])
    }

    pub fn intern(&mut self, path: TreePath) -> Result<u32, TreeError> {
        let TreePath { bytes: norm, len } = path;
        for i in 0..self.count {
            if self.root(i) == Some(&norm[..usize::from(len)]) {
                return Ok(i as u32);
            }
        }
        if self.count >= MAX_TREES { return Err(TreeError::Full); }
        let i = self.count;
        self.paths[i] = norm;
        self.lens[i] = len;
        self.count += 1;
        Ok(i as u32)
    }
}

/// `None` when relative or a component is `.` or `..`. FAT32 directories carry `..`, so those are not resolved here.
pub fn components(path: &[u8]) -> Option<impl Iterator<Item = &[u8]> + Clone> {
    if path.first() != Some(&b'/') { return None; }
    let it = path.split(|&b| b == b'/').filter(|c| !c.is_empty());
    if it.clone().any(|c| c == b"." || c == b"..") { return None; }
    Some(it)
}

pub struct TreePath {
    bytes: [u8; TREE_PATH_MAX],
    len: u8,
}

impl TreePath {
    pub fn parse(target: &[u8]) -> Result<Self, TreeError> {
        let mut bytes = [0; TREE_PATH_MAX];
        let len = normalise(target, &mut bytes).ok_or(TreeError::Invalid)? as u8;
        Ok(Self { bytes, len })
    }
}

/// Collapse `//` and drop a trailing `/`. `None` when the target is refused.
fn normalise(target: &[u8], out: &mut [u8; TREE_PATH_MAX]) -> Option<usize> {
    let comps = components(target)?;
    let mut n = 0usize;
    for c in comps {
        let end = n.checked_add(1)?.checked_add(c.len())?;
        if end > TREE_PATH_MAX { return None; }
        out[n] = b'/';
        out[n + 1..end].copy_from_slice(c);
        n = end;
    }
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    Some(n)
}
