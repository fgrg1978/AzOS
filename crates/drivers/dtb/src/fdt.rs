// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tree by node, for the frameworks that follow phandles: lookups over the crate's one cursor. A damaged blob is `None`,
//! not a panic. Each scans the structure block: fine at boot, too slow for a hot path.

use super::{blob_at, Tok, TokCursor};

/// Deepest node nesting the parent and `reg` lookups follow.
pub const MAX_DEPTH: usize = 16;

/// Deepest node nesting [`Fdt::walk`] visits.
pub const WALK_DEPTH: usize = 8;

/// Byte offset of this node's `FDT_BEGIN_NODE` token. Same number as `azos_hwbus::Device::dt_node`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeId(pub u32);

/// Ancestors of a node, root first. The node itself is not included.
#[derive(Clone, Copy, Debug)]
pub struct Ancestors {
    ids: [NodeId; MAX_DEPTH],
    len: usize,
}

impl Ancestors {
    pub fn as_slice(&self) -> &[NodeId] {
        &self.ids[..self.len]
    }
    /// The parent, `None` for the root.
    pub fn parent(&self) -> Option<NodeId> {
        self.as_slice().last().copied()
    }
}

#[derive(Clone, Copy)]
pub struct Fdt<'a> {
    c: TokCursor<'a>,
}

impl<'a> Fdt<'a> {
    /// The tree at `ptr`, as long as its header says, once it passed [`check`](super::check): a damaged tree is no tree.
    ///
    /// # Safety
    /// Same precondition as [`dtb_parse`](super::dtb_parse), and nothing writes to the blob during `'a`.
    pub unsafe fn at(ptr: *const u8) -> Option<Fdt<'a>> {
        // SAFETY: the caller's precondition.
        super::check(unsafe { blob_at(ptr) }?).ok()?.fdt()
    }

    /// `None` for a bad magic, a version below 16, or blocks that do not fit in the blob.
    pub fn parse(blob: &'a [u8]) -> Option<Fdt<'a>> {
        TokCursor::open(blob).filter(TokCursor::struct_fits).map(|c| Fdt { c })
    }

    /// The cursor after the opening token of `n`: at its first property.
    fn inside(&self, n: NodeId) -> Option<TokCursor<'a>> {
        let mut c = self.c;
        c.cursor = n.0 as usize;
        matches!(c.next()?, Tok::Begin).then_some(c)
    }

    /// Name with its unit address (`uart@10000000`). The root's name is empty.
    pub fn name(&self, n: NodeId) -> Option<&'a str> {
        core::str::from_utf8(self.inside(n)?.node_name()).ok()
    }

    /// Properties of `n`, in the order the blob stores them.
    pub fn props(&self, n: NodeId) -> Props<'a> {
        Props { c: self.inside(n) }
    }

    pub fn prop(&self, n: NodeId, name: &str) -> Option<&'a [u8]> {
        self.props(n).find(|(p, _)| *p == name).map(|(_, v)| v)
    }

    pub fn has_prop(&self, n: NodeId, name: &str) -> bool {
        self.prop(n, name).is_some()
    }

    /// One cell. `None` when the value is not four bytes.
    pub fn u32_prop(&self, n: NodeId, name: &str) -> Option<u32> {
        let v = self.prop(n, name)?;
        if v.len() == 4 { cell(v, 0) } else { None }
    }

    pub fn is_compatible(&self, n: NodeId, compat: &str) -> bool {
        self.prop(n, "compatible").is_some_and(|v| strings(v).any(|s| s == compat))
    }

    /// `status` absent or `okay`: a node a driver may bind.
    pub fn is_available(&self, n: NodeId) -> bool {
        match self.prop(n, "status") {
            None => true,
            Some(v) => strings(v).next().is_some_and(|s| s == "okay" || s == "ok"),
        }
    }

    pub fn children(&self, n: NodeId) -> Children<'a> {
        Children { c: self.inside(n) }
    }

    /// Parents before children. Deeper than [`WALK_DEPTH`], the node and its subtree are not visited.
    pub fn walk(&self, mut f: impl FnMut(NodeId)) {
        let mut stack: [Option<Children<'_>>; WALK_DEPTH] = [const { None }; WALK_DEPTH];
        f(NodeId(0));
        stack[0] = Some(self.children(NodeId(0)));
        let mut depth = 1;
        while depth > 0 {
            match stack[depth - 1].as_mut().and_then(|c| c.next()) {
                Some(n) => {
                    f(n);
                    if depth < WALK_DEPTH {
                        stack[depth] = Some(self.children(n));
                        depth += 1;
                    }
                }
                None => {
                    stack[depth - 1] = None;
                    depth -= 1;
                }
            }
        }
    }

    /// First available node, in document order, whose `compatible` lists `compat`.
    pub fn find_compatible(&self, compat: &str) -> Option<NodeId> {
        let mut found = None;
        self.walk(|n| {
            if found.is_none() && self.is_available(n) && self.is_compatible(n, compat) {
                found = Some(n);
            }
        });
        found
    }

    /// The node whose `phandle` (or `linux,phandle`) is `ph`.
    pub fn by_phandle(&self, ph: u32) -> Option<NodeId> {
        if ph == 0 {
            return None;
        }
        let (mut c, mut node) = (self.c, None);
        loop {
            let at = NodeId(c.cursor as u32);
            match c.next()? {
                Tok::Begin => node = Some(at),
                Tok::Prop(name, off, 4)
                    if c.be32(off, 0) == ph && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) =>
                {
                    return node;
                }
                _ => {}
            }
        }
    }

    /// Ancestors of `target`, root first. `None` if `target` is not a node, or it sits deeper than [`MAX_DEPTH`].
    pub fn ancestors(&self, target: NodeId) -> Option<Ancestors> {
        let mut c = self.c;
        let mut ids = [NodeId(0); MAX_DEPTH];
        let mut depth = 0usize;
        loop {
            let at = NodeId(c.cursor as u32);
            match c.next()? {
                Tok::Begin if at == target => return Some(Ancestors { ids, len: depth }),
                Tok::Begin => {
                    *ids.get_mut(depth)? = at;
                    depth += 1;
                }
                Tok::End => depth = depth.checked_sub(1)?,
                Tok::Prop(..) | Tok::Nop => {}
            }
        }
    }

    /// First `reg` window. Cell counts come from the parent's `#address-cells` and `#size-cells` (defaults 2 and 1). The numbers are a bus address.
    /// A non-empty `ranges` on an ancestor is not translated, so the result is `None` instead of a wrong CPU address. An empty `ranges` is the identity.
    pub fn reg(&self, n: NodeId) -> Option<(u64, u64)> {
        let anc = self.ancestors(n)?;
        for &a in anc.as_slice() {
            if self.prop(a, "ranges").is_some_and(|r| !r.is_empty()) {
                return None;
            }
        }
        let p = anc.parent()?;
        let ac = self.u32_prop(p, "#address-cells").unwrap_or(2) as usize;
        let sc = self.u32_prop(p, "#size-cells").unwrap_or(1) as usize;
        let reg = self.prop(n, "reg")?;
        Some((cells(reg, 0, ac)?, if sc == 0 { 0 } else { cells(reg, ac, sc)? }))
    }
}

pub struct Props<'a> {
    c: Option<TokCursor<'a>>,
}

impl<'a> Iterator for Props<'a> {
    type Item = (&'a str, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let c = self.c.as_mut()?;
        loop {
            match c.next() {
                Some(Tok::Nop) => {}
                Some(Tok::Prop(name, off, len)) => {
                    let name = c.prop_name(name).and_then(|n| core::str::from_utf8(n).ok());
                    let item = name.map(|n| (n, c.bytes(off, len)));
                    if item.is_none() {
                        self.c = None;
                    }
                    return item;
                }
                _ => {
                    self.c = None;
                    return None;
                }
            }
        }
    }
}

pub struct Children<'a> {
    c: Option<TokCursor<'a>>,
}

impl<'a> Iterator for Children<'a> {
    type Item = NodeId;
    fn next(&mut self) -> Option<NodeId> {
        loop {
            let c = self.c.as_mut()?;
            let at = NodeId(c.cursor as u32);
            match c.next() {
                Some(Tok::Nop | Tok::Prop(..)) => {}
                Some(Tok::Begin) => {
                    if leave(c).is_none() {
                        self.c = None;
                    }
                    return Some(at);
                }
                _ => self.c = None,
            }
        }
    }
}

/// Past the end of the node just opened.
fn leave(c: &mut TokCursor<'_>) -> Option<()> {
    let mut depth = 1usize;
    while depth > 0 {
        match c.next()? {
            Tok::Begin => depth += 1,
            Tok::End => depth -= 1,
            Tok::Prop(..) | Tok::Nop => {}
        }
    }
    Some(())
}

pub fn cell(v: &[u8], i: usize) -> Option<u32> {
    super::be32_at(v, i.checked_mul(4)?)
}

/// `count` cells (1 or 2) starting at cell `first`, as one number.
pub fn cells(v: &[u8], first: usize, count: usize) -> Option<u64> {
    match count {
        1 => cell(v, first).map(u64::from),
        2 => Some(u64::from(cell(v, first)?) << 32 | u64::from(cell(v, first + 1)?)),
        _ => None,
    }
}

/// NUL-separated strings, in order. An empty string is kept, so it still occupies its slot in a `*-names` list.
pub fn strings(v: &[u8]) -> impl Iterator<Item = &str> {
    let body = v.strip_suffix(&[0]).unwrap_or(v);
    body.split(|&b| b == 0)
        .take(if v.is_empty() { 0 } else { usize::MAX })
        .filter_map(|s| core::str::from_utf8(s).ok())
}
