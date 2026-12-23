// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Leftist heap threaded through arrays indexed by task slot. No allocation, and removal does not compare keys. The graph runs with interrupts masked, so every operation stays logarithmic: the right spine is at most `log2(n + 1)`, and a removal repairs upward only while the rank changes.
//! Only the root is readable in order. The order is a `dyn` so one copy serves every crate that instantiates `Graph`.

/// No slot.
pub const NIL: u32 = u32::MAX;

/// One slot's links. `rank`: the distance to the nearest missing child.
#[derive(Clone, Copy)]
pub struct Node {
    left: u32,
    right: u32,
    parent: u32,
    rank: u8,
}

impl Node {
    pub const EMPTY: Node = Node { left: NIL, right: NIL, parent: NIL, rank: 0 };

    /// Is the slot in a heap? A member's rank is at least 1.
    #[inline]
    pub const fn in_heap(&self) -> bool {
        self.rank != 0
    }

    /// The right child, [`NIL`] = none: what bounds a merge.
    #[inline]
    pub const fn right(&self) -> u32 {
        self.right
    }
}

#[inline]
fn rank(nodes: &[Node], i: u32) -> u8 {
    if i == NIL { 0 } else { nodes[i as usize].rank }
}

/// Keep the leftist shape at `i` and answer its rank from the children.
#[inline]
fn settle(nodes: &mut [Node], i: u32) -> u8 {
    let n = nodes[i as usize];
    let (l, r) = (rank(nodes, n.left), rank(nodes, n.right));
    // `pi-heap-no-swap-canary`: the shape is lost, the right spine grows with
    // the set, and the graph's holds with it.
    if l < r && !cfg!(feature = "pi-heap-no-swap-canary") {
        let node = &mut nodes[i as usize];
        node.left = n.right;
        node.right = n.left;
    }
    l.min(r).saturating_add(1)
}

/// Merge the heaps at `a` and `b` (the returned root's parent is the caller's
/// to write). `first(x, y)`: `x` comes before `y`.
fn merge(nodes: &mut [Node], mut a: u32, mut b: u32, first: &dyn Fn(u32, u32) -> bool) -> u32 {
    if a == NIL {
        return b;
    }
    if b == NIL {
        return a;
    }
    if first(b, a) {
        core::mem::swap(&mut a, &mut b);
    }
    let root = a;
    // `cur` heads the merged part; `b` is what is left to merge under it.
    let mut cur = a;
    loop {
        let r = nodes[cur as usize].right;
        if r == NIL {
            nodes[cur as usize].right = b;
            nodes[b as usize].parent = cur;
            break;
        }
        if first(b, r) {
            nodes[cur as usize].right = b;
            nodes[b as usize].parent = cur;
            cur = b;
            b = r;
        } else {
            cur = r;
        }
    }
    loop {
        let rk = settle(nodes, cur);
        nodes[cur as usize].rank = rk;
        if cur == root {
            return root;
        }
        cur = nodes[cur as usize].parent;
    }
}

/// Is `t` in a heap already? Linked twice, a slot becomes its own ancestor and the next repair climbs for ever.
/// `pi-heap-twice-canary`: never.
#[inline]
pub fn taken(nodes: &[Node], t: u32) -> bool {
    !cfg!(feature = "pi-heap-twice-canary") && nodes[t as usize].in_heap()
}

/// Add `t` to the heap at `root` and answer the new root. `None`, with nothing changed, when `t` is [`taken`].
#[must_use]
pub fn insert(nodes: &mut [Node], root: u32, t: u32, first: &dyn Fn(u32, u32) -> bool) -> Option<u32> {
    if taken(nodes, t) {
        return None;
    }
    nodes[t as usize] = Node { left: NIL, right: NIL, parent: NIL, rank: 1 };
    let r = merge(nodes, root, t, first);
    nodes[r as usize].parent = NIL;
    Some(r)
}

/// Take `t` out of the heap at `root`; the new root is returned. `t`'s own key
/// may already have changed: it is not compared.
pub fn remove(nodes: &mut [Node], root: u32, t: u32, first: &dyn Fn(u32, u32) -> bool) -> u32 {
    let n = nodes[t as usize];
    nodes[t as usize] = Node::EMPTY;
    let m = merge(nodes, n.left, n.right, first);
    if m != NIL {
        nodes[m as usize].parent = n.parent;
    }
    if n.parent == NIL {
        debug_assert!(root == t);
        return m;
    }
    let p = &mut nodes[n.parent as usize];
    if p.left == t {
        p.left = m;
    } else {
        p.right = m;
    }
    let mut c = n.parent;
    while c != NIL {
        let rk = settle(nodes, c);
        if rk == nodes[c as usize].rank {
            break;
        }
        nodes[c as usize].rank = rk;
        c = nodes[c as usize].parent;
    }
    root
}
