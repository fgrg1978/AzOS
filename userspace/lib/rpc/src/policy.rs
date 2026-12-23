// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bounded view of peers and endpoint exports from the signed topology.
//!
//! A call leaves only through an export to the requester's class. The view never
//! holds more than the topology listed.

use azos_idl::OpInfo;

use crate::NodeId;

pub const NAME_MAX: usize = 24;
pub const PEERS_MAX: usize = 16;
pub const EXPORTS_MAX: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    len: u8,
    b: [u8; NAME_MAX],
}

impl Name {
    pub const EMPTY: Name = Name { len: 0, b: [0; NAME_MAX] };

    /// `s` as a name. `None` if it is empty or longer than [`NAME_MAX`].
    pub fn new(s: &[u8]) -> Option<Name> {
        if s.is_empty() || s.len() > NAME_MAX {
            return None;
        }
        let mut b = [0; NAME_MAX];
        b[..s.len()].copy_from_slice(s);
        Some(Name { len: s.len() as u8, b })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.len as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Export {
    pub name: Name,
    pub index: u32,
    pub class: Name,
}

/// Peers and exports this server is allowed to use.
#[derive(Clone, Copy)]
pub struct Policy {
    peers: [(Name, NodeId, [u8; 32]); PEERS_MAX],
    n_peers: usize,
    exports: [Export; EXPORTS_MAX],
    n_exports: usize,
}

const NO_EXPORT: Export = Export { name: Name::EMPTY, index: 0, class: Name::EMPTY };

impl Policy {
    pub const NONE: Policy = Policy {
        peers: [(Name::EMPTY, 0, [0; 32]); PEERS_MAX],
        n_peers: 0,
        exports: [NO_EXPORT; EXPORTS_MAX],
        n_exports: 0,
    };

    /// Add a peer. False when the name, id, or key is unusable, or the table is full.
    pub fn add_peer(&mut self, class: &[u8], node: NodeId, pk: &[u8; 32]) -> bool {
        let Some(c) = Name::new(class) else { return false };
        if node == 0 || *pk == [0; 32] || self.n_peers == PEERS_MAX {
            return false;
        }
        self.peers[self.n_peers] = (c, node, *pk);
        self.n_peers += 1;
        true
    }

    /// Add an endpoint export visible to `class`.
    pub fn add_export(&mut self, name: &[u8], index: u32, class: &[u8]) -> bool {
        let (Some(name), Some(class)) = (Name::new(name), Name::new(class)) else { return false };
        if self.n_exports == EXPORTS_MAX {
            return false;
        }
        self.exports[self.n_exports] = Export { name, index, class };
        self.n_exports += 1;
        true
    }

    pub fn class_of(&self, node: NodeId) -> Option<Name> {
        self.peers[..self.n_peers].iter().find(|(_, n, _)| *n == node).map(|(c, _, _)| *c)
    }

    pub fn noise_pk(&self, node: NodeId) -> Option<&[u8; 32]> {
        self.peers[..self.n_peers].iter().find(|(_, n, _)| *n == node).map(|(_, _, k)| k)
    }

    pub fn nodes(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.peers[..self.n_peers].iter().map(|(_, n, _)| *n)
    }

    pub fn export(&self, name: &[u8], class: &Name) -> Option<&Export> {
        self.exports[..self.n_exports].iter().find(|e| e.name.as_bytes() == name && e.class == *class)
    }
}

#[derive(Clone, Copy)]
pub struct Service {
    pub name: &'static [u8],
    pub id: u32,
    pub ops: &'static [OpInfo],
}

impl Service {
    pub fn op(&self, op: u16) -> Option<&'static OpInfo> {
        self.ops.iter().find(|o| o.op == op)
    }
}

/// Is `id` the service whose proxy is the endpoint `through`? `proxies[i]` is the endpoint of `catalog[i]`'s proxy, 0 for
/// one this node does not serve. `id` is the caller's own claim; the endpoint it holds is its authority.
pub fn reaches(catalog: &[Service], proxies: &[u64], through: u64, id: u32) -> bool {
    through != 0 && catalog.iter().zip(proxies).any(|(s, &p)| p == through && s.id == id)
}

pub fn find(catalog: &'static [Service], id: u32) -> Option<&'static Service> {
    catalog.iter().find(|s| s.id == id)
}
