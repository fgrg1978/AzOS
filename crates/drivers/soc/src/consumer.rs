// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phandle lookup shared by the frameworks. `clocks`, `resets`, and `power-domains` list `<&provider arg...>`.
//! The provider's `#*-cells` is the argument width, so each entry is split by reading that provider. `*-names` names the entries.
//! `vdd-supply` is one phandle. `pinctrl-0` is a list. The result is the provider node and the argument bytes. The manager matches that node to the provider it registered.

use crate::fdt::{cell, strings, Fdt, NodeId};
use crate::{Error, Result};

/// One entry of a phandle list, by index or by name.
#[derive(Clone, Copy, Debug)]
pub enum Sel<'n> {
    Index(usize),
    Name(&'n str),
}

#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    pub provider: NodeId,
    /// The provider's argument cells, big-endian as stored.
    pub spec: &'a [u8],
}

impl Entry<'_> {
    /// Id from the specifier. No argument cell means 0. One cell is that cell. Wider than that is a shape this crate does not decode.
    pub fn id(&self) -> Result<u32> {
        match self.spec.len() {
            0 => Ok(0),
            4 => cell(self.spec, 0).ok_or(Error::BadSpec),
            _ => Err(Error::BadSpec),
        }
    }
}

/// Entry `index` of `prop` on `node`. Each provider's `cells_prop` is how many argument cells follow its phandle.
/// A `<0>` placeholder is legal and keeps its index, so the answer is `Ok(None)`. Past the end, or a phandle missing from the tree, is `NotFound`. No `cells_prop` on the provider is `BadSpec`.
pub fn slot<'a>(fdt: &Fdt<'a>, node: NodeId, prop: &str, cells_prop: &str, index: usize) -> Result<Option<Entry<'a>>> {
    let list = fdt.prop(node, prop).ok_or(Error::NotFound)?;
    let mut at = 0usize; // in cells
    let mut i = 0usize;
    loop {
        let ph = cell(list, at).ok_or(Error::NotFound)?;
        if ph == 0 {
            // A `<0>` is one cell and still occupies this index.
            if i == index {
                return Ok(None);
            }
            at += 1;
            i += 1;
            continue;
        }
        let provider = fdt.by_phandle(ph).ok_or(Error::NotFound)?;
        let n = fdt.u32_prop(provider, cells_prop).ok_or(Error::BadSpec)? as usize;
        if i == index {
            let bytes = list.get((at + 1) * 4..(at + 1 + n) * 4).ok_or(Error::BadSpec)?;
            return Ok(Some(Entry { provider, spec: bytes }));
        }
        at += 1 + n;
        i += 1;
    }
}

/// [`slot`] when the caller needs the resource. A placeholder is `NotFound`.
pub fn entry<'a>(fdt: &Fdt<'a>, node: NodeId, prop: &str, cells_prop: &str, index: usize) -> Result<Entry<'a>> {
    slot(fdt, node, prop, cells_prop, index)?.ok_or(Error::NotFound)
}

/// How many entries `prop` has on `node`, placeholders included. No property means zero.
pub fn count(fdt: &Fdt<'_>, node: NodeId, prop: &str, cells_prop: &str) -> Result<usize> {
    let Some(list) = fdt.prop(node, prop) else { return Ok(0) };
    let (mut at, mut n) = (0usize, 0usize);
    while let Some(ph) = cell(list, at) {
        at += 1;
        if ph != 0 {
            let provider = fdt.by_phandle(ph).ok_or(Error::NotFound)?;
            at += fdt.u32_prop(provider, cells_prop).ok_or(Error::BadSpec)? as usize;
            if at * 4 > list.len() {
                return Err(Error::BadSpec);
            }
        }
        n += 1;
    }
    Ok(n)
}

pub fn index_of(fdt: &Fdt<'_>, node: NodeId, names_prop: &str, name: &str) -> Result<usize> {
    let v = fdt.prop(node, names_prop).ok_or(Error::NotFound)?;
    strings(v).position(|s| s == name).ok_or(Error::NotFound)
}

/// [`entry`], chosen by index or by name.
pub fn lookup<'a>(
    fdt: &Fdt<'a>,
    node: NodeId,
    prop: &str,
    names_prop: &str,
    cells_prop: &str,
    sel: Sel<'_>,
) -> Result<Entry<'a>> {
    let index = match sel {
        Sel::Index(i) => i,
        Sel::Name(n) => index_of(fdt, node, names_prop, n)?,
    };
    entry(fdt, node, prop, cells_prop, index)
}

/// The node a single-phandle property names (`vdd-supply`).
pub fn phandle(fdt: &Fdt<'_>, node: NodeId, prop: &str) -> Result<NodeId> {
    let v = fdt.prop(node, prop).ok_or(Error::NotFound)?;
    if v.len() != 4 {
        return Err(Error::BadSpec);
    }
    fdt.by_phandle(cell(v, 0).ok_or(Error::BadSpec)?).ok_or(Error::NotFound)
}

/// Nodes named by a phandle list (`pinctrl-0`). A phandle missing from the tree ends the walk with `NotFound`.
pub fn phandles<'a>(fdt: &'a Fdt<'a>, node: NodeId, prop: &str) -> impl Iterator<Item = Result<NodeId>> + 'a {
    let v = fdt.prop(node, prop).unwrap_or(&[]);
    (0..v.len() / 4).map(move |i| {
        let ph = cell(v, i).ok_or(Error::BadSpec)?;
        fdt.by_phandle(ph).ok_or(Error::NotFound)
    })
}
