// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[driver]` section of the metadata: where the package's driver runs and the devices it is for.
//!
//! ```toml
//! [driver]
//! place = "ring3"
//! match = ["virtio:4", "pci:1af4:1044"]
//! ```
//!
//! `match` limits the package's own rows and grants nothing: a row still needs the grant, and its signer the warrant.

use azos_hwbus_match::{Pattern, RESERVED_KINDS};

use crate::meta::MetaError;

/// The devices a package says its driver is for.
#[derive(Clone, Copy, Debug)]
pub struct Driver<'a> {
    /// The text between the brackets of `match`, every selector of it already read once.
    list: &'a str,
}

/// The quoted items of a list. A comma inside the quotes belongs to its item. `None` once for text that is no list.
#[derive(Clone)]
struct Items<'a> {
    rest: &'a str,
    /// An item was read, and nothing after it: what follows is a comma or the end.
    after: bool,
}

impl<'a> Iterator for Items<'a> {
    type Item = Option<&'a str>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut rest = self.rest.trim_matches([' ', '\t']);
        if rest.is_empty() {
            return None;
        }
        self.rest = "";
        if self.after {
            // A comma with nothing after it is no list.
            rest = match rest.strip_prefix(',').map(str::trim_start) {
                Some(r) if !r.is_empty() => r,
                _ => return Some(None),
            };
        }
        let item = rest.strip_prefix('"').and_then(|r| r.split_once('"'));
        Some(item.map(|(text, more)| {
            (self.rest, self.after) = (more, true);
            text
        }))
    }
}

/// The device pattern a selector spells. `#N` picks a device by its place on the bus, which is no identity.
fn pattern(selector: &str) -> Option<Pattern<'_>> {
    if selector.contains('#') && !cfg!(feature = "pkg-selector-order-canary") {
        return None;
    }
    Pattern::parse(selector.split('#').next()?)
}

/// The word of `place`: a driver in ring 3 is a row of the package. The other hosts have no consumer.
pub(crate) fn place(word: &[u8]) -> Result<(), MetaError> {
    match word {
        b"ring3" => Ok(()),
        b"kernel" | b"lx" | b"lxvm" => Err(MetaError::Reserved),
        _ => Err(MetaError::Value),
    }
}

impl<'a> Driver<'a> {
    /// The value of `match`: one or more selectors, none twice.
    pub(crate) fn parse(value: &'a [u8]) -> Result<Self, MetaError> {
        let text = core::str::from_utf8(value).map_err(|_| MetaError::Text)?;
        let list = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')).ok_or(MetaError::Value)?;
        let items = Items { rest: list, after: false };
        let mut count = 0;
        for item in items.clone() {
            let s = item.ok_or(MetaError::Value)?;
            if RESERVED_KINDS.contains(&s.split(':').next().unwrap_or("")) {
                return Err(MetaError::Reserved);
            }
            pattern(s).ok_or(MetaError::Value)?;
            if items.clone().take(count).any(|before| before == Some(s)) {
                return Err(MetaError::Repeated);
            }
            count += 1;
        }
        if count == 0 {
            return Err(MetaError::Missing);
        }
        Ok(Self { list })
    }

    /// The patterns of `match`, in the order written.
    pub fn matches(&self) -> impl Iterator<Item = Pattern<'a>> {
        Items { rest: self.list, after: false }.flatten().filter_map(pattern)
    }

    /// Is the device grant `target` (`mmio.<selector>`, `irq.<selector>`) of a device this driver is for? A grant that names its
    /// device by a number, or by its place on the bus, is of none.
    pub fn covers(&self, target: &str) -> bool {
        let selector = target.strip_prefix("mmio.").or_else(|| target.strip_prefix("irq."));
        selector.and_then(pattern).is_some_and(|p| self.matches().any(|m| m.covers(&p)))
    }
}
