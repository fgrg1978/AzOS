// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which modules an admitted device justifies (Kconfig
//! `LX_MODULE_MAP_PER_ID`): the pure half of `DOMAIN_MODULE_VERIFY`'s second
//! rule, beside the digest (`module_tokens.rs`) and the placement
//! (`module_postreloc.rs`).
//!
//! The build writes `MODULE_MAP` (`tools/build/module_hashes.py`): per module
//! its class and its dependencies, dependencies first. The bus knows the leaves
//! an admitted device of a class matched (`Bus::foreign_modules_wanted`). A
//! class server may make executable a leaf of its class that a device wants,
//! and the modules those leaves depend on, directly or not; nothing else.
//!
//! With Kconfig `LX_SERVER_PER_DEVICE` a server serves ONE device: [`Pins`]
//! pins the first leaf a task verifies, and a second leaf is refused.
//!
//! No lock and no kernel call, so `tests/host/syscall-tests` pulls this file in
//! with `#[path]`.

/// `(8.3 name, class ("-": no device names the module), dependencies)`.
pub type Row = (&'static str, &'static str, &'static [&'static str]);

/// The class of a module no device names (a base or a library).
pub const SHARED: &str = "-";

/// Rows of `MODULE_MAP` the closure can hold; a longer map justifies nothing
/// (the build refuses one: `tools/build/lx_module_map.py`, which reads this
/// line).
pub const MAX_MODULES: usize = 64;

fn index(map: &[Row], name: &str) -> Option<usize> {
    map.iter().position(|r| r.0 == name)
}

/// The modules `leaves` need, as flags over `map`: each leaf the map lists
/// under `class`, then everything those depend on until nothing is added.
/// `None` for a map longer than [`MAX_MODULES`].
fn closure(map: &[Row], class: &str, leaves: &[&str]) -> Option<[bool; MAX_MODULES]> {
    if map.len() > MAX_MODULES {
        return None;
    }
    let mut need = [false; MAX_MODULES];
    for leaf in leaves {
        if let Some(i) = index(map, leaf).filter(|&i| map[i].1 == class) {
            need[i] = true;
        }
    }
    close(map, need)
}

/// `need` and everything it depends on, until nothing is added.
fn close(map: &[Row], mut need: [bool; MAX_MODULES]) -> Option<[bool; MAX_MODULES]> {
    loop {
        let mut grew = false;
        for i in 0..map.len() {
            if !need[i] {
                continue;
            }
            for dep in map[i].2 {
                if let Some(d) = index(map, dep).filter(|&d| !need[d]) {
                    need[d] = true;
                    grew = true;
                }
            }
        }
        if !grew {
            return Some(need);
        }
    }
}

/// May the server of `class`, whose admitted devices want `leaves`, make
/// `name` executable: it is one of those leaves or something one of them
/// needs.
// The canary feature is the host suite's (`tests/host/syscall-tests`) and the
// kernel's gate canary; no crate that ships declares it.
#[allow(unexpected_cfgs)]
pub fn justified(map: &[Row], class: &str, leaves: &[&str], name: &str) -> bool {
    // Host and gate canary, never in a real build: a module the map lists is
    // admitted whatever the devices say.
    if cfg!(feature = "module-unjustified-canary") {
        return index(map, name).is_some();
    }
    match (closure(map, class, leaves), index(map, name)) {
        (Some(need), Some(i)) => need[i],
        _ => false,
    }
}

/// The modules a class server loads, in map order (dependencies first), written
/// to `out`; how many. With `leaves` the ones those leaves need (the
/// admitted devices'); with `None` every module of the class and what they need
/// (the whole list, with Kconfig `LX_MODULE_MAP_PER_ID` off).
///
/// `None` when the list does not fit `out`, or the map is longer than
/// [`MAX_MODULES`]: the list is refused whole, never cut. Dependencies come
/// first, so a cut list would load a base and drop the leaf it is for.
// The canary feature is the host suite's (`tests/host/syscall-tests`); no crate
// that ships declares it.
#[allow(unexpected_cfgs)]
pub fn load_order<'m>(map: &'m [Row], class: &str, leaves: Option<&[&str]>, out: &mut [&'m str]) -> Option<usize> {
    let need = match leaves {
        Some(l) => closure(map, class, l),
        None => {
            let mut all = [false; MAX_MODULES];
            for (i, r) in map.iter().enumerate().take(MAX_MODULES) {
                all[i] = r.1 == class;
            }
            if map.len() > MAX_MODULES { None } else { close(map, all) }
        }
    };
    let need = need?;
    let mut n = 0;
    for (i, row) in map.iter().enumerate() {
        if !need[i] {
            continue;
        }
        if n == out.len() {
            // Host canary, never in a real build: the list is cut where it is full.
            return cfg!(feature = "module-list-cut-canary").then_some(n);
        }
        out[n] = row.0;
        n += 1;
    }
    Some(n)
}

/// Why [`Pins::permit`] refused a module.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinRefusal {
    /// No admitted device of the class justifies it ([`justified`]).
    Unjustified,
    /// The task serves another device: it verified another leaf first.
    OtherLeaf,
    /// Every pin is taken (Kconfig `LX_MODULE_TOKENS` servers at once).
    NoPin,
}

impl PinRefusal {
    /// The reason, as the console says it.
    pub const fn text(self) -> &'static str {
        match self {
            PinRefusal::Unjustified => "no admitted device of the caller's class justifies it",
            PinRefusal::OtherLeaf => "the caller serves another device (LX_SERVER_PER_DEVICE): it verified another leaf first",
            PinRefusal::NoPin => "every server pin is taken (LX_MODULE_TOKENS servers at once)",
        }
    }
}

/// The leaf each task has verified first (Kconfig `LX_SERVER_PER_DEVICE`):
/// `N` slots of `(tid, row index + 1)`.
pub struct Pins<const N: usize> {
    slots: [(u32, usize); N],
}

impl<const N: usize> Pins<N> {
    pub const fn new() -> Self {
        Self { slots: [(0, 0); N] }
    }

    /// May task `tid`, the server of `class` whose admitted devices want
    /// `leaves`, verify `name`? Like [`justified`], and once the task has
    /// verified a leaf, only what that leaf needs: a server serves one
    /// device. A leaf pins the task; a module that is only a dependency does
    /// not. With no free slot a new leaf is refused.
    // The canary feature is the host suite's; no crate that ships declares it.
    #[allow(unexpected_cfgs)]
    pub fn permit(&mut self, tid: u32, map: &[Row], class: &str, leaves: &[&str], name: &str) -> Result<(), PinRefusal> {
        if !justified(map, class, leaves, name) {
            return Err(PinRefusal::Unjustified);
        }
        // Host canary, never in a real build: the pin is not kept.
        if cfg!(feature = "module-pin-canary") {
            return Ok(());
        }
        if let Some(&(_, row)) = self.slots.iter().find(|s| s.0 == tid && s.1 != 0) {
            return if justified(map, class, &[map[row - 1].0], name) { Ok(()) } else { Err(PinRefusal::OtherLeaf) };
        }
        let Some(i) = index(map, name).filter(|_| leaves.contains(&name)) else { return Ok(()) };
        let free = self.slots.iter_mut().find(|s| s.1 == 0).ok_or(PinRefusal::NoPin)?;
        *free = (tid, i + 1);
        Ok(())
    }

    /// Task `tid` has exited: its pin goes with it.
    pub fn release(&mut self, tid: u32) {
        for s in self.slots.iter_mut().filter(|s| s.0 == tid) {
            *s = (0, 0);
        }
    }
}
