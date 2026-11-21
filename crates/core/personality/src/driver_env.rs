// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-driver contract.
//!
//! A foreign driver environment runs another system's driver modules, unmodified,
//! in ring-3 servers: a loader for its module format, a host ABI the server
//! exports to modules, an emulation of the core APIs they call, an id list the
//! hardware bus matches, a module window, an admission rule and a licence. Each
//! environment is one [`ForeignDriverEnv`] row of [`FOREIGN_DRIVER_ENVS`]; a
//! second one is its crates (emul, server) and a row here, behind its own
//! `foreign-drivers-<name>` feature (Kconfig `FOREIGN_DRIVERS_<NAME>`).
//!
//! The rows are `const` data and the functions below are `const fn` over a
//! table: the kernel's module loader and each server read them by constant
//! evaluation, so a build with one environment folds to that row's numbers and
//! a build with none compiles nothing of it. The repository paths are what the
//! build tools and lints read (`tools/lib/driver_envs.py`).

/// The object format an environment's modules come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleFormat {
    /// A relocatable ELF64 object (`ET_REL`, a Linux `.ko`), relocated by
    /// `azos_lx_loader` (over `azos_relobj`) for the three ISAs.
    ElfRel,
}

/// The licence an image that contains the environment's modules takes, and
/// so the rule its licence lint enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Licence {
    /// The image is distributed as GPL-2.0-only as a whole
    /// (`tools/lint/lx_license_lint.py`).
    Gpl2Only,
}

/// Where a server places module text and data: `[base, base + size)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleWindow {
    pub base: usize,
    pub size: usize,
}

impl ModuleWindow {
    pub const fn end(&self) -> usize {
        self.base + self.size
    }

    /// Does `[start, end)` lie inside the window? Never for an empty one.
    #[inline]
    pub const fn contains(&self, start: usize, end: usize) -> bool {
        start < end && start >= self.base && end <= self.end()
    }
}

/// One foreign driver environment.
#[derive(Debug)]
pub struct ForeignDriverEnv {
    pub name: &'static str,
    pub module_format: ModuleFormat,
    /// Repository path of the host ABI list: every symbol the server exports
    /// to modules, plain scalars and pointers only.
    pub host_abi: &'static str,
    /// Repository path of the list of drivers whose ids the hardware bus
    /// matches.
    pub device_sources: &'static str,
    /// Repository path of the crate that emulates the core APIs modules call.
    pub emul: &'static str,
    /// Repository path of the server crate, and its image on the boot volume.
    pub server_crate: &'static str,
    pub server: &'static str,
    pub window: ModuleWindow,
    /// Module verification tokens the environment's servers may hold at once.
    pub tokens: usize,
    /// Modules one server is handed at most.
    pub modules_per_server: usize,
    pub licence: Licence,
}

/// The Linux driver environment (Kconfig `FOREIGN_DRIVERS_LX`, `LX_*`).
#[cfg(feature = "foreign-drivers-lx")]
pub const LX: ForeignDriverEnv = ForeignDriverEnv {
    name: "lx",
    module_format: ModuleFormat::ElfRel,
    host_abi: "crates/drivers/lx/HOST_ABI",
    device_sources: "crates/drivers/lx/DEVICE_SOURCES",
    emul: "crates/drivers/lx/emul",
    server_crate: "userspace/services/lxsrv",
    server: "LXSRV.ELF",
    window: ModuleWindow { base: azos_limits::LX_MODULE_WINDOW_BASE, size: azos_limits::LX_MODULE_WINDOW_SIZE },
    tokens: azos_limits::LX_MODULE_TOKENS,
    modules_per_server: azos_limits::LX_MODULES_PER_SERVER,
    licence: Licence::Gpl2Only,
};

/// The environments this build serves.
pub const FOREIGN_DRIVER_ENVS: &[&ForeignDriverEnv] = &[
    #[cfg(feature = "foreign-drivers-lx")]
    &LX,
];

/// How many rows of `envs` the functions below read: all of them, or with
/// the gate canary only the first (`a_second_row_is_served` goes red).
const fn rows(envs: &[&ForeignDriverEnv]) -> usize {
    if cfg!(feature = "driver-env-first-row-canary") && envs.len() > 1 {
        1
    } else {
        envs.len()
    }
}

/// The module windows of `N` rows of `envs`, as values: a reader holds no
/// pointer into the table, so its check folds to the constants.
pub const fn windows<const N: usize>(envs: &[&ForeignDriverEnv]) -> [ModuleWindow; N] {
    let mut out = [ModuleWindow { base: 0, size: 0 }; N];
    let mut i = 0;
    while i < N && i < rows(envs) {
        out[i] = envs[i].window;
        i += 1;
    }
    out
}

/// Does `[start, end)` lie inside one of `windows`?
#[inline]
pub fn in_a_window(windows: &[ModuleWindow], start: usize, end: usize) -> bool {
    windows.iter().any(|w| w.contains(start, end))
}

/// The window of a table that has one: checked as a value it folds to the
/// bare compare, where [`in_a_window`] walks memory even for one.
pub const fn single<const N: usize>(windows: [ModuleWindow; N]) -> Option<ModuleWindow> {
    if N == 1 {
        Some(windows[0])
    } else {
        None
    }
}

/// Tokens the kernel keeps for `envs`: each row's, side by side.
pub const fn token_slots(envs: &[&ForeignDriverEnv]) -> usize {
    let (mut n, mut i) = (0, 0);
    while i < rows(envs) {
        n += envs[i].tokens;
        i += 1;
    }
    n
}

/// The longest module list a server of `envs` is handed.
pub const fn modules_per_server(envs: &[&ForeignDriverEnv]) -> usize {
    let (mut n, mut i) = (0, 0);
    while i < rows(envs) {
        if envs[i].modules_per_server > n {
            n = envs[i].modules_per_server;
        }
        i += 1;
    }
    n
}

/// What makes a table unservable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Two rows share a name.
    SameName,
    /// A window is empty or not page-aligned.
    Misaligned,
    /// A window leaves `[lo, hi)`, the user range every relocation reaches.
    OutOfReach,
    /// Two windows overlap.
    Overlap,
    /// A row has no tokens or hands a server no module.
    NoSlots,
}

const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The fault of one window with pages of `page` bytes, bounded to `[lo, hi)`:
/// a row's, or the native module host's (`azos_syscall::module_window`).
pub const fn window_fault(w: ModuleWindow, page: usize, lo: usize, hi: usize) -> Option<Fault> {
    if w.size == 0 || w.base % page != 0 || w.size % page != 0 {
        return Some(Fault::Misaligned);
    }
    if w.base < lo || w.base.checked_add(w.size).is_none() || w.end() > hi {
        return Some(Fault::OutOfReach);
    }
    None
}

/// The first fault of `envs` with pages of `page` bytes, windows bounded to
/// `[lo, hi)`; `None` for a servable table. The kernel asserts it at build time.
pub const fn fault(envs: &[&ForeignDriverEnv], page: usize, lo: usize, hi: usize) -> Option<Fault> {
    let mut i = 0;
    while i < envs.len() {
        let (e, w) = (envs[i], envs[i].window);
        if let Some(f) = window_fault(w, page, lo, hi) {
            return Some(f);
        }
        if e.tokens == 0 || e.modules_per_server == 0 {
            return Some(Fault::NoSlots);
        }
        let mut j = 0;
        while j < i {
            if same(e.name, envs[j].name) {
                return Some(Fault::SameName);
            }
            let v = envs[j].window;
            if w.base < v.end() && v.base < w.end() {
                return Some(Fault::Overlap);
            }
            j += 1;
        }
        i += 1;
    }
    None
}
