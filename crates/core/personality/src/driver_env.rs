// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`ForeignDriverEnv`] row per hosted driver ABI, behind its `foreign-drivers-<name>` feature.
//! That feature is Kconfig `FOREIGN_DRIVERS_<NAME>`. The modules run unmodified in ring-3 servers.
//! Rows are `const`: one environment folds to that row's numbers, and a build with none compiles nothing of it.
//! The repository paths are what the build tools and licence lints read.

/// The object format an environment's modules come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleFormat {
    /// A relocatable ELF64 object (`ET_REL`, a Linux `.ko`), relocated for the three ISAs.
    ElfRel,
}

/// The licence an image containing the environment's modules takes, which its licence lint enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Licence {
    /// The whole image is distributed as GPL-2.0-only (`tools/lint/lx_license_lint.py`).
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
    /// Repository path of the host ABI: every symbol the server exports, scalars and pointers only.
    pub host_abi: &'static str,
    /// Repository path of the drivers whose ids the hardware bus matches.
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
    /// Longest entry of the module list a server is handed, in bytes.
    pub module_arg_max: usize,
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
    window: ModuleWindow { base: azos_limits::AZ_MODULE_WINDOW_BASE, size: azos_limits::AZ_MODULE_WINDOW_SIZE },
    tokens: azos_limits::LX_MODULE_TOKENS,
    modules_per_server: azos_limits::LX_MODULES_PER_SERVER,
    // `NAME1234.KO`, and with fixed slots `:<text>:<data>`, each in pages
    // from the window base as at most 8 hex digits.
    module_arg_max: 11 + 2 * (1 + 8),
    licence: Licence::Gpl2Only,
};

/// The environments this build serves.
pub const FOREIGN_DRIVER_ENVS: &[&ForeignDriverEnv] = &[
    #[cfg(feature = "foreign-drivers-lx")]
    &LX,
];

/// How many rows the functions below read: all of `envs`, or only the first under the gate canary.
/// `a_second_row_is_served` goes red in that case.
const fn rows(envs: &[&ForeignDriverEnv]) -> usize {
    if cfg!(feature = "driver-env-first-row-canary") && envs.len() > 1 {
        1
    } else {
        envs.len()
    }
}

/// The module windows of `N` rows of `envs`, by value, so a check holds no table pointer and folds to constants.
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

/// The window when the table has one. As a value it folds to a compare; [`in_a_window`] walks memory even then.
pub const fn single<const N: usize>(windows: [ModuleWindow; N]) -> Option<ModuleWindow> {
    if N == 1 {
        Some(windows[0])
    } else {
        None
    }
}

/// Token slots the kernel keeps for `envs`, each row's count placed side by side.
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

/// Bytes the longest module list a server of `envs` is handed takes, a separator with each entry. 0 without an environment.
pub const fn module_list_bytes(envs: &[&ForeignDriverEnv]) -> usize {
    let (mut n, mut i) = (0, 0);
    while i < rows(envs) {
        let list = envs[i].modules_per_server * (envs[i].module_arg_max + 1);
        if list > n {
            n = list;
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
    /// A row has no tokens, or hands a server no module or an empty entry.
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

/// The fault of one window of `page`-byte pages that must lie inside `[lo, hi)`.
pub const fn window_fault(w: ModuleWindow, page: usize, lo: usize, hi: usize) -> Option<Fault> {
    if w.size == 0 || w.base % page != 0 || w.size % page != 0 {
        return Some(Fault::Misaligned);
    }
    if w.base < lo || w.base.checked_add(w.size).is_none() || w.end() > hi {
        return Some(Fault::OutOfReach);
    }
    None
}

/// The first fault of `envs` (`page`-byte pages, windows inside `[lo, hi)`), or `None` if the table is servable.
/// The kernel asserts this at build time.
pub const fn fault(envs: &[&ForeignDriverEnv], page: usize, lo: usize, hi: usize) -> Option<Fault> {
    let mut i = 0;
    while i < envs.len() {
        let (e, w) = (envs[i], envs[i].window);
        if let Some(f) = window_fault(w, page, lo, hi) {
            return Some(f);
        }
        if e.tokens == 0 || e.modules_per_server == 0 || e.module_arg_max == 0 {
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
