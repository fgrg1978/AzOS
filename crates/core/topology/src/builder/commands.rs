// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rows of the commands built from uutils (`third_party/ports/uutils`): one image each, or one for all of them (Kconfig `UUTILS_EACH`, `UUTILS_ONE`).

use super::*;

/// One image and what its row holds.
pub struct CommandRow {
    /// Its name, which is its row's.
    pub image: &'static [u8],
    /// Does the volume carry it?
    pub carried: bool,
    /// Does it open files? If so it works in the folder it is lent, the root among them, and holds none of its own.
    pub reads_files: bool,
    /// May a login over the network start it with no more said than for `TOOLBOX.ELF`?
    pub for_logins: bool,
}

impl CommandRow {
    /// What the row grants: no folder, so a command reads only what whoever starts it lends it.
    /// Canary `uutils-root-canary`: a command that opens files holds the read-only root.
    pub const fn caps(&self) -> &'static [CapSpec<'static>] {
        if self.reads_files && cfg!(feature = "uutils-root-canary") { PORT_TOOL_CAPS } else { TEXT_CAPS }
    }

    #[cfg(feature = "builtin-images")]
    const fn instances(&self) -> u16 {
        (if self.reads_files { azos_limits::UUTILS_INSTANCES } else { azos_limits::UUTILS_TEXT_INSTANCES }) as u16
    }
}

/// The key of the allocator `std` brings, and nothing else.
const TEXT_CAPS: &[CapSpec] = &[WHY_ENTROPY];

const fn text(image: &'static [u8], carried: bool, for_logins: bool) -> CommandRow {
    CommandRow { image, carried, reads_files: false, for_logins }
}

/// Every image of the commands, in the order of their rows.
pub const COMMANDS: [CommandRow; 7] = [
    CommandRow { image: TASK_CAT_IMAGE, carried: azos_limits::USERSPACE_CAT, reads_files: true, for_logins: true },
    text(TASK_TRUE_IMAGE, azos_limits::USERSPACE_TRUE, true),
    text(TASK_FALSE_IMAGE, azos_limits::USERSPACE_FALSE, true),
    text(TASK_PWD_IMAGE, azos_limits::USERSPACE_PWD, false),
    text(TASK_BASENAME_IMAGE, azos_limits::USERSPACE_BASENAME, false),
    text(TASK_DIRNAME_IMAGE, azos_limits::USERSPACE_DIRNAME, false),
    // One row for six commands: `true` holds in it what `cat` needs.
    CommandRow { image: TASK_UUTILS_IMAGE, carried: azos_limits::USERSPACE_UUTILS, reads_files: true, for_logins: true },
];

#[cfg(feature = "builtin-images")]
const PAGES: [u32; COMMANDS.len()] = [
    CAT_MEM_PAGES, TRUE_MEM_PAGES, FALSE_MEM_PAGES, PWD_MEM_PAGES, BASENAME_MEM_PAGES, DIRNAME_MEM_PAGES, UUTILS_MEM_PAGES,
];

const fn launched(c: &CommandRow, logins_only: bool) -> bool {
    c.carried && (c.for_logins || !logins_only)
}

/// How many launch grants [`command_launches`] gives.
pub(super) const fn command_count(logins_only: bool) -> usize {
    let (mut i, mut n) = (0, 0);
    while i < COMMANDS.len() {
        n += launched(&COMMANDS[i], logins_only) as usize;
        i += 1;
    }
    n
}

/// The right to start each command the volume carries, or only those a login may.
pub(super) const fn command_launches<const N: usize>(logins_only: bool) -> [CapSpec<'static>; N] {
    assert!(N == command_count(logins_only), "command_launches: N is their count");
    let mut out = [WHY_ENTROPY; N];
    let (mut i, mut n) = (0, 0);
    while i < COMMANDS.len() {
        if launched(&COMMANDS[i], logins_only) {
            out[n] = launch(COMMANDS[i].image);
            n += 1;
        }
        i += 1;
    }
    out
}

#[cfg(feature = "builtin-images")]
pub(super) fn push_commands(topo: &mut Topology<'static>) {
    for (c, pages) in COMMANDS.iter().zip(PAGES).filter(|(c, _)| c.carried) {
        topo.push_task(MaybeStr::from_bytes(c.image), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, c.caps())
            .expect("default_minimal_topology: a command's push failed");
        topo.set_last_task_mem_pages(pages);
        topo.set_last_task_instances(c.instances());
        if c.reads_files {
            topo.set_last_task_receives_dir(azos_limits::FS_SUBDIR_CAPS);
        }
    }
}
