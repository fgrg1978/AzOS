// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Regions for the ring-3 terminal, published once after the framebuffer is up and before any input line or task is seeded.

use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};

fn region(bytes: usize) -> Option<(u32, *mut u8, usize)> {
    let pages = bytes.div_ceil(azos_arch::PAGE_SIZE);
    let (obj, phys) = memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadWrite, false))?;
    Some((obj, azos_mm::addr::phys_to_virt(phys) as *mut u8, pages * azos_arch::PAGE_SIZE))
}

pub(crate) fn install() {
    // One minter for every kernel-owned region (the introspection ones too): `install_inspect` installs this same function.
    azos_ipc::cap_seed::set_shm_inspect_minter(azos_ipc::kregion::seed_mint_any);
    // Gated on the constant the built-in topology grants the ring on, so a driver never finds no ring while the server holds a grant.
    if azos_topology::builder::TERM_INPUT_RING {
        install_input_ring();
    }
    #[cfg(feature = "fb-console")]
    install_screen();
}

fn install_input_ring() {
    let Some((obj, base, _)) = region(azos_drv_input::events::RING_BYTES) else {
        azos_records::kwarn!("[INPUT] no memory for the event ring: keys with no byte and the mouse are not delivered");
        return;
    };
    // With the input server, a page only that server's row is granted (the terminal's event grant is read-write). Without memory the console keeps the keyboard and the input server has no word to arbitrate with.
    let focus = if azos_limits::INPUTD {
        match region(azos_drv_input::events::FOCUS_BYTES) {
            Some((fobj, fbase, _)) => Some((fobj, fbase as usize)),
            None => {
                azos_records::kwarn!("[INPUT] no memory for the focus word: the console keeps the keyboard");
                None
            }
        }
    } else {
        None
    };
    // SAFETY: fresh, zeroed, page-aligned kernel-owned regions, never freed; the consumers' mappings of them are shared memory by design.
    // The input server sleeps on a word of the focus page; the producers wake it through the futex key that page's reference names.
    let (fobj, fbase) = focus.unwrap_or((0, 0));
    if unsafe { azos_drv_input::events::install(base as usize, fbase, fobj, azos_syscall::vdso_notify::notify_wake_kernel) } {
        azos_ipc::kregion::publish(azos_ipc::kregion::Region::InputEvents, obj);
        azos_records::kprintln!("[INPUT] event ring {} slots, granted as MemObj input.events", azos_input_wire::event::RING_CAP);
        if focus.is_some() {
            azos_ipc::kregion::publish(azos_ipc::kregion::Region::InputFocus, fobj);
            azos_records::kprintln!("[INPUT] focus word and stream ring, granted as MemObj input.focus");
        }
    }
}

#[cfg(feature = "fb-console")]
fn install_screen() {
    use azos_input_wire::screen::{Layout, Publisher};
    let l = Layout {
        cols_max: azos_limits::FB_CONSOLE_COLS_MAX as u32,
        rows_max: azos_limits::FB_CONSOLE_ROWS_MAX as u32,
        sb_cap: azos_limits::FB_CONSOLE_SCROLLBACK as u32,
    };
    let Some((obj, base, len)) = region(l.bytes()) else {
        azos_records::kwarn!("[FB] no memory for the screen region: no selection or scrollback");
        return;
    };
    // SAFETY: a fresh, zeroed, kernel-owned region that is never freed; every other access to it goes through `azos_input_wire::screen`.
    let Some(p) = (unsafe { Publisher::format(base, len, l) }) else { return };
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::ConsoleScreen, obj);
    // Without a framebuffer there is no grid to publish: the region stays formatted at 0x0, which the server reads as "no screen".
    let live = azos_fb::console::attach_screen(p);
    azos_records::kprintln!(
        "[FB] screen region {} KiB ({} lines of scrollback), granted as MemObj console.screen{}",
        len / 1024,
        l.sb_cap,
        if live { "" } else { " (no console to publish)" }
    );
}
