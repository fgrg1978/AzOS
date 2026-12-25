// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-driver contract (`azos_personality::driver_env`): a second
//! environment is served by adding its row, with no other change to the table
//! functions the kernel and the servers read. Canary:
//! `driver-env-first-row-canary` (only the first row is read) turns
//! `a_second_row_is_served` red.

use azos_personality::driver_env::{
    fault, in_a_window, module_list_bytes, modules_per_server, single, token_slots, windows, Fault, ForeignDriverEnv, Licence, ModuleFormat,
    ModuleWindow, FOREIGN_DRIVER_ENVS,
};

const PAGE: usize = 4096;
const LO: usize = 0x0200_0000;
const HI: usize = 0x0801_0000;

const fn env(name: &'static str, base: usize, size: usize, tokens: usize, per_server: usize) -> ForeignDriverEnv {
    ForeignDriverEnv {
        name,
        module_format: ModuleFormat::ElfRel,
        host_abi: "",
        device_sources: "",
        emul: "",
        server_crate: "",
        server: "",
        window: ModuleWindow { base, size },
        tokens,
        modules_per_server: per_server,
        module_arg_max: 29,
        licence: Licence::Gpl2Only,
    }
}

const FIRST: ForeignDriverEnv = env("first", 0x0400_0000, 0x0200_0000, 4, 8);
const SECOND: ForeignDriverEnv = env("second", 0x0600_0000, 0x0100_0000, 2, 12);

#[test]
fn a_second_row_is_served() {
    let envs: &[&ForeignDriverEnv] = &[&FIRST, &SECOND];
    assert_eq!(fault(envs, PAGE, LO, HI), None);
    let w = windows::<2>(envs);
    assert!(in_a_window(&w, 0x0600_0000, 0x0600_2000), "the second window admits a placement");
    assert!(in_a_window(&w, 0x0400_0000, 0x0400_1000));
    assert_eq!(single(w), None);
    assert_eq!(token_slots(envs), 6, "each row's tokens, side by side");
    assert_eq!(modules_per_server(envs), 12, "the longest list of any row");
    assert_eq!(module_list_bytes(envs), 12 * 30, "and its bytes, a separator with each entry");
}

/// A native build has no row: what is sized by the table takes no room.
#[test]
fn no_environment_takes_no_room() {
    assert_eq!((modules_per_server(&[]), module_list_bytes(&[]), token_slots(&[])), (0, 0, 0));
    if cfg!(not(feature = "foreign-drivers-lx")) {
        assert_eq!(module_list_bytes(FOREIGN_DRIVER_ENVS), 0);
    }
}

#[test]
fn a_bad_table_is_refused() {
    let twin = env("first", 0x0700_0000, PAGE, 1, 1);
    let over = env("over", 0x0500_0000, 0x0200_0000, 1, 1);
    let odd = env("odd", 0x0700_0800, PAGE, 1, 1);
    let far = env("far", 0x0800_0000, 0x0010_0000, 1, 1);
    let low = env("low", 0x0100_0000, PAGE, 1, 1);
    let idle = env("idle", 0x0700_0000, PAGE, 0, 1);
    for (e, want) in [
        (&twin, Fault::SameName),
        (&over, Fault::Overlap),
        (&odd, Fault::Misaligned),
        (&far, Fault::OutOfReach),
        (&low, Fault::OutOfReach),
        (&idle, Fault::NoSlots),
    ] {
        assert_eq!(fault(&[&FIRST, e], PAGE, LO, HI), Some(want), "{}", e.name);
    }
    let one = windows::<1>(&[&FIRST]);
    assert_eq!(single(one), Some(FIRST.window));
    assert!(!in_a_window(&one, 0x03ff_f000, 0x0400_1000), "a range across the base is outside");
    assert!(!in_a_window(&one, 0x0400_0000, 0x0400_0000), "an empty range is outside");
}

#[cfg(not(feature = "foreign-drivers-lx"))]
#[test]
fn no_env_builds_no_table() {
    assert!(FOREIGN_DRIVER_ENVS.is_empty());
    let none = windows::<0>(FOREIGN_DRIVER_ENVS);
    assert!(!in_a_window(&none, 0x0400_0000, 0x0400_1000));
    assert_eq!(single(none), None);
    assert_eq!(token_slots(FOREIGN_DRIVER_ENVS), 0);
}

/// The lx row is the table's, and the files it names are the ones the tools
/// read: a host ABI list with each symbol once, the device list, the emul
/// and server crates.
#[cfg(feature = "foreign-drivers-lx")]
#[test]
fn lx_row_names_real_files() {
    use azos_personality::driver_env::LX;
    assert_eq!(FOREIGN_DRIVER_ENVS.len(), 1);
    assert_eq!(FOREIGN_DRIVER_ENVS[0].name, "lx");
    let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
    let abi = std::fs::read_to_string(format!("{repo}/{}", LX.host_abi)).unwrap();
    let syms: Vec<&str> = abi.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    assert!(syms.contains(&"memcpy"));
    assert!(syms.iter().all(|s| syms.iter().filter(|t| *t == s).count() == 1));
    assert!(std::path::Path::new(&format!("{repo}/{}", LX.device_sources)).is_file());
    assert!(std::path::Path::new(&format!("{repo}/{}/Cargo.toml", LX.emul)).is_file());
    assert!(std::path::Path::new(&format!("{repo}/{}/Cargo.toml", LX.server_crate)).is_file());
    assert_eq!(single(windows::<1>(FOREIGN_DRIVER_ENVS)), Some(LX.window));
}
