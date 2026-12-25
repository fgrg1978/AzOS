// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every command in one program: the name it is started under says which.
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "release arithmetic must be checked");

/// No command of that name, as a shell reports it.
const NOT_FOUND: i32 = 127;

fn main() {
    let name = uucore::util_name();
    std::process::exit(uutils::run(name).unwrap_or_else(|| {
        eprintln!("{name}: run as one of: {}", uutils::NAMES.join(" "));
        NOT_FOUND
    }))
}
