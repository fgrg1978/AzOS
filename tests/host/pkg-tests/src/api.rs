// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One interface table for the installer and boot-time apply; restated levels match each library.


#[test]
fn the_restated_levels_are_the_libraries_own() {
    let u = azos_pkg::api::USER_SERVED;
    assert_eq!(u.decisions, azos_decisions::DecisionsIdl::LEVEL as u32);
    assert_eq!(u.names, azos_names::NamesIdl::LEVEL as u32);
    assert_eq!(u.packages, azos_packages::PackagesIdl::LEVEL as u32);
    assert_eq!(u.terminal, azos_term::TerminalIdl::LEVEL as u32);
}

#[test]
fn the_table_is_sorted_unique_and_every_level_is_nonzero() {
    let t = azos_pkg::api::device_api();
    assert_eq!(t.len(), azos_pkg::api::COUNT);
    for pair in t.windows(2) {
        assert!(pair[0].0 < pair[1].0, "interfaces out of order or repeated: {pair:?}");
    }
    assert!(t.iter().all(|&(_, l)| l != 0), "an interface at level 0 admits nothing");
    // A package asking only for what the table serves is admitted by `Names`.
    assert!(t.iter().any(|&(n, l)| n == "Names" && l >= 1));
}
