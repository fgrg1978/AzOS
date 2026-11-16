// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The build script of every group crate here: azos_limits_<group> builds the constants of <group>.

fn main() {
    let pkg = std::env::var("CARGO_PKG_NAME").expect("cargo sets CARGO_PKG_NAME");
    let group = pkg.strip_prefix("azos_limits_").expect("a group crate is named azos_limits_<group>");
    azos_config::limits::build_group(group, "../../../..");
}
