// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An ISA with no remapping bridge answers "protected" to nothing.

use azos_arch_api::{IntrRemap, RemapFormat, RemapMsg};

struct NoBridge;
azos_arch_api::impl_intr_remap_unsupported!(NoBridge);

fn route(_: u32, _: u8, _: u32) -> Option<RemapMsg> {
    Some(RemapMsg { address: 1, data: 2, index: 3, format: RemapFormat::Index })
}
fn unroute(_: u8) {}

#[test]
fn a_bridgeless_port_is_unsupported() {
    assert!(!<NoBridge as IntrRemap>::SUPPORTED);
}

#[test]
fn install_is_refused() {
    assert!(!NoBridge.intr_remap_install(route, unroute));
}

#[test]
fn set_on_never_enables_remap() {
    assert!(!NoBridge.intr_remap_set_on());
    assert!(!NoBridge.intr_remap_on());
}

#[test]
fn closed_sources_keep_remap_off() {
    let _ = NoBridge.intr_remap_install(route, unroute);
    NoBridge.intr_remap_set_on();
    assert!(!NoBridge.intr_remap_on());
    assert!(!NoBridge.intr_remap_sources_closed());
    assert!(!NoBridge.intr_remap_wide_ids() && !NoBridge.intr_remap_far_ids());
}
