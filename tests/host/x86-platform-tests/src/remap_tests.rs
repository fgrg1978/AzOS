// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interrupt-remapping seam with fake routers, and the IOAPIC words the remapped path builds.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use azos_arch_api::{RemapMsg, MSI_RID_NONE};

use super::encode::{self, RTE_ACTIVE_LOW, RTE_LEVEL, RTE_MASKED, RTE_REMAP_FORMAT};
use super::remap;

/// The seam is process-wide: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static ROUTED: AtomicU32 = AtomicU32::new(0);
static UNROUTED: AtomicU32 = AtomicU32::new(0);
static LAST_UNROUTED: AtomicU32 = AtomicU32::new(0);

fn fake_route(rid: u32, vector: u8, dest: u32) -> Option<RemapMsg> {
    ROUTED.fetch_add(1, Ordering::SeqCst);
    Some(RemapMsg { address: 0xFEE0_0000 + rid as u64, data: vector as u32, index: dest as u16 })
}

fn refusing_route(_rid: u32, _vector: u8, _dest: u32) -> Option<RemapMsg> {
    ROUTED.fetch_add(1, Ordering::SeqCst);
    None
}

fn fake_unroute(vector: u8) {
    UNROUTED.fetch_add(1, Ordering::SeqCst);
    LAST_UNROUTED.store(vector as u32, Ordering::SeqCst);
}

fn fresh() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    remap::reset_for_tests();
    ROUTED.store(0, Ordering::SeqCst);
    UNROUTED.store(0, Ordering::SeqCst);
    LAST_UNROUTED.store(0, Ordering::SeqCst);
    g
}

fn calls() -> (u32, u32) {
    (ROUTED.load(Ordering::SeqCst), UNROUTED.load(Ordering::SeqCst))
}

#[test]
fn off_means_no_route() {
    let _g = fresh();
    remap::install(fake_route, fake_unroute);
    assert!(!remap::on());
    assert_eq!(remap::route(0x1F0, 0x55, 7), None);
    remap::unroute(0x55);
    assert_eq!(calls(), (0, 0), "no hook runs while remapping is off");
}

#[test]
fn on_routes_through_the_hook() {
    let _g = fresh();
    remap::install(fake_route, fake_unroute);
    remap::set_on();
    assert!(remap::on());
    assert_eq!(remap::route(0x1F0, 0x55, 7), Some(RemapMsg { address: 0xFEE0_01F0, data: 0x55, index: 7 }));
    assert_eq!(calls(), (1, 0));
}

#[test]
fn an_unknown_requester_is_refused() {
    let _g = fresh();
    remap::install(fake_route, fake_unroute);
    remap::set_on();
    assert_eq!(remap::route(MSI_RID_NONE, 0x55, 7), None);
    assert_eq!(calls(), (0, 0), "the router never sees a message without a requester");
}

#[test]
fn a_router_refusal_is_final() {
    let _g = fresh();
    remap::install(refusing_route, fake_unroute);
    remap::set_on();
    assert_eq!(remap::route(0x1F0, 0x55, 7), None);
    assert_eq!(calls(), (1, 0));
}

#[test]
fn no_router_means_no_route() {
    let _g = fresh();
    remap::set_on();
    assert_eq!(remap::route(0x1F0, 0x55, 7), None);
    remap::unroute(0x55);
}

#[test]
fn unroute_reaches_the_hook_once() {
    let _g = fresh();
    remap::install(fake_route, fake_unroute);
    remap::set_on();
    remap::unroute(0x55);
    assert_eq!((calls(), LAST_UNROUTED.load(Ordering::SeqCst)), ((0, 1), 0x55));
}

#[test]
fn ioapic_eoi_register_offset() {
    assert_eq!(encode::IOAPIC_EOI, 0x40);
}

#[test]
fn eoi_register_needs_version_0x20() {
    assert!(!encode::ioapic_has_eoi(0x0017_0011), "82093AA");
    assert!(!encode::ioapic_has_eoi(0x0017_001F));
    assert!(encode::ioapic_has_eoi(0x0017_0020));
    assert!(encode::ioapic_has_eoi(0x0017_0021));
    assert!(!encode::ioapic_has_eoi(0x0020_0011), "only the version byte counts, not the pin count above it");
}

#[test]
fn level_pins_need_eoi_register() {
    assert!(encode::remap_ok(false, false, 0xF0), "an edge pin needs no EOI register");
    assert!(encode::remap_ok(true, true, 0xF0));
    assert!(!encode::remap_ok(true, false, 0xF0));
    assert!(!encode::remap_ok(false, true, MSI_RID_NONE), "no requester id, no source id for the table entry");
    assert!(!encode::remap_ok(true, true, MSI_RID_NONE));
}

#[test]
fn remapped_rte_names_the_pin() {
    let (level, low) = (true, 0x41 | RTE_LEVEL as u32 | RTE_ACTIVE_LOW as u32);
    let w = encode::rte_to_remapped(low, 0x1234, 9);
    assert_eq!(w, encode::rte_remapped(0x1234, 9, level, true, false));
    assert_eq!(w & 0xFF, 9, "the RTE vector is the pin, not the delivered vector");
    assert_ne!(w & RTE_REMAP_FORMAT, 0);
    assert_eq!(w >> 49, 0x1234);
}

#[test]
fn remap_keeps_trigger_and_mask() {
    let edge = encode::rte_to_remapped(0x41, 1, 2);
    assert_eq!(edge & (RTE_LEVEL | RTE_ACTIVE_LOW | RTE_MASKED), 0);
    let masked = encode::rte_to_remapped(0x41 | RTE_MASKED as u32, 1, 2);
    assert_eq!(masked & (RTE_LEVEL | RTE_ACTIVE_LOW | RTE_MASKED), RTE_MASKED);
    let low = encode::rte_to_remapped(0x41 | RTE_ACTIVE_LOW as u32, 1, 2);
    assert_eq!(low & (RTE_LEVEL | RTE_ACTIVE_LOW | RTE_MASKED), RTE_ACTIVE_LOW);
}

#[test]
fn remap_drops_delivery_and_status() {
    // Lowest-priority delivery, delivery status and remote IRR have no place in the remappable format.
    let w = encode::rte_to_remapped(0x41 | 0b001 << 8 | 1 << 12 | 1 << 14, 1, 2);
    assert_eq!(w & (0b111 << 8 | 1 << 12 | 1 << 14), 0);
}

#[test]
fn routed_pins_have_a_vector() {
    assert!(!encode::rte_routed(RTE_MASKED as u32), "a released or reset pin");
    assert!(!encode::rte_routed(0));
    assert!(encode::rte_routed(0x31 | RTE_MASKED as u32), "routed, then masked");
    assert!(encode::rte_routed(0x31));
    assert_eq!(encode::rte_dest(0x0300_0000), 3);
    assert_eq!(encode::rte_dest(0xFF00_0000), 0xFF);
}
