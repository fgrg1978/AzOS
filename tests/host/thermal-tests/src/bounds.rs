// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a firmware tree may ask of the thermal framework (`dt::Bounds`).

use crate::BOUNDS;
use azos_dtb::{dtb_thermal, DtThermal, DT_TRIP_CRITICAL, DT_TRIP_HOT, DT_TRIP_PASSIVE};
use azos_energy::thermal::{Trip, TripKind, MAX_TRIPS};
use azos_thermal::dt::{build, Built, CRITICAL_MIN_MDEG};

const MAX: i32 = BOUNDS.critical_max_mdeg;

/// The fixture's first zone: passive 80 C, hot 90 C, critical 100 C, one trip of an unknown type.
fn tree() -> DtThermal {
    let mut blob = include_bytes!("../fixtures/thermal-2zone.dtb").to_vec();
    blob.extend_from_slice(&[0; 8]);
    let mut dt = dtb_thermal(azos_dtb::check(&blob).expect("a whole tree")).expect("readable blob");
    dt.n_zones = 1;
    dt
}

fn built(dt: &DtThermal) -> Built {
    build(dt, &crate::model(0), &BOUNDS, |_, _| Some(0))
}

fn trips(b: &Built, kind: TripKind) -> Vec<Trip> {
    b.thermal.zones()[0].trips().iter().copied().filter(|t| t.kind == kind).collect()
}

fn trip_mut(dt: &mut DtThermal, kind: u8) -> &mut azos_dtb::DtTrip {
    dt.zones[0].trips.iter_mut().find(|t| t.kind == kind).expect("the fixture has one")
}

#[test]
fn tree_within_bounds_kept() {
    let b = built(&tree());
    assert_eq!((b.bounded, b.criticals_added, b.trips_dropped), (0, 0, 1));
    assert_eq!(trips(&b, TripKind::Critical)[0].temp_mdeg, 100_000);
}

#[test]
fn polling_delay_cut() {
    let mut dt = tree();
    dt.zones[0].poll_ms = u32::MAX;
    dt.zones[0].poll_passive_ms = BOUNDS.poll_max_ms + 1;
    let b = built(&dt);
    let z = &b.thermal.zones()[0];
    assert_eq!((z.interval_ms(false), z.interval_ms(true), b.bounded), (BOUNDS.poll_max_ms, BOUNDS.poll_max_ms, 2));
}

#[test]
fn trips_cut_to_critical_max() {
    let mut dt = tree();
    trip_mut(&mut dt, DT_TRIP_HOT).temp_mdeg = 150_000;
    trip_mut(&mut dt, DT_TRIP_CRITICAL).temp_mdeg = 200_000;
    let b = built(&dt);
    assert_eq!(trips(&b, TripKind::Critical)[0].temp_mdeg, MAX);
    assert_eq!((trips(&b, TripKind::Hot)[0].temp_mdeg, b.bounded, b.criticals_added), (MAX, 2, 0));
}

#[test]
fn missing_critical_added() {
    let mut dt = tree();
    trip_mut(&mut dt, DT_TRIP_CRITICAL).kind = DT_TRIP_PASSIVE;
    let b = built(&dt);
    assert_eq!(trips(&b, TripKind::Critical), [Trip { temp_mdeg: MAX, hyst_mdeg: 0, kind: TripKind::Critical }]);
    assert_eq!(b.criticals_added, 1);

    // A zone with no trip at all is still guarded.
    dt.zones[0].n_trips = 0;
    assert_eq!(built(&dt).thermal.zones()[0].trips().len(), 1);
}

#[test]
fn critical_survives_full_zone() {
    let mut dt = tree();
    let passive = *trip_mut(&mut dt, DT_TRIP_PASSIVE);
    dt.zones[0].trips = [passive; MAX_TRIPS];
    dt.zones[0].n_trips = MAX_TRIPS as u8;
    let b = built(&dt);
    assert_eq!((trips(&b, TripKind::Critical).len(), trips(&b, TripKind::Passive).len()), (1, MAX_TRIPS - 1));
    assert_eq!(b.trips_dropped, 1);
}

#[test]
fn low_critical_replaced() {
    let mut dt = tree();
    trip_mut(&mut dt, DT_TRIP_CRITICAL).temp_mdeg = CRITICAL_MIN_MDEG - 1;
    let b = built(&dt);
    let c = trips(&b, TripKind::Critical);
    assert_eq!((c.len(), c[0].temp_mdeg, b.trips_dropped, b.criticals_added), (1, MAX, 2, 1));

    trip_mut(&mut dt, DT_TRIP_CRITICAL).temp_mdeg = CRITICAL_MIN_MDEG;
    assert_eq!(trips(&built(&dt), TripKind::Critical)[0].temp_mdeg, CRITICAL_MIN_MDEG);
}

#[test]
fn sticky_hysteresis_refused() {
    let mut dt = tree();
    trip_mut(&mut dt, DT_TRIP_PASSIVE).hyst_mdeg = 80_001;
    let b = built(&dt);
    assert_eq!((trips(&b, TripKind::Passive).len(), b.trips_dropped), (0, 2));
}
