// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Safety smokes and the shared on-disk safety-record scan.

use crate::*;

/// Prove an exec refusal was recorded, not only printed. Only a record carrying `digest_head` counts. A slow device needs several flushes.
#[cfg(feature = "cap-deny-smoke")]
pub(crate) fn exec_refusal_readback(digest_head: u32) {
    const ATTEMPTS: u32 = 20;
    const INTERVAL: u64 = azos_time::TIMER_FREQ / 2;
    let code = azos_behavior::logger::SAFETY_EXEC_REFUSED;
    let (mut found, mut records) = (false, 0u32);
    for _ in 0..ATTEMPTS {
        let _ = azos_behavior::logger::logger_flush();
        let (f, n) = find_safety_record_detail_on_disk(code, 0, Some(digest_head));
        records = n;
        if f {
            found = true;
            break;
        }
        let dl = azos_time::now() + INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }
    if found {
        kprintln!("[AUTORUN] exec refusal RECORDED: the autorun refusal of sha256 {:08x}... \
                   is in the persistent log, {} records", digest_head, records);
    } else {
        kprintln!("[AUTORUN] exec refusal NOT RECORDED: {} records on disk, none is the \
                   autorun refusal of sha256 {:08x}...", records, digest_head);
    }
}

/// Prove a syscall an audit-mode profile let through was recorded.
/// Only a `SAFETY_SECCOMP_AUDIT` record, action 0, whose detail is that number counts.
#[cfg(feature = "cap-deny-smoke")]
pub(crate) fn seccomp_audit_smoke_task(expected_nr: usize) {
    const ATTEMPTS: u32 = 120;
    const INTERVAL: u64 = azos_time::TIMER_FREQ / 2;
    let code = azos_behavior::logger::SAFETY_SECCOMP_AUDIT;
    let nr = expected_nr as u32;
    let (mut found, mut records, mut attempts) = (false, 0u32, 0u32);
    while attempts < ATTEMPTS && !found {
        attempts += 1;
        let dl = azos_time::now() + INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        let _ = azos_behavior::logger::logger_flush();
        let (f, n) = find_safety_record_detail_on_disk(code, 0, Some(nr));
        found = f;
        records = n;
    }
    if found {
        kprintln!("[SECCOMPAUDIT] RECORDED: syscall {} let through by an audit-mode image \
                   profile is in the persistent log after {} attempt(s), {} records",
                  nr, attempts, records);
    } else {
        kprintln!("[SECCOMPAUDIT] NOT RECORDED: {} records on disk, none is the seccomp \
                   audit record of syscall {}", records, nr);
    }
}

// ISA-neutral: the rangefinder is simulated in software and has no `target_arch` branch.
#[cfg(feature = "reflex-smoke")]
pub(crate) fn reflex_smoke_task(_arg: usize) {
    use azos_drv_sensor::rangefinder;
    use azos_syscall::sleep::sleep_ms;

    // Sleep on the counter, not a yield count: that is real time only relative to how fast QEMU-TCG runs this ISA right now. reflex sleeps 25 ms between polls (`REFLEX_PERIOD_MS`).
    /// Time for the autorun task to load REFLEX.ELF and reach its main loop.
    const LOAD_MS: u64 = 20_000;
    const STEP_MS: u64 = 1_000;

    sleep_ms(LOAD_MS);

    kprintln!("[REFLEXSMOKE] placing obstacle at 100mm (critical < 150mm)");
    rangefinder::us_set_distance(0, 100);

    sleep_ms(STEP_MS);

    kprintln!("[REFLEXSMOKE] clearing road to 1500mm (clear > 600mm)");
    rangefinder::us_set_distance(0, 1500);

    sleep_ms(STEP_MS);

    kprintln!("[REFLEXSMOKE] DONE");
}

/// `(found, records_seen)`. Match the action byte too: some codes stash a type there, so the code alone can hit a different frame.
/// Opens `LOG00000.BIN`. A fresh image has no later serial.
#[cfg(any(feature = "envelope-smoke", feature = "companion-lies-smoke", feature = "cap-deny-smoke",
          feature = "fence-refuse-smoke"))]
pub(crate) fn find_safety_record_on_disk(code: u8, action: u8) -> (bool, u32) {
    find_safety_record_detail_on_disk(code, action, None)
}

/// [`find_safety_record_on_disk`], and with `detail` set only a record whose detail word equals it counts.
#[cfg(any(feature = "envelope-smoke", feature = "companion-lies-smoke", feature = "cap-deny-smoke",
          feature = "disk-part-row", feature = "rc-failsafe-smoke", feature = "loop-stall-smoke",
          feature = "fence-refuse-smoke"))]
pub(crate) fn find_safety_record_detail_on_disk(code: u8, action: u8, detail: Option<u32>) -> (bool, u32) {
    let mut found = false;
    let mut records = 0u32;
    let Ok(vol) = azos_fs::fat32_mount_volume() else {
        kprintln!("[LOGSCAN] no FAT32 volume");
        return (false, 0);
    };
    let Ok(file) = azos_fs::fat32_open(vol, b"/LOG/LOG00000.BIN",
                                           azos_fs::open_flags::READ) else {
        kprintln!("[LOGSCAN] no log file on disk");
        return (false, 0);
    };
    // One record at a time. The whole log does not fit on the kernel stack.
    let mut hdr = [0u8; azos_behavior::logger::LOG_FILE_HEADER_BYTES];
    let _ = azos_fs::fat32_read(file, &mut hdr);
    loop {
        let mut raw = [0u8; azos_behavior::logger::LOG_RECORD_SIZE];
        match azos_fs::fat32_read(file, &mut raw) {
            Ok(n) if n == azos_behavior::logger::LOG_RECORD_SIZE => {
                let rec = azos_behavior::logger::LogRecord::decode(&raw);
                records += 1;
                if rec.kind == azos_behavior::logger::LOG_EVT_SAFETY_VIOLATION
                    && rec.payload[0] == code
                    && rec.payload[1] == action
                    && detail.map_or(true, |d| {
                        // `log_safety_violation` stores detail little-endian at 4..8.
                        u32::from_le_bytes([rec.payload[4], rec.payload[5],
                                            rec.payload[6], rec.payload[7]]) == d
                    })
                {
                    found = true;
                }
            }
            _ => break,
        }
    }
    let _ = azos_fs::fat32_close(file);
    (found, records)
}

#[cfg(feature = "envelope-smoke")]
pub(crate) fn envelope_smoke_task(_arg: usize) {
    use azos_syscall::sleep::{ms_to_ticks, sleep_ms};
    /// Counter time, in ms. A yield count follows host load.
    const SETTLE_MS: u64 = 2_000;
    const PHASE_MS: u64 = 1_500;

    /// Sleep, not yield, so RT-MOTOR and every lower-priority task on this hart get a turn. Its watchdog trips at 500 ms of silence and skips the envelope.
    fn publish_for_phase(l: i32, r: i32) {
        let end = azos_time::now().saturating_add(ms_to_ticks(PHASE_MS));
        while azos_time::now() < end {
            azos_robot::motor_cmd_publish(l, r);
            sleep_ms(1);
        }
    }

    sleep_ms(SETTLE_MS);

    // Above the wheeled cap of 80 (`SAFETY_WHEELED_MAX_SPEED_PCT`). In-envelope commands from the other publisher interleave, and only the latest counts.
    kprintln!("[ENVSMOKE] asking for (100,-100); wheeled cap is 80");
    publish_for_phase(100, -100);

    kprintln!("[ENVSMOKE] asking for (50,-50), inside the envelope");
    publish_for_phase(50, -50);

    // Flush first. The ring spills only when half full, and waiting on `sys-wdt`'s ~500 ms cadence would make this time-dependent.
    let _ = azos_behavior::logger::logger_flush();

    let (found, records) = find_safety_record_on_disk(
        azos_behavior::logger::SAFETY_ENVELOPE_REFUSED, 0);

    if found {
        kprintln!("[ENVSMOKE] RECORDED: envelope refusal is in the persistent log \
                   ({} records)", records);
    } else {
        kprintln!("[ENVSMOKE] NOT RECORDED: {} records on disk, none is an \
                   envelope refusal", records);
    }

    // No `logger_flush` and no watchdog cycle. An e-stop is often followed at once by a reset, so the record has to already be on disk.
    let _ = azos_behavior::logger::log_safety_violation_durable(
        azos_behavior::logger::SAFETY_ESTOP, 7, 0xE570_0000);

    let (estop_on_disk, _) = find_safety_record_on_disk(
        azos_behavior::logger::SAFETY_ESTOP, 7);

    if estop_on_disk {
        kprintln!("[ENVSMOKE] ESTOP DURABLE: the record was on disk before any \
                   watchdog cycle");
    } else {
        kprintln!("[ENVSMOKE] ESTOP NOT DURABLE: the record was still in RAM — a \
                   reset here would erase it");
    }

    kprintln!("[ENVSMOKE] DONE");
}

/// GGA ~1 km north of the simulated fix (Munich): 48°08.6460' N (48.1441°), quality 1 with 4 satellites, the weakest fix the fence trusts. `*59` is the XOR of every byte between `$` and `*`.
#[cfg(any(feature = "geofence-smoke", feature = "fence-refuse-smoke",
          all(feature = "ktest", feature = "geofence")))]
pub(crate) const OUTSIDE_GGA: &[u8] =
    b"$GPGGA,120000.00,4808.6460,N,01134.9200,E,1,04,1.10,519.0,M,47.0,M,,*59\r\n";
/// [`OUTSIDE_GGA`]'s latitude in the geofence's unit.
#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
pub(crate) const OUTSIDE_LAT_UDEG: i32 = 48_144_100;
/// The fence's centre, 11 m north of the simulated fix: the bus tells this receiver's position from the simulated one.
#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
const CENTRE_GGA: &[u8] =
    b"$GPGGA,120000.00,4808.1120,N,01134.9200,E,1,04,1.10,519.0,M,47.0,M,,*5F\r\n";
#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
const CENTRE_LAT_UDEG: i32 = 48_135_200;

#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
/// `[GEOFENCE] FAILED` lines printed, for [`safety_geofence_breach_latches_estop`].
static GEOFENCE_FAILS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
static GEOFENCE_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(any(feature = "geofence-smoke", all(feature = "ktest", feature = "geofence")))]
pub(crate) fn geofence_smoke_task(_arg: usize) {
    use azos_behavior::safety::{
        geofence_disable, geofence_set, geofence_status, safety_check,
        GeofenceStatus, SafetyViolation,
    };
    use azos_behavior::sensor_bus::SENSOR_BUS;
    use azos_behavior::types::SensorState;

    /// One `sensor-ahrs` GPS publish period.
    const POLL_TICKS: u64 = azos_time::TIMER_FREQ / 10;
    /// 10 s of polls before giving up.
    const MAX_POLLS: u32 = 100;
    const RADIUS_M: u32 = 100;

    fn poll() -> SensorState {
        let dl = azos_time::now() + POLL_TICKS;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        let mut s = SensorState::new();
        SENSOR_BUS.snapshot(&mut s);
        s
    }

    fn at(s: &SensorState, lat_udeg: i32) -> bool {
        s.gps_fix != 0 && s.gps_lat_udeg == lat_udeg
    }

    /// The receiver says `gga` before every poll, so the fix does not go stale (read as none) while this waits for it.
    fn poll_at(gga: &[u8], lat_udeg: i32) -> SensorState {
        let mut polls = 0;
        loop {
            azos_gps::gps_receive(gga, azos_time::now());
            let s = poll();
            polls += 1;
            if at(&s, lat_udeg) || polls == MAX_POLLS { return s; }
        }
    }

    let s = poll_at(CENTRE_GGA, CENTRE_LAT_UDEG);
    if !at(&s, CENTRE_LAT_UDEG) {
        GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        kprintln!("[GEOFENCE] FAILED: the receiver's fix did not reach the sensor bus in {} polls (lat_udeg={} fix={})",
                  MAX_POLLS, s.gps_lat_udeg, s.gps_fix);
        return;
    }

    geofence_set(s.gps_lat_udeg, s.gps_lon_udeg, RADIUS_M);
    let mut s = poll_at(CENTRE_GGA, CENTRE_LAT_UDEG);
    // `canary=geofence-stale-read`: this read is stale.
    if canary!("geofence-stale-read") {
        s.gps_fix = 0;
        s.gps_satellites = 0;
    }
    let status = geofence_status(&s);
    if status != GeofenceStatus::Inside {
        GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        kprintln!("[GEOFENCE] FAILED: at the fence centre read {:?} \
                   (lat_udeg={} lon_udeg={} fix={} sats={})",
                  status, s.gps_lat_udeg, s.gps_lon_udeg, s.gps_fix, s.gps_satellites);
        geofence_disable();
        return;
    }
    kprintln!("[GEOFENCE] inside: {:?}", status);

    // Stamp the e-stop before the breach exists. The behaviour loop may latch first, and L0 then answers RemoteEstop. The stamp tells this breach from an earlier stop.
    let estop_before = azos_behavior::safety::estop_is_active();

    let s = poll_at(OUTSIDE_GGA, OUTSIDE_LAT_UDEG);
    let status = geofence_status(&s);
    let verdict = safety_check(&s);
    // L0 says GeofenceViolation, or the loop latched first. The latch counts only if the e-stop was clear before the injection and the fix reads Outside.
    let loop_latched = !estop_before
        && status == GeofenceStatus::Outside
        && azos_behavior::safety::estop_is_active();
    if verdict.violation == SafetyViolation::GeofenceViolation || loop_latched {
        kprintln!("[GEOFENCE] outside: {:?} (behaviour loop latched first: {})",
                  verdict.violation, loop_latched);
        // A breach must hold after the reading leaves Outside. If the loop already latched, this returns None (the latch is its own guard) and the overshoot is read directly.
        let latched = azos_behavior::safety::geofence_breach_latch(&s).or_else(|| {
            // Re-read the latch here. The behaviour loop can latch after `loop_latched` was computed, and that flag would be a stale false.
            let held_now = !estop_before
                && status == GeofenceStatus::Outside
                && azos_behavior::safety::estop_is_active();
            if held_now {
                Some(azos_behavior::safety::geofence_overshoot_m(
                        s.gps_lat_udeg, s.gps_lon_udeg).unwrap_or(0))
            } else {
                None
            }
        });
        match latched {
            Some(overshoot_m) => {
                let held = azos_behavior::safety::estop_is_active();
                GEOFENCE_HELD.store(held, core::sync::atomic::Ordering::SeqCst);
                kprintln!("[GEOFENCE] latched: {} ({} m beyond the fence)", held, overshoot_m);
                if !held {
                    GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
                    kprintln!("[GEOFENCE] FAILED: the breach did not hold the e-stop");
                }
                // A second pass must not re-record: the latch is the guard.
                if azos_behavior::safety::geofence_breach_latch(&s).is_some() {
                    GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
                    kprintln!("[GEOFENCE] FAILED: a held latch was recorded twice");
                }
                // The probe does not clear the latch. Only a verified operator authority may (`safety::ReleaseAuthority`).
            }
            None => { GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst); kprintln!("[GEOFENCE] FAILED: the breach latched nothing") }
        }
    } else {
        GEOFENCE_FAILS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        kprintln!("[GEOFENCE] FAILED: injected fix read as {:?}, L0 saw {:?} \
                   (lat_udeg={} lon_udeg={} fix={} sats={})",
                  status, verdict.violation, s.gps_lat_udeg, s.gps_lon_udeg,
                  s.gps_fix, s.gps_satellites);
    }

    geofence_disable();
    kprintln!("[GEOFENCE] DONE");
}

// Leaves the e-stop latched for the rest of the boot. Later tests do not read it.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    #[cfg(feature = "geofence")]
    fn safety_geofence_breach_latches_estop() {
        // Gate canary `sensor-ts-freeze` (rows `ktest IMU frozen-stamp canary`): the IMU's samples go stale for good, and past IMU_INCOHERENT_AFTER_TICKS L0 answers SensorIncoherent ahead of the fence.
        // Under that canary, whether the probe sees GeofenceViolation or the loop's latch first is a race with the behaviour task.
        // Not evidence either way under that canary: the rows expect this test not ok.
        if cfg!(feature = "sensor-ts-freeze") {
            return Err("canary sensor-ts-freeze: a stale IMU outranks the fence in L0, the probe is not run");
        }
        crate::smokes::wheel_guard::machine_is_free()?;
        crate::ktest::probe("geofence-smoke", geofence_smoke_task, 0, azos_sched::DEFAULT_PRIORITY, -1)?;
        if GEOFENCE_FAILS.load(core::sync::atomic::Ordering::SeqCst) != 0 {
            Err("the scenario printed [GEOFENCE] FAILED")
        } else if !GEOFENCE_HELD.load(core::sync::atomic::Ordering::SeqCst) {
            Err("the breach did not latch and hold the e-stop")
        } else {
            Ok(())
        }
    }
}

/// Read `SAFETY_UNKNOWN_PKT` back off the flight recorder.
/// The record depends on a peer over TCP. Frames arrive 0.5 s apart, so this polls instead of sleeping a fixed wait.
/// The dispatch records `SAFETY_UNKNOWN_PKT` instead of dropping it in silence. Match the action byte too: it carries the packet type.
#[cfg(feature = "companion-lies-smoke")]
pub(crate) fn companion_lies_smoke_task(_arg: usize) {
    /// Deliberately not a type the kernel handles. If a build starts acting on 0x7F the record stops and this fails.
    const UNKNOWN_PKT_TYPE: u8 = 0x7F;
    /// Half-second polls on the CLINT, not yields. A yield's length depends on what else shares the hart.
    const ATTEMPTS: u32 = 120;
    const INTERVAL: u64 = azos_time::TIMER_FREQ / 2;

    for attempt in 0..ATTEMPTS {
        let dl = azos_time::now() + INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));

        // The ring spills only when half full, so flush or the record sits in RAM.
        let _ = azos_behavior::logger::logger_flush();

        let (found, records) = find_safety_record_on_disk(
            azos_behavior::logger::SAFETY_UNKNOWN_PKT, UNKNOWN_PKT_TYPE);
        if found {
            kprintln!("[COMPSMOKE] RECORDED: unknown packet type {:#04x} is in \
                       the persistent log after {} attempt(s), {} records",
                      UNKNOWN_PKT_TYPE, attempt + 1, records);
            return;
        }
    }

    let (_, records) = find_safety_record_on_disk(
        azos_behavior::logger::SAFETY_UNKNOWN_PKT, UNKNOWN_PKT_TYPE);
    kprintln!("[COMPSMOKE] NOT RECORDED: {} records on disk, none is an \
               unknown-packet event for type {:#04x}", records, UNKNOWN_PKT_TYPE);
}

/// Prove a capability refusal was recorded, not only refused.
/// `SAFETY_CAP_DENIED_TYPED` on the flight recorder.
/// Record code `SAFETY_CAP_DENIED_TYPED`, action `CapKind::Endpoint.denial_code()` (a kernel-hosted interface refuses under the endpoint).
/// The kernel cannot see ring 3's verdict, so this polls until autorun reaches the refusal.
#[cfg(feature = "cap-deny-smoke")]
pub(crate) fn cap_deny_smoke_task(_arg: usize) {
    /// Half-second reads on the CLINT, not yields. A slow ELF load must not run the probe out of time.
    const ATTEMPTS: u32 = 120;
    const INTERVAL: u64 = azos_time::TIMER_FREQ / 2;
    let endpoint = azos_abi::cap::CapKind::Endpoint.denial_code();
    let typed = azos_behavior::logger::SAFETY_CAP_DENIED_TYPED;

    let mut attempts = 0u32;
    let (mut got_typed, mut records) = (false, 0u32);
    while attempts < ATTEMPTS && !got_typed {
        attempts += 1;
        let dl = azos_time::now() + INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));

        // Safety events are rare and the ring only spills when half full.
        let _ = azos_behavior::logger::logger_flush();

        let (t, n) = find_safety_record_on_disk(typed, endpoint);
        got_typed |= t;
        records = n;
    }

    if got_typed {
        kprintln!("[CAPDENYSMOKE] RECORDED: a kernel-hosted endpoint refusal is in \
                   the persistent log after {} attempt(s), {} records", attempts, records);
    } else {
        kprintln!("[CAPDENYSMOKE] NOT RECORDED: {} records on disk, none is a \
                   kernel-hosted endpoint refusal", records);
    }
}
