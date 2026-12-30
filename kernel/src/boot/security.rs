// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot-loop crash counter, the image-trust line, and the stack canary and
//! system watchdog lines of the boot log.

use crate::*;

/// The trust policies this build sets weaker than its SECURITY posture's default.
fn weaker_than_level() -> impl Iterator<Item = &'static str> {
    super::weaker::POLICIES.iter().filter(|(weaker, _)| *weaker).map(|&(_, name)| name)
}

/// The SECURITY posture's number in the records: 0 is General.
pub(super) const LEVEL: u64 = if azos_limits::SECURITY_HARDENED {
    1
} else if azos_limits::SECURITY_SEPARATION_STATIC {
    2
} else if azos_limits::SECURITY_CONFIDENTIAL {
    3
} else {
    0
};

pub(crate) fn warn_weaker_than_level() {
    let count = weaker_than_level().count();
    for (i, name) in weaker_than_level().enumerate() {
        azos_records::kwarn!("[SECURITY] WEAKER THAN ITS LEVEL: {} is set below the default of the SECURITY posture ({} of {})",
                   name, i + 1, count);
    }
    if azos_limits::IPC_LABELS_PER_THREAD {
        azos_records::kwarn!("[SECURITY] IPC_LABELS_PER_THREAD: what one thread of a program reads does not mark its other threads");
    }
    // At every level, and whatever LOG_LEVEL lets through.
    if azos_limits::QEMU_DEV_KEYS {
        azos_records::kconsoleln!("[SECURITY] this image takes what the TEST keys sign, and their private halves are public: for development only");
    }
}

/// One record a boot, when the decision sink exists: the posture and how many policies are below it. Runtime canary
/// `canary=weaker-record-skip`: no record.
pub(crate) fn record_weaker_than_level() {
    let count = weaker_than_level().count() as u64;
    if azos_limits::SECURITY_WEAKER_TOPOLOGY_EARLY_FLOOR {
        use azos_decision::numbers::{record_floor, FloorRecord, FloorWhy};
        record_floor(FloorRecord::Topology, 0, 0, FloorWhy::PolicyWeaker);
    }
    if count != 0 && !canary!("weaker-record-skip") {
        azos_decision::record_fallback(azos_decision::Guard::BelowLevel, azos_decision::Verdict::Refuse, [super::isa::ISA_CODE, LEVEL, count]);
        if azos_decision::ON {
            kprintln!("[SECURITY] policies below their level recorded: {}", count);
        }
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn security_weaker_is_recorded_once() {
        if !azos_decision::ON {
            return Ok(());
        }
        let count = weaker_than_level().count() as u64;
        let mut records = (1..=azos_decision::total()).filter_map(azos_decision::get)
            .filter(|r| r.rule == azos_decision::Rule::HardeningFallback as u8 && r.subject == azos_decision::Guard::BelowLevel as u32)
            .map(|r| (r.n[1], r.n[2]));
        match (count, records.next(), records.next()) {
            (0, None, _) => Ok(()),
            (0, ..) => Err("the boot recorded a weaker policy in a build that has none"),
            (n, Some(first), None) if first == (LEVEL, n) => Ok(()),
            _ => Err("policies are weaker than their level and the boot did not leave one record with the level and their number"),
        }
    }
}

/// Inlined, as every boot phase (see `boot`'s module doc).
#[inline(always)]
pub(crate) fn report_security() {
    kprintln!("========================================");
    kprintln!(" Security");
    kprintln!("========================================");

    // The counter holds the consecutive unconfirmed boots read from
    // BOOTMETA's `boot_count` (`boot_count_loaded`). It is NOT cleared here:
    // a boot counts as clean only once `ota_mark_boot_good` runs (sys-wdt,
    // after `OTA_BOOT_GOOD_DELAY_S` of uptime), which clears both copies.
    #[cfg(feature = "boot-slots")]
    {
        let prev_crashes = azos_wdt::crash_counter_get();
        if prev_crashes >= 3 {
            azos_records::kwarn!("[WDT] WARNING: {} consecutive crashes detected (boot loop?)", prev_crashes);
            azos_records::kwarn!("[WDT] The [OTA] and [RECOVERY] lines above say what this boot does about it \
                       (rollback, or safe mode: {}).",
                      azos_actuation::estop::safe_mode_active());
        } else if prev_crashes > 0 {
            kprintln!("[WDT] Recovering from {} previous crash(es)", prev_crashes);
        }
        kprintln!("[WDT] Crash counter clears when OTA marks this boot good ({} s)",
            azos_ota::OTA_BOOT_GOOD_DELAY_S);
    }

    // Without the A/B slots nothing in the kernel checks its image: say whose
    // trust it boots on (the build refuses a release without that answer).
    #[cfg(not(feature = "boot-slots"))]
    kprintln!("[SECURE] kernel image: no slot check (BOOT_SLOTS off); {}",
        if azos_limits::IMAGE_TRUST_LOADER { "its loader vouches for it (IMAGE_TRUST_LOADER)" } else { "a development build" });

    kprintln!("[SEC] Stack canary: {}, fingerprint {:06x} — {}",
        if azos_sched::scheduler::stack_canary() == azos_sched::STACK_CANARY {
            "fixed"
        } else if super::boot_unseeded() {
            "from the UNSEEDED pool"
        } else {
            "from the entropy pool"
        },
        azos_sched::scheduler::stack_canary_fingerprint(),
        if azos_sched::scheduler::stack_guard_pages_active() {
            "not written: stack guard pages active"
        } else {
            "written at each task_create"
        });
    kprintln!("[SEC] System watchdog: monitors canaries + timer liveness every {} ms", azos_limits::WDT_PASS_MS);
    kprintln!();
}
