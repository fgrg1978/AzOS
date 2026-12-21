// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot-loop crash counter, the image-trust line, and the stack canary and
//! system watchdog lines of the boot log.

use crate::*;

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
