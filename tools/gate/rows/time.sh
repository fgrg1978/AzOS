# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 250
gate_rows_time_deadline_rounds_up_canary() {
host_job host_canary_row "time: deadline rounds up canary" time-tests deadline-floor-canary a_deadline_is_never_reached_early
host_job mutant_row "time: idle timer runs past a clock ramp canary" clock-ramp-unbounded
host_job mutant_row "time: clock ramp end not published canary" clock-ramp-unpublished
host_job mutant_row "time: clock ramp arms no timer canary" clock-ramp-no-arm
host_job mutant_row "time: clock ramp end of zero bounds canary" clock-ramp-zero-bound
host_job mutant_row "time: missed ramp end not retried canary" clock-ramp-overdue
host_job mutant_row "time: ramp ended a tick late canary" clock-ramp-tick-late
host_job mutant_row "time: clock ramp wakes every CPU canary" clock-ramp-wakes-all
host_job mutant_row "time: clock ramp stays on a stopped CPU canary" clock-ramp-stays-behind
host_job mutant_row "time: CPU that takes a ramp not rung canary" offline-ramp-unrung
host_job mutant_row "time: timer interrupt trusts the record canary" isr-arm-trusts-record
host_job mutant_row "time: fired timer not armed again canary" fired-timer-not-armed
host_job mutant_row "time: clock read torn by a sleep canary" awake-torn-read
host_job mutant_row "time: awake clock runs in a sleep canary" awake-runs-asleep
host_job mutant_row "time: control watchdog counts a sleep canary" watchdog-counts-sleep
host_job mutant_row "time: hung task counts a sleep canary" hung-counts-sleep
host_job mutant_row "time: preemptible stamp on another clock canary" hung-tick-on-counter
host_job mutant_row "time: driver heartbeat counts a sleep canary" driver-counts-sleep
host_job mutant_row "time: output left on at the freeze canary" output-left-on-asleep
host_job mutant_row "time: output left on at the redark canary" output-left-on-redark
host_job mutant_row "time: output waits for its bound asleep canary" bus-stale-waits-asleep
host_job mutant_row "time: motor command outlives a sleep canary" motor-cmd-outlives-sleep
host_job mutant_row "time: motor silence counts a sleep canary" motor-silence-counts-sleep
host_job mutant_row "time: awake clock runs on at the freeze canary" freeze-clock-runs
host_job mutant_row "time: awake clock runs on at the redark canary" redark-clock-runs
host_job mutant_row "time: awake clock stands in a partial wake canary" partial-wake-clock-stands
host_job mutant_row "time: awake clock stands after the thaw canary" thaw-clock-stands
host_job mutant_row "ntp: an answer to no question of ours canary" fuzz-ntp-origin-unchecked
} # gate rows


# gate-slot: tickless_idle_wakeups_row 20
gate_rows_wdt_esb_row() {
    # ── Intel 6300ESB: a real hardware reset on each ISA ───────────────
    #
    # `-device i6300esb -action watchdog=reset` on the q35, arm virt and riscv
    # virt machines (crates/drivers/wdt/src/wdt_i6300esb.rs, Kconfig WDT_I6300ESB).
    # The kernel prints `[WDT] Intel 6300ESB watchdog ...` at every boot, with
    # "the last reset was the watchdog's" when the device reports the previous
    # reset as its own, and `[WDT] Hardware watchdog initialized` once sys-wdt
    # armed it. Rows:
    #   armed and kicked  the machine stays up past three timeouts: one attach
    #                     line, no second boot
    #   resets a stalled  `wdt-kick-skip-canary` (the tick never kicks): a second
    #                     boot whose attach line names the watchdog's reset. The
    #                     device only resets when its output is enabled, so this
    #                     also shows the expiry mode is a reset, not an interrupt
    #   kick-skip canary  the same skipping build judged as "armed and kicked"
    #                     must come out red
    #   stopped by a power-off  the machine is powered off as soon as the watchdog is armed
    #                     (`canary=power-off-once-armed`): the kernel stops it before the power
    #                     goes and there is no second boot. Canary `power-off-wdt-armed`: it is
    #                     left running and the row finds no stop
    # The x86_64 harness passes `-no-reboot`: `-action reboot=reset` after it
    # restores the reset the second boot needs.
    # The same three rows run the ICH9 iTCO on the q35 (`itco`, crates/drivers/
    # wdt/src/wdt_itco.rs, Kconfig WDT_ITCO): the bridge is always there, so the
    # machine gets no `-device`, and the attach line names the iTCO.
    wdt_esb_verdict() { # wdt_esb_verdict <log> <alive|reset> <attach line>: what is wrong with the boots, or nothing
        local log="$1" mode="$2" attach="$3" boots
        boots=$(grep -acF "$attach" "$log" || true)
        if grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled|\[X86-TRAP\]' "$log"; then echo "the kernel stopped"; return; fi
        if [ "$boots" -lt 1 ]; then echo "the watchdog ($attach) was never attached"; return; fi
        if ! grep -aqF 'Hardware watchdog initialized' "$log"; then echo "sys-wdt never armed it"; return; fi
        case "$mode" in
            off)
                if ! grep -aqF '[WDT] stopped before the power-off' "$log"; then echo "the watchdog was still armed at the power-off"; return; fi
                [ "$boots" -eq 1 ] || echo "the machine came back after it was powered off" ;;
            alive) [ "$boots" -eq 1 ] || echo "the machine reset $((boots - 1)) time(s) while the watchdog was kicked" ;;
            reset)
                if [ "$boots" -lt 2 ]; then echo "no second boot: the stalled kernel was not reset"; return; fi
                grep -aqF "the last reset was the watchdog's" "$log" || echo "the second boot does not report the watchdog's reset" ;;
        esac
    }
    wdt_esb_row() { # wdt_esb_row <riscv64|aarch64|x86_64> <alive|reset|canary|off|offcanary> [itco]
        local isa="$1" mode="$2" dev="${3:-i6300esb}" label stop sfx="" app="" linger=0 vmode=alive attach='Intel 6300ESB watchdog' qdev="-device i6300esb"
        if [ "$dev" = itco ]; then attach='Intel iTCO watchdog'; qdev=""; fi
        case "$mode" in
            alive)  label="wdt: $dev armed and kicked ($isa)"; stop='Hardware watchdog initialized'; linger=8 ;;
            reset)  label="wdt: $dev resets a stalled kernel ($isa)"; stop="the last reset was the watchdog's"; sfx=",wdt-kick-skip-canary"; vmode=reset ;;
            canary) label="wdt: $dev kick-skip canary ($isa)"; stop='Hardware watchdog initialized'; sfx=",wdt-kick-skip-canary"; linger=25 ;;
            off)    label="wdt: $dev stopped by a power-off ($isa)"; stop='stopped before the power-off'; app=canary=power-off-once-armed; vmode=off; linger=8 ;;
            offcanary) label="wdt: $dev armed at power-off canary ($isa)"; stop='stopped before the power-off'; app=canary=power-off-once-armed,power-off-wdt-armed; vmode=off ;;
        esac
        printf "  %-26s" "${label}..."
        local log="$ROW_DIR/console.log" kimg="$ROW_DIR/kernel" pid i=0
        case "$isa" in
            riscv64)
                kbuild "qemu,pci,wdt-i6300esb$sfx" || return
                cp "$KERNEL" "$kimg"; par_ready
                "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -kernel "$kimg" ${app:+-append "$app"} \
                    -device i6300esb -action watchdog=reset >"$log" 2>&1 </dev/null &
                pid=$! ;;
            aarch64)
                if ! a64_kbuild "qemu,pci,wdt-i6300esb$sfx"; then
                    bad; echo "      the aarch64 kernel (--features qemu,pci,wdt-i6300esb$sfx) did not build"; return
                fi
                cp "$A64_IMG" "$kimg"; par_ready
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 -nographic -kernel "$kimg" ${app:+-append "$app"} \
                    -device i6300esb -action watchdog=reset >"$log" 2>&1 </dev/null &
                pid=$! ;;
            x86_64)
                x86_kbuild "pci,wdt-${dev}$sfx" "$kimg" || { bad; echo "      make x86_64 (wdt-${dev}$sfx) did not build"; return; }
                par_ready
                # shellcheck disable=SC2086 # $qdev is "-device i6300esb" or nothing
                X86_LINGER=$linger X86_MACHINE=q35 x86_qemu "$kimg" "$log" 240 "$stop" -smp 1 ${app:+-append "$app"} \
                    $qdev -action reboot=reset -action watchdog=reset \
                    || { rm -f "${kimg:?}" "${kimg:?}.features"; return; }
                rm -f "${kimg:?}" "${kimg:?}.features" ;;
        esac
        if [ "$isa" != x86_64 ]; then
            while [ "$i" -lt 480 ]; do
                tr -d '\r' <"$log" | qgrep -aqE -- "$stop" && break
                grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.5
            done
            [ "$linger" -gt 0 ] && kill -0 "$pid" 2>/dev/null && sleep "$linger"
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            rm -f "${kimg:?}"
            tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        fi
        local verdict boots
        verdict="$(wdt_esb_verdict "$log" "$vmode" "$attach")"
        boots=$(grep -acF "$attach" "$log" || true)
        if [ "$mode" = canary ]; then
            if [ "$boots" -ge 2 ] && ! grep -aqE 'KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]' "$log"; then ok; rm -f "${log:?}"; return; fi
            bad; echo "      the kicks were skipped and the machine did not reset: row (a) cannot tell a kicked watchdog from a dead one"
            echo "      log kept: $log"; return
        fi
        if [ "$mode" = offcanary ]; then
            [ "$verdict" = "the watchdog was still armed at the power-off" ] && { ok; rm -f "${log:?}"; return; }
            bad; echo "      the canary's boot was judged: ${verdict:-green}"; echo "      log kept: $log"; return
        fi
        if [ -z "$verdict" ]; then ok; rm -f "${log:?}"; return; fi
        bad; echo "      $verdict"; echo "      log kept: $log"
    }
    par "wdt: i6300esb armed and kicked (riscv64)" wdt_esb_row riscv64 alive
    par "wdt: i6300esb resets a stalled kernel (riscv64)" wdt_esb_row riscv64 reset
    par "wdt: i6300esb kick-skip canary (riscv64)" wdt_esb_row riscv64 canary
    par "wdt: i6300esb stopped by a power-off (riscv64)" wdt_esb_row riscv64 off
} # gate rows

# gate-slot: tickless_idle_wakeups_row_aarch64 20
gate_rows_wdt_esb_aarch64() {
    par "wdt: i6300esb armed and kicked (aarch64)" wdt_esb_row aarch64 alive
    par "wdt: i6300esb resets a stalled kernel (aarch64)" wdt_esb_row aarch64 reset
    par "wdt: i6300esb kick-skip canary (aarch64)" wdt_esb_row aarch64 canary
    par "wdt: i6300esb stopped by a power-off (aarch64)" wdt_esb_row aarch64 off
    par "wdt: i6300esb armed at power-off canary (aarch64)" wdt_esb_row aarch64 offcanary
} # gate rows

# gate-slot: tickless_idle_wakeups_row 30
gate_rows_wdt_esb_x86_64() {
    par "wdt: i6300esb armed and kicked (x86_64)" wdt_esb_row x86_64 alive
    par "wdt: i6300esb resets a stalled kernel (x86_64)" wdt_esb_row x86_64 reset
    par "wdt: i6300esb kick-skip canary (x86_64)" wdt_esb_row x86_64 canary
    par "wdt: i6300esb stopped by a power-off (x86_64)" wdt_esb_row x86_64 off
    par "wdt: itco armed and kicked (x86_64)" wdt_esb_row x86_64 alive itco
    par "wdt: itco resets a stalled kernel (x86_64)" wdt_esb_row x86_64 reset itco
    par "wdt: itco kick-skip canary (x86_64)" wdt_esb_row x86_64 canary itco
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_real_monotonic_under_negative_slew_canary() {
host_job host_canary_row "time: REAL monotonic under negative slew canary" abi-tests clock-offset-slew-canary slew_never_steps_real_back
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_untrusted_first_step_canary() {
host_job host_canary_row "time: untrusted first step canary" drivers-tests clock-first-step-unbounded-canary untrusted_first_step_is_bounded
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_step_window_resets_canary() {
host_job host_canary_row "time: step window resets canary" drivers-tests clock-step-window-reset-canary steps_add_up_per_window
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_floor_skipped_canary() {
host_job host_canary_row "time: floor skipped canary" drivers-tests clock-floor-skip-canary floor_refuses_all_but_operator
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_source_from_caller_canary() {
host_job host_canary_row "time: source from caller canary" syscall-tests clock-source-from-caller-canary the_badge_names_the_source
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_rtc_set_with_sample_right_canary() {
host_job host_canary_row "time: rtc set with sample right canary" syscall-tests rtc-set-with-sample-right-canary samplers_cannot_set_the_rtc
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_rtc_write_back_every_step_canary() {
host_job host_canary_row "time: rtc write-back every step canary" syscall-tests rtc-writeback-every-step-canary writeback_is_rate_limited
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_delay_floor_skipped_canary() {
host_job host_canary_row "time: delay floor skipped canary" drivers-tests clock-delay-floor-skip-canary forged_delay_cannot_set_minimum
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_pending_count_shared_canary() {
host_job host_canary_row "time: pending count shared canary" drivers-tests clock-pending-reset-canary interleaved_sources_keep_their_count
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_pinned_label_self_trusted_canary() {
host_job host_canary_row "time: pinned label self trusted canary" syscall-tests pinned-label-self-trusted-canary pinned_label_needs_a_pin
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_ptp_master_any_canary() {
host_job opt_host_row "time: ptpd row with the option on" ptpd-tests CONFIG_PTPD=y the_daemon_row_writes_clock
host_job host_canary_row "time: ptp master any canary" ptpd-tests ptp-master-any-canary unlisted_master_is_ignored
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_ptp_nanos_unchecked_canary() {
host_job host_canary_row "time: ptp nanos unchecked canary" ptpd-tests ptp-nanos-unchecked-canary the_checked_in_ptp_frames_replay_clean
} # gate rows

# gate-slot: host_cfg_row 960
gate_rows_rtc_late_arm_canary() {
host_job host_canary_row "rtc: pl031 late arm canary" drivers-tests rtc-late-arm-canary pl031_late_arm_is_refused
host_job host_canary_row "rtc: pl031 alarm masked canary" drivers-tests rtc-alarm-not-armed-canary pl031_alarm_fires_once
} # gate rows


# gate-slot: host_cfg_row 960
gate_rows_rtc_alarm_wraps_canary() {
host_job host_canary_row "rtc: cmos alarm wraps a day canary" drivers-tests rtc-alarm-wraps-canary cmos_alarm_day_horizon
} # gate rows


# gate-slot: host_cfg_row 960
gate_rows_rtc_cmos_stale_flag_canary() {
host_job host_canary_row "rtc: cmos stale alarm flag canary" drivers-tests rtc-cmos-stale-flag-canary cmos_alarm_stale_flag_cleared
} # gate rows


# gate-slot: host_cfg_row 960
gate_rows_rtc_goldfish_low_first_canary() {
host_job host_canary_row "rtc: goldfish alarm low word first canary" drivers-tests rtc-goldfish-low-first-canary goldfish_alarm_commits_on_low
} # gate rows


# gate-slot: host_cfg_row 960
gate_rows_rtc_efi_no_latch_canary() {
host_job host_canary_row "rtc: efi timeout does not stop calls canary" drivers-tests rtc-efi-no-latch-canary efi_timeout_stops_calls
} # gate rows


# gate-slot: host_cfg_row 960
gate_rows_rtc_efi_zone_sign_canary() {
host_job host_canary_row "rtc: efi zone with the wrong sign canary" drivers-tests rtc-efi-zone-sign-canary efi_zone_to_utc
} # gate rows


# gate-slot: lazy_host_row 250
gate_rows_time_ntpd_no_intersection_canary() {
host_job opt_host_row "time: ntpd row with the option on" ntpd-tests CONFIG_NTP_CLIENT=n+CONFIG_NTPD=y ntpd_row_holds_two_caps
host_job host_canary_row "time: ntpd no intersection canary" ntpd-tests ntpd-no-intersection-canary liar_is_outvoted
host_job host_canary_row "time: ntp origin skip canary" ntpd-tests ntp-origin-ts-skip-canary forged_origin_is_refused
host_job host_canary_row "time: ntp dhcp majority canary" ntpd-tests ntp-dhcp-majority-canary lease_cannot_carry_the_vote
host_job host_canary_row "time: ntpd min sources canary" ntpd-tests ntpd-min-sources-ignored-canary min_sources_is_honoured
} # gate rows

# gate-slot: suspend_ktest_row 35
gate_rows_rtc_alarm_wake() {
    par "rtc: alarm wakes a sleeping system (arm)" suspend_ktest_row \
        "rtc: alarm wakes a sleeping system (arm)" arm ",rtc-alarm-wake-test" "" '^ok [0-9]+ - pl031_alarm_wakes_machine$'
    par "rtc: masked alarm cannot wake (arm) canary" suspend_ktest_row \
        "rtc: masked alarm cannot wake (arm) canary" arm ",rtc-alarm-wake-test,azos_rtc/rtc-alarm-not-armed-canary" \
        pl031_alarm_wakes_machine '^not ok [0-9]+ - pl031_alarm_wakes_machine # PL031 alarm did not wake the machine$'
} # gate rows
