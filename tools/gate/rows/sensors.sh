# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 770
gate_rows_frame_reader_writes_canary() {
# The frame class (cam-ring-tests, the pool): a reader's view of a frame
# writes into it; back-pressure overwrites a frame a reader is owed; overwrite-
# oldest refuses while a reader lags; a dropped frame reference is never given
# back; a detached reader still holds the producer back. Each makes the row
# that guards it fail alone.
host_job mutant_row "frame: reader writes canary" cam-ring-reader-writes
host_job mutant_row "frame: backpressure drops canary" cam-ring-backpressure-drops
host_job mutant_row "frame: overwrite refuses canary" cam-ring-overwrite-refuses
host_job mutant_row "frame: reference leaks canary" cam-ring-reference-leaks
host_job mutant_row "frame: detach keeps canary" cam-ring-detach-keeps
} # gate rows

# gate-slot: host_cfg_row 820
gate_rows_frame_unowed_reader_holds_back_canary() {
host_job mutant_row "frame: unowed reader holds back canary" cam-ring-unowed-holds-back
host_job mutant_row "frame: reader recheck canary" cam-ring-reader-skips-recheck
host_job mutant_row "frame: producer recheck canary" cam-ring-producer-skips-recheck
host_job mutant_row "frame: dropped claim kept canary" cam-ring-drop-keeps-claim
host_job mutant_row "frame: commit drops frame canary" cam-ring-commit-drops-frame
host_job mutant_row "frame: overlapping lend canary" cam-ring-lend-overlaps
host_job mutant_row "frame: second lend canary" cam-ring-lends-twice
host_job mutant_row "frame: two producers canary" cam-ring-two-producers
} # gate rows

# gate-slot: host_cfg_row 822
gate_rows_sensors_vdso_flags_dropped_canary() {
host_job mutant_row "sensors: vdso flags dropped canary" sensor-vdso-flags-dropped
host_job mutant_row "sensors: vdso kept after revoke canary" sensor-vdso-kept-after-revoke
} # gate rows

# gate-slot: host_cfg_row 823
gate_rows_sensors_ina219_unsigned_canary() {
host_job mutant_row "sensors: ina219 unsigned canary" ina219-unsigned
host_job mutant_row "sensors: ina219 overflow ignored canary" ina219-ovf-ignored
host_job mutant_row "sensors: ina219 unconverted read canary" ina219-cnvr-ignored
host_job mutant_row "sensors: ads1115 gain not read back canary" ads1115-gain-not-read-back
} # gate rows

# gate-slot: noext_host_row 640
gate_rows_sensors_nmea_canaries() {
# Device input to the GPS parser (drivers-tests): digits accumulate unchecked;
# a non-hex checksum digit counts as 0. Each turns its own test red.
host_job host_canary_row "sensors: nmea unchecked canary" drivers-tests nmea-unchecked-canary \
    oversized_digits_reject_sentence
host_job host_canary_row "sensors: nmea hex zero canary" drivers-tests nmea-hex-zero-canary \
    a_checksum_that_is_not_hex_rejects_sentence
} # gate rows

# gate-slot: noext_host_row 650
gate_rows_sensors_parser_fuzz() {
# Seeded fuzzing of the sensor parsers (drivers-tests fuzz.rs): 10^5 inputs per
# target, a fixed seed, overflow checks on. The canaries: one target does not
# run; the BMP280 pressure steps multiply unchecked.
sensors_fuzz_row() { # <label>
    local out
    ci_tier_skips "$1" && return 0
    printf "  %-26s" "${1}..."
    CARGO_TARGET_DIR="${HOST_ROW_TARGET:-$AZOS_OUT/target/host-canary/drivers-tests-fuzz}" \
        host_cargo out "${REPO_ROOT}/tests/host/drivers-tests" test --release -- fuzz::
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at|^fuzz target" | sed 's/^/      /'
    fi
}
host_job sensors_fuzz_row "sensors: parser fuzz"
host_job host_canary_row "sensors: parser fuzz skipped canary" drivers-tests fuzz-target-skipped-canary \
    every_sensor_parser_survives_seeded_input
host_job host_canary_row "sensors: bmp280 unchecked canary" drivers-tests bmp280-unchecked-canary \
    corrupt_calibration_is_no_reading
} # gate rows


# gate-slot: host_cfg_row 824
gate_rows_sensors_baro_corrupt_forgiven_canary() {
host_job mutant_row "sensors: baro corrupt forgiven canary" baro-corrupt-forgiven
host_job mutant_row "sensors: baro fault each read canary" baro-fault-each-read
host_job mutant_row "sensors: baro impossible pressure canary" baro-range-unchecked
} # gate rows

# gate-slot: host_cfg_row 825
gate_rows_sensors_describe_order_canary() {
host_job mutant_row "sensors: describe order canary" sensor-describe-order
host_job mutant_row "sensors: ten instances canary" sensor-ten-instances
} # gate rows

# gate-slot: host_cfg_row 826
gate_rows_sensors_gps_simulated_restamp_canary() {
host_job mutant_row "sensors: gps simulated restamp canary" gps-simulated-restamp
} # gate rows

# gate-slot: host_cfg_row 827
gate_rows_sensors_baro_wedged_reads_stale_canary() {
host_job mutant_row "sensors: baro wedged reads stale canary" baro-wedged-reads-stale
} # gate rows

# gate-slot: host_cfg_row 828
gate_rows_sensors_power_stale_accepted_canary() {
host_job mutant_row "sensors: stale power record canary" power-stale-accepted
host_job mutant_row "sensors: synthetic power record canary" power-synthetic-accepted
host_job mutant_row "sensors: over-range not counted canary" ina219-overrange-not-counted
host_job mutant_row "sensors: unknown flag trusted canary" sensor-unknown-flag-trusted
} # gate rows

# gate-slot: host_cfg_row 829
gate_rows_sensors_vdso_restamps_canary() {
host_job mutant_row "sensors: vdso restamps canary" sensor-vdso-restamps
host_job mutant_row "sensors: vdso no table revokes canary" sensor-vdso-no-table-revokes
host_job mutant_row "sensors: vdso waits for every revocation canary" sensor-vdso-waits-for-all
} # gate rows

# gate-slot: host_cfg_row 830
gate_rows_sensors_ina219_shunt_ignored_canary() {
host_job mutant_row "sensors: ina219 shunt ignored canary" ina219-shunt-ignored
host_job mutant_row "sensors: ina219 fixed full scale canary" ina219-fixed-full-scale
host_job mutant_row "sensors: ina219 calibration wraps canary" ina219-calibration-wraps
host_job mutant_row "sensors: ina219 module guesses row canary" ina219-module-guesses-row
host_job mutant_row "sensors: row shunt optional canary" sensor-shunt-optional
host_job mutant_row "sensors: row shunt unchecked canary" sensor-shunt-unchecked
host_job mutant_row "sensors: row address unchecked canary" sensor-addr-unchecked
host_job mutant_row "sensors: row of any device canary" i2c-row-of-any
host_job mutant_row "sensors: interface not found by name canary" named-cap-interface-unknown
} # gate rows

# gate-slot: host_cfg_row 831
gate_rows_sensors_gnss_sets_clock_canary() {
host_job mutant_row "sensors: gnss sets clock canary" gnss-sets-clock
host_job mutant_row "sensors: gnss walks clock away canary" gnss-walks-away
host_job mutant_row "sensors: gnss delay remembered canary" gnss-delay-remembered
host_job mutant_row "sensors: gnss step kept in rtc canary" gnss-step-kept-in-rtc
host_job mutant_row "sensors: gps void time canary" gps-void-time
host_job mutant_row "sensors: gps flood unbounded canary" gps-flood-unbounded
} # gate rows

# gate-slot: host_cfg_row 832
gate_rows_sensors_pps_any_edge_canary() {
host_job mutant_row "sensors: pps any edge canary" pps-any-edge
host_job mutant_row "sensors: gpio edge unlogged canary" gpio-edge-unlogged
} # gate rows
