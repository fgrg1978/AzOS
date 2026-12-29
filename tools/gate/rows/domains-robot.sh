# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 210
gate_rows_flight_handoff_disarms_canary() {
host_job host_canary_row "flight: handoff disarms canary" flight-tests handoff-disarm-canary a_lost_link_holds_then_lands_and_never_disarms
host_job host_canary_row "flight: stale target keeps the hold canary" flight-tests handoff-poshold-canary a_stale_target_does_not_keep_the_handoff_from_landing
host_job host_canary_row "flight: restamped link canary" flight-tests rc-restamp-canary silent_receiver_ages_to_rtl
host_job host_canary_row "flight: handback prior canary" flight-tests handback-prior-canary handback_is_a_stick_mode
host_job host_canary_row "flight: handover anywhere canary" flight-tests rc-handover-canary handover_needs_centred_sticks
} # gate rows

# gate-slot: host_cfg_row 185
gate_rows_attitude_navigation_canaries() {
host_job mutant_row "attitude: arctangent scale canary" atan2-short-radian
host_job mutant_row "nav: arctangent scale canary" nav-short-radian
host_job mutant_row "attitude: accelerometer trusted at idle canary" ahrs-accel-at-idle
host_job mutant_row "attitude: accelerometer trusted in free fall canary" ahrs-accel-in-free-fall
host_job mutant_row "attitude: accelerometer never trusted canary" ahrs-accel-never
host_job mutant_row "nav: bearing axes canary" nav-bearing-axes
host_job mutant_row "nav: signed bearing canary" nav-bearing-signed
host_job mutant_row "flight simulation: swapped trigonometry canary" flight-sim-trig-swap
host_job mutant_row "stop: IMU iterations unmeasured" stop-misses-imu-turn
} # gate rows

# gate-slot: host_cfg_row 185
gate_rows_rc_frame_record_canaries() {
host_job mutant_row "rc: frame not recorded canary" rc-step-unrecorded
host_job mutant_row "rc: silence stamped again canary" rc-stamp-restamped
host_job mutant_row "rc: loop keeps its own record canary" rc-loop-private-record
} # gate rows
