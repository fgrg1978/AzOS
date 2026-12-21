# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: pid_max_dt_row 160
gate_rows_idl_unstable_ops_served_infsrv() {
host_job host_features_row "idl: unstable ops served (infsrv)" infsrv-tests idl-unstable
host_job host_canary_row "infsrv: refused request keeps its objects canary" infsrv-tests refused-caps-kept-canary the_queue_form_is_unsupported_and_gives_its_objects_back
host_job host_canary_row "infsrv: unsigned policy accepted canary" infsrv-tests policy-unsigned-accepted-canary absent_sidecar_refuses_policy
} # gate rows

# gate-slot: accel_job_bounds_canary 10
gate_rows_accel_job_bounds_canary() {
host_job host_canary_row "accel: job bounds canary" accel-tests check-canary job_bounds_checked
host_job host_canary_row "accel: Domain cap canary" accel-tests domain-canary domain_and_device_caps
host_job host_canary_row "accel: refusal record canary" accel-tests record-canary refusal_record_packing
host_job host_canary_row "accel: slice window canary" accel-tests window-canary slice_window
host_job host_canary_row "accel: reserved quantum class canary" accel-tests qpu-live-canary quantum_class_reserved
host_job host_canary_row "accel: soft accumulator canary" accel-tests narrow-acc-canary matmul_accumulates_wide
host_job host_canary_row "accel: arena size canary" accel-tests arena-canary arena_equals_reservation
host_job host_canary_row "accel: context isolation canary" accel-tests isolate-canary contexts_isolated
host_job host_canary_row "accel: device memory canary" accel-tests device-mem-canary device_offers_lesser
# ── The accelerator contract on a kernel (config/fragments/overlays/accel.frag) ─
#
# tools/gate/accel_row.py does `make defconfig-generic-sbc-<isa>-dev+qemu+accel`,
# `make build`, `make qemu`: ACCEL.ELF reserves memory and time on the software
# backend, runs a matrix multiply and a convolution over the shared rings, sleeps on
# the completion doorbell and meets the refusal of a reservation over its Domain's
# cap and of a job over its time share. The script judges that console; each canary
# builds the program with one rule removed and its check must go red.
accel_row() { # accel_row <riscv64|aarch64|x86_64> <scenario> <label>
    local isa="$1" scenario="$2" label="$3" out
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    out="$CI_LOG_DIR/accel-$isa-$scenario.out"
    par_ready
    if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
        python3 "$REPO_ROOT/tools/gate/accel_row.py" "$isa" "$scenario" >"$out" 2>&1; then
        ok; rm -f "$out"
    else
        bad; sed 's/^/      /' "$out"
    fi
}
host_row_accel_judge() {
    local label="accel: the row's judge" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "$REPO_ROOT/tools/gate/accel_row.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
}
par "accel: the row's judge" host_row_accel_judge
} # gate rows

# gate-slot: accel_ac_isa_jobs_doorbell_refusals 10
gate_rows_accel_ac_isa_jobs_doorbell_refusals() {
    par -s "accel: $ac_isa jobs, doorbell, refusals" accel_row "$ac_isa" pass "accel: $ac_isa jobs, doorbell, refusals"
} # gate rows

# gate-slot: accel_aarch64_ac_case 10
gate_rows_accel_aarch64_ac_case() {
    par -s "accel: aarch64 $ac_case" accel_row aarch64 "$ac_case" "accel: aarch64 $ac_case"
} # gate rows

