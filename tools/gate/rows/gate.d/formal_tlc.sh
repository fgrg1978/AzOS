# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: formal_tlc_mm 10
gate_rows_formal_tlc_mm() {
# TLC: a TLA+ spec (formal/tla/<spec>.tla) must pass its config, and every <spec>_mut_*.cfg (one
# injected defect each; at least one) must be rejected for the invariant named on its `expect:` line
# (tools/gate/tlc_models.sh). No checker: a SKIP line here, counted neither way; the nightly row
# (tools/gate/rows/nightly/formal.tsv) runs every spec with --require, where it is red.
tlc_row() { # tlc_row <label> <spec>
    local label="$1" spec="$2" out rc
    ci_row_begin "$label" || return 0
    printf "  %-26s" "${label}..."
    out="$(bash "${REPO_ROOT}/tools/gate/tlc_models.sh" "$spec" 2>&1)"; rc=$?
    case "$rc" in
        0) ok ;;
        2) skip_row; echo "skip: no TLC" ;;
        *) bad; printf '%s\n' "$out" | sed -n 1,3p | sed 's/^/      /' ;;
    esac
    ci_row_end
}
tlc_row "formal: TLC mm" mm
tlc_row "formal: TLC qsbr" qsbr
tlc_row "formal: TLC sched_dispatch" sched_dispatch
tlc_row "formal: TLC pi_graph" pi_graph
tlc_row "formal: TLC ipc_call" ipc_call
tlc_row "formal: TLC cap_table" cap_table
tlc_row "formal: TLC topology_load" topology_load
tlc_row "formal: TLC estop_gate" estop_gate
} # gate rows
