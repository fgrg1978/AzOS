# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 250
gate_rows_topology_strict_read_canaries() {
host_job mutant_row "topology: text after a number ignored canary" topo-number-tail-dropped
host_job mutant_row "topology: number with a leading zero read canary" topo-number-leading-zero
host_job mutant_row "topology: text after a grant array ignored canary" topo-caps-tail-dropped
host_job mutant_row "topology: refusal blames the next row canary" topo-refused-row-blamed-late
host_job mutant_row "topology: refusal of a binding key unnamed canary" topo-binding-place-lost
host_job mutant_row "topology: grandmasters kept by a clear canary" clear-keeps-clock-masters
} # gate rows
