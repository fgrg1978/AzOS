# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 142
gate_rows_keys_ssh_kex_witness_canary() {
# kex-witness-skip-canary: a login proof may name any session id, so a client signature
# captured on an earlier connection is admitted again.
host_job host_canary_row "keys: ssh kex witness canary" syscall-tests kex-witness-skip-canary \
    replayed_login_proof_is_refused
} # gate rows
