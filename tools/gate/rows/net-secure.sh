# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 850
gate_rows_tls_no_pin_canary() {
host_job host_canary_row "tls: no pin canary" tls-tests canary-no-pin a_pin_mismatch_is_refused
host_job host_canary_row "tls: no validity canary" tls-tests canary-no-validity an_expired_certificate_is_refused
host_job host_canary_row "tls: rsa key canary" tls-tests canary-rsa-keys the_server_refuses_an_rsa_private_key
host_job host_canary_row "tls: ecdsa key canary" tls-tests canary-nist ecdsa_key_is_refused
host_job host_canary_row "tls: ecdsa server canary" tls-tests canary-nist ecdsa_server_is_refused
host_job host_canary_row "tls: nist server canary" tls-tests canary-nist nist_only_server_is_refused
host_job host_canary_row "tls: nist 1.3 client canary" tls-tests canary-nist nist_tls13_client_is_refused
host_job host_canary_row "tls: nist 1.2 client canary" tls-tests canary-nist nist_tls12_client_is_refused
host_job host_canary_row "tls: hybrid group canary" tls-tests canary-pq-groups hybrid_group_refused_both_ways
} # gate rows

# gate-slot: opt_s_canary_row 250
gate_rows_quic_rsa_key_canary() {
host_job host_canary_row "quic: rsa key canary" quic-tests canary-rsa-keys the_quic_providers_refuse_an_rsa_private_key
host_job host_canary_row "quic: ecdsa key canary" quic-tests canary-nist ecdsa_key_is_refused
host_job host_canary_row "quic: ecdsa raw key canary" quic-tests canary-nist ecdsa_raw_key_is_refused
host_job host_canary_row "quic: nist client canary" quic-tests canary-nist nist_only_client_is_refused
host_job host_canary_row "quic: nist server canary" quic-tests canary-nist nist_only_server_is_refused
host_job host_canary_row "quic: hybrid group canary" quic-tests canary-pq-groups hybrid_group_refused_both_ways
host_job host_canary_row "quic: flat crypto space canary" quic-tests canary-flat-space each_read_names_its_space
host_job host_canary_row "quic: flat crypto space adaptor canary" quic-tests canary-flat-space message_may_not_span_spaces
host_job host_canary_row "quic: relay takes anyone canary" quic-tests canary-relay-anyone a_datagram_from_a_socket_that_is_not_rpcsrv_is_not_relayed
} # gate rows

# gate-slot: usb_limits_row 310
gate_rows_sshd_unread_replies_canary() {
# sshd-backlog-canary: the server reads the peer whatever replies it has queued.
host_job host_canary_row "sshd: unread replies canary" sshd-tests sshd-backlog-canary \
    a_client_that_does_not_read_is_not_read_from_without_bound
} # gate rows

# gate-slot: usb_limits_row 330
gate_rows_sshd_port_without_login_canary() {
host_job host_canary_row "sshd: port without login canary" sshd-tests sshd-listen-canary \
    port_opens_only_with_login
} # gate rows

# gate-slot: lazy_host_row 110
gate_rows_tls_1_3_only_canary() {
# canary-tls12: a client asked for TLS 1.3 only speaks 1.2 to a server that has no 1.3.
host_job host_canary_row "tls: 1.3 only canary" tls-tests canary-tls12 a_client_limited_to_tls13_refuses_a_tls12_only_server
host_job host_canary_row "tls: package source 1.3 only canary" tls-tests canary-tls12 the_package_source_speaks_tls13_only_when_asked_to
# sshd-strict-kex-canary: a client that does not offer strict key exchange is let in
# although the server is told to require it.
host_job host_canary_row "sshd: strict kex canary" sshd-tests sshd-strict-kex-canary \
    a_client_without_strict_key_exchange_is_refused_when_it_is_required
# sshd-probe-canary: every unsigned query for an unauthorized key is a record of its own.
host_job host_canary_row "sshd: key query flood canary" sshd-tests sshd-probe-canary \
    unsigned_key_queries_are_counted_not_recorded_one_by_one
# sshd-log-latch-canary: a log whose write failed stays stopped for the life of the process.
host_job host_canary_row "sshd: log retry canary" sshd-tests sshd-log-latch-canary \
    a_log_that_failed_is_tried_again_at_the_next_connection
# sshd-admit-canary: a login the kernel refused to record is let in.
host_job host_canary_row "sshd: unrecorded login canary" sshd-tests sshd-admit-canary \
    a_login_the_kernel_refused_to_record_is_not_let_in
# sshd-flush-canary: refusals held back are recorded at the end of every connection.
host_job host_canary_row "sshd: refusal per connection canary" sshd-tests sshd-flush-canary \
    one_refusal_per_connection_costs_one_record_a_window
# sshd-unseeded-canary: the host key is made without waiting for the entropy seed.
host_job host_canary_row "sshd: unseeded host key canary" sshd-tests sshd-unseeded-canary host_key_waits_for_seed
# canary-tls-unseeded: a handshake starts on an unseeded pool.
host_job host_canary_row "tls: unseeded handshake canary" tls-tests canary-tls-unseeded a_handshake_waits_for_seed
host_job mutant_row "http: a body past its length canary" fuzz-http-body-past-length
} # gate rows

# gate-slot: lazy_host_row 130
gate_rows_sshd_command_user_canary() {
# sshd-user-canary: a command is started for no user, not the one who logged in.
host_job host_canary_row "sshd: command user canary" sshd-tests sshd-user-canary \
    every_command_is_started_for_the_user_who_logged_in
} # gate rows

# gate-slot: lazy_host_row 170
gate_rows_sshd_sealed_refusals_canary() {
# sshd-seal-canary: a refused key exchange or request carries no report for the sealed log.
host_job host_canary_row "sshd: sealed refusals canary" sshd-tests sshd-seal-canary \
    kex_session_refusals_are_logged
} # gate rows

# gate-slot: seccomp_tests_az_modules 80
gate_rows_vendor_tree_pin() {
vendor_row() { local o; printf "  %-26s" "vendor: tree == pin..."; if o="$(python3 "${REPO_ROOT}/userspace/lib/tls-probe/vendor.py" check 2>&1)"; then ok; else bad; printf '%s\n' "$o" | sed -n 1,6p | sed 's/^/      /'; fi; }; ci_row "vendor: tree == pin" vendor_row
vendor_canary_row() { local o; printf "  %-26s" "vendor: canary..."; if o="$(python3 "${REPO_ROOT}/userspace/lib/tls-probe/vendor.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$o" | sed -n 1,8p | sed 's/^/      /'; fi; }; ci_row "vendor: canary" vendor_canary_row
} # gate rows

