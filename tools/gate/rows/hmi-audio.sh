# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: opt_s_canary_row 290
gate_rows_audiod_stream_table_canary() {
# The audio server's stream table (tests/host/audiod-tests): badges are the holder's
# choice, so the table is the bound.
host_job host_canary_row "audiod: stream table canary" audiod-tests canary-audiod-no-slot-limit \
    one_client_minting_badges_takes_the_table_and_no_more_than_the_table
host_job host_canary_row "audiod: refused open canary" audiod-tests canary-audiod-refused-open-kept \
    refused_open_spares_other_streams
} # gate rows

