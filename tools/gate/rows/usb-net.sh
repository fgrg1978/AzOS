# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: pid_max_dt_row 80
gate_rows_usb_refused_ncm_block_canary() {
host_job host_canary_row "usb: refused NCM block canary" usb-cdc-tests canary-stuck-dropped a_refused_ncm_block_is_kept_and_retried_first_in_order
} # gate rows

# gate-slot: opt_s_canary_row 580
gate_rows_usb_cdc_ntb_bounds_canary() {
# USB CDC (azos_usb::class::cdc): each canary puts one communications-class bug
# back (a datagram past the end of its block taken, no pad byte after a
# transmission that ends on a packet boundary, the device's NTB alignment
# ignored, a halted bulk pipe never cleared, a data interface the union does not
# name driven, SET_NTB_INPUT_SIZE not sent) and requires its test to fail
# (tests/host/usb-cdc-tests, table in src/lib.rs).
host_job host_canary_row "usb-cdc: NTB bounds canary" usb-cdc-tests canary-ntb-bounds \
    a_datagram_past_the_end_of_the_block_ends_the_block
host_job host_canary_row "usb-cdc: packet-boundary pad canary" usb-cdc-tests canary-zlp-pad \
    a_frame_ending_on_a_packet_boundary_gets_a_pad_byte
host_job host_canary_row "usb-cdc: NTB alignment canary" usb-cdc-tests canary-ntb-align \
    the_divisor_and_the_remainder_place_each_datagram
host_job host_canary_row "usb-cdc: halt clear canary" usb-cdc-tests canary-no-clear-halt \
    a_halted_bulk_pipe_is_cleared_and_reception_goes_on
host_job host_canary_row "usb-cdc: union canary" usb-cdc-tests canary-mismatch \
    a_function_that_is_not_what_it_says_is_failed_not_driven
host_job host_canary_row "usb-cdc: NTB input size canary" usb-cdc-tests canary-ntb-input-size \
    an_ncm_function_reads_the_block_parameters_and_limits_the_devices_blocks
# The SMSC LAN95xx function (class/smsc95xx.rs, `smsc` in the same suite): a
# transfer on a packet boundary sent unpadded, a status word not bounded by its
# transfer.
host_job host_canary_row "usb-net: LAN95xx pad canary" usb-cdc-tests canary-smsc-zlp \
    a_transfer_ending_on_a_packet_boundary_gets_a_byte_of_padding
host_job host_canary_row "usb-net: LAN95xx rx bounds canary" usb-cdc-tests canary-smsc-rx-bounds \
    the_parser_never_reads_past_the_transfer
} # gate rows

# gate-slot: opt_s_canary_row 720
gate_rows_usb_cdc_network_give_up_uncharged_canary() {
host_job host_canary_row "usb-cdc: network give-up uncharged canary" usb-cdc-tests canary-give-up-uncharged \
    a_function_given_up_on_is_charged_to_its_port_by_the_adapter
host_job host_canary_row "usb-cdc: serial give-up uncharged canary" usb-cdc-tests canary-give-up-uncharged \
    a_serial_function_given_up_on_is_charged_to_its_port
host_job host_canary_row "usb-cdc: LAN95xx give-up uncharged canary" usb-cdc-tests canary-give-up-uncharged \
    a_lan95xx_given_up_on_is_charged_to_its_port
} # gate rows

