# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 950
gate_rows_compose_damage_drop_canary() {
# The compositor's pixel engine (userspace/lib/compose): each canary plants one bug
# in the engine and the named test, alone, must go red.
host_job host_canary_row "compose: damage drop canary" compose-tests canary-damage-drop damage_always_covers_everything_added
host_job host_canary_row "compose: lost change canary" compose-tests canary-damage-drop more_changes_than_a_present_holds_are_merged_not_lost
host_job host_canary_row "compose: z-order canary" compose-tests canary-z-inverted layers_stack_in_z_order
host_job host_canary_row "compose: scale origin canary" compose-tests canary-scale-origin a_layer_cut_by_the_screen_edge_shows_the_right_pixels
# The compositor's server (tests/host/compositor-tests): a window the server cannot
# write is refused at the attach, and the lock its threads share is released by a
# thread that unwinds out of it.
host_job host_canary_row "compositor: read-only window canary" compositor-tests canary-no-rw-check \
    a_window_the_server_cannot_write_is_refused_at_the_attach
host_job host_canary_row "compositor: lost window canary" compositor-tests canary-lost-window-stays \
    lost_buffer_closes_its_window
host_job host_canary_row "compositor: lock unwind canary" compositor-tests canary-lock-leaks-on-unwind \
    a_thread_that_unwinds_holding_the_lock_does_not_wedge_the_others
# The input server's rings (tests/host/inputd-tests): a ring lent to a holder is
# revoked with its grant, and the trusted surface's grant has a ring in reserve.
host_job host_canary_row "inputd: ring revoke canary" inputd-tests canary-ring-not-revoked \
    a_client_that_hoards_its_rings_cannot_exhaust_the_servers
host_job host_canary_row "inputd: gate reserve canary" inputd-tests canary-no-spare-ring \
    the_trusted_surface_can_open_the_gate_when_the_plain_callers_took_every_frame
# The focus hold (tests/host/inputd-tests, Kconfig INPUTD_FOCUS_HOLD_MS): a holder
# keeps the focus against a plain caller for its hold.
host_job host_canary_row "inputd: focus hold canary" inputd-tests canary-focus-hold-ignored \
    a_holder_keeps_the_focus_for_its_hold_against_a_plain_caller
# A safety display's windows (tests/host/compositor-tests): the kernel badges only an
# EXEC call grant, the server keeps its slots and stacks its windows above a plain
# client's.
host_job host_canary_row "compositor: safety badge canary" compositor-tests canary-safety-badge-any \
    only_an_exec_call_grant_carries_the_safety_badge
host_job host_canary_row "compositor: safety slots canary" compositor-tests canary-no-safety-reserve \
    a_plain_client_cannot_take_the_slots_kept_for_a_safety_display
host_job host_canary_row "compositor: safety z-order canary" compositor-tests canary-no-class-raise \
    a_safety_window_stays_above_every_plain_window_that_attaches_later
# The input server's focus hold (Kconfig INPUTD_FOCUS_HOLD_MS) defaults above 0 wherever a
# compositor runs (tools/gate/rows/hmi.d/focus_hold_default.py), with its canary.
if ci_row_begin "inputd: focus hold default"; then
printf "  %-26s" "inputd: focus hold default..."
if fhd_out="$(python3 "${REPO_ROOT}/tools/gate/rows/hmi.d/focus_hold_default.py" --self-test 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$fhd_out" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows
