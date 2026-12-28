// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the USB host (crates/drivers/usb).
//!
//! Every behaviour that has a canary (a feature of this crate that puts the
//! matching driver bug back) is covered by a test that goes red with it:
//!
//! | canary | what it breaks | test |
//! |---|---|---|
//! | `canary-admit-all` | every interface is offered to the class drivers whatever the admission rows say | `admission::` (all) |
//! | `canary-ep0-data-endpoint` | an endpoint numbered 0 in a configuration descriptor is kept as a data endpoint | `an_endpoint_numbered_0_is_not_a_data_endpoint` |
//! | `canary-port-no-budget` | a port that keeps failing to enumerate is tried at every connection | `ports::a_port_that_keeps_failing_is_left_alone_for_a_while` |
//! | `canary-hub-mps` | a hub's status-change length follows its first endpoint, not the interrupt one | `ports::a_hub_with_another_endpoint_listed_first_still_reports_all_its_ports` |
//! | `canary-hub-status-no-budget` | a hub that never answers a port-status request is asked again at every event | `ports::a_hub_that_never_answers_for_its_ports_is_dropped` |
//! | `canary-budget-round-robin` | a full failure table forgets an ignored port for a newer one | `ports::a_full_failure_table_keeps_the_ports_being_ignored` |
//! | `canary-budget-keeps-children` | a removed hub's ports keep their failure records | `ports::a_replugged_hub_starts_its_ports_with_a_clean_budget` |
//! | `canary-ac64` | DMA above 4 GiB on a 32-bit controller | `controller_without_ac64_gets_low_memory` |
//! | `canary-csz` | 32-byte contexts on a 64-byte controller | `controller_with_64_byte_contexts_enumerates` |
//! | `canary-scratchpad` | scratchpad count read from the low field | `scratchpad_count_is_the_split_field` |
//! | `canary-cycle` | cycle bit kept over a Link TRB | `command_ring_wraps_over_the_link_trb` |
//! | `canary-erdp-ehb` | ERDP written without EHB | `event_handler_busy_is_cleared_after_each_drain` |
//! | `canary-64k` | a TRB crossing a 64 KiB boundary | `transfer_across_a_64k_boundary_is_split` |
//! | `canary-route` | route string of a device behind a hub | `route_string_names_the_hub_ports` |
//! | `canary-unplug` | device kept after the port says gone | `unplug_removes_the_device` |
//! | `canary-unplug-drops-transfers` | a ring-3 driver's transfers on an unplugged device never complete | `ring3::unplug_fails_queued_transfers` |
//! | `canary-gone-pins-slots` | a ring-3 driver that reads nothing keeps an unplugged device's pipe and claim slot | `ring3::stuck_driver_frees_gone_pipe` |
//! | `canary-stale-sub-runs` | a transfer queued for an earlier device runs on the pipe that took its id | `ring3::stale_transfer_skips_reused_pipe` |
//! | `canary-unarmed-silent` | a ring-3 driver no controller window serves waits for an ack that never comes | `ring3::unarmed_hello_is_told_nothing_to_serve` |
//! | `canary-msc-no-recovery` | a mass-storage transport error fails the disk (no Reset Recovery) | `msc::a_phase_error_is_recovered_and_the_command_runs_again` |
//! | `canary-msc-medium-retried` | a medium change under an I/O is retried like a reset | `msc::a_medium_change_under_an_io_re_identifies_the_unit` |
//! | `canary-msc-look-ignores-failure` | a ready disk that fails or re-identifies retires nothing | `msc::a_disk_that_stops_being_ready_retires_its_volume` |
//! | `canary-dr-mode` | a DWC3 in device or otg mode driven as a host | `a_dwc3_is_a_host_only_when_the_device_tree_says_so` |
//! | `canary-xhci-no-reset` | a command timeout latches the controller, no reset | `a_command_timeout_resets_the_controller_and_the_device_comes_back` |
//! | `canary-xhci-reset-keeps-devices` | the core keeps the devices a reset controller forgot | `a_command_timeout_resets_the_controller_and_the_device_comes_back` |
//! | `canary-xhci-reset-event-ring` | a reset keeps the event ring's old cursor | `a_command_timeout_resets_the_controller_and_the_device_comes_back` |
//! | `canary-xhci-hse-latches` | a host system error latches the controller, no reset | `a_host_system_error_resets_the_controller_and_a_second_latches_it` |
//! | `canary-xhci-stream-type` | a stream context does not say its pointer is a transfer ring's | `streams::streams_complete_out_of_order` |
//! | `canary-xhci-stray-completes` | a transfer event naming no queued descriptor completes the oldest one | `short::trailing_event_completes_nothing` |
//! | `canary-xhci-window-unbounded` | capability offsets past the controller's window are used | `window::no_room_means_no_start`, `window::xecp_past_window_refused` |
//! | `canary-xhci-handoff-unheard` | firmware that never gives the controller up reads as one that did | `stuck_firmware_is_reported` |
//! | `canary-dwc2-hprt-w1c` | HPRT0 written back as read (the port disabled) | `dwc2::a_full_speed_device_on_the_root_port_is_addressed_and_configured` |
//! | `canary-dwc2-toggle` | the data toggle never read back | `dwc2::consecutive_bulk_transfers_keep_the_data_toggle` |
//! | `canary-dwc2-no-bounce` | an IN tail received in place | `dwc2::an_in_shorter_than_a_packet_is_bounced_and_never_overruns` |
//! | `canary-dwc2-split` | a full-speed device behind a high-speed hub reached without a split | `dwc2::a_full_speed_device_behind_a_high_speed_hub_is_refused_without_a_split` |
//! | `canary-ep0-close-no-abort` | a control pipe closed with its transfer still on endpoint 0 | `abort::closing_a_control_pipe_stops_what_it_has_queued` |
//! | `canary-core-control-no-abort` | a core control transfer that timed out stays on endpoint 0 | `abort::a_core_control_that_times_out_is_taken_off_endpoint_0` |
//! | `canary-xhci-refusal-ignored` | a refused drop or reset endpoint is taken for done | `abort::a_refused_drop_resets_the_controller`, `abort::a_refused_reset_endpoint_resets_the_controller` |
//! | `canary-dead-hc-frees` | the buffers of a dead controller are freed | `abort::a_dead_controller_keeps_the_memory_it_was_given` |
//! | `canary-dwc2-halt-ignored` | a DWC2 channel that never halted is taken for halted | `dwc2::a_channel_that_will_not_halt_kills_the_controller` |
//! | `canary-arena-clean` | an arena page zeroed and never cleaned for a non-coherent controller | `a_noncoherent_controller_enumerates_through_a_hub_and_reuses_its_pages` |

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

pub mod devices;
#[cfg(any(test, fuzzing))]
pub mod fuzz_class;
#[cfg(any(test, fuzzing))]
pub mod fuzz_entry;
pub mod dwc2_mock;
pub mod harness;
pub mod mock;
pub mod ring3_rig;

#[cfg(test)]
mod abort;
#[cfg(test)]
mod admission;
#[cfg(test)]
mod approval;
#[cfg(test)]
mod controllers;
#[cfg(test)]
mod dbc;
#[cfg(test)]
mod counters;
#[cfg(test)]
mod dwc2;
#[cfg(test)]
mod flood;
#[cfg(test)]
mod irq;

#[cfg(test)]
mod msc;
#[cfg(test)]
mod job;
#[cfg(test)]
mod ports;
#[cfg(test)]
mod rest;
#[cfg(test)]
mod ring3;
#[cfg(test)]
mod power;
#[cfg(test)]
mod reset;
#[cfg(test)]
mod short;
#[cfg(test)]
mod streams;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod uas;
#[cfg(test)]
mod window;
