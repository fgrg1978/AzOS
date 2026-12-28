# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: noext_host_row 570
gate_rows_nvme_a_flush_with_a_declared_cache_is_not_nothing_canary_pci_virtio() {
host_job mutant_row "virtio-blk: queue of 16 entries for any depth canary" virtio-blk-queue-of-16
} # gate rows

# gate-slot: opt_s_canary_row 540
gate_rows_iommu_vt_d_registers_past_the_window_canary() {
# USB HID (azos_usb_hid): each canary puts one report-decoding or authorization
# bug back (a phantom report taken for keys, a report ID not skipped, an unsigned
# axis, modifiers after their report's keys, a hub tier not compared, a keyboard
# that is also a drive admitted, a decision not recorded) and requires its test
# to fail (tests/host/usb-hid-tests; the mutants are usb-hid-* in tools/test/mutants.tsv).
# A buffer goes back only once the controller can no longer write it
# (tests/host/usb-tests/src/abort.rs). The driver and the core are the same on
# every ISA; the mock holds the controller's side of it.
host_job host_canary_row "iommu: vt-d registers past the window canary" iommu-tests vtd-window-canary \
    a_vtd_unit_whose_registers_leave_the_window_is_refused
host_job host_canary_row "iommu: vt-d refused without pass-through canary" iommu-tests vtd-needs-pt-canary \
    vtd_no_pt_confines
host_job host_canary_row "iommu: vt-d pass-through type assumed canary" iommu-tests vtd-pt-assumed-canary \
    vtd_no_pt_identity
# The unit's device id of a PCI function comes from the host bridge's iommu-map.
host_job host_canary_row "iommu: requester id untranslated canary" iommu-tests rid-untranslated-canary \
    a_map_row_translates
host_job host_canary_row "iommu: shared device id canary" iommu-tests shared-id-canary \
    shared_id_is_no_route
# A PC with several units: a function behind one nobody drives is held by nothing.
host_job mutant_row "iommu: other unit's function held canary" iommu-other-unit-held
host_job mutant_row "iommu: coverage overflow canary" iommu-cover-overflow
host_job mutant_row "iommu: interrupt entry past the unit canary" iommu-intr-past-unit
# Every unit is driven, each for what is behind it.
host_job mutant_row "iommu: order to another unit canary" fleet-first-unit
host_job mutant_row "iommu: group across units canary" fleet-group-across
host_job mutant_row "iommu: remapping assumed canary" fleet-remap-assumed
host_job mutant_row "virtio-blk: staging open in the device canary" blk-staging-open-inflight
host_job mutant_row "virtio-blk: staging open unclaimed canary" blk-staging-open-unclaimed
host_job mutant_row "virtio-blk: staging read before done canary" blk-staging-read-early
host_job mutant_row "virtio-blk: staging static mut canary" blk-staging-static-mut
host_job mutant_row "iommu: kept region unmapped canary" kept-region-unmapped
host_job mutant_row "iommu: kept memory unbounded canary" kept-memory-unbounded
# A domain that comes to nothing gives its table back; one a unit may still walk does not.
host_job mutant_row "iommu: refused table kept canary" iommu-refused-table-leaks
host_job mutant_row "iommu: refused entry assumed clear canary" iommu-refused-entry-assumed-clear
host_job mutant_row "iommu: other members forgotten canary" iommu-reenable-forgets-members
host_job mutant_row "iommu: function with firmware memory to ring 3 canary" kept-function-to-ring3
host_job mutant_row "iommu: unit down read as none canary" unit-down-absent
# A ring-3 driver's device interrupts through a doorbell of its domain and raises nothing but its own.
host_job mutant_row "iommu: device names its interrupt canary" msi-data-passes
host_job mutant_row "iommu: MSI tables under one id canary" msi-gscid-shared
host_job mutant_row "iommu: message kept after unroute canary" msi-unroute-kept
host_job mutant_row "iommu: MSI window taken from a live device canary" msi-window-stolen
host_job mutant_row "iommu: doorbell without attach canary" doorbell-not-attached
host_job mutant_row "iommu: doorbell mapped before the window canary" doorbell-before-attach
host_job mutant_row "iommu: member whose window failed canary" doorbell-failure-skipped
host_job mutant_row "iommu: member without a window canary" doorbell-some-members
host_job mutant_row "iommu: doorbell opened on a live domain canary" doorbell-on-live
host_job mutant_row "iommu: doorbell left after an error canary" doorbell-kept-on-error
host_job mutant_row "iommu: raw message inside a window canary" raw-message-in-window
# So does a kernel driver's.
host_job mutant_row "iommu: kernel driver told the interrupt file canary" kernel-message-raw
# Two installers of one device: one is refused (dma-tests tests/install_race.rs).
host_job mutant_row "dma: device installed twice canary" dma-install-twice
host_job mutant_row "dma: installer that looks first canary" dma-install-scan-first
# Kconfig IOMMU_MSI_HELD_ONLY: a unit that makes no window, and the drivers that poll for it.
host_job mutant_row "iommu: message of a device nothing holds canary" unheld-message-told
host_job mutant_row "iommu: message refused inside a window canary" unheld-refusal-everywhere
host_job mutant_row "iommu: unheld messages below their level canary" msi-held-level
host_job mutant_row "pci: messages left armed for a polled driver canary" refused-message-armed
host_job mutant_row "pci: refused message passed over canary" refused-message-skipped
host_job mutant_row "iommu: message refused once the rings are mapped canary" kernel-message-rings-first
host_job mutant_row "iommu: no window left, raw message canary" window-refusal-raw
host_job mutant_row "iommu: message for some member of a group canary" kernel-message-any-member
host_job mutant_row "iommu: translating with a lost window canary" enable-without-window
host_job mutant_row "iommu: function the firmware left running cut canary" kept-function-cut
host_job mutant_row "iommu: any function left running canary" kept-any-function
host_job mutant_row "dma: sibling thread cannot unmap canary" dma-unmap-thread-owner
# BARs are kept packed: a driver that names one asks by its number.
host_job mutant_row "pci: BAR read by position canary" pci-bar-by-position
# A driver's own PCI function (`azos_pci::Function`, the kit's PciConfig):
# its MSI programmed through it lands on that function, as over the kit's fake.
host_job host_canary_row "pci: function view reaches its device canary" pci-tests function-is-dev0-canary function_view_matches_fake
host_job host_canary_row "virtio-pci: capability bounds canary" pci-tests virtio-cap-bounds-canary \
    a_capability_outside_its_bar_refuses_the_device
host_job host_canary_row "virtio-pci: 64-bit queue address in one access canary" pci-tests virtio-64-whole-canary \
    queue_addresses_are_two_32_bit_writes_low_first
host_job host_canary_row "virtio: refused features unread canary" drivers-tests features-ok-unread-canary \
    refused_features_are_noticed
host_job host_canary_row "virtio: physical DMA past an IOMMU canary" drivers-tests platform-access-optional-canary \
    iommu_needs_platform_access
host_job host_canary_row "virtio: torn configuration read canary" drivers-tests config-torn-canary \
    config_reads_are_whole
host_job host_canary_row "virtio-pci: reset waits for status 0 canary" pci-tests virtio-reset-nowait-canary \
    reset_reports_a_silent_device
host_job host_canary_row "pci: bus master cleared when failing closed canary" pci-tests master-left-on-canary \
    master_cleared_when_closed
host_job host_canary_row "pci: an IOMMU closes every posture canary" pci-tests unit-fails-open-canary \
    a_unit_closes_every_posture
host_job host_canary_row "ring-3: config space message canary" pci-tests config-view-message-canary \
    config_view_hides_the_message
host_job host_canary_row "ring-3: live configuration page canary" pci-tests config-live-message-canary \
    live_page_is_chipset
host_job host_canary_row "pci: stop waits for transactions canary" pci-tests stop-no-pending-wait-canary \
    pending_transactions_are_waited_for
host_job host_canary_row "pci: bus master after settle canary" pci-tests master-left-on-canary \
    after_settle_only_unheld_clears
host_job host_canary_row "pci: bus master boot pass canary" pci-tests master-left-on-canary \
    boot_pass_clears_endpoints_only
host_job host_canary_row "pci: undecoded BAR taken as live canary" pci-tests live-bar-undecoded-canary \
    live_bar_needs_decode
host_job host_canary_row "pci: command writers share one path canary" pci-tests command-rmw-direct-canary \
    command_writers_share_one_path
host_job mutant_row "pci: MSI set-up past the lock canary" pci-msi-setup-unlocked
host_job mutant_row "pci: view past the lock canary" pci-view-unlocked
host_job mutant_row "pci: nested view past the lock canary" pci-nested-view-unlocked
host_job mutant_row "pci: disk left out not counted canary" left-out-disk-uncounted
host_job mutant_row "pci: disk left out not said canary" left-out-disks-unsaid
host_job mutant_row "pci: left out, console silent canary" left-out-console-silent
host_job mutant_row "pci: left out, screen silent canary" left-out-screen-silent
host_job mutant_row "pci: device allowance on a function in use canary" device-allow-in-use
host_job mutant_row "pci: device allowance for any reason canary" device-allow-any-reason
host_job mutant_row "pci: device allowance on the topology's disk canary" device-allow-topology-disk
host_job mutant_row "pci: device allowance never judged canary" device-allow-unjudged
host_job mutant_row "pci: device allowance left open canary" device-allow-left-open
host_job mutant_row "iommu: unconfinable for any reason canary" iommu-unconfinable-any-why
host_job host_canary_row "virtio-pci: given-up device loses its bus master canary" pci-tests master-left-on-canary \
    give_up_turns_the_master_off_and_waits_for_the_reset
# A virtqueue takes its rings only checked, and a used id the device returns twice, from the middle of a chain or past
# the ring is consumed and refused; a receive buffer the device returns twice is lent once.
host_job mutant_row "virtio: queue of any size canary" virtq-rings-any-size
host_job mutant_row "virtio: ring past its memory canary" virtq-rings-short-kept
host_job mutant_row "virtio: overlapping rings canary" virtq-rings-overlap-kept
host_job mutant_row "virtio: misaligned ring canary" virtq-rings-misaligned-kept
host_job host_canary_row "virtio: used entry twice refused canary" drivers-tests virtio-chain-table-walk-canary \
    used_entry_twice_is_refused
host_job host_canary_row "virtio: mid-chain used id refused canary" drivers-tests virtio-chain-table-walk-canary \
    foreign_used_ids_are_refused
host_job host_canary_row "virtio-net: receive buffer lent once canary" drivers-tests virtio-chain-table-walk-canary \
    rx_from_a_lying_device
} # gate rows

# gate-slot: noext_host_row 350
gate_rows_ring_3_map_flush_unconfirmed_canary() {
host_job host_canary_row "ring-3: map flush unconfirmed canary" iommu-tests map-keeps-frames-canary \
    a_map_whose_flush_fails_twice_may_still_be_mapped
host_job host_canary_row "iommu: page table error rollback canary" iommu-tests map-keeps-frames-canary \
    a_map_that_failed_in_the_page_table_is_flushed_back_or_keeps_its_frames
} # gate rows

# gate-slot: noext_host_row 385
gate_rows_iommu_strict_unmap_deferred_canary() {
host_job host_canary_row "iommu: strict unmap deferred canary" iommu-tests lazy-always-canary \
    strict_unmap_flushes_at_once
host_job host_canary_row "iommu: lazy batch bound canary" iommu-tests batch-unbounded-canary \
    lazy_batch_flushes_when_full
host_job host_canary_row "iommu: owed flush blocks empty canary" iommu-tests owed-empty-canary \
    owed_flush_blocks_empty
host_job host_canary_row "iommu: flush clears the owed count canary" iommu-tests owed-kept-canary \
    next_map_pays_owed_flush
} # gate rows

# gate-slot: noext_host_row 390
gate_rows_ring_3_attach_assumed_confined_canary() {
host_job host_canary_row "ring-3: attach assumed confined canary" iommu-tests attach-assumed-canary \
    a_function_the_unit_did_not_block_is_not_confined
} # gate rows

# gate-slot: noext_host_row 490
gate_rows_ring_3_interrupts_assumed_confined_canary() {
host_job host_canary_row "ring-3: interrupts assumed confined canary" dma-tests ir-assumed-canary \
    a_function_is_confined_for_interrupts_only_where_they_are_remapped_or_unreachable
} # gate rows

# gate-slot: noext_host_row 560
gate_rows_ring_3_attach_at_settle_canary() {
host_job host_canary_row "ring-3: attach at settle canary" iommu-tests attach-assumed-canary \
    settle_notes_a_refused_block_as_nothing_and_a_translating_function_as_translate
host_job host_canary_row "ring-3: translate noted before enable canary" iommu-tests translate-assumed-canary \
    a_domain_is_noted_translating_only_once_the_unit_took_it
} # gate rows

# gate-slot: noext_host_row 580
gate_rows_dma_a_cleared_queue_page_is_synced_canary() {
host_job host_canary_row "dma: a cleared queue page is synced canary" dma-tests write-no-sync-canary \
    a_page_the_cpu_clears_is_synced_before_the_device_writes_it
host_job host_canary_row "dma: owned pages unmapped before they are freed canary" dma-tests owned-keep-mapped-canary \
    a_bring_up_that_failed_takes_every_mapping_back
host_job host_canary_row "dma: pass-through reported as translated canary" dma-tests claim-translated-canary \
    only_an_iommu_domain_is_reported_as_translating
host_job host_canary_row "iommu: a driver that declares its DMA gets a domain canary" iommu-tests declared-dma-ignored-canary \
    only_declared_drivers_get_domains
host_job host_canary_row "iommu: unconfined function blocked when failing closed canary" iommu-tests fail-closed-ignored-canary \
    unconfined_is_blocked_failing_closed
host_job host_canary_row "iommu: unconfined function starts blocked canary" iommu-tests fail-closed-ignored-canary \
    unconfined_starts_blocked
host_job host_canary_row "iommu: a domain never enabled is blocked at settle canary" iommu-tests fail-closed-ignored-canary \
    an_unenabled_domain_is_blocked
host_job host_canary_row "iommu: a function with a domain starts blocked canary" iommu-tests translate-starts-open-canary \
    a_domain_starts_blocked
host_job host_canary_row "iommu: no pass-through when failing closed canary" iommu-tests translate-starts-open-canary \
    fail_closed_never_bypasses
host_job host_canary_row "iommu: amd-vi block DTE vectors canary" iommu-tests amd-block-mode-zero-canary amd_dte_vectors
host_job host_canary_row "iommu: amd-vi block is never mode 0 canary" iommu-tests amd-block-mode-zero-canary \
    amd_blocks_every_device_it_was_not_told_about_and_never_passes_through_zero
host_job host_canary_row "dma: failed map frees unconfirmed block canary" dma-tests map-failed-frees-canary \
    a_block_whose_map_may_have_landed_stays_allocated_and_counted
host_job host_canary_row "dma: ranged page source canary" dma-tests alloc-below-loop-canary \
    ranged_source_skips_high_node
} # gate rows

# gate-slot: iommu_net_row_aarch64 10
gate_rows_iommu_net_row_aarch64() {
    # ── IOMMU on (aarch64): the SMMUv3 confines the NIC ──
    # `iommu=smmuv3` puts an SMMUv3 in `virt`'s device tree; the kernel finds it
    # through the hardware bus (`smmuv3`, crates/drivers/iommu/hwbus.ids), gives
    # virtio-net-pci a translating domain with an ASID of its own and blocks the
    # functions no driver binds. The lease must still come through the stage 1
    # table: TX reads, RX writes and the MSI-X doorbell writes are all
    # translated, and nothing faults. Canary `iommu-tx-canary`: the TX staging
    # buffers are left unmapped, so the SMMU refuses the device's first frame
    # read and the fault task logs it (the wait stops on that line, printed
    # once the task runs).
    iommu_net_row_aarch64() { # iommu_net_row_aarch64 <label> <PASS|CANARY>
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        [ "$expect" = CANARY ] && feats="$feats,iommu-tx-canary"
        a64_kbuild "$feats" || { bad; echo "      $feats aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return
        local log="$CI_LOG_DIR/iommu-net-aarch64-$expect.log"
        if [ "$expect" = CANARY ]; then
            pci_net_dhcp_boot_aarch64 "$log" iommu=smmuv3 'IOMMU\] fault|AARCH64-TRAP\] unhandled'
        else
            pci_net_dhcp_boot_aarch64 "$log" iommu=smmuv3
        fi
        iommu_net_verdict "$log" smmuv3 "$expect" "AARCH64-TRAP\] unhandled"
    }
    par "aarch64 iommu: smmuv3 translates the NIC" iommu_net_row_aarch64 "aarch64 iommu: smmuv3 translates the NIC" PASS
    par "aarch64 iommu: smmuv3 refuses unmapped" iommu_net_row_aarch64 "aarch64 iommu: smmuv3 refuses unmapped" CANARY
} # gate rows

# gate-slot: x86_blk_idle_row 50
gate_rows_x86_iommu_row() {
    # The gate's pci defconfig failing closed (DEVICE_FAIL_CLOSED=y), rewritten
    # only when it changes, so the rows that share its kernel build it once.
    x86_fc_defconfig() { # x86_fc_defconfig [CONFIG_ line]: echoes its path
        local def="$CI_LOG_DIR/x86-iommu-fc${1:+-$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '-')}.defconfig"
        { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; echo CONFIG_DEVICE_FAIL_CLOSED=y
          [ -n "$1" ] && echo "$1"; } >"$def.new"
        if cmp -s "$def.new" "$def"; then rm -f "$def.new"; else mv "$def.new" "$def"; fi
        echo "$def"
    }
    # IOMMU on (x86_64): the rv/arm `iommu:` rows on q35 with the unit QEMU models
    # first on the bus: AMD-Vi (`amd-iommu,dma-remap=on`, found through the ACPI
    # IVRS; every device-table entry blocks until its function is placed), and
    # VT-d (`intel-iommu`, ACPI DMAR). QEMU 11.0 offers no pass-through type
    # (ECAP.PT clear), so there the functions left open take the identity table.
    # The NIC is a virtio-net-pci function (`-nic none`: no q35 default e1000e) with
    # `iommu_platform=on`, so its DMA goes through the unit. Canary
    # `iommu-tx-canary` as there.
    # `pool`: the bail boot on a kernel built failing closed with one domain
    # (DEVICE_FAIL_CLOSED=y, IOMMU_DOMAINS=1), `iommu_pool_verdict`. `boot`: one
    # NIC on a kernel built failing closed (`x86_fc_defconfig`),
    # `iommu_boot_verdict`; its canary builds `azos_iommu/translate-starts-open-canary`.
    x86_iommu_row() { # x86_iommu_row <label> <qemu IOMMU device> <flavour> <PASS|CANARY> [bail|pool|boot|measure]
        local -x X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM"
        local label="$1" unit="$2" flavour="$3" expect="$4" mode="${5:-}" feats="dhcp-smoke" stop='DHCPSMOKE\]|KERNEL PANIC|\[X86-TRAP\]' armed="" bail=""
        amd_vi_missing "$label" "$unit" && return
        case "$mode" in bail|pool) bail=1; [ "$expect" = CANARY ] && armed=iommu-fail-open ;; esac
        [ "$mode" = measure ] && stop='\[MEASURE\] chain of|KERNEL PANIC|\[X86-TRAP\]'
        # A bail or pool row's kernel is its PASS row's: its canary is on the command line.
        local tdir="$expect"; [ -n "$bail" ] && tdir=PASS
        local def=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        if [ -z "$mode" ] && [ "$expect" = CANARY ]; then
            feats="$feats,iommu-tx-canary"; stop='IOMMU\] fault|KERNEL PANIC|\[X86-TRAP\]'
        fi
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" kcfg="$AZOS_OUT/build/x86_64-${tag}.config"
        case "$mode" in
            pool)
                tdir=pool def="$CI_LOG_DIR/x86-${tag}.defconfig"
                { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; printf 'CONFIG_DEVICE_FAIL_CLOSED=y\nCONFIG_IOMMU_DOMAINS=1\n'; } >"$def" ;;
            boot|measure)
                tdir=fc def="$(x86_fc_defconfig)"
                [ "$expect" = CANARY ] && feats="$feats,azos_iommu/translate-starts-open-canary" tdir=fc-open ;;
        esac
        rm -f "$kimg" "$kimg.features"
        # One target directory per feature set: the two PASS rows share theirs.
        logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$kcfg" \
            X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-iommu-$tdir" X86_64_IMG="$kimg" X86_64_SELECT="$feats" \
            && builtin printf '%s\n' "$feats" >"$kimg.features" \
            || { bad; echo "      make x86_64 ($def, $feats) did not build"; return; }
        if [ "$mode" = pool ] && { ! grep -qx 'CONFIG_DEVICE_FAIL_CLOSED=y' "$kcfg" || ! grep -qx 'CONFIG_IOMMU_DOMAINS=1' "$kcfg"; }; then
            bad; echo "      $kcfg lost DEVICE_FAIL_CLOSED=y or IOMMU_DOMAINS=1"; return
        fi
        if [ "$mode" = boot ] && ! grep -qx 'CONFIG_DEVICE_FAIL_CLOSED=y' "$kcfg"; then
            bad; echo "      $kcfg lost DEVICE_FAIL_CLOSED=y"; return
        fi
        par_ready
        local X86_MACHINE=q35
        local -a iommu=()
        [ -n "$unit" ] && iommu=(-device "$unit")
        x86_qemu "$kimg" "$log" 90 "$stop" -smp 1 -nic none ${iommu[@]+"${iommu[@]}"} \
            -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on \
            ${bail:+-netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on} \
            ${armed:+-append canary=$armed} \
            || { rm -f "$kimg" "$kimg.features"; return; }
        rm -f "$kimg" "$kimg.features"
        case "$mode" in
            measure)
                local found translated blocked=0 passed=0 outside
                found="$(sed -n 's/.*\[PCI\] bus 0 enumeration: \([0-9][0-9]*\) function(s) found.*/\1/p' "$log")"
                if ! [[ "$found" =~ ^[1-9][0-9]*$ ]]; then
                    bad; echo "      missing PCI census: $log"; return
                fi
                outside=$found
                if [ -n "$unit" ]; then
                    grep -aqF "[IOMMU] $flavour at " "$log" || { bad; echo "      missing $flavour: $log"; return; }
                    grep -aqE 'virtio-net-pci: translating(,|$)' "$log" || { bad; echo "      NIC did not translate: $log"; return; }
                    translated="$(grep -acE '\[IOMMU\] .*: translating(,|$)' "$log")"
                    passed="$(grep -acF 'DMA NOT translated (pass-through): the IOMMU itself' "$log")"
                    blocked=$((found - translated - passed))
                    outside=0
                fi
                if grep -aqF "[MEASURE] DMA posture 1: $blocked blocked, $passed pass-through, $outside without IOMMU, complete=true" "$log" &&
                   grep -aqF '[MEASURE] chain of 4 stages' "$log"; then
                    ok; rm -f "$log"
                else
                    bad; echo "      incomplete DMA measurement or unexpected PCI placements: $log"
                fi ;;
            pool) iommu_pool_verdict "$log" "$flavour" "$expect" 'KERNEL PANIC|\[X86-TRAP\]' ;;
            bail) iommu_bail_verdict "$log" "$flavour" "$expect" 'KERNEL PANIC|\[X86-TRAP\]' ;;
            boot) iommu_boot_verdict "$log" "$flavour" "$expect" 'KERNEL PANIC|\[X86-TRAP\]' ;;
            *) iommu_net_verdict "$log" "$flavour" "$expect" 'KERNEL PANIC|\[X86-TRAP\]' ;;
        esac
    }
    par "x86_64 iommu: measured DMA posture" x86_iommu_row "x86_64 iommu: measured DMA posture" \
        amd-iommu,dma-remap=on amd-vi PASS measure
    par "x86_64 iommu: measured DMA without unit" x86_iommu_row "x86_64 iommu: measured DMA without unit" \
        "" none PASS measure
    par "x86_64 iommu: amd-vi translates the NIC" x86_iommu_row "x86_64 iommu: amd-vi translates the NIC" \
        amd-iommu,dma-remap=on amd-vi PASS
    par "x86_64 iommu: amd-vi refuses unmapped" x86_iommu_row "x86_64 iommu: amd-vi refuses unmapped" \
        amd-iommu,dma-remap=on amd-vi CANARY
    par "x86_64 iommu: vt-d translates the NIC" x86_iommu_row "x86_64 iommu: vt-d translates the NIC" \
        intel-iommu vt-d PASS
    par "x86_64 iommu: vt-d refuses unmapped" x86_iommu_row "x86_64 iommu: vt-d refuses unmapped" \
        intel-iommu vt-d CANARY
    par "x86_64 iommu: vt-d blocks the NIC from boot" x86_iommu_row "x86_64 iommu: vt-d blocks the NIC from boot" \
        intel-iommu vt-d PASS boot
} # gate rows

# gate-slot: net_reset_row 10
gate_rows_net_reset_row() {
    # virtio-net's reset after a timeout (`dev_reset_verdict`): a wedged
    # transmit ring (`virtio-net-tx-wedge`) in a Kconfig CHAOS kernel. The
    # traffic is the shell's `dhcp` against QEMU's server, typed until the
    # reset line (the frames sit in the wedged ring until a send finds them
    # past NET_TX_TIMEOUT_MS) and again after it: a lease after the reset
    # line is a DISCOVER and a REQUEST sent and an OFFER and an ACK received
    # through the reset device.
    net_reset_row() { # net_reset_row <riscv64|aarch64> <once|twice>
        local isa="$1" mode="$2" label rate dsrc
        if [ "$mode" = once ]; then label="network: tx timeout resets once ($isa)"; rate=1:1; else label="network: second tx timeout latches ($isa)"; rate=1; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/net-reset-$mode-$isa.log" disk="$CI_LOG_DIR/net-reset-$mode-$isa.img"
        local kcopy="$CI_LOG_DIR/kernel-net-reset-$mode-$isa"
        if [ "$isa" = riscv64 ]; then
            dsrc=$AZOS_OUT/build/disk.img
            kbuild "qemu,chaos" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
        else
            dsrc=$AZOS_OUT/build/disk-aarch64.img
            a64_kbuild "qemu,chaos" || return; a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
        fi
        fresh_disk "$dsrc" || return
        row_disk "$dsrc" "$disk"
        local fifo="$CI_LOG_DIR/net-reset-$mode-$isa.fifo" reset_re='\[NET\] virtio-net: device reset and programmed again'
        rm -f "$log" "$fifo"; mkfifo "$fifo" || { bad; echo "      mkfifo failed: $fifo"; return; }
        par_ready
        local dev=(-append "chaos=virtio-net-tx-wedge:$rate" -global virtio-mmio.force-legacy=false
            -drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0
            -netdev user,id=n0 -device virtio-net-device,netdev=n0)
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kcopy" "${dev[@]}" <"$fifo" >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" <"$fifo" >"$log" 2>&1 &
        fi
        local pid=$!
        exec 9>"$fifo"
        dev_boot_shell "$pid" "$log" 150 "$reset_re" dhcp dhcp "DHCP\] Configuration complete|virtio-net timed out again"
        exec 9>&-
        rm -f "$disk" "$kcopy" "$fifo"
        dev_reset_verdict "$mode" "$log" NET virtio-net "$reset_re" 'DHCP\] Configuration complete'
    }
    par "network: tx timeout resets once (riscv64)" net_reset_row riscv64 once
    par "network: second tx timeout latches (riscv64)" net_reset_row riscv64 twice
    par "network: tx timeout resets once (aarch64)" net_reset_row aarch64 once
    par "network: second tx timeout latches (aarch64)" net_reset_row aarch64 twice
} # gate rows

# gate-slot: iommu_net_row_riscv64 10
gate_rows_iommu_net_row_riscv64() {
    # ── IOMMU on (riscv64): the RISC-V IOMMU confines the NIC ──
    # The aarch64 rows' twin with `-device riscv-iommu-pci` (first on the bus):
    # the kernel finds the function through the hardware bus (`riscv-iommu`,
    # class 0x0806), gives virtio-net-pci a translating domain with a PSCID of
    # its own, and the lease must still come through Sv39 with the MSI-X writes
    # into the IMSIC translated too. Canary `iommu-tx-canary` as on aarch64.
    iommu_net_row_riscv64() { # iommu_net_row_riscv64 <label> <PASS|CANARY>
        local label="$1" expect="$2" feats="qemu,pci,dhcp-smoke"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        [ "$expect" = CANARY ] && feats="$feats,iommu-tx-canary"
        kbuild "$feats" || return
        local log="$CI_LOG_DIR/iommu-net-riscv64-$expect.log" stop=""
        [ "$expect" = CANARY ] && stop='IOMMU\] fault|EXCEPTION\]|panic'
        pci_net_dhcp_boot_riscv64 "$log" "$stop" -device riscv-iommu-pci
        iommu_net_verdict "$log" riscv-iommu "$expect" "EXCEPTION\]|panic"
    }
    par "iommu: riscv-iommu translates the NIC" iommu_net_row_riscv64 "iommu: riscv-iommu translates the NIC" PASS
    par "iommu: riscv-iommu refuses unmapped" iommu_net_row_riscv64 "iommu: riscv-iommu refuses unmapped" CANARY
} # gate rows

# gate-slot: iommu_net_row_riscv64 20
gate_rows_blk_pci_row() {
    # The FAT volume on virtio-blk-pci behind the ISA's IOMMU: the disk
    # translates, completes by MSI-X, and nothing faults. Canary
    # `blk-poll-canary`: the driver is never told to sleep for its vector.
    blk_pci_row() { # blk_pci_row <riscv64|aarch64|x86_64> <PASS|CANARY>
        local isa="$1" expect="$2" label="storage: virtio-blk-pci root disk ($1)" feats="" why="" amdvi="" stop='VIRTIO-BLK\] completions by MSI-X|AzOS shell'
        [ "$expect" = CANARY ] && label="storage: virtio-blk-pci polled canary ($isa)" feats=",blk-poll-canary" stop='AzOS shell'
        [ "$isa" = x86_64 ] && amdvi=amd-iommu,dma-remap=on
        amd_vi_missing "$label" "$amdvi" && return
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag="blk-pci-$isa-$expect"
        local log="$CI_LOG_DIR/$tag.log" disk="$CI_LOG_DIR/$tag.img" kcopy="$CI_LOG_DIR/kernel-$tag" dsrc unit
        local dev=(-drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-pci,drive=hd0,disable-legacy=on,iommu_platform=on)
        case "$isa" in
            riscv64)
                unit=riscv-iommu dsrc=$AZOS_OUT/build/disk.img
                kbuild "qemu,pci$feats" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy" ;;
            aarch64)
                unit=smmuv3 dsrc=$AZOS_OUT/build/disk-aarch64.img
                a64_kbuild "qemu,pci$feats" || return; a64_kernel_check || return; cp "$A64_IMG" "$kcopy" ;;
            x86_64)
                unit=amd-vi dsrc=$AZOS_OUT/build/disk-x86_64.img
                rm -f "$kcopy" "$kcopy.features"
                logged make x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config \
                    X86_64_KCONFIG="$AZOS_OUT/build/x86_64-$tag.config" X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-blk-pci" \
                    X86_64_IMG="$kcopy" X86_64_SELECT="${feats#,}" \
                    && builtin printf '%s\n' "${feats#,}" >"$kcopy.features" \
                    || { bad; echo "      make x86_64 did not build"; return; } ;;
        esac
        row_disk "$dsrc" "$disk" || { bad; echo "      $dsrc did not build"; return; }
        rm -f "$log"
        par_ready
        if [ "$isa" = x86_64 ]; then
            X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM" X86_MACHINE=q35 x86_qemu "$kcopy" "$log" 90 "$stop|KERNEL PANIC|\[X86-TRAP\]" -smp 1 -nic none \
                -device "$amdvi" "${dev[@]}" || { rm -f "$kcopy" "$kcopy.features" "$disk"; return; }
        else
            if [ "$isa" = riscv64 ]; then
                "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -smp 2 -kernel "$kcopy" \
                    -device riscv-iommu-pci "${dev[@]}" </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" \
                    "${dev[@]}" </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i=0
            while [ "$i" -lt 120 ]; do
                grep -aqE "$stop|EXCEPTION\]|AARCH64-TRAP\] unhandled|panic" "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 1
            done
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        fi
        rm -f "$kcopy" "$kcopy.features" "$disk"
        if grep -aqE 'EXCEPTION\]|AARCH64-TRAP\] unhandled|\[X86-TRAP\]|KERNEL PANIC' "$log"; then why="the kernel took an exception"
        elif ! grep -aqF "[IOMMU] $unit at " "$log"; then why="the $unit was not brought up"
        elif ! grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-blk-pci: translating' "$log"; then why="the disk does not translate"
        elif [ "$isa" = riscv64 ] && [ "$expect" = PASS ] && ! grep -aqE 'virtio-blk-pci: translating, its messages raise its own interrupts only' "$log"; then
            why="the disk can raise any interrupt of the hart"
        elif ! grep -aqF '[FS] FAT32 mounted at /fat' "$log"; then why="no volume from the disk"
        elif grep -aqF '[IOMMU] fault' "$log"; then why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
        elif [ "$expect" = PASS ] && ! grep -aqF '[VIRTIO-BLK] completions by MSI-X' "$log"; then why="the disk is polled"
        elif [ "$expect" = CANARY ] && grep -aqF '[VIRTIO-BLK] completions by MSI-X' "$log"; then why="canary did not bite: the disk sleeps for its vector"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why — log kept: $log"
    }
    par "storage: virtio-blk-pci root disk (riscv64)" blk_pci_row riscv64 PASS
    par "storage: virtio-blk-pci root disk (aarch64)" blk_pci_row aarch64 PASS
    par "storage: virtio-blk-pci root disk (x86_64)" blk_pci_row x86_64 PASS
    par "storage: virtio-blk-pci polled canary (riscv64)" blk_pci_row riscv64 CANARY
} # gate rows

# gate-slot: host_cfg_row 670
gate_rows_dtb_rng_seed_wipe_canary_pci_virtio() {
host_job mutant_row "pci: default window kept canary" pci-default-window-kept
host_job mutant_row "virtio: short window kept canary" virtio-slot-short-kept
host_job mutant_row "virtio: unmapped transport probed canary" virtio-unmapped-probed
} # gate rows
