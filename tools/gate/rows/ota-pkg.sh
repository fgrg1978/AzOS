# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: ota_bundle_row 10
gate_rows_ota_bundle_row() {
ota_bundle_row() { # ota_bundle_row <riscv64|aarch64> <good|tampered>
    local isa="$1" mode="$2" label
    if [ "$mode" = good ]; then label="$isa: OTA bundle over the network, B confirmed"; else label="$isa: OTA tampered bundle refused"; fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/otabun-$isa-$mode" kimg disk fifo log1 log2 log3 res try
    rm -rf "$work"; mkdir -p "$work/tftp"
    kimg="$work/kernel"; disk="$work/disk.img"; fifo="$work/in.fifo"
    log1="$work/boot1.log"; log2="$work/boot2.log"; log3="$work/boot3.log"
    if [ "$isa" = riscv64 ]; then
        if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" kbuild "qemu,secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y"; then
            bad; echo "      riscv64 kernel (--features qemu,secure-boot-enforced) did not build"; return
        fi
        cp "$KERNEL" "$kimg"
        rm -f $AZOS_OUT/build/disk-sh.img $AZOS_OUT/build/disk-sh-signed.img
        make_disk $AZOS_OUT/build/disk-sh-signed.img
        cp $AZOS_OUT/build/disk-sh-signed.img "$disk"
    else
        if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" a64_kbuild "qemu,secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y"; then
            bad; echo "      aarch64 kernel (--features qemu,secure-boot-enforced) did not build"; return
        fi
        cp "$A64_IMG" "$kimg"
        rm -f $AZOS_OUT/build/disk-aarch64-sh.img $AZOS_OUT/build/disk-aarch64-sh-signed.img
        make_disk $AZOS_OUT/build/disk-aarch64-sh-signed.img
        cp $AZOS_OUT/build/disk-aarch64-sh-signed.img "$disk"
    fi
    if ! otabun_volume "$isa" "$disk" "$work" "$mode"; then
        bad; echo "      could not prepare the volume and the bundle (topology: $work/topo.log)"; return
    fi
    if ! mkfifo "$fifo"; then bad; echo "      mkfifo failed: $fifo"; return; fi
    par_ready
    OTABUN_LOG="$log1"

    # Boot 1: A, with the shell. The installer gets the bundle, `ota switch`.
    if ! otabun_qemu "$isa" "$kimg" "$disk" "$log1" "$fifo" "$work/tftp"; then
        bad; echo "      QEMU did not start (log: $log1)"; return
    fi
    exec 9>"$fifo"
    if ! otae2e_wait "$log1" 'azos\$ ' 150 || ! otae2e_wait "$log1" '\[pkgd\] AzOS package installer' 90; then
        exec 9>&-; otae2e_stop; bad; echo "      boot 1: the shell or the installer never came up:"
        grep -a "pkgd\]\|compmgr\]\|CONSOLE\]\|PANIC" "$log1" | tr -d '\r' | sed -n '1,16p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    # The switch is refused while this boot is unconfirmed (the system that is
    # running has not proven itself): A confirms after 30 s of real uptime, and
    # the tampered row waits too, so the refusal it sees is the stager's and not
    # that one.
    if ! otae2e_wait "$log1" '\[OTA\] Boot marked good \(slot=A\)' 150; then
        exec 9>&-; otae2e_stop; bad; echo "      boot 1: slot A never confirmed itself, so the system is not healthy:"
        grep -a "OTA\]\|WDT\]" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    # The network may come up after the prompt: the fetch is asked again (at
    # most four times) while it says it could not reach the source.
    res=""
    for try in 1 2 3 4; do
        otabun_cmd "pkg fetch-update" 'staged: update|refused: ' 60
        res="$(grep -aE 'staged: update|refused: ' "$log1" | tr -d '\r' | sed -n '$p')"
        case "$res" in *"refused: update"*|*"staged: update"*) break ;; esac
        sleep 5
    done
    if [ "$mode" = tampered ]; then
        otabun_cmd "ota switch" 'azos\$ ' 30
        exec 9>&-; otae2e_stop
        if ! printf '%s' "$res" | grep -q 'refused: update part hash' \
           || grep -aqE 'ota: switched|\[OTA\] System update:' "$log1" \
           || [ "$(otae2e_field "$disk" active_slot)" != a ] \
           || mdir -i "$disk" ::PKG/SYS_B/UPDATE.MAN >/dev/null 2>&1; then
            bad; echo "      the tampered bundle was staged or switched (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot)):"
            echo "        pkg fetch-update: ${res:-<no answer>}"
            grep -a "ota:\|OTA\] System\|pkgd\]" "$log1" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /'
            echo "      log kept: $log1 (volume: $disk)"; return
        fi
        ok; rm -rf "$work"; return
    fi
    if ! printf '%s' "$res" | grep -qE 'staged: update [0-9a-f]+, epoch 2, into slot B' \
       || ! otabun_cmd "ota switch" 'ota: switched to the staged system set, epoch 2' 60; then
        exec 9>&-; otae2e_stop; bad; echo "      the bundle was not staged and switched:"
        echo "        pkg fetch-update: ${res:-<no answer>}"
        grep -a "ota:\|OTA\] System\|pkgd\]\|NET\]" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1 (volume: $disk)"; return
    fi
    exec 9>&-; otae2e_stop
    if ! grep -aqF "[OTA] System update: slot B (epoch 2, fw 2) switched to" "$log1" \
       || [ "$(otae2e_field "$disk" active_slot)" != b ] || [ "$(otae2e_field "$disk" boot_count)" != 0 ] \
       || ! mdir -i "$disk" ::PKG/SYS_B/UPDATE.MAN >/dev/null 2>&1 \
       || ! mdir -i "$disk" ::PKG/JOURNAL.BIN >/dev/null 2>&1; then
        bad; echo "      the switch is not on the volume (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot) boot_count=$(otae2e_field "$disk" boot_count)):"
        grep -a "OTA\]" "$log1" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /'
        echo "      log kept: $log1 (volume: $disk)"; return
    fi

    # Boot 2: B on trial with its set in force; after 30 s it is confirmed.
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log2"; then
        bad; echo "      QEMU did not start (log: $log2)"; return
    fi
    otae2e_wait "$log2" '\[OTA\] Boot marked good|!!! KERNEL PANIC !!!|\[FATAL\]' 150
    otae2e_stop
    if otae2e_trap "$log2" \
       || ! grep -aqF "[OTA] Boot: slot=B count=1/3 last_good=A" "$log2" \
       || ! grep -aqF "[OTA] System set of slot B (epoch 2) in force" "$log2" \
       || ! grep -aqE '\[SECURE-BOOT\] Slot B signature: verified' "$log2" \
       || ! grep -aqF "[OTA] Boot marked good (slot=B)" "$log2"; then
        bad; echo "      slot B did not boot on trial with its set and confirm itself:"
        grep -a "OTA\] Boot\|OTA\] System\|SECURE-BOOT\] Slot\|PANIC\|FATAL" "$log2" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2"; return
    fi

    # Boot 3: the confirmation is on the volume, and B is what boots.
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log3"; then
        bad; echo "      QEMU did not start (log: $log3)"; return
    fi
    otae2e_wait "$log3" '\[SECURE-BOOT\] Slot B signature|!!! KERNEL PANIC !!!|\[FATAL\]' 150
    otae2e_stop
    if otae2e_trap "$log3" \
       || ! grep -aqF "[OTA] Boot: slot=B count=1/3 last_good=B" "$log3" \
       || [ "$(otae2e_field "$disk" last_good)" != b ]; then
        bad; echo "      the third boot is not a confirmed B (last_good=$(otae2e_field "$disk" last_good)):"
        echo "        boot 2: $(grep -a 'OTA\] Boot: slot=' "$log2" | tr -d '\r' | sed -n '1p')"
        echo "        boot 3: $(grep -a 'OTA\] Boot: slot=' "$log3" | tr -d '\r' | sed -n '1p')"
        echo "      logs kept: $log1 $log2 $log3"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: aarch64_ota_bundle_over_the_network_b_confirmed 10
gate_rows_aarch64_ota_bundle_over_the_network_b_confirmed() {
par "aarch64: OTA bundle over the network, B confirmed" ota_bundle_row aarch64 good
} # gate rows

# gate-slot: aarch64_ota_tampered_bundle_refused 10
gate_rows_aarch64_ota_tampered_bundle_refused() {
par "aarch64: OTA tampered bundle refused" ota_bundle_row aarch64 tampered
} # gate rows

# gate-slot: riscv64_ota_bundle_over_the_network_b_confirmed 10
gate_rows_riscv64_ota_bundle_over_the_network_b_confirmed() {
par "riscv64: OTA bundle over the network, B confirmed" ota_bundle_row riscv64 good
} # gate rows

# gate-slot: riscv64_ota_tampered_bundle_refused 10
gate_rows_riscv64_ota_tampered_bundle_refused() {
par "riscv64: OTA tampered bundle refused" ota_bundle_row riscv64 tampered
} # gate rows

# gate-slot: pid_max_dt_row 500
gate_rows_envelope_stage_canary() {
host_job host_canary_row "envelope: stage canary" ota-tests update-canary-apply-gate a_held_stage_writes_nothing_and_asks_once
host_job host_canary_row "envelope: switch canary" ota-tests update-canary-apply-gate a_held_switch_promotes_nothing
# What the boot trusts of the slot it runs (tests/host/ota-tests/src/boot_trust_tests.rs):
# the mark confirms only the slot whose unconfirmed record this boot wrote, the
# kernel-only receive keeps the switch's guards, the slot the loader says it
# loaded is compared with the record, and the anti-rollback floors (the hardware
# one's included) are asked at boot. Each canary skips one check; the named
# test, alone, must go red.
host_job host_canary_row "ota: confirm slot canary" ota-tests update-canary-confirm-slot a_mark_after_a_kernel_install_confirms_nothing
host_job host_canary_row "ota: recv trial canary" ota-tests update-canary-recv-guards a_receive_during_a_trial_is_refused
host_job host_canary_row "ota: recv unconfirmed canary" ota-tests update-canary-recv-guards a_receive_before_the_boot_is_confirmed_is_refused
host_job host_canary_row "ota: record not running canary" ota-tests update-canary-recv-guards a_receive_on_a_boot_whose_record_did_not_run_is_refused
host_job host_canary_row "ota: loader slot canary" ota-tests update-canary-running-slot a_boot_the_loader_ran_elsewhere_is_not_confirmed
host_job host_canary_row "ota: boot floor canary" ota-tests update-canary-boot-floor an_older_signed_slot_put_back_is_refused_at_boot
host_job host_canary_row "ota: hardware floor canary" ota-tests update-canary-boot-floor boot_meta_lifts_hardware_floor --test=boot_storage
host_job host_canary_row "ota: release key canary" ota-tests update-canary-release-key a_release_build_refuses_the_test_and_the_development_key
host_job host_feature_row "ota: enforced boot refuses unsigned" ota-tests secure-boot-enforced enforced_boot_refuses_unsigned
host_job host_canary_row "ota: require-sig canary" ota-tests secure-boot-enforced,update-canary-require-sig-off enforced_boot_refuses_unsigned
# One update key signs kernel images, livepatches and microcode: each kind has its
# own domain tag (crypto-tests sig_tests), so a signature made for one is no
# signature for another. The canary checks every kind as a kernel image.
# A staged set's KERN.SIG must be the trusted key's signature over the signed
# kernel, not only match its version and size (a mis-signed sidecar would pass
# the switch and halt an enforced build at the next boot).
# The kernel-only receive carries the image's signature in the stream (header flag
# SIGNED): a stream without it is refused where a signature is required, the
# signature file is cut from the image however the segments fall, and the staged
# image is judged by the file that came with it (ota-tests stream_tests).
host_job host_canary_row "ota: stream sidecar canary" ota-tests update-canary-recv-sidecar a_stream_without_its_signature_is_refused_where_one_is_required
host_job host_canary_row "ota: stream split canary" ota-tests update-canary-split-stream the_signature_file_is_split_from_the_image_however_the_chunks_fall
host_job host_canary_row "ota: sidecar verdict canary" ota-tests update-canary-sidecar-verify the_staged_image_is_judged_by_the_signature_that_came_with_it
host_job host_canary_row "ota: kernel sig canary" ota-tests update-canary-kernel-sig a_kernel_signature_that_does_not_verify_is_refused_at_staging_and_switch
host_job host_canary_row "ota: set expiry canary" ota-tests update-canary-expiry-skip set_expires_at_its_expiry
host_job mutant_row "ota: key floor held epoch canary" ota-keyfloor-held-epoch
host_job mutant_row "ota: key floor held seq canary" ota-keyfloor-held-seq
host_job mutant_row "ota: key floor held module canary" ota-keyfloor-held-module
host_job mutant_row "ota: key floor proven stored canary" ota-keyfloor-proven-stored
host_job mutant_row "ota: key floor proven record canary" ota-keyfloor-proven-record
host_job mutant_row "ota: key floor fit canary" ota-keyfloor-fit
host_job mutant_row "ota: key floor upward canary" ota-keyfloor-upward
} # gate rows

# gate-slot: opt_s_canary_row 30
gate_rows_keyset_persist_cut_canary() {
# The chain on the volume (ota-tests trust_tests, feature key-rotation): a record is written to the mirror not kept,
# so a cut at any byte of it leaves a chain that verifies; a partial tail is dropped; a chain shorter than BOOTMETA
# remembers is cut; the boot holds the floors the chain reaches; a record cannot retire the recovery slot's key, at the
# console or in a chain copied to the volume, and a record BOOTMETA already remembers is not judged again; without a
# recovery signature to tell which key to keep, an enforced build refuses a record that retires any key; after a boot
# that found the chain claimed, a record is refused as Busy; one admitted unchecked says so in its decision record.
host_job host_canary_row "keyset: persist cut canary" ota-tests key-rotation,trust-canary-truncating-persist a_cut_at_every_byte_of_a_persist_leaves_a_chain_that_verifies
host_job host_canary_row "keyset: partial tail canary" ota-tests key-rotation,trust-canary-tail-append a_partial_tail_is_not_built_on
host_job host_canary_row "keyset: cut chain (boot) canary" ota-tests key-rotation,trust-canary-cut-chain a_chain_shorter_than_the_volume_remembers_is_cut
host_job host_canary_row "keyset: load floors canary" ota-tests key-rotation,trust-canary-load-floors the_floors_a_chain_reaches_are_held
host_job host_canary_row "keyset: recovery key canary" ota-tests key-rotation,trust-canary-recovery-key a_record_cannot_retire_the_key_the_recovery_slot_is_signed_with
host_job host_feature_row "ota: copied chain retiring recovery refused" ota-tests key-rotation a_copied_chain_that_retires_the_recovery_signer_is_refused_at_boot
host_job host_canary_row "keyset: replay recovery canary" ota-tests key-rotation,trust-canary-replay-skips-recovery a_copied_chain_that_retires_the_recovery_signer_is_refused_at_boot
host_job host_canary_row "keyset: recovery rejudged canary" ota-tests key-rotation,trust-canary-recovery-rejudged a_rotation_the_device_already_runs_on_is_not_judged_again
host_job host_feature_row "ota: no recovery sig, enforced refuses" ota-tests key-rotation without_a_recovery_signature_an_enforced_build_refuses_a_record_that_retires_a_key
host_job host_canary_row "keyset: unknown recovery sig canary" ota-tests key-rotation,trust-canary-recovery-unknown without_a_recovery_signature_an_enforced_build_refuses_a_record_that_retires_a_key
host_job host_feature_row "ota: busy boot, apply says Busy" ota-tests key-rotation after_a_busy_boot_a_record_is_refused_as_busy
host_job host_canary_row "keyset: busy boot canary" ota-tests key-rotation,trust-canary-busy-storage after_a_busy_boot_a_record_is_refused_as_busy
host_job host_feature_row "ota: unchecked recovery recorded" ota-tests key-rotation a_record_admitted_without_a_recovery_check_says_so_in_its_decision_record
host_job host_canary_row "keyset: unchecked unrecorded canary" ota-tests key-rotation,trust-canary-unchecked-unrecorded a_record_admitted_without_a_recovery_check_says_so_in_its_decision_record
} # gate rows

# gate-slot: opt_s_canary_row 50
gate_rows_keyset_chain_file_splice_canary() {
host_job host_canary_row "keyset: chain file splice canary" ota-tests key-rotation,keyset-canary-prev-ignored a_record_from_another_chain_in_the_file_is_not_applied
} # gate rows

# gate-slot: opt_s_canary_row 70
gate_rows_keyset_enforced_cut_canary() {
host_job host_canary_row "keyset: enforced cut canary" ota-tests key-rotation,trust-canary-cut-keeps-set enforced_cut_leaves_no_key
# BOOTMETA of another format is refused and fails closed, an unknown key is skipped; the OTA
# header's proof slot: empty taken, malformed or carrying a proof refused, the trailer's head
# parsed by its own version (ota-tests).
host_job host_canary_row "ota: bootmeta format canary" ota-tests update-canary-bootmeta-format bootmeta_unknown_format_refused
host_job host_canary_row "ota: bootmeta refused canary" ota-tests update-canary-meta-refused-open refused_bootmeta_fails_closed
host_job host_canary_row "ota: bootmeta unknown key canary" ota-tests update-canary-bootmeta-unknown-key bootmeta_unknown_key_skipped
host_job host_canary_row "ota: proof head canary" ota-tests update-canary-proof-head ota_proof_trailer_head_parses
# A refused BOOTMETA: A/B refused, the recovery image boots, its repair lowers no floor, no update applies.
host_job host_canary_row "ota: refused A/B slot canary" ota-tests update-canary-refused-floors refused_normal_slot_refused
host_job host_canary_row "ota: refused recovery boots canary" ota-tests update-canary-refused-slot refused_recovery_still_boots
host_job host_canary_row "ota: repair floor canary" ota-tests update-canary-repair-floor recovery_cannot_lower_a_floor
host_job host_canary_row "ota: refused update canary" ota-tests update-canary-refused-floors recovery_cannot_apply_an_update
host_job host_canary_row "ota: header malformed canary" ota-tests update-canary-header-malformed ota_header_malformed_proof_refused
host_job host_canary_row "ota: header proof canary" ota-tests update-canary-proof-accepted ota_header_with_proof_refused
host_job host_canary_row "ota: module floor canary" ota-tests update-canary-mod-floor a_module_floor_only_rises
host_job host_feature_row "ota: chain file splice refused" ota-tests key-rotation a_record_from_another_chain_in_the_file_is_not_applied
} # gate rows

# gate-slot: opt_s_canary_row 90
gate_rows_ota_key_rotation_on_chain() {
host_job host_feature_row "ota: key rotation on (chain)" ota-tests key-rotation with_rotation_on_the_chain_leads_to_the_set_and_the_volumes_floor_holds
host_job host_feature_row "ota: key rotation on (record)" ota-tests key-rotation with_rotation_on_a_record_is_applied_and_the_chain_file_is_bounded
host_job host_feature_row "ota: key rotation on (update paths)" ota-tests key-rotation the_update_paths_follow_the_set
host_job host_canary_row "ota: key rotation on canary" ota-tests key-rotation,keyset-canary-bootmeta-floor with_rotation_on_the_chain_leads_to_the_set_and_the_volumes_floor_holds
host_job host_canary_row "ota: key rotation off canary" ota-tests trust-canary-off-applies with_rotation_off_a_chain_is_ignored_and_a_record_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 120
gate_rows_tftp_install_row() {
# The installer's development package source (Kconfig PKG_FETCH_TFTP;
# userspace/services/pkgd/src/tftp.rs, included unchanged by tests/host/pkg-tests):
# `pkg fetch` over TFTP, the real installer behind it. It replaces the kernel's
# boot-time TFTP smoke, which had no user. The row passes when the suite does
# AND the two tests that carry the property ran and passed: a signed package
# fetched over TFTP is installed, and the same package with one bit of its
# signature changed is refused. The canary below turns the signature check off
# and requires the second to fail, so the pair cannot pass on a client that
# installs whatever the wire gives it.
tftp_install_row() { # <label>
    local label="$1" out rc=0
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    host_cargo out "${REPO_ROOT}/tests/host/pkg-tests" test --release -- tftp_source:: || rc=$?
    if [ "$rc" = 0 ] \
       && echo "$out" | qgrep -q "test tftp_source::a_package_fetched_over_tftp_is_installed \.\.\. ok" \
       && echo "$out" | qgrep -q "test tftp_source::a_forged_package_fetched_over_tftp_is_refused \.\.\. ok" \
       && ! echo "$out" | qgrep -q "test result: FAILED"; then
        ok
    else
        bad
        echo "$out" | sed -n 's/^---- \(.*\) stdout ----$/      failed test: \1/p'
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result" | sed 's/^/      /'
        ci_debug_dump "tftp-install" "$out"
    fi
}
host_job tftp_install_row "network: TFTP package install"
# The same source for a whole-system update bundle (`pkg fetch-update`): fetched
# over TFTP, staged into the inactive slot, journalled; a forged manifest and a
# tampered part are refused with nothing staged. Two canaries turn the manifest
# signature, then the part hash, off and require the matching test to fail.
tftp_bundle_row() { # <label>
    local label="$1" out rc=0
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    host_cargo out "${REPO_ROOT}/tests/host/pkg-tests" test --release -- tftp_source:: || rc=$?
    if [ "$rc" = 0 ] \
       && echo "$out" | qgrep -q "test tftp_source::a_bundle_fetched_over_tftp_is_staged \.\.\. ok" \
       && echo "$out" | qgrep -q "test tftp_source::a_forged_bundle_fetched_over_tftp_is_refused \.\.\. ok" \
       && echo "$out" | qgrep -q "test tftp_source::a_bundle_with_a_tampered_part_fetched_over_tftp_is_refused \.\.\. ok" \
       && ! echo "$out" | qgrep -q "test result: FAILED"; then
        ok
    else
        bad
        echo "$out" | sed -n 's/^---- \(.*\) stdout ----$/      failed test: \1/p'
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result" | sed 's/^/      /'
        ci_debug_dump "tftp-bundle" "$out"
    fi
}
host_job tftp_bundle_row "network: TFTP bundle stage"
host_job host_canary_row "network: TFTP forged bundle canary" pkg-tests update-canary-sig \
    tftp_source::a_forged_bundle_fetched_over_tftp_is_refused
host_job host_canary_row "network: TFTP tampered bundle canary" pkg-tests update-canary-hash \
    tftp_source::a_bundle_with_a_tampered_part_fetched_over_tftp_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 140
gate_rows_pkg_update_stage_envelope_canary() {
# pkg-stage-gate-canary: the installer's store asks no `ota` envelope, so a caller
# whose row holds nothing stages an update through it.
host_job host_canary_row "pkg: update stage envelope canary" pkg-tests pkg-stage-gate-canary \
    update_staged_with_ota_row
} # gate rows

# gate-slot: opt_s_canary_row 160
gate_rows_pkg_topology_device_floor_canary() {
# pkg-unrecorded-canary: a refusal whose journal append failed is answered as a plain
# refusal, so the caller cannot tell the decision was not written down.
# pkg-topology-context-canary: the installer verifies the signed topology against no device and no counter floor.
host_job host_canary_row "pkg: topology device floor canary" pkg-tests pkg-topology-context-canary \
    an_older_or_foreign_topology_is_not_read_as_the_devices
host_job host_canary_row "pkg: unrecorded refusal canary" pkg-tests pkg-unrecorded-canary \
    a_refusal_the_journal_could_not_record_is_flagged_unrecorded
# A refusal at the rows carries the parse error's code under step 11
# (azos_topology::ParseError::code); the canary carries none.
host_job host_canary_row "pkg: rows refusal reason canary" pkg-tests pkg-rows-reason-canary \
    a_refusal_at_the_rows_carries_the_parse_error
} # gate rows

# gate-slot: opt_s_canary_row 210
gate_rows_network_tftp_forged_package_canary() {
host_job host_canary_row "network: TFTP forged package canary" pkg-tests pkg-verify-skip-canary \
    tftp_source::a_forged_package_fetched_over_tftp_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 230
gate_rows_pkg_forged_index_canary() {
host_job host_canary_row "pkg: forged index canary" pkg-tests pkg-verify-skip-canary \
    index::a_tampered_index_is_refused
host_job host_canary_row "pkg: foreign index signer canary" pkg-tests pkg-signer-canary \
    index::an_index_signed_by_a_key_the_device_does_not_admit_is_refused
host_job host_canary_row "pkg: downgrade canary" pkg-tests pkg-downgrade-canary \
    index::an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file
host_job host_canary_row "pkg: security floor canary" pkg-tests pkg-floor-canary \
    apply::a_package_below_its_floor_is_marked_when_the_policy_enforces_floors
host_job host_canary_row "pkg: index memory canary" pkg-tests pkg-mark-canary \
    apply::a_replayed_or_deleted_index_cannot_lift_a_floor
host_job host_canary_row "pkg: unreadable marks canary" pkg-tests pkg-unreadable-canary \
    apply::an_unreadable_newest_bank_holds_the_packages_instead_of_the_older_table_judging
host_job host_canary_row "pkg: index marks bank canary" pkg-tests pkg-bank-canary \
    index::banks::no_cut_or_torn_sector_of_a_write_loses_a_mark_or_a_floor
host_job host_canary_row "pkg: remembered floor canary" pkg-tests pkg-floor-forget-canary \
    apply::a_floor_outlives_a_boot_without_its_package
host_job host_canary_row "pkg: index expiry canary" pkg-tests pkg-expiry-skip-canary \
    index::index_fresh_until_expiry
host_job host_canary_row "pkg: update expiry canary" pkg-tests update-canary-expiry-skip \
    update::expired_update_refused
host_job host_canary_row "pkg: upgrade supersede canary" pkg-tests pkg-supersede-canary \
    apply::an_upgrade_whose_trial_rolls_back_leaves_the_old_version_applied
host_job host_canary_row "pkg: failed upgrade parks the old version canary" pkg-tests pkg-park-canary \
    apply::an_upgrade_that_cannot_be_applied_leaves_the_old_version_applied
host_job host_canary_row "pkg: launch grant is left out canary" pkg-tests pkg-launch-grant-canary \
    apply::a_merged_row_that_starts_gets_a_launch_grant_on_exactly_that_row
host_job host_canary_row "pkg: refused manager spawn canary" pkg-tests pkg-launch-grant-canary \
    apply::the_manager_starts_a_merged_row_from_the_package_directory_like_a_static_one
host_job host_canary_row "pkg: grant at every boot canary" pkg-tests pkg-launch-grant-canary \
    apply::the_grant_is_made_at_every_boot_the_row_is_merged
} # gate rows

# gate-slot: opt_s_canary_row 430
gate_rows_fuzz_azpkg_replay_bounds_canary() {
host_job host_canary_row "fuzz: azpkg replay bounds canary" pkg-tests pkg-parse-bounds-canary \
    the_seeds_are_what_their_names_say
} # gate rows

# gate-slot: opt_s_canary_row 470
gate_rows_pkg_newer_minor_package_admitted_canary() {
# A package of a newer ABI minor, and a program whose kernel is of an older one, are refused.
host_job host_canary_row "pkg: newer minor package admitted canary" pkg-tests version-newer-served-canary newer_minor_package_refused
} # gate rows

# gate-slot: domain_host_row 820
gate_rows_pkg_receipt_provenance_on() {
# The package install records name their signer and writer with RECEIPT_PROVENANCE
# on (receipt-package-skip-fill-canary: they name neither) and leave them clear
# with it off (receipt-package-leak-canary: named anyway).
host_job host_cfg_row "pkg: receipt provenance on" pkg-tests on receipt_package
host_job host_cfg_row "pkg: receipt provenance off" pkg-tests off receipt_package
host_job host_cfg_canary_row "pkg: receipt signer canary" pkg-tests on receipt-package-skip-fill-canary \
    receipt_package_names_its_signer_and_writer_as_the_symbol_says
host_job host_cfg_canary_row "pkg: receipt provenance off canary" pkg-tests off receipt-package-leak-canary \
    receipt_package_names_its_signer_and_writer_as_the_symbol_says
} # gate rows

# gate-slot: pkg_canary_row 10
gate_rows_pkg_canary_row() {
# Signed packages, the host suite's canaries: each feature skips one check of
# `azos_pkg` (the signature, the signer lookup, the image hashes) or of the
# topology (`neverallow-canary`), so a package that check refuses is installed,
# and the tests named here must fail. Three buckets: the suite passing means no
# test pins the check; a build error is its own FAIL; other tests failing too
# is allowed (a canary may break more than it was written for), the named ones
# not failing is not.
pkg_canary_row() { # <feature> <failing test>...
    local feat="$1"; shift
    if ci_row_begin "pkg(${feat})"; then
    printf "  %-26s" "pkg(${feat})..."
    local out
    if out=$( (cd "${REPO_ROOT}/tests/host/pkg-tests" && "$CARGO" test --release --features "$feat" 2>&1) ); then
        bad; echo "      the suite passed with ${feat}: no test pins the check"
    elif echo "$out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
        bad; echo "      did not compile:"; echo "$out" | grep -m3 -E "^error" | sed 's/^/        /'
    else
        local miss="" t
        for t in "$@"; do
            echo "$out" | qgrep -qE "^test ${t} \.\.\. FAILED" || miss="$miss $t"
        done
        if [ -z "$miss" ]; then ok; else bad; echo "      did not fail under ${feat}:$miss"; ci_debug_dump "pkg-${feat}" "$out"; fi
    fi
    fi; ci_row_end
}
pkg_canary_row pkg-verify-skip-canary cases::a_forged_signature_is_refused cases::an_unsigned_package_is_refused \
    service::unsigned_wrong_signer_and_neverallow_manifests_are_refused_and_recorded
pkg_canary_row pkg-signer-canary cases::a_package_signed_by_another_author_is_refused \
    service::unsigned_wrong_signer_and_neverallow_manifests_are_refused_and_recorded
pkg_canary_row pkg-image-canary cases::an_image_that_is_not_the_signed_one_is_refused
pkg_canary_row pkg-import-canary cases::a_row_that_imports_a_name_outside_the_signers_ceiling_is_refused
pkg_canary_row pkg-receive-canary cases::a_row_that_receives_a_name_outside_the_signers_ceiling_is_refused
pkg_canary_row neverallow-canary cases::a_manifest_that_breaks_a_neverallow_rule_is_refused \
    service::unsigned_wrong_signer_and_neverallow_manifests_are_refused_and_recorded
} # gate rows

