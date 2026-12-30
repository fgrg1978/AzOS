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
        make_disk $AZOS_OUT/build/disk-sh-signed.img
        row_disk $AZOS_OUT/build/disk-sh-signed.img "$disk"
    else
        if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" a64_kbuild "qemu,secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y"; then
            bad; echo "      aarch64 kernel (--features qemu,secure-boot-enforced) did not build"; return
        fi
        cp "$A64_IMG" "$kimg"
        make_disk $AZOS_OUT/build/disk-aarch64-sh-signed.img
        row_disk $AZOS_OUT/build/disk-aarch64-sh-signed.img "$disk"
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
    if ! otae2e_wait "$log1" '\[OTA\] Boot marked good \(slot=A\)' 300; then
        exec 9>&-; otae2e_stop; bad; echo "      boot 1: slot A never confirmed itself, so the system is not healthy:"
        grep -a "OTA\]\|WDT\]" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    # The network may come up after the prompt: the fetch is asked again (at
    # most four times) while it says it could not reach the source.
    res=""
    for try in 1 2 3 4; do
        otabun_cmd "azpkg fetch-update" 'staged: update|refused: ' 60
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
            echo "        azpkg fetch-update: ${res:-<no answer>}"
            grep -a "ota:\|OTA\] System\|pkgd\]" "$log1" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /'
            echo "      log kept: $log1 (volume: $disk)"; return
        fi
        ok; rm -rf "$work"; return
    fi
    if ! printf '%s' "$res" | grep -qE 'staged: update [0-9a-f]+, epoch 2, into slot B' \
       || ! otabun_cmd "ota switch" 'ota: switched to the staged system set, epoch 2' 60; then
        exec 9>&-; otae2e_stop; bad; echo "      the bundle was not staged and switched:"
        echo "        azpkg fetch-update: ${res:-<no answer>}"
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
    otae2e_wait "$log2" '\[OTA\] Boot marked good|!!! KERNEL PANIC !!!|\[FATAL\]' 300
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

# An update to a kernel that is not the one that installs it. The other update rows boot one `-kernel` for both
# slots, so they pass when the old kernel runs on and confirms the new slot. Here the slots hold two real kernels
# (B's OTA_BOOT_GOOD_DELAY_S differs), each boot runs the KERN_<slot>.BIN read back from the volume, named on the
# command line as U-Boot's boot.cmd names it, and `[MEASURE] kernel image` says which one runs.
#
#   1. A installs B's image over the network.
#   2. A again with the record on B, a loader that did not follow it: never confirmed, `last_good` stays A.
#   3. The slot the record names: B's image runs, and that boot is the one confirmed.
#
# Canary of the judgement in 2: `update-canary-running-slot` (host row "ota: loader slot canary").
ota_slot_boot() { # ota_slot_boot <isa> <disk> <log> <a|b> [net]: boot the image slot <a|b> holds
    local isa="$1" disk="$2" log="$3" slot="$4" net="${5:-}" name img="$3.kernel" rc
    name="KERN_$(printf '%s' "$slot" | tr ab AB).BIN"
    rm -f "$img"
    mcopy -n -i "$disk" "::$name" "$img" 2>/dev/null || return 1
    OTAE2E_APPEND="azos.slot=$slot"
    otae2e_qemu "$isa" "$img" "$disk" "$log" "$net"; rc=$?
    OTAE2E_APPEND=""
    return $rc
}

ota_kernel_id() { grep -aoE '\[MEASURE\] kernel image [0-9a-f]{16}' "$1" 2>/dev/null | sed -n 1p; }

ota_two_kernels_row() { # ota_two_kernels_row <riscv64|aarch64>
    local isa="$1" label="$1: OTA update to another kernel" sel="qemu,secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y"
    printf "  %-26s" "${label}..."
    local work="$ROW_DIR/volume" disk log1 log2 log3 objcopy slot feats id_a id_b spid
    mkdir -p "$work"
    disk="$work/disk.img"; log1="$work/boot1.log"; log2="$work/boot2.log"; log3="$work/boot3.log"
    objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    for slot in a b; do
        feats="$sel"; [ "$slot" = b ] && feats="$sel,CONFIG_OTA_BOOT_GOOD_DELAY_S=20"
        if [ "$isa" = riscv64 ]; then
            if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" kbuild "$feats" || ! "$objcopy" -O binary "$KERNEL" "$work/kern_$slot.bin"; then
                bad; echo "      riscv64 kernel $slot ($feats) did not build, or has no flat image"; return
            fi
        elif ! PROD_PUBKEY_PATH="$OTAE2E_KEY" a64_kbuild "$feats" || ! cp "$A64_IMG" "$work/kern_$slot.bin"; then
            bad; echo "      aarch64 kernel $slot ($feats) did not build"; return
        fi
    done
    if cmp -s "$work/kern_a.bin" "$work/kern_b.bin"; then
        bad; echo "      the two kernels are the same image: the row proves nothing"; return
    fi
    # 96 MiB: an update keeps the running image, the staged one and the slot's own, and the shared volume has room for two.
    if ! floor_volume "$isa" "$work/small.img" || ! mkdir -p "$work/files" \
       || ! mcopy -s -n -i "$work/small.img" '::*' "$work/files/" </dev/null \
       || ! mkfs.fat -C -F 32 -n ROBTOS "$disk" 98304 >/dev/null || ! mcopy -s -i "$disk" "$work/files"/* :: \
       || ! dd if="$work/small.img" bs=512 skip=65536 2>/dev/null >>"$disk"; then  # the reserved tail: the device's record
        bad; echo "      the volume did not build"; return
    fi
    if ! python3 tools/sign/sign_ota.py "$work/kern_a.bin" --fw-version 1 --priv "$OTAE2E_PRIV" --out "$work/KERN_A.SIG" >/dev/null 2>&1 \
       || ! python3 tools/sign/sign_ota.py "$work/kern_b.bin" --fw-version 2 --priv "$OTAE2E_PRIV" --out "$work/KERN_B.SIG" >/dev/null 2>&1 \
       || ! mcopy -o -i "$disk" "$work/kern_a.bin" ::KERN_A.BIN 2>/dev/null \
       || ! mcopy -o -i "$disk" "$work/KERN_A.SIG" ::KERN_A.SIG 2>/dev/null \
       || ! otae2e_listen "$disk"; then
        bad; echo "      could not sign the kernels or prepare the volume $disk"; return
    fi
    par_ready

    # Boot 1: A runs, is confirmed, and takes B's image. Once, no resend: megabytes, not the other rows' 64 KiB.
    if ! ota_slot_boot "$isa" "$disk" "$log1" a net; then
        bad; echo "      slot A's image did not start (log: $log1)"; return
    fi
    if ! otae2e_wait "$log1" '\[OTA\] Listening on port 8080' 150 || ! otae2e_wait "$log1" '\[OTA\] Boot marked good \(slot=A\)' 300; then
        otae2e_stop; bad; echo "      boot 1: slot A's own image never listened or never confirmed itself:"
        grep -a "OTA\]\|SECURE-BOOT\]\|PANIC\|FATAL" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    python3 tools/dev/ota_send.py "$work/kern_b.bin" 127.0.0.1 --port "$OTAE2E_PORT" --version 2 --sig "$work/KERN_B.SIG" >"$work/sender.log" 2>&1 &
    spid=$!
    otae2e_wait "$log1" '\[OTA\] (Active slot .* B \(fw=2\)|REFUSED|CRC MISMATCH|INCOMPLETE|Connection lost|Payload idle)' 600
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
    otae2e_stop
    if ! grep -aqE '\[OTA\] Active slot .* B \(fw=2\)' "$log1" || [ "$(otae2e_field "$disk" active_slot)" != b ] \
       || ! mcopy -n -i "$disk" ::KERN_B.BIN "$work/installed.bin" 2>/dev/null || ! cmp -s "$work/kern_b.bin" "$work/installed.bin"; then
        bad; echo "      B's image was not installed as sent (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot)):"
        sed 's/^/        sender: /' "$work/sender.log"
        grep -a "\[OTA\]" "$log1" | tr -d '\r' | sed -n '1,14p' | sed 's/^/        /'
        echo "      log kept: $log1 (volume: $disk)"; return
    fi

    # Boot 2: the record names B and A's image runs. It must not speak for B.
    if ! ota_slot_boot "$isa" "$disk" "$log2" a; then
        bad; echo "      slot A's image did not start again (log: $log2)"; return
    fi
    otae2e_wait "$log2" '\[OTA\] Boot (marked good|NOT confirmed)|boot-good mark withheld|!!! KERNEL PANIC !!!|\[FATAL\]' 300
    otae2e_stop
    if otae2e_trap "$log2" \
       || ! grep -aqF '[OTA] The loader ran slot A but BOOTMETA names slot B' "$log2" \
       || grep -aqF '[OTA] Boot marked good' "$log2" \
       || [ "$(otae2e_field "$disk" last_good)" != a ] || [ "$(otae2e_field "$disk" active_slot)" != b ]; then
        bad; echo "      the old kernel spoke for slot B (last_good=$(otae2e_field "$disk" last_good) active_slot=$(otae2e_field "$disk" active_slot)):"
        grep -a "OTA\]\|SECURE-BOOT\] Slot\|SAFE-MODE\]\|PANIC\|FATAL" "$log2" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2 (volume: $disk)"; return
    fi

    # Boot 3: the slot the record names. Another image runs, and it is the one confirmed.
    if ! ota_slot_boot "$isa" "$disk" "$log3" "$(otae2e_field "$disk" active_slot)"; then
        bad; echo "      slot B's image did not start (log: $log3)"; return
    fi
    otae2e_wait "$log3" '\[OTA\] Boot (marked good|NOT confirmed)|!!! KERNEL PANIC !!!|\[FATAL\]' 300
    otae2e_stop
    id_a="$(ota_kernel_id "$log1")"; id_b="$(ota_kernel_id "$log3")"
    if otae2e_trap "$log3" \
       || [ -z "$id_a" ] || [ -z "$id_b" ] || [ "$id_a" = "$id_b" ] || [ "$(ota_kernel_id "$log2")" != "$id_a" ] \
       || ! grep -aqE '\[SECURE-BOOT\] Slot B signature: verified' "$log3" \
       || ! grep -aqF '[OTA] Boot marked good (slot=B)' "$log3" \
       || [ "$(otae2e_field "$disk" last_good)" != b ]; then
        bad; echo "      the update is not the kernel that runs and is confirmed (last_good=$(otae2e_field "$disk" last_good)):"
        echo "        boot 1: ${id_a:-no kernel image line}"
        echo "        boot 2: $(ota_kernel_id "$log2")"
        echo "        boot 3: ${id_b:-no kernel image line}"
        grep -a "OTA\]\|SECURE-BOOT\] Slot\|PANIC\|FATAL" "$log3" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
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

# gate-slot: x86_blk_idle_row 22
gate_rows_x86_64_ota_update() {
    # The update on the ISA of the first desktops and servers: the same functions as the other two
    # (tools/gate/rows/topology.sh), on microvm, whose disk is a file every boot of the row shares.
    par "x86_64: OTA boot good" boot_good_row x86_64
    par "x86_64: OTA update, B confirmed" ota_update_row x86_64 good
    par "x86_64: OTA forged update refused" ota_update_row x86_64 forged
    par "x86_64: OTA bad update rolls back" ota_rollback_row x86_64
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
host_job host_canary_row "ota: a set in an unlisted directory promoted canary" ota-tests update-canary-listing unlisted_directory_refuses_switch
host_job host_canary_row "ota: an unlisted directory taken as cleared canary" ota-tests update-canary-listing unlisted_directory_is_not_cleared
# What the boot trusts of the slot it runs (tests/host/ota-tests/src/boot_trust_tests.rs):
# the mark confirms only the slot whose unconfirmed record this boot wrote, the
# kernel-only receive keeps the switch's guards, the slot the loader says it
# loaded is compared with the record, and the anti-rollback floors (the hardware
# one's included) are asked at boot. Each canary skips one check; the named
# test, alone, must go red.
host_job host_canary_row "ota: confirm slot canary" ota-tests update-canary-confirm-slot a_mark_after_a_kernel_install_confirms_nothing
host_job mutant_row "ota: refused mark does what a confirmed one may canary" boot-mark-refused-settles-all
host_job mutant_row "ota: operator pin reaches TPM in log-flush canary" operator-pin-tpm-inline
host_job host_canary_row "ota: boot-good unconditional canary" ota-tests boot-good-unconditional-canary refused_manager_rolls_back --test=boot_storage
host_job host_canary_row "ota: recv trial canary" ota-tests update-canary-recv-guards a_receive_during_a_trial_is_refused
host_job host_canary_row "ota: recv unconfirmed canary" ota-tests update-canary-recv-guards a_receive_before_the_boot_is_confirmed_is_refused
host_job host_canary_row "ota: record not running canary" ota-tests update-canary-recv-guards a_receive_on_a_boot_whose_record_did_not_run_is_refused
host_job host_canary_row "ota: loader slot canary" ota-tests update-canary-running-slot a_boot_the_loader_ran_elsewhere_is_not_confirmed
host_job host_canary_row "ota: failed boot uncounted canary" ota-tests update-canary-failed-boot late_failure_reaches_safe_mode --test=boot_storage
host_job host_canary_row "ota: silent loader canary" ota-tests update-canary-silent-loader silent_loader_confirms_nothing --test=boot_storage
host_job host_canary_row "ota: own kernel canary" ota-tests update-canary-own-kernel unnamed_kernel_never_confirms --test=boot_storage
host_job host_canary_row "ota: own kernel installs canary" ota-tests update-canary-own-kernel-installs own_kernel_refuses_installs --test=boot_storage
host_job host_canary_row "ota: an unreadable sidecar is no signature canary" ota-tests update-canary-sidecar-unread unread_sidecar_is_not_unsigned
host_job host_canary_row "ota: boot floor canary" ota-tests update-canary-boot-floor an_older_signed_slot_put_back_is_refused_at_boot
host_job host_canary_row "ota: hardware floor canary" ota-tests update-canary-boot-floor boot_meta_lifts_hardware_floor --test=boot_storage
host_job host_canary_row "ota: release key canary" ota-tests update-canary-release-key a_release_build_refuses_the_test_and_the_development_key
host_job mutant_row "ota: slot of no epoch canary" boot-floor-no-epoch
host_job host_feature_row "ota: kernel alone over an epoch floor" ota-tests secure-boot-enforced kernel_alone_needs_zero_floor
host_job mutant_row "ota: kernel alone unasked canary" kernel-alone-unasked
host_job host_feature_row "ota: console installs a signed set" ota-tests secure-boot-enforced console_installs_signed_set
host_job mutant_row "ota: console set judged as a kernel canary" set-install-as-kernel
host_job mutant_row "image: set signed by another key canary" delivered-set-any-key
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
host_job mutant_row "ota: held module floor unanchored canary" mod-floor-held-unanchored
host_job mutant_row "ota: module floors anchored one by one canary" mod-floor-anchored-one-by-one
host_job mutant_row "ota: key floor held module canary" ota-keyfloor-held-module
host_job mutant_row "ota: install guard any slot canary" install-target-unasked
host_job mutant_row "ota: install commit any slot canary" install-commit-target-unasked
host_job mutant_row "ota: switch over the running slot canary" switch-running-unasked
host_job mutant_row "ota: receiver slot of the record canary" recv-target-before-wait
host_job mutant_row "ota: install beside a switch canary" install-slot-unclaimed
host_job mutant_row "ota: install slot claimed late canary" install-claims-late
host_job mutant_row "ota: install commit without its slot canary" install-commit-unclaimed
host_job mutant_row "ota: stage asks for its slot once canary" stage-slot-asked-once
host_job mutant_row "ota: switch ignores the stager canary" switch-ignores-stager
host_job mutant_row "ota: switch takes a set it did not verify canary" switch-takes-any-set
host_job mutant_row "ota: switch looks at the set once canary" switch-set-unasked-again
host_job mutant_row "ota: slots told beside a writer canary" settled-slots-unowned
host_job mutant_row "ota: status without the running slot canary" status-running-untold
host_job mutant_row "ota: status names another running slot canary" status-running-off-by-one
host_job mutant_row "azpkg: set staged over the running one canary" stage-running-unasked
host_job mutant_row "azpkg: slot not asked again canary" pkgd-slot-not-asked-again
host_job mutant_row "azpkg: running slot taken from the record canary" pkgd-running-untold
host_job mutant_row "ota: key floor proven stored canary" ota-keyfloor-proven-stored
host_job mutant_row "ota: key floor proven record canary" ota-keyfloor-proven-record
host_job mutant_row "ota: key floor fit canary" ota-keyfloor-fit
host_job mutant_row "ota: key floor upward canary" ota-keyfloor-upward
host_job mutant_row "update: refusal step shared canary" update-step-shared
} # gate rows

# gate-slot: opt_s_canary_row 30
gate_rows_keyset_persist_cut_canary() {
# The chain on the volume (ota-tests trust_tests, feature key-rotation): a record is written to the mirror not kept,
# so a cut at any byte of it leaves a chain that verifies; a partial tail is dropped; a chain shorter than BOOTMETA
# remembers is cut; the boot holds the floors the chain reaches; a record cannot retire the recovery slot's key unless a person agreed, at the
# console or, with KEY_RETIRE_JUDGED_EACH_BOOT, in a chain copied to the volume, and a record BOOTMETA already remembers is not
# judged again; without a recovery signature to tell which key to keep, an enforced build with KEY_RETIRE_NEEDS_RECOVERY refuses
# a record that retires any key; after a boot
# that found the chain claimed, a record is refused as Busy; one admitted unchecked says so in its decision record.
host_job host_canary_row "keyset: persist cut canary" ota-tests key-rotation,trust-canary-truncating-persist a_cut_at_every_byte_of_a_persist_leaves_a_chain_that_verifies
host_job host_canary_row "keyset: partial tail canary" ota-tests key-rotation,trust-canary-tail-append a_partial_tail_is_not_built_on
host_job host_canary_row "keyset: unreadable mirror canary" ota-tests key-rotation,trust-canary-unreadable-absent unreadable_mirror_is_not_absent
host_job host_canary_row "keyset: record in one mirror canary" ota-tests key-rotation,trust-canary-one-mirror either_mirror_lost_keeps_chain
host_job host_canary_row "keyset: first mirror unread canary" ota-tests key-rotation,trust-canary-mirror-unread bad_first_mirror_spares_kept
host_job host_canary_row "keyset: mirror left behind canary" ota-tests key-rotation,trust-canary-mirror-left-behind cut_between_mirrors_is_levelled
host_job host_canary_row "keyset: lone mirror revokes canary" ota-tests key-rotation,trust-canary-lone-mirror-refuses revocation_lands_on_healthy_mirror
host_job host_canary_row "keyset: lone mirror adds canary" ota-tests key-rotation,trust-canary-lone-mirror-adds added_trust_needs_both_mirrors
host_job host_canary_row "ota: switch floor in one copy canary" ota-tests update-canary-floor-one-copy issued_floor_survives_lost_copy --test=boot_storage
host_job host_canary_row "keyset: cut chain (boot) canary" ota-tests key-rotation,trust-canary-cut-chain a_chain_shorter_than_the_volume_remembers_is_cut
host_job host_canary_row "keyset: load floors canary" ota-tests key-rotation,trust-canary-load-floors the_floors_a_chain_reaches_are_held
host_job host_canary_row "keyset: recovery key canary" ota-tests key-rotation,trust-canary-recovery-key a_record_cannot_retire_the_key_the_recovery_slot_is_signed_with
host_job host_feature_row "ota: copied chain retires a key or stops" ota-tests key-rotation copied_chain_retires_or_stops
host_job host_canary_row "keyset: replay recovery canary" ota-tests key-rotation,trust-canary-replay-skips-recovery copied_chain_retires_or_stops
host_job host_canary_row "keyset: recovery rejudged canary" ota-tests key-rotation,trust-canary-recovery-rejudged a_rotation_the_device_already_runs_on_is_not_judged_again
host_job host_feature_row "ota: no recovery sig, enforced refuses" ota-tests key-rotation without_a_recovery_signature_an_enforced_build_refuses_a_record_that_retires_a_key
host_job host_canary_row "keyset: unknown recovery sig canary" ota-tests key-rotation,trust-canary-recovery-unknown without_a_recovery_signature_an_enforced_build_refuses_a_record_that_retires_a_key
host_job host_feature_row "ota: busy boot, apply says Busy" ota-tests key-rotation after_a_busy_boot_a_record_is_refused_as_busy
host_job host_canary_row "keyset: busy boot canary" ota-tests key-rotation,trust-canary-busy-storage after_a_busy_boot_a_record_is_refused_as_busy
host_job host_feature_row "ota: key retired beside a recovery role" ota-tests key-rotation retiring_needs_recovery_role
host_job host_feature_row "ota: recovery signer retired by word" ota-tests key-rotation agreed_loss_retires_signer
host_job host_feature_row "ota: last update key stays" ota-tests key-rotation last_key_is_never_retired
host_job host_feature_row "ota: recovery image judged once" ota-tests key-rotation retiring_hashes_recovery_once
host_job host_feature_row "ota: lost record keeps retirements" ota-tests key-rotation lost_record_keeps_retirements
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
host_job host_canary_row "ota: read error prefix canary" ota-tests update-canary-prefix-read read_error_is_no_prefix
host_job host_canary_row "ota: factory mark canary" ota-tests update-canary-factory-mark factory_mark_makes_new_volume
host_job host_canary_row "ota: lost record open canary" ota-tests update-canary-meta-lost-open lost_records_fail_closed --test=boot_storage
host_job host_canary_row "ota: lost record steer canary" ota-tests update-canary-lost-steer lost_record_steers_once --test=boot_storage
host_job host_canary_row "ota: floor in one copy canary" ota-tests update-canary-floor-one-copy raised_floor_survives_lost_copy --test=boot_storage
host_job host_canary_row "ota: anchored floors ignored canary" ota-tests update-canary-anchor-ignored old_record_keeps_held_floors --test=boot_storage
host_job host_canary_row "ota: anchored floors lost canary" ota-tests update-canary-anchor-lost-open replaced_floor_files_are_lost
host_job host_canary_row "ota: anchor before file canary" ota-tests update-canary-anchor-first cut_raise_keeps_a_floor
host_job host_canary_row "ota: zero anchor bound canary" ota-tests update-canary-anchor-zero-bound zero_anchor_waits_for_raise
host_job mutant_row "ota: medium repairs its record canary" medium-repairs-its-record
host_job mutant_row "ota: medium's floor anchored canary" medium-raise-anchored
host_job host_canary_row "ota: bootmeta refused canary" ota-tests update-canary-meta-refused-open refused_bootmeta_fails_closed
host_job host_canary_row "ota: bootmeta unknown key canary" ota-tests update-canary-bootmeta-unknown-key bootmeta_unknown_key_skipped
host_job host_canary_row "ota: bootmeta kept lines canary" ota-tests update-canary-kept-dropped unknown_key_survives_rewrite
host_job host_canary_row "ota: older slot keeps floor canary" ota-tests update-canary-kept-dropped older_slot_keeps_newer_floor --test=boot_storage
host_job host_canary_row "ota: kept lines room canary" ota-tests update-canary-kept-overflow unknown_keys_past_room_refused
host_job host_canary_row "ota: proof head canary" ota-tests update-canary-proof-head ota_proof_trailer_head_parses
# A refused BOOTMETA: A/B refused, the recovery image boots, its repair lowers no floor, no update applies.
host_job host_canary_row "ota: refused A/B slot canary" ota-tests update-canary-refused-floors refused_normal_slot_refused
host_job host_canary_row "ota: refused recovery boots canary" ota-tests update-canary-refused-slot refused_recovery_still_boots
host_job host_canary_row "ota: repair floor canary" ota-tests update-canary-repair-floor recovery_cannot_lower_a_floor
host_job host_canary_row "ota: loader before record canary" ota-tests update-canary-repair-loader-first cut_at_each_write_starts
host_job mutant_row "ota: repair floor unsaid canary" repair-floor-unsaid
host_job host_canary_row "ota: refused update canary" ota-tests update-canary-refused-floors recovery_cannot_apply_an_update
host_job host_canary_row "ota: header malformed canary" ota-tests update-canary-header-malformed ota_header_malformed_proof_refused
host_job host_canary_row "ota: header proof canary" ota-tests update-canary-proof-accepted ota_header_with_proof_refused
host_job host_canary_row "ota: module floor canary" ota-tests update-canary-mod-floor a_module_floor_only_rises
host_job host_canary_row "ota: module floor early canary" ota-tests mod-floor-early-canary module_floor_waits_boot_good
host_job host_canary_row "ota: module floor refused canary" ota-tests mod-floor-refused-commit-canary refused_mark_holds_module_floors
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
# `azpkg fetch` over TFTP, the real installer behind it. It replaces the kernel's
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
# The same source for a whole-system update bundle (`azpkg fetch-update`): fetched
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
host_job host_canary_row "azpkg: update stage envelope canary" pkg-tests pkg-stage-gate-canary \
    update_staged_with_ota_row
# pkg-handle-narrow-canary: the installer keeps 32 bits of a file's capability word.
host_job host_canary_row "azpkg: file handle width canary" pkg-tests pkg-handle-narrow-canary \
    wide_handles_stage_an_update
} # gate rows

# gate-slot: opt_s_canary_row 160
gate_rows_pkg_topology_device_floor_canary() {
# pkg-unrecorded-canary: a refusal whose journal append failed is answered as a plain
# refusal, so the caller cannot tell the decision was not written down.
# pkg-topology-context-canary: the installer verifies the signed topology against no device and no counter floor.
host_job host_canary_row "azpkg: topology device floor canary" pkg-tests pkg-topology-context-canary \
    an_older_or_foreign_topology_is_not_read_as_the_devices
host_job host_canary_row "azpkg: a failed listing is the end of the staged canary" pkg-tests pkg-listing-end-canary unlisted_packages_refuse_every_request
host_job host_canary_row "azpkg: an unreadable staged package skipped canary" pkg-tests pkg-staged-unread-canary unread_staged_package_refuses_install
host_job host_canary_row "azpkg: an unreadable staged package stays canary" pkg-tests pkg-unread-stays-canary unread_file_goes_by_name
host_job host_canary_row "azpkg: unrecorded refusal canary" pkg-tests pkg-unrecorded-canary \
    a_refusal_the_journal_could_not_record_is_flagged_unrecorded
# A refusal at the rows carries the parse error's code under step 11
# (azos_topology::ParseError::code); the canary carries none.
host_job host_canary_row "azpkg: rows refusal reason canary" pkg-tests pkg-rows-reason-canary \
    a_refusal_at_the_rows_carries_the_parse_error
# pkg-filler-canary: a signer the deferred row's `filled_by` does not name takes the row's name.
host_job host_canary_row "azpkg: deferred filler canary" pkg-tests pkg-filler-canary \
    wrong_signer_filler_is_refused
host_job mutant_row "azpkg: a pin asked by file name canary" pkg-pin-by-file-name
host_job mutant_row "azpkg: a set takes a foreign file canary" pkg-file-taken
host_job mutant_row "azpkg: a leader takes a set's file canary" pkg-file-taken-by-leader
host_job mutant_row "azpkg: a set takes a parked file canary" pkg-parked-file-taken
host_job mutant_row "azpkg: a taken file is installed canary" pkg-install-file-taken
host_job mutant_row "azpkg: an install unasked of the boot canary" pkg-install-unasked
host_job mutant_row "azpkg: an unbindable digest is installed canary" pkg-install-digest-bound
host_job mutant_row "azpkg: a parked file is installed canary" pkg-install-parked-file
host_job mutant_row "azpkg: an upgrade refused for its old version canary" pkg-upgrade-counts-old
host_job mutant_row "azpkg: a version refused for the one it follows canary" pkg-install-own-predecessor
# pkg-fill-ceiling-canary: the ceilings are checked on appended rows only, a filled row keeps what its slot allows.
host_job host_canary_row "azpkg: fill ceiling canary" pkg-tests pkg-fill-ceiling-canary \
    filled_row_meets_the_ceiling
# pkg-driver-match-canary: a package's row takes a device its `[driver]` does not match, or has no `[driver]` at all.
host_job host_canary_row "azpkg: driver match canary" pkg-tests pkg-driver-match-canary \
    grants_stay_inside_the_driver_match
host_job host_canary_row "azpkg: driver selector order canary" pkg-tests pkg-selector-order-canary \
    driver_match_has_no_order
} # gate rows

# gate-slot: opt_s_canary_row 210
gate_rows_network_tftp_forged_package_canary() {
host_job host_canary_row "network: TFTP forged package canary" pkg-tests pkg-verify-skip-canary \
    tftp_source::a_forged_package_fetched_over_tftp_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 230
gate_rows_pkg_forged_index_canary() {
host_job host_canary_row "azpkg: forged index canary" pkg-tests pkg-verify-skip-canary \
    index::a_tampered_index_is_refused
host_job host_canary_row "azpkg: foreign index signer canary" pkg-tests pkg-signer-canary \
    index::an_index_signed_by_a_key_the_device_does_not_admit_is_refused
host_job host_canary_row "azpkg: required row canary" pkg-tests pkg-required-row-canary required_package_row_refused
host_job host_canary_row "azpkg: downgrade canary" pkg-tests pkg-downgrade-canary \
    index::an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file
host_job host_canary_row "azpkg: security floor canary" pkg-tests pkg-floor-canary \
    apply::a_package_below_its_floor_is_marked_when_the_policy_enforces_floors
host_job host_canary_row "azpkg: index memory canary" pkg-tests pkg-mark-canary \
    apply::a_replayed_or_deleted_index_cannot_lift_a_floor
host_job host_canary_row "azpkg: unreadable marks canary" pkg-tests pkg-unreadable-canary \
    apply::an_unreadable_newest_bank_holds_the_packages_instead_of_the_older_table_judging
host_job host_canary_row "azpkg: index marks bank canary" pkg-tests pkg-bank-canary \
    index::banks::no_cut_or_torn_sector_of_a_write_loses_a_mark_or_a_floor
host_job host_canary_row "azpkg: remembered floor canary" pkg-tests pkg-floor-forget-canary \
    apply::a_floor_outlives_a_boot_without_its_package
host_job host_canary_row "azpkg: index expiry canary" pkg-tests pkg-expiry-skip-canary \
    index::index_fresh_until_expiry
host_job host_canary_row "azpkg: update expiry canary" pkg-tests update-canary-expiry-skip \
    update::expired_update_refused
host_job host_canary_row "azpkg: upgrade supersede canary" pkg-tests pkg-supersede-canary \
    apply::an_upgrade_whose_trial_rolls_back_leaves_the_old_version_applied
host_job host_canary_row "azpkg: failed upgrade parks the old version canary" pkg-tests pkg-park-canary \
    apply::an_upgrade_that_cannot_be_applied_leaves_the_old_version_applied
host_job host_canary_row "azpkg: an unreadable package loses its programs canary" pkg-tests pkg-apply-unread-canary apply::unread_package_keeps_its_programs
host_job host_canary_row "azpkg: old version skipped in silence canary" pkg-tests pkg-reinstate-silent-canary apply::skipped_old_version_is_recorded
host_job mutant_row "azpkg: package programs removed on trial canary" trial-system-removes-programs
host_job mutant_row "azpkg: package programs never removed canary" confirmed-system-keeps-programs
host_job mutant_row "azpkg: new package on a system on trial canary" trial-system-new-package
host_job mutant_row "azpkg: version set aside on trial canary" trial-system-sets-aside
host_job mutant_row "azpkg: upgrade settled on trial canary" trial-system-settles-upgrade
host_job mutant_row "azpkg: package rolled back on trial canary" trial-system-rolls-package-back
host_job mutant_row "azpkg: apply not told of the trial canary" trial-system-untold
host_job host_canary_row "azpkg: launch grant is left out canary" pkg-tests pkg-launch-grant-canary \
    apply::a_merged_row_that_starts_gets_a_launch_grant_on_exactly_that_row
host_job host_canary_row "azpkg: refused manager spawn canary" pkg-tests pkg-launch-grant-canary \
    apply::the_manager_starts_a_merged_row_from_the_package_directory_like_a_static_one
host_job host_canary_row "azpkg: grant at every boot canary" pkg-tests pkg-launch-grant-canary \
    apply::the_grant_is_made_at_every_boot_the_row_is_merged
} # gate rows

# gate-slot: opt_s_canary_row 430
gate_rows_fuzz_azpkg_replay_bounds_canary() {
host_job host_canary_row "fuzz: azpkg replay bounds canary" pkg-tests pkg-parse-bounds-canary \
    seeds_match_their_names
} # gate rows

# gate-slot: opt_s_canary_row 470
gate_rows_pkg_newer_minor_package_admitted_canary() {
# A package of a newer ABI minor, and a program whose kernel is of an older one, are refused.
host_job host_canary_row "azpkg: newer minor package admitted canary" pkg-tests version-newer-served-canary newer_minor_package_refused
} # gate rows

# gate-slot: domain_host_row 820
gate_rows_pkg_receipt_provenance_on() {
# The package install records name their signer and writer with RECEIPT_PROVENANCE
# on (receipt-package-skip-fill-canary: they name neither) and leave them clear
# with it off (receipt-package-leak-canary: named anyway).
host_job host_cfg_row "azpkg: receipt provenance on" pkg-tests on receipt_package
host_job host_cfg_row "azpkg: receipt provenance off" pkg-tests off receipt_package
host_job host_cfg_canary_row "azpkg: receipt signer canary" pkg-tests on receipt-package-skip-fill-canary \
    receipt_package_names_its_signer_and_writer_as_the_symbol_says
host_job host_cfg_canary_row "azpkg: receipt provenance off canary" pkg-tests off receipt-package-leak-canary \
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
pkg_canary_row pkg-row-any-image-canary set_rows::foreign_image_row_refused
pkg_canary_row pkg-long-name-any-minor-canary format::long_name_needs_its_minor
pkg_canary_row pkg-manifest-floor-canary set_rows::manifest_under_floor_is_refused
pkg_canary_row neverallow-canary cases::a_manifest_that_breaks_a_neverallow_rule_is_refused \
    service::unsigned_wrong_signer_and_neverallow_manifests_are_refused_and_recorded
} # gate rows

# gate-slot: x86_pc_nehalem 40
gate_rows_x86_floor_anchor_row() {
    # The server's own EFI on q35 under OVMF over one swtpm state, for the rows below. The firmware measures BOOTX64.EFI,
    # which carries the kernel, into PCR 4. The disk is the one `make qemu` boots; its first partition ($img@@1M) holds that
    # application and the system's files. The helpers use the row's locals: label, why, tdir, code, vars, volume, mk, and
    # second_disk, the arguments of another disk, if it has one.
    # Without swtpm, or with an OVMF that measures nothing, the row SKIPs. Return 1: the row has its verdict.
    # The row's `preset`, or the server's.
    efi_tpm_system() { # efi_tpm_system <configuration line>...: builds it, and leaves factory.img and vars.fd in $ROW_DIR
        local cfg="$ROW_DIR/efi-tpm.config" made="$ROW_DIR/make.log" name n
        mk=(env KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" --no-print-directory)
        printf "  %-26s" "${label}..."
        if ! command -v swtpm >/dev/null 2>&1; then
            skip_row "$label"; echo "SKIP (no swtpm on this host: QEMU's tpm-crb needs it)"; return 1
        fi
        code="$("${mk[@]}" -s print-OVMF_CODE)" && vars="$("${mk[@]}" -s print-OVMF_VARS)" && [ -f "$code" ] && [ -f "$vars" ] \
            || { bad; echo "      no OVMF firmware on this host"; return 1; }
        name="$(python3 "$REPO_ROOT/tools/build/defconfig_menu.py" --arch x86_64 --preset "${preset:-server}" </dev/null)" \
            || { bad; echo "      could not select the preset"; return 1; }
        name="${name//+efi/}"; name="${name//+pci/}+efi+pci"
        "${mk[@]}" "defconfig-$name" >"$made" 2>&1 || { bad; echo "      no configuration $name: $made"; return 1; }
        printf '%s\n' "$@" >>"$cfg"
        "${mk[@]}" olddefconfig >>"$made" 2>&1
        for n in "$@" CONFIG_X86_BOOT_EFI=y CONFIG_BOOT_SLOTS=y; do
            grep -qxF "$n" "$cfg" || { bad; echo "      the configuration lost $n: $made"; return 1; }
        done
        "${mk[@]}" build >>"$made" 2>&1 || { bad; echo "      the system did not build: $made"; return 1; }
        volume="$("${mk[@]}" -s print-QEMU_MEDIUM)" && cp "$volume" "$ROW_DIR/factory.img" && cp "$vars" "$ROW_DIR/vars.fd" \
            && mdir -i "$ROW_DIR/factory.img@@1M" ::EFI/BOOT/BOOTX64.EFI >/dev/null 2>&1 \
            || { bad; echo "      no disk with an EFI application: $made"; return 1; }
        mdir -i "$ROW_DIR/factory.img@@1M" ::KERN_A.SIG >/dev/null 2>&1 || { bad; echo "      the volume has no signed slot A"; return 1; }
        tpm_state_new "$tdir" || { bad; echo "      $TPM_WHY"; return 1; }
    }
    # `no-tpm`: the machine has none. `read`: the boot must read the keystore's root, which the bus tap then counts.
    efi_tpm_boot() { # efi_tpm_boot <n> <stop ERE> <seconds left to it after> [no-tpm|read]: disk.img of $ROW_DIR, log in boot<n>.log
        local n="$1" stop="$2" after="$3" tap="${4:-}" log="$ROW_DIR/boot$1.log" args argv pid i=0
        local -a tpm=()
        args="$("${mk[@]}" -s print-X86_EFI_QEMU_ARGS QEMU_SSH_PORT="$(free_tcp_port)" QEMU_VOLUME="$ROW_DIR/disk.img" OVMF_CODE="$code" X86_EFI_VARS="$ROW_DIR/vars.fd")" \
            || { bad; echo "      could not expand the EFI arguments"; return 1; }
        read -r -a argv <<< "$args"
        if [ "$tap" != no-tpm ]; then
            tpm_swtpm_up "$tdir" "$log.bus" || return 1
            tpm=(-chardev "socket,id=chrtpm,path=$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0)
        fi
        qemu_wait
        qemu-system-x86_64 "${argv[@]}" -accel tcg ${tpm[@]+"${tpm[@]}"} ${second_disk[@]+"${second_disk[@]}"} </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt 600 ] && kill -0 "$pid" 2>/dev/null && ! grep -aqE "$stop" "$log"; do i=$((i + 1)); sleep 0.5; done
        sleep "$after"
        kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        [ "$tap" = no-tpm ] || tpm_swtpm_down
        if grep -aqF 'no NV index is defined' "$log"; then
            skip_row "$label"; echo "SKIP (this OVMF does not measure the EFI image into PCR 4)"; return 1
        fi
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="boot $n: $(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ] && [ "$tap" != no-tpm ]; then
            why="$(tpm_bus_verdict "$log.bus" "$tap")"; why="${why:+boot $n: $why}"
        fi
        return 0
    }
    efi_tpm_verdict() {
        rm -f "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        if [ -z "$why" ]; then ok; rm -f "${ROW_DIR:?}"/boot?.log.bus; return; fi
        bad; echo "      $why"; echo "      logs kept in $ROW_DIR"
    }
    # Both FLOORS files of disk.img hold the kernel floor <n>.
    efi_floor_files() { # efi_floor_files <n>
        local vol="$ROW_DIR/disk.img@@1M"
        mcopy -o -i "$vol" ::FLOORS.A "$ROW_DIR/floors.a" 2>/dev/null \
            && mcopy -o -i "$vol" ::FLOORS.B "$ROW_DIR/floors.b" 2>/dev/null \
            && cmp -s "$ROW_DIR/floors.a" "$ROW_DIR/floors.b" && grep -aqF "min_fw_version=$1" "$ROW_DIR/floors.a"
    }
    # The counter floors of the volume a PC is delivered with (tests of the refusal itself: topology.sh). `make build` signs its
    # CONFIG.INI and its topology at counter 1, and the kernel holds both floors until the boot is confirmed: then, and not
    # before, both rise to 1, in the log and on the disk. The canary confirms after an hour, so in its boot both stay at 0.
    # First boot: not run when this was written.
    x86_product_floors_row() { # x86_product_floors_row <label> <server|desktop> <PASS|FAIL>
        local label="$1" preset="$2" expect="$3" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk log="$ROW_DIR/boot1.log" kind on_disk want=1
        local -a late=() names=("[CFG] config" "[TOPO] topology")
        local stop='counter floor (raised|NOT raised)' after=10
        if [ "$expect" = FAIL ]; then
            late=(CONFIG_OTA_BOOT_GOOD_DELAY_S=3600); want=0
            stop='\[TOPO\] topology counter floor 0 -> 1 waits for boot-good'; after=90
        fi
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y ${late[@]+"${late[@]}"} || return
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        par_ready
        efi_tpm_boot 1 "$stop|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]" "$after" || return
        for kind in "${names[@]}"; do
            [ -z "$why" ] || break
            grep -aqF "$kind counter floor 0 -> 1 waits for boot-good" "$log" || { why="$kind: the floor was not held for the confirmation"; break; }
            if [ "$expect" = PASS ]; then
                why="$(floor_rose "$log" "$kind counter floor raised 0 -> 1")"; why="${why:+$kind: $why}"
            elif [ -z "$(floor_rose "$log" "$kind counter floor raised 0 -> 1")" ] || grep -aqF "$kind counter floor raised" "$log"; then
                why="$kind: the floor rose in a boot that nothing confirmed"
            fi
        done
        if [ -z "$why" ]; then
            on_disk="$(python3 "$REPO_ROOT/tools/sign/device_provision.py" --show "$ROW_DIR/disk.img" | awk '{print $NF}')"
            on_disk="$on_disk $(python3 "$REPO_ROOT/tools/sign/device_provision.py" --show --topo-floor "$ROW_DIR/disk.img" | awk '{print $NF}')"
            [ "$on_disk" = "$want $want" ] || why="the disk's config and topology floors are '$on_disk', not '$want $want'"
        fi
        efi_tpm_verdict
    }
    # The stick a person starts recovery from (target recovery-medium, tools/sign/recovery_slot.py), in a PC whose own disk
    # holds the system of the same build, slot A of the same kernel. The stick starts as recovery with a signature of that
    # role, and the machine's disk has the bytes it had. In the canary the stick has the signature of slot A instead, which
    # is of the same kernel: it is refused for its role.
    x86_recovery_medium_row() { # x86_recovery_medium_row <label> <PASS|FAIL>
        local label="$1" expect="$2" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk log="$ROW_DIR/boot1.log"
        local -a second_disk=(-drive "file=$ROW_DIR/machine.img,format=raw,if=none,id=machine" -device nvme,serial=azos-machine,drive=machine)
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y || return
        "${mk[@]}" recovery-medium >>"$ROW_DIR/make.log" 2>&1 && cp "$("${mk[@]}" -s print-RECOVERY_MEDIUM)" "$ROW_DIR/disk.img" \
            && cp "$ROW_DIR/factory.img" "$ROW_DIR/machine.img" || { bad; echo "      no recovery medium: $ROW_DIR/make.log"; return; }
        if [ "$expect" = FAIL ]; then
            mcopy -n -i "$ROW_DIR/factory.img@@1M" ::KERN_A.SIG "$ROW_DIR/KERN_A.SIG" \
                && mcopy -o -i "$ROW_DIR/disk.img@@1M" "$ROW_DIR/KERN_A.SIG" ::KERN_R.SIG || { bad; echo "      the medium takes no other signature"; return; }
        fi
        par_ready
        efi_tpm_boot 1 '\[SECURE-BOOT\] Slot|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]' 30 || return
        if [ -z "$why" ] && ! grep -aqF "[OTA] Boot: slot=R " "$log"; then why="the stick did not start as recovery"; fi
        if [ -z "$why" ] && ! cmp -s "$ROW_DIR/factory.img" "$ROW_DIR/machine.img"; then why="the start of the stick wrote the machine's disk"; fi
        if [ -z "$why" ] && [ "$expect" = PASS ]; then
            grep -aqF "[SECURE-BOOT] Slot R signature: verified (" "$log" || why="the stick's signature did not verify"
        elif [ -z "$why" ]; then
            grep -a "\[SECURE-BOOT\] Slot R signature:" "$log" | grep -qF "signed for the other role" || why="slot A's signature was taken for recovery"
        fi
        rm -f "${ROW_DIR:?}/machine.img"
        efi_tpm_verdict
    }
    par -s "recovery: stick beside the machine's disk (x86)" x86_recovery_medium_row "recovery: stick beside the machine's disk (x86)" PASS
    par -s "recovery: stick signed as slot A canary (x86)" x86_recovery_medium_row "recovery: stick signed as slot A canary (x86)" FAIL
    # The same stick, and a machine whose disk was installed again from an older image (kernel/src/boot/repair_disk.rs), in three boots:
    #   1: the machine alone, with the image of epoch 2, until its start is confirmed: the TPM holds epoch 2 and its anchor
    #      vouches for FLOORS.A/.B. Then the disk is the image of epoch 1 with a person's file, and its application is junk;
    #   2: the stick, of epoch 2, beside it. The code of the question is typed on the keyboard, and the kernel repairs the disk;
    #   3: the machine alone again. It starts from the slot it did not use, over the TPM's epoch and floors the anchor vouches
    #      for, and the start is confirmed.
    # Outside its system partition the machine's disk has the bytes it had, and a person's file is still there. In the canary the code
    # typed is another one: the kernel hears a no, and the whole disk has the bytes it had. First boot: not run when this was written.
    x86_recovery_repair_row() { # x86_recovery_repair_row <label> <PASS|FAIL>
        local label="$1" expect="$2" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk log="$ROW_DIR/boot2.log" sock="$ROW_DIR/mon" typist
        local -a second_disk=()
        local ended='\[REPAIR\] .*(its system was repaired|NOT repaired)|left alone, nobody said yes'
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_BLK_REPAIR_TARGET=y CONFIG_OTA_FLOOR_TPM_NV=y \
            CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 || return
        # With the version its signature binds, as an update records it: the confirmation makes it the floor.
        "${mk[@]}" SYSTEM_EPOCH=2 system-set efi-disk >>"$ROW_DIR/make.log" 2>&1 && cp "$volume" "$ROW_DIR/disk.img" \
            && mcopy -n -i "$ROW_DIR/disk.img@@1M" ::BOOTMETA "$ROW_DIR/BOOTMETA" \
            && printf 'fw_version_a=1\nauth_fw_version_a=1\n' >>"$ROW_DIR/BOOTMETA" \
            && mcopy -o -i "$ROW_DIR/disk.img@@1M" "$ROW_DIR/BOOTMETA" ::BOOTMETA \
            || { bad; echo "      no image of epoch 2: $ROW_DIR/make.log"; return; }
        "${mk[@]}" SYSTEM_EPOCH=2 recovery-medium >>"$ROW_DIR/make.log" 2>&1 && cp "$("${mk[@]}" -s print-RECOVERY_MEDIUM)" "$ROW_DIR/stick.img" \
            && mdir -i "$ROW_DIR/stick.img@@1M" ::SYSTEM.AZU >/dev/null 2>&1 || { bad; echo "      no medium that repairs: $ROW_DIR/make.log"; return; }
        echo "a file of a person" >"$ROW_DIR/mine.txt"
        cp "$ROW_DIR/factory.img" "$ROW_DIR/machine.img" && mcopy -i "$ROW_DIR/machine.img@@1M" "$ROW_DIR/mine.txt" ::MINE.TXT \
            || { bad; echo "      the machine's disk takes no file"; return; }
        par_ready
        efi_tpm_boot 1 '\[OTA\] Boot marked good|\[SECURE-BOOT\] FATAL|KERNEL PANIC|\[X86-TRAP\]|no NV index is defined' 10 || return
        grep -aqF "[OTA] Boot marked good (slot=A)" "$ROW_DIR/boot1.log" || why="${why:-boot 1 was not confirmed}"
        [ -n "$why" ] || efi_floor_files 1 || why="boot 1 left no floor of 1 in both files, so the TPM vouches for nothing"
        mcopy -o -i "$ROW_DIR/machine.img@@1M" "$ROW_DIR/mine.txt" ::EFI/BOOT/BOOTX64.EFI \
            && cp "$ROW_DIR/machine.img" "$ROW_DIR/before.img" && mv "$ROW_DIR/stick.img" "$ROW_DIR/disk.img" \
            || why="${why:-the application on the machine could not be destroyed}"
        if [ -z "$why" ]; then
            second_disk=(-drive "file=$ROW_DIR/machine.img,format=raw,if=none,id=machine" -device nvme,serial=azos-machine,drive=machine
                -chardev "socket,id=mon0,path=$sock,server=on,wait=off" -mon chardev=mon0,mode=readline)
            (
                asked="" i=0
                while [ -z "$asked" ] && [ "$i" -lt 640 ]; do
                    asked="$(sed -n 's/.*\[TRUSTED\] Repair the system .*serial azos-machine, .* type \([0-9]\{6\}\) on .*/\1/p' "$log" 2>/dev/null | sed -n '$p')"
                    i=$((i + 1)); sleep 0.5
                done
                [ -n "$asked" ] || exit 0
                i="${asked#?????}"
                [ "$expect" = PASS ] || asked="${asked%?}$(( (i + 1) % 10 ))"
                # shellcheck disable=SC2046
                python3 "$REPO_ROOT/tools/gate/qemu_sendkeys.py" --raw "$sock" $(printf '%s' "$asked" | sed 's/./ctrl-alt-& /g')
            ) >"$ROW_DIR/typist.log" 2>&1 &
            typist=$!
            efi_tpm_boot 2 "$ended|KERNEL PANIC|\\[FATAL\\]|\\[X86-TRAP\\]" 10 || { kill "$typist" 2>/dev/null; return; }
            kill "$typist" 2>/dev/null; wait "$typist" 2>/dev/null
            grep -aqF "[OTA] Boot: slot=R " "$log" || why="${why:-the stick did not start as recovery}"
            grep -aqF "[TRUSTED] Repair the system on the disk" "$log" || why="${why:-nobody was asked about the disk}"
        fi
        if [ -z "$why" ] && [ "$expect" = FAIL ]; then
            grep -aqF "left alone, nobody said yes" "$log" || why="another code was no answer"
            cmp -s "$ROW_DIR/before.img" "$ROW_DIR/machine.img" || why="${why:-a no wrote the disk of the machine}"
        elif [ -z "$why" ]; then
            grep -aqF ": its system was repaired, epoch 2." "$log" || why="$(grep -a "NOT repaired" "$log" | sed -n 1p)"
            [ -n "$why" ] || grep -aqF "its system was repaired" "$log" || why="nothing was repaired"
            [ -n "$why" ] || grep -aqF "[REPAIR] the TPM knew other floors than that disk's" "$log" || why="the older image was not told from the machine's own"
            [ -n "$why" ] || why="$(python3 - "$ROW_DIR/before.img" "$ROW_DIR/machine.img" <<'PY'
import struct
import sys
before, after = (open(p, "rb").read() for p in sys.argv[1:])
first, last = struct.unpack_from("<QQ", before, 1024 + 32)
at, end = first * 512, (last + 1) * 512
if first != 2048 or len(before) != len(after) or before[:at] + before[end:] != after[:at] + after[end:]:
    print("the repair wrote outside the system partition")
PY
)"
            [ -n "$why" ] || [ "$(mcopy -n -i "$ROW_DIR/machine.img@@1M" ::MINE.TXT - 2>/dev/null)" = "a file of a person" ] || why="a person's file is gone"
        fi
        if [ -z "$why" ] && [ "$expect" = PASS ]; then
            second_disk=()
            mv "$ROW_DIR/machine.img" "$ROW_DIR/disk.img"
            efi_tpm_boot 3 '\[OTA\] Boot marked good|\[SECURE-BOOT\] FATAL|KERNEL PANIC|\[X86-TRAP\]|no NV index is defined' 10 || return
            grep -aqF "that are not the ones the TPM's anchor vouches for" "$ROW_DIR/boot3.log" && why="${why:-the TPM does not vouch for the floors of the repaired disk}"
            grep -aqF "[OTA] Boot: slot=B " "$ROW_DIR/boot3.log" || why="${why:-the repaired disk did not start from slot B}"
            grep -aqF "[SECURE-BOOT] Slot B signature: verified (" "$ROW_DIR/boot3.log" || why="${why:-slot B of the repaired disk did not verify}"
            grep -aqF "[OTA] System set of slot B (epoch 2) in force" "$ROW_DIR/boot3.log" || why="${why:-slot B does not run the set of the stick}"
            grep -aqF "holds epoch 2" "$ROW_DIR/boot3.log" || why="${why:-the TPM does not hold a floor of 2}"
            grep -aqF "[OTA] Boot marked good (slot=B)" "$ROW_DIR/boot3.log" || why="${why:-the repaired system was not confirmed}"
            efi_floor_files 1 || why="${why:-the repaired disk has no floor of 1 in both files}"
        fi
        rm -f "${ROW_DIR:?}/machine.img" "${ROW_DIR:?}/before.img" "${ROW_DIR:?}/stick.img" "${ROW_DIR:?}/mon"
        efi_tpm_verdict
    }
    # covers: CONFIG_BLK_REPAIR_TARGET test
    par -s "recovery: stick repairs the disk (x86)" x86_recovery_repair_row "recovery: stick repairs the disk (x86)" PASS
    # covers: CONFIG_BLK_REPAIR_TARGET red
    par -s "recovery: wrong code repairs nothing canary (x86)" x86_recovery_repair_row "recovery: wrong code repairs nothing canary (x86)" FAIL
    # The floors a TPM extend index vouches for (crates/core/ota/src/floor_anchor.rs, kernel/src/boot/tpm.rs
    # `install_floor_anchor`), in three boots.
    #   1: the factory volume, slot A signed at version 1. The boot is confirmed, the floor goes into FLOORS.A/.B and the
    #      index is extended;
    #   2: the same volume. The floors are vouched for and the boot is confirmed again;
    #   3: the factory volume written back whole. Its records are good and know no floor, so only the index can say that
    #      it is old: the boot names the lost floors and confirms nothing.
    # Boot 2 is what makes boot 3 discriminate.
    # First boot: not run when this was written.
    x86_floor_anchor_row() {
        local label="$1" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk index log n
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_OTA_FLOOR_TPM_NV=y \
            CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 || return
        # Slot A as an install records it: the version its signature binds, which the confirmation makes the floor.
        printf 'format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=1\nauth_fw_version_a=1\n' >"$ROW_DIR/BOOTMETA"
        mcopy -o -i "$ROW_DIR/factory.img@@1M" "$ROW_DIR/BOOTMETA" ::BOOTMETA 2>/dev/null \
            || { bad; echo "      the volume takes no BOOTMETA"; return; }
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        index="$(sed -n 's/^pub const FLOOR_ANCHOR_INDEX: u32 = \(0x[0-9A-Fa-f_]*\);.*/\1/p' "$REPO_ROOT/crates/drivers/tpm/src/tpm.rs" | tr -d _)"
        [ -n "$index" ] || { bad; echo "      no FLOOR_ANCHOR_INDEX in crates/drivers/tpm/src/tpm.rs"; return; }
        par_ready
        for n in 1 2 3; do
            log="$ROW_DIR/boot$n.log"
            [ "$n" = 3 ] && cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
            # The floor files and the extend follow the record the confirmation writes.
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|vouches for:|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|no NV index is defined' 5 || return
            [ -z "$why" ] || break
            grep -aqF "[TPM] OTA floor anchor: NV index $index" "$log" || { why="boot $n: no floor anchor"; break; }
            if [ "$n" = 3 ]; then
                grep -aqF "that are not the ones the TPM's anchor vouches for" "$log" || why="boot 3: the old volume was not told from the last one"
                grep -aqF '[OTA] Boot marked good' "$log" && why="boot 3: the old volume was confirmed"
                break
            fi
            grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot $n was not confirmed"; break; }
            grep -aqF 'did not take the raised floors' "$log" && { why="boot $n: the TPM refused the extend"; break; }
            mcopy -o -i "$ROW_DIR/disk.img@@1M" ::FLOORS.A "$ROW_DIR/floors.a" 2>/dev/null \
                && mcopy -o -i "$ROW_DIR/disk.img@@1M" ::FLOORS.B "$ROW_DIR/floors.b" 2>/dev/null \
                && cmp -s "$ROW_DIR/floors.a" "$ROW_DIR/floors.b" && grep -aqF 'min_fw_version=1' "$ROW_DIR/floors.a" \
                || { why="boot $n left no floor of 1 in both files"; break; }
        done
        efi_tpm_verdict
    }
    par -s "x86_64: old volume refused by the TPM's floors" x86_floor_anchor_row "x86_64: old volume refused by the TPM's floors"
    # The same floors after an update of the kernel (kernel/src/boot/tpm.rs ANCHOR_MOVED, `anchor_renew`), where a floor the
    # TPM cannot read refuses updates. Two systems are built: the second's kernel waits another time before it confirms.
    #   1: the first kernel. The floor is 1 and the index is bound to it;
    #   2: the second kernel, signed at version 2, on the same disk with BOOTMETA as it left the factory. The index is of an
    #      earlier kernel: it still vouches for the floor, is defined again, and the floor rises to 2. No update is refused;
    #   3: the same again: the index is this kernel's;
    #   4: the first kernel's factory disk written back whole. The index is of another kernel again, and says the disk is old.
    # First boot: not run when this was written.
    # Of a system that efi_tpm_system built, its kernel as first.efi, BOOTMETA.1 (on factory.img) and BOOTMETA.2 for slot A at
    # versions 1 and 2, and a second kernel with one more configuration line signed at version 2: second.efi, .bin and .sig.
    # It sets `index`, the floor anchor's NV index. Return 1: the row has its verdict.
    efi_two_kernels() { # efi_two_kernels <configuration line of the second kernel>
        local other="$1" made="$ROW_DIR/make.log" payload efi key n
        for n in 1 2; do
            printf 'format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=%s\nauth_fw_version_a=%s\n' "$n" "$n" >"$ROW_DIR/BOOTMETA.$n"
        done
        mcopy -o -i "$ROW_DIR/factory.img@@1M" "$ROW_DIR/BOOTMETA.1" ::BOOTMETA 2>/dev/null \
            || { bad; echo "      the volume takes no BOOTMETA"; return 1; }
        index="$(sed -n 's/^pub const FLOOR_ANCHOR_INDEX: u32 = \(0x[0-9A-Fa-f_]*\);.*/\1/p' "$REPO_ROOT/crates/drivers/tpm/src/tpm.rs" | tr -d _)"
        [ -n "$index" ] || { bad; echo "      no FLOOR_ANCHOR_INDEX in crates/drivers/tpm/src/tpm.rs"; return 1; }
        payload="$("${mk[@]}" -s print-X86_EFI_PAYLOAD)" && efi="$("${mk[@]}" -s print-X86_EFI_IMG)" \
            && key="$("${mk[@]}" -s print-TEST_PRIV_KEY)" && cp "$efi" "$ROW_DIR/first.efi" \
            || { bad; echo "      the first build left no EFI application: $made"; return 1; }
        printf '%s\n' "$other" >>"$ROW_DIR/efi-tpm.config"
        "${mk[@]}" olddefconfig >>"$made" 2>&1
        grep -qxF "$other" "$ROW_DIR/efi-tpm.config" || { bad; echo "      the second kernel's configuration lost $other: $made"; return 1; }
        "${mk[@]}" build >>"$made" 2>&1 || { bad; echo "      the second kernel did not build: $made"; return 1; }
        cmp -s "$efi" "$ROW_DIR/first.efi" && { bad; echo "      the two kernels are the same"; return 1; }
        cp "$efi" "$ROW_DIR/second.efi" && cp "$payload" "$ROW_DIR/second.bin" \
            && (cd "$REPO_ROOT" && python3 tools/sign/sign_ota.py "$ROW_DIR/second.bin" --fw-version 2 --priv "$key" --out "$ROW_DIR/second.sig") >>"$made" 2>&1 \
            || { bad; echo "      the second kernel was not signed: $made"; return 1; }
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
    }
    # disk.img takes the second kernel and BOOTMETA.2, as an update leaves them.
    efi_take_second() {
        local vol="$ROW_DIR/disk.img@@1M"
        mdel -i "$vol" ::BOOTMETA.A ::BOOTMETA.B 2>/dev/null
        mcopy -o -i "$vol" "$ROW_DIR/BOOTMETA.2" ::BOOTMETA 2>/dev/null \
            && mcopy -o -i "$vol" "$ROW_DIR/second.bin" ::KERN_A.BIN 2>/dev/null \
            && mcopy -o -i "$vol" "$ROW_DIR/second.sig" ::KERN_A.SIG 2>/dev/null \
            && mcopy -o -i "$vol" "$ROW_DIR/second.efi" ::EFI/BOOT/BOOTX64.EFI 2>/dev/null
    }
    x86_floor_update_row() {
        local label="$1" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk index log n want
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_OTA_FLOOR_TPM_NV=y \
            CONFIG_OTA_FLOOR_UNREADABLE_REFUSE=y CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 \
            CONFIG_OTA_BOOT_GOOD_DELAY_S=10 || return
        efi_two_kernels CONFIG_OTA_BOOT_GOOD_DELAY_S=11 || return
        par_ready
        for n in 1 2 3 4; do
            log="$ROW_DIR/boot$n.log"; want=2; [ "$n" = 1 ] && want=1
            if [ "$n" = 2 ]; then
                efi_take_second || { why="the disk does not take the second kernel"; break; }
            fi
            [ "$n" = 4 ] && cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|vouches for:|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|no NV index is defined' 5 || return
            [ -z "$why" ] || break
            grep -aqF 'and takes no update' "$log" && { why="boot $n refuses updates: $(grep -aF 'and takes no update' "$log" | sed -n 1p)"; break; }
            case "$n" in
                2|4) grep -aF "[TPM] OTA floor anchor: NV index $index" "$log" | grep -qF ', of an earlier loader or kernel' \
                         || { why="boot $n: the index was not taken for another kernel's"; break; } ;;
                *) grep -aqF "[TPM] OTA floor anchor: NV index $index" "$log" || { why="boot $n: no floor anchor"; break; }
                   grep -aqF ', of an earlier loader or kernel' "$log" && { why="boot $n: the index is not this kernel's"; break; } ;;
            esac
            if [ "$n" = 4 ]; then
                grep -aqF "that are not the ones the TPM's anchor vouches for" "$log" || why="boot 4: the old disk was not told from the last one"
                grep -aqF '[OTA] Boot marked good' "$log" && why="boot 4: the old disk was confirmed"
                grep -aqF 'defined again over the same floors' "$log" && why="boot 4: the index was bound over floors it does not vouch for"
                break
            fi
            [ "$n" != 2 ] || grep -aqF 'defined again over the same floors' "$log" || { why="boot 2: the index was not defined again"; break; }
            grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot $n was not confirmed"; break; }
            efi_floor_files "$want" || { why="boot $n left no floor of $want in both files"; break; }
        done
        efi_tpm_verdict
    }
    par -s "x86_64: TPM's floors follow a new kernel" x86_floor_update_row "x86_64: TPM's floors follow a new kernel"
    # A kernel update on a machine that does not start without its floor (OTA_FLOOR_UNREADABLE_HALT), whose only credited source
    # of random numbers is the CPU's instruction. The index is of the earlier kernel, so only a seeded pool reads it
    # (kernel/src/boot/entropy.rs `finish_entropy_boot`). The second kernel's instruction gives nothing in the first wait
    # (Kconfig ENTROPY_CPU_TEST_LATE_FLOOR): the start says it waits, the seed comes in the floor's minute, and the boot goes on
    # by itself, defines the index again and is confirmed at floor 2.
    # The canary: the instruction gives nothing in that minute either (ENTROPY_CPU_TEST_LATE_AFTER). The start must not be
    # confirmed, and the check must fail on the seed.
    # Not secure boot enforced: that build arms no test of the seed's sources. First boot: not run when this was written.
    x86_floor_seed_row() { # x86_floor_seed_row <label> <FLOOR|AFTER>
        local label="$1" late="$2" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk index log n wait_ms held seeded_ms
        efi_tpm_system '# CONFIG_SECURE_BOOT_ENFORCED is not set' CONFIG_BUILD_TYPE_DEV=y CONFIG_OTA_SIG_MANDATORY=y \
            CONFIG_OTA_FLOOR_TPM_NV=y CONFIG_OTA_FLOOR_UNREADABLE_HALT=y \
            CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 CONFIG_ENTROPY_CPU_SOURCE_CREDIT=y \
            CONFIG_ENTROPY_TPM_SOURCE_MIX=y CONFIG_ENTROPY_SEED_SOURCE_MIX=y CONFIG_OTA_BOOT_GOOD_DELAY_S=10 || return
        efi_two_kernels "CONFIG_ENTROPY_CPU_TEST_LATE_$late=y" || return
        wait_ms="$(sed -n 's/^CONFIG_ENTROPY_UNSEEDED_WAIT_MS=//p' "$ROW_DIR/efi-tpm.config")"
        par_ready
        for n in 1 2; do
            log="$ROW_DIR/boot$n.log"
            [ "$n" = 2 ] && { efi_take_second || { why="the disk does not take the second kernel"; break; }; }
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|\[OTA\] (WAITING|HALTED)|starting again|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|no NV index is defined' 5 || return
            [ -z "$why" ] || break
            held="$(grep -acF "[ENTROPY] test: the CPU's instruction sits out this wait" "$log")"
            if [ "$n" = 1 ]; then
                [ "$held" = 0 ] || { why="boot 1: the first kernel held its CPU source"; break; }
                grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot 1 was not confirmed"; break; }
                continue
            fi
            if [ "$late" = AFTER ]; then
                [ "$held" -ge 2 ] || { why="boot 2: the canary kernel held its CPU source in $held waits, not 2"; break; }
            else
                [ "$held" = 1 ] || { why="boot 2: the CPU source sat out $held waits, not 1"; break; }
            fi
            grep -aqF "[TPM] the rollback floor is read with random numbers, and there are none yet: waiting for them" "$log" \
                || { why="boot 2 did not say that the floor waits for random numbers"; break; }
            seeded_ms="$(sed -n 's/.*\[ENTROPY\] pool seeded after \([0-9]*\) ms of waiting.*/\1/p' "$log" | sed -n 1p)"
            [ -n "$seeded_ms" ] || { why="boot 2: the pool was not seeded in the floor's minute"; break; }
            [ "$seeded_ms" -ge "${wait_ms:-0}" ] || { why="boot 2 was seeded after $seeded_ms ms, inside the first wait of $wait_ms ms"; break; }
            grep -aqE '\[OTA\] (WAITING|HALTED)|and takes no update' "$log" && { why="boot 2 was seeded and still stopped: $(grep -aE '\[OTA\] (WAITING|HALTED)|and takes no update' "$log" | sed -n 1p)"; break; }
            grep -aF "[TPM] OTA floor anchor: NV index $index" "$log" | grep -qF ', of an earlier loader or kernel' \
                || { why="boot 2: the index was not taken for the first kernel's"; break; }
            grep -aqF 'defined again over the same floors' "$log" || { why="boot 2: the index was not defined again"; break; }
            grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot 2 was not confirmed"; break; }
            efi_floor_files 2 || why="boot 2 left no floor of 2 in both files"
        done
        if [ "$late" = AFTER ]; then
            case "$why" in
                "boot 2: the pool was not seeded in the floor's minute") why="" ;;
                "") why="the canary kernel's late seed was not caught" ;;
                *) why="canary: $why" ;;
            esac
            [ -z "$why" ] && grep -aqF '[OTA] Boot marked good' "$ROW_DIR/boot2.log" && why="the canary kernel was confirmed without its floor"
        fi
        efi_tpm_verdict
    }
    # covers: CONFIG_ENTROPY_CPU_TEST_LATE_FLOOR test
    par -s "x86_64: a late seed after an update starts by itself" x86_floor_seed_row "x86_64: a late seed after an update starts by itself" FLOOR
    # covers: CONFIG_ENTROPY_CPU_TEST_LATE_AFTER test red
    par -s "x86_64: a late seed after an update, too late canary" x86_floor_seed_row "x86_64: a late seed after an update, too late canary" AFTER
    # A machine that does not start without its floor (Kconfig OTA_FLOOR_UNREADABLE_HALT, kernel/src/boot/floor_loss.rs), in
    # three boots of one disk: 1 with its TPM, 2 with the TPM taken out, 3 with it back. The image carries its own kernel, so
    # no loader could start the recovery slot instead: boot 2 says why and stops there, before the network.
    # First boot: not run when this was written.
    x86_floor_lost_row() {
        local label="$1" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk log n
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_OTA_FLOOR_TPM_NV=y \
            CONFIG_OTA_FLOOR_UNREADABLE_HALT=y CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 || return
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        par_ready
        for n in 1 2 3; do
            log="$ROW_DIR/boot$n.log"
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|\[OTA\] HALTED|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|no NV index is defined' 5 \
                "$([ "$n" = 2 ] && echo no-tpm)" || return
            [ -z "$why" ] || break
            if [ "$n" = 2 ]; then
                grep -aqF '[OTA] HALTED: the rollback floor is lost' "$log" || { why="boot 2 started without the TPM's floor"; break; }
                grep -aqE '\[SCHED\] Created|\[OTA\] Boot marked good' "$log" && { why="boot 2 went on after it said that it stopped"; break; }
            else
                grep -aqF '[OTA] HALTED' "$log" && { why="boot $n stopped with its TPM there"; break; }
                grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot $n was not confirmed"; break; }
            fi
        done
        efi_tpm_verdict
    }
    par -s "x86_64: no start without the TPM's floor" x86_floor_lost_row "x86_64: no start without the TPM's floor"
    # The TPM's state deleted (a new copy of the gate's saved state, with no index, in its place) under a volume that has
    # started (kernel/src/boot/tpm.rs `settle_floors`), where a lost floor refuses updates, in three boots.
    #   1: the factory disk and a new TPM: the index is defined, no loss is named, and the boot is confirmed;
    #   2: the same disk, the TPM's state deleted: the index is named as gone, updates are refused, it is not defined again;
    #   3: the canary: the state deleted again, under the factory disk. That is a new machine, so the check of boot 2 must
    #      fail on it, and the index is defined.
    # `VOLUME` is boots 1 and 2 of a build that starts and goes by the volume's floor (OTA_FLOOR_UNREADABLE_VOLUME): the loss is
    # named, no update is refused for it, and the index is defined again.
    # By hand, the mutant floor-gone-unsettled (every volume counts as new) must turn boot 2 red.
    # First boot: not run when this was written.
    x86_floor_gone_row() { # x86_floor_gone_row <label> [VOLUME]
        local label="$1" choice=CONFIG_OTA_FLOOR_UNREADABLE_REFUSE=y tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk index log n
        [ "${2:-}" != VOLUME ] || choice=CONFIG_OTA_FLOOR_UNREADABLE_VOLUME=y
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_OTA_FLOOR_TPM_NV=y \
            "$choice" CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 || return
        index="$(sed -n 's/^pub const FLOOR_ANCHOR_INDEX: u32 = \(0x[0-9A-Fa-f_]*\);.*/\1/p' "$REPO_ROOT/crates/drivers/tpm/src/tpm.rs" | tr -d _)"
        [ -n "$index" ] || { bad; echo "      no FLOOR_ANCHOR_INDEX in crates/drivers/tpm/src/tpm.rs"; return; }
        floor_gone_seen() { # floor_gone_seen <log>: the loss is named, costs the updates, and nothing defined the index
            grep -aF "[TPM] floor index $index is gone, and this volume is not a new one" "$1" | grep -qF 'and takes no update' \
                && ! grep -aqF "[TPM] OTA floor anchor: NV index $index" "$1"
        }
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        par_ready
        for n in 1 2 3; do
            log="$ROW_DIR/boot$n.log"
            [ "$n" = 1 ] || tpm_state_new "$tdir" || { why="boot $n: $TPM_WHY"; break; }
            [ "$n" = 3 ] && cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|no NV index is defined' 5 || return
            [ -z "$why" ] || break
            if [ "$n" = 2 ] && [ "${2:-}" = VOLUME ]; then
                floor_gone_seen "$log" && { why="boot 2: updates are refused in a build that goes by the volume's floor"; break; }
                grep -aqF "[TPM] floor index $index is gone, and this volume is not a new one" "$log" || { why="boot 2: the loss was not named"; break; }
                grep -aqF 'and takes no update' "$log" && { why="boot 2: updates are refused in a build that goes by the volume's floor"; break; }
                grep -aqF "[TPM] OTA floor anchor: NV index $index" "$log" || why="boot 2: the index was not defined again"
                break
            fi
            if [ "$n" = 2 ]; then
                floor_gone_seen "$log" || { why="boot 2: the deleted TPM state was not taken for a lost floor"; break; }
                continue
            fi
            floor_gone_seen "$log" && { why="boot $n: a new volume passes the check for a lost floor: the row does not discriminate"; break; }
            grep -aqF 'is gone, and this volume is not a new one' "$log" && { why="boot $n: a loss was named on a new volume"; break; }
            grep -aqF "[TPM] OTA floor anchor: NV index $index" "$log" || { why="boot $n: the index was not defined on a new volume"; break; }
            grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot $n was not confirmed"; break; }
        done
        efi_tpm_verdict
    }
    # covers: CONFIG_OTA_FLOOR_UNREADABLE_REFUSE boot
    par -s "x86_64: TPM state deleted under a started volume" x86_floor_gone_row "x86_64: TPM state deleted under a started volume"
    # covers: CONFIG_OTA_FLOOR_UNREADABLE_VOLUME boot
    # covers: CONFIG_OTA_FLOOR_UNREADABLE_REFUSE red
    par -s "x86_64: TPM state deleted, updates go on canary" x86_floor_gone_row "x86_64: TPM state deleted, updates go on canary" VOLUME
    # A disk installed again from a delivered image (tools/sign/delivered_set.py) on a machine whose TPM holds the epoch floor, in
    # three boots, each over an image written whole:
    #   1: the image of epoch 2 is confirmed, and the TPM's floor is 2;
    #   2: the same image again starts over that floor and is confirmed;
    #   3: the image of epoch 1, the same kernel and files, is refused for its epoch.
    # First boot: not run when this was written.
    x86_reinstalled_image_row() {
        local label="$1" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk log n epoch
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_OTA_SIG_MANDATORY=y CONFIG_OTA_FLOOR_TPM_NV=y \
            CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 || return
        "${mk[@]}" SYSTEM_EPOCH=2 system-set efi-disk >>"$ROW_DIR/make.log" 2>&1 && cp "$volume" "$ROW_DIR/newer.img" \
            || { bad; echo "      no image of epoch 2: $ROW_DIR/make.log"; return; }
        par_ready
        for n in 1 2 3; do
            log="$ROW_DIR/boot$n.log"; epoch=2; [ "$n" = 3 ] && epoch=1
            if [ "$n" = 3 ]; then cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"; else cp "$ROW_DIR/newer.img" "$ROW_DIR/disk.img"; fi
            efi_tpm_boot "$n" '\[OTA\] Boot marked good|\[SECURE-BOOT\] FATAL|KERNEL PANIC|\[X86-TRAP\]|no NV index is defined' 10 || return
            [ -z "$why" ] || break
            grep -aqF "[OTA] System set of slot A (epoch $epoch) in force" "$log" || { why="boot $n: slot A has no set of epoch $epoch"; break; }
            [ "$n" = 1 ] || grep -aqF "holds epoch 2" "$log" || { why="boot $n: the TPM does not hold a floor of 2"; break; }
            if [ "$n" = 3 ]; then
                grep -aqF "below the anti-rollback floor" "$log" || why="boot 3: the older image was not refused for its epoch"
                grep -aqF "[SECURE-BOOT] START ENDED: this system is too old." "$log" || why="${why:-boot 3: nobody is told what to do}"
                grep -aqF '[OTA] Boot marked good' "$log" && why="boot 3: the older image was confirmed"
                break
            fi
            grep -aqF '[OTA] Boot marked good (slot=A)' "$log" || { why="boot $n was not confirmed"; break; }
        done
        rm -f "${ROW_DIR:?}/newer.img"
        efi_tpm_verdict
    }
    par -s "x86_64: image installed again over the TPM's epoch" x86_reinstalled_image_row "x86_64: image installed again over the TPM's epoch"
    # The TPM keystore root under the approval the image build signs with the TEST key (tools/sign/tpm_approval.py), with
    # the signed loader list enforced (KEYSTORE_TPM_BOOT_CODE), in three boots.
    #   1: the TPM is new: the root is made;
    #   2: it opens again after a reset;
    #   3: the same kernel, volume and TPM with an approval of another loader, by the same key: no root, and the boot says why.
    # First boot: not run when this was written.
    x86_tpm_approval_row() {
        local label="$1" tdir="$ROW_DIR/swtpm.state" why="" code vars volume mk key n log tool="$REPO_ROOT/tools/sign/tpm_approval.py"
        local other="$ROW_DIR/other.efi" elf loader refused="[KEYS] TPM root: the boot code in PCR 4 is not all in the release's signed list (strict=true)"
        key="$(python3 "$tool" pubkey --test)" || { printf "  %-26s" "${label}..."; bad; echo "      no TEST key"; return; }
        efi_tpm_system CONFIG_SECURE_BOOT_ENFORCED=y CONFIG_KEYSTORE_TPM_CHAIN=y CONFIG_KEYSTORE_TPM_NV_PCRS=0x90 \
            CONFIG_KEYSTORE_TPM_NV_AUTHORIZE=y CONFIG_KEYSTORE_TPM_BOOT_CODE=y "CONFIG_KEYSTORE_TPM_POLICY_KEY=\"$key\"" || return
        mdir -i "$ROW_DIR/factory.img@@1M" ::KERN_A.TPL >/dev/null 2>&1 || { bad; echo "      the build left no KERN_A.TPL"; return; }
        elf="$("${mk[@]}" -s print-KERNEL_ELF)" && loader="$("${mk[@]}" -s print-X86_EFI_IMG)" && cp "$loader" "$other" \
            && printf 'another loader' >>"$other" \
            && python3 "$tool" build --kconfig "$("${mk[@]}" -s print-SYSTEM_KCONFIG)" --elf "$elf" --loader "$other" \
                --request "$ROW_DIR/request" -o "$ROW_DIR/other.tpl" >>"$ROW_DIR/make.log" 2>&1 \
            || { bad; echo "      no approval of another loader: $ROW_DIR/make.log"; return; }
        cp "$ROW_DIR/factory.img" "$ROW_DIR/disk.img"
        par_ready
        for n in 1 2 3; do
            log="$ROW_DIR/boot$n.log"
            [ "$n" = 3 ] && ! mcopy -o -i "$ROW_DIR/disk.img@@1M" "$ROW_DIR/other.tpl" ::KERN_A.TPL 2>/dev/null \
                && { why="the volume takes no KERN_A.TPL"; break; }
            efi_tpm_boot "$n" '\[KEYS\] roots:|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]' 1 "$([ "$n" = 3 ] || echo read)" || return
            [ -z "$why" ] || break
            if [ "$n" = 3 ]; then
                grep -aqF "$refused" "$log" || why="boot 3: the other loader's approval was not refused for its list"
                grep -aqE '\[KEYS\] roots: .*tpm_nv no,' "$log" || why="boot 3: the root opened under an approval of another loader"
                break
            fi
            grep -aqF 'the tpm_nv backend has its root' "$log" && grep -aqE '\[KEYS\] roots: .*tpm_nv (kernel|vaulted),' "$log" \
                || { why="boot $n: no TPM root: $(grep -aE '\[KEYS\] TPM' "$log" | sed -n 1p)"; break; }
            grep -aqF "[KEYS] TPM root: the boot code in PCR 4" "$log" && { why="boot $n: the signed loader was not known"; break; }
        done
        efi_tpm_verdict
    }
    par -s "x86_64: TPM root under the release's approval" x86_tpm_approval_row "x86_64: TPM root under the release's approval"
} # gate rows

# gate-slot: usb_limits_row 205
gate_rows_pkg_base_admission() {
host_job mutant_row "azpkg: demo base refused canary" pkg-demo-base
host_job mutant_row "tpm signer: wrong key canary" tpm-signer-key-unchecked
host_job mutant_row "tpm signer: missing loader canary" tpm-signer-loader-missing
host_job mutant_row "tpm signer: extra loader canary" tpm-signer-loader-extra
host_job mutant_row "tpm signer: old version canary" tpm-signer-old-version
host_job mutant_row "tpm signer: epoch canary" tpm-signer-epoch-taken
host_job mutant_row "tpm signer: other kernel canary" tpm-signer-image-unchecked
host_job mutant_row "tpm signer: loader list signature canary" tpm-signer-list-unsigned
host_job mutant_row "tpm signer: stale image id canary" tpm-signer-stale-image-id
host_job mutant_row "tpm signer: loader checksum canary" tpm-signer-checksum-hashed
host_job mutant_row "tpm signer: loader certificates canary" tpm-signer-certificates-hashed
host_job mutant_row "tpm signer: TEST key in a release canary" tpm-signer-test-key-release
host_job mutant_row "tpm signer: release without approval canary" tpm-signer-release-unsigned
host_job mutant_row "tpm signer: approval of an earlier build canary" tpm-signer-stale-output
host_job mutant_row "tpm signer: strict board without loaders canary" tpm-signer-no-loader-strict
host_job mutant_row "azpkg: admission detail lost canary" pkg-admission-detail
pkgd_recipe_row() { # <label>
    printf "  %-26s" "$1..."
    if logged python3 tools/lint/pkgd_recipe_lint.py; then ok; else bad; fi
}
host_job pkgd_recipe_row "azpkg: installer built as its kernel"
# The installer of a release configuration, in an out dir of its own: refused with no key and with the test key, built
# with the named one, which it embeds. Canary (by hand): image_test_key in mk/userspace.mk always true.
pkgd_release_row() { # <label> <isa>
    local isa="$2" sub="$AZOS_OUT/pkgd-release-$2" cfg elf out why=""
    printf "  %-26s" "$1..."
    cfg="$sub/release.config"; elf="$sub/build/pkgd.elf"
    [ "$isa" = riscv64 ] || elf="$sub/build/$isa/pkgd.elf"
    mkdir -p "$sub/build"
    if ! { python3 tools/build/gen_defconfigs.py --print "generic-sbc-$isa+qemu" >"$cfg" \
           && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 && grep -qx 'CONFIG_BUILD_TYPE_RELEASE=y' "$cfg"; }; then
        bad; echo "      no release configuration for $isa"; return
    fi
    if out="$(env -u TOPOLOGY_PUBKEY_PATH AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" make "$elf" 2>&1)"; then
        why="it was built with no key"
    elif ! printf '%s\n' "$out" | qgrep -aq "refusing: no topology/config key"; then
        why="with no key it failed, but not with the refusal"
    elif out="$(AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" TOPOLOGY_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_pub.bin" make "$elf" 2>&1)"; then
        why="it was built with the test key"
    elif ! printf '%s\n' "$out" | qgrep -aq "names the TEST key"; then
        why="with the test key it failed, but not with the refusal"
    elif ! AZOS_OUT="$sub" KCONFIG_CONFIG="$cfg" TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" logged make "$elf"; then
        why="it does not build with the named key"
    elif ! out="$(python3 tools/sign/check_board_keys.py elf "$GATE_RELEASE_PUB" tools/keys/test_pub.bin "$elf" 2>&1)"; then
        why="$out"
    fi
    rm -rf "${sub:?}"
    if [ -z "$why" ]; then ok; else bad; echo "      the $isa release installer: $why"; fi
}
host_job pkgd_release_row "azpkg: release installer (riscv64)" riscv64
host_job pkgd_release_row "azpkg: release installer (aarch64)" aarch64
host_job pkgd_release_row "azpkg: release installer (x86_64)" x86_64
} # gate rows

# gate-slot: usb_limits_row 210
gate_rows_package_call_past_the_ceiling_canary() {
host_job mutant_row "package: a call past the ceiling admitted canary" package-profile-past-ceiling
host_job mutant_row "exec: package set picks its row canary" exec-set-own-row
host_job mutant_row "exec: a twin with other calls canary" exec-twin-other-calls
} # gate rows

# gate-slot: usb_limits_row 371
gate_rows_pkg_volume() {
host_job opt_host_row "azpkg: volume is the installer's alone" topology-tests CONFIG_PKG_VOLUME=y "package_volume_is_the_installers_alone small_package_fits"
host_job preset_host_row "azpkg: volume alone (desktop)" topology-tests desktop-desktop-riscv64-dev+qemu+gui CONFIG_PKG_VOLUME=y package_volume_is_the_installers_alone
host_job preset_host_row "console: locked desktop resolves only" topology-tests desktop-desktop-riscv64-dev+qemu+gui CONFIG_CONSOLE_LOCKDOWN=y locked_console_only_resolves
host_job preset_host_row "console: locked desktop powers off" topology-tests desktop-desktop-riscv64-dev+qemu+gui CONFIG_CONSOLE_LOGIN=y the_power_tool_row_holds_power_write_only_and_the_shell_may_launch_it
host_job mutant_row "console: another net operation canary" locked-net-other-op
host_job mutant_row "console: locked power tool takes all canary" locked-power-takes-all
host_job preset_host_row "azpkg: volume alone (server)" topology-tests server-server-riscv64-dev+qemu CONFIG_PKG_VOLUME=y package_volume_is_the_installers_alone
host_job preset_host_row "azpkg: source alone (SSH admin)" topology-tests server-server-riscv64-dev+qemu CONFIG_SSHD_ADMIN_TOOLS=y package_source_is_installers_alone
host_job mutant_row "azpkg: file tools hold its folder canary" pkg-source-tools-tree
host_job mutant_row "azpkg: a tree above changes source canary" pkg-source-tree-above
host_job opt_host_row "azpkg: installer holds two directories" topology-tests CONFIG_PKG_VOLUME=y narrowed_rows_hold_their_dir
host_job mutant_row "azpkg: volume has no name canary" pkg-volume-has-no-name
host_job mutant_row "azpkg: first of two volumes canary" pkg-volume-first-of-two
host_job mutant_row "azpkg: list reads unsigned metadata canary" pkg-listed-unverified-meta
} # gate rows

# gate-slot: x86_panic_splice_row 30
gate_rows_x86_64_pkg_outdated_and_upgrade() {
    # covers: cmd:azpkg good
    par "x86_64: azpkg outdated and upgrade" pkgup_row x86_64 upgrade
} # gate rows

# gate-slot: pkgup_row 30
gate_rows_pkgtrial_row() {
# A package through bad boots and through cuts, on the device of the update rows (`pkgup_volume`).
#
#   <isa>: package upgrade rolls back after bad boots   the old version installed, applied and confirmed; then upgraded, and
#                          two boots die once the new one is applied. The next boot, the last the slot has, puts the old
#                          version back and starts it, and is confirmed: the machine is not left in safe mode
#   <isa>: package survives a power cut   the machine dies while the package is fetched, at three moments, and once more
#                          while a boot applies it. The volume opens every time, the package is whole or not there, and the
#                          first start after a confirmed boot applies and starts it
#
# QEMU is killed: what the guest wrote is on the host's file. The writes a disk loses with its cache are the host suite's
# (`power_cut_at_any_device_write_of_an_apply_leaves_the_old_volume_or_the_whole_apply`).
# Written without a QEMU run: `CI_PKGUP=1` runs them, as it does the update rows.
pkgtrial_device() { # pkgtrial_device <isa> <work>: the kernel, the volume and the repository; why not, when there is none
    local isa="$1" work="$2" vol
    mkdir -p "$work/tftp"
    case "$isa" in
        riscv64) vol=$AZOS_OUT/build/disk-sh.img; kbuild "qemu,CONFIG_PKG_VOLUME=y" && cp "$KERNEL" "$work/kernel" ;;
        aarch64) vol=$AZOS_OUT/build/disk-aarch64-sh.img; a64_kbuild "qemu,CONFIG_PKG_VOLUME=y" && cp "$A64_IMG" "$work/kernel" ;;
        *)       vol=$AZOS_OUT/build/disk-x86_64.img; x86_kbuild "CONFIG_PKG_VOLUME=y" "$work/kernel" ;;
    esac || { bad; echo "      the $isa kernel did not build"; return 1; }
    PKGUP_SELECT="CONFIG_PKG_VOLUME=y"
    if ! { row_disk "$vol" "$work/disk.img" && pkgup_volume "$isa" "$work/disk.img" "$work"; } >"$work/prepare.log" 2>&1; then
        bad; echo "      could not prepare the volume and the repository ($work/prepare.log)"; tail -5 "$work/prepare.log"; return 1
    fi
}
pkgtrial_boot() { # pkgtrial_boot <isa> <work> <n> <ERE> <seconds>: start boot n, its console on fd 9, and wait for the ERE
    OTABUN_LOG="$2/boot$3.log"
    mkfifo "$2/in$3.fifo" && otabun_qemu "$1" "$2/kernel" "$2/disk.img" "$OTABUN_LOG" "$2/in$3.fifo" "$2/tftp" || return 1
    exec 9>"$2/in$3.fifo"
    otae2e_wait "$OTABUN_LOG" "$4" "$5"
}
pkgtrial_cut() { # the machine dies now
    exec 9>&-
    kill -9 "$OTAE2E_PID" 2>/dev/null; wait "$OTAE2E_PID" 2>/dev/null; OTAE2E_PID=""
}
pkgtrial_up() { # the shell, the installer and the boot's confirmation
    otae2e_wait "$OTABUN_LOG" 'azos\$ ' 150 && otae2e_wait "$OTABUN_LOG" '\[pkgd\] AzOS package installer' 90 \
      && otae2e_wait "$OTABUN_LOG" '\[OTA\] Boot marked good' 300
}
pkgtrial_rollback_judge() { # <first bad boot's log> <second's> <the boot after>: why the row fails, nothing when it does not
    if otae2e_trap "$@"; then echo "a boot stopped"
    elif ! grep -aqE '\[PKG\] 1 package\(s\) applied: .* on trial until the boot is confirmed' "$1"; then echo "the upgrade was not applied on trial"
    elif ! grep -aqF 'not confirmed yet (1 unconfirmed boot(s))' "$2"; then echo "the second bad boot did not find the trial"
    elif ! grep -aqF 'rolled back (Unconfirmed): APPS/ restored, 1 package(s) removed' "$3"; then echo "the upgrade was not rolled back"
    elif grep -aqF '[RECOVERY] armed' "$3"; then echo "the package is gone and the machine is in safe mode"
    elif ! grep -aqF '[PKG] 1 package(s) applied' "$3" || ! grep -aqF '[compmgr] start PKGHELLO.ELF' "$3"; then echo "the old version did not come back"
    elif ! grep -aqF '[OTA] Boot marked good' "$3"; then echo "the boot without the upgrade was not confirmed"
    elif ! grep -aqE 'pkg-hello +1\.0\.0 ' "$3" || grep -aqE 'pkg-hello +2\.0\.0 ' "$3"; then echo "azpkg list does not name the old version alone"; fi
}
pkgtrial_cut_judge() { # <last boot's log> <every other log..>: why the row fails, nothing when it does not
    if otae2e_trap "$@"; then echo "a boot stopped"
    elif grep -ahE '\[PKG\] .*cannot be (opened|read)|no package volume mounted' "$@" | grep -q .; then echo "the volume did not open after a cut"
    elif ! grep -aqF '[PKG] 1 package(s) applied' "$1" || ! grep -aqF '[compmgr] start PKGHELLO.ELF' "$1"; then echo "the package is not applied after the cuts"
    elif ! grep -aqF '[OTA] Boot marked good' "$1"; then echo "the boot after the cuts was not confirmed"; fi
}
pkgtrial_end() { # pkgtrial_end <why> <work>: the verdict, the boots' lines about packages when it is a red one
    if [ -z "$1" ]; then ok; rm -rf "${2:?}"; return; fi
    bad; echo "      $1"
    grep -ahE '\[PKG\]|\[RECOVERY\] armed|refused|PANIC|FATAL' "$2"/boot*.log | tr -d '\r' | sed -n '1,16p' | sed 's/^/        /'
    echo "      logs kept: $2"
}
pkgtrial_rollback_row() { # pkgtrial_rollback_row <isa>
    local isa="$1" label="$1: package upgrade rolls back after bad boots" why="" work="$ROW_DIR/pkgtrial" n
    printf "  %-26s" "${label}..."
    pkgtrial_device "$isa" "$work" || return
    par_ready
    if ! pkgtrial_boot "$isa" "$work" 1 'azos\$ ' 150 || ! pkgtrial_up || ! otabun_cmd "azpkg fetch" 'installed: package' 60; then
        why="boot 1: the old version was not installed"
    fi
    pkgtrial_cut
    if [ -z "$why" ] && { ! pkgtrial_boot "$isa" "$work" 2 '\[PKG\] 1 package\(s\) applied' 150 || ! pkgtrial_up \
                          || ! otabun_cmd "azpkg upgrade --all" 'upgraded pkg-hello 1\.0\.0 -> 2\.0\.0' 90; }; then
        why="boot 2: the old version was not applied, confirmed and upgraded"
    fi
    pkgtrial_cut
    for n in 3 4; do
        [ -z "$why" ] || break
        pkgtrial_boot "$isa" "$work" "$n" '\[PKG\] [0-9]+ package\(s\) applied' 150 || why="boot $n said nothing of the package"
        pkgtrial_cut
    done
    if [ -z "$why" ]; then
        pkgtrial_boot "$isa" "$work" 5 'azos\$ |\[RECOVERY\] armed' 150 && ! grep -aqF '[RECOVERY] armed' "$OTABUN_LOG" && pkgtrial_up \
          && otabun_cmd "azpkg list" 'pkg-hello +[0-9.]+ ' 60
        pkgtrial_cut
        why="$(pkgtrial_rollback_judge "$work/boot3.log" "$work/boot4.log" "$work/boot5.log")"
    fi
    pkgtrial_end "$why" "$work"
}
pkgtrial_cut_row() { # pkgtrial_cut_row <isa>
    local isa="$1" label="$1: package survives a power cut" why="" work="$ROW_DIR/pkgcut" n=0 wait
    printf "  %-26s" "${label}..."
    pkgtrial_device "$isa" "$work" || return
    par_ready
    # Each of these boots is confirmed before it dies, so none of them spends an attempt.
    for wait in 0.1 0.5 1.5 whole; do
        n=$((n + 1))
        if ! pkgtrial_boot "$isa" "$work" "$n" 'azos\$ ' 150 || ! pkgtrial_up; then
            why="boot $n: the system did not come up"; pkgtrial_cut; break
        fi
        if [ "$wait" != whole ]; then
            otabun_type "azpkg fetch" 2>/dev/null; sleep "$wait"
        elif ! otabun_cmd "azpkg fetch" 'installed: package|refused: already staged' 60; then
            why="boot $n: the package was not installed after the cuts"
        fi
        pkgtrial_cut
        grep -aq 'installed: package' "$work/boot$n.log" && break
    done
    if [ -z "$why" ]; then
        n=$((n + 1))
        pkgtrial_boot "$isa" "$work" "$n" '\[BOOTCNT\]' 150 || why="boot $n never counted itself"
        sleep 0.3; pkgtrial_cut
    fi
    if [ -z "$why" ]; then
        # The first is confirmed; a package the cut kept out is applied by the second.
        for wait in confirmed applied; do
            n=$((n + 1))
            pkgtrial_boot "$isa" "$work" "$n" 'azos\$ ' 150 && pkgtrial_up
            pkgtrial_cut
        done
        why="$(pkgtrial_cut_judge "$work/boot$n.log" $(seq -f "$work/boot%g.log" 1 $((n - 1))))"
    fi
    pkgtrial_end "$why" "$work"
}
} # gate rows

# gate-slot: aarch64_package_removed_from_the_shell 20
gate_rows_aarch64_package_trial() {
    par "aarch64: package upgrade rolls back after bad boots" pkgtrial_rollback_row aarch64
    par "aarch64: package survives a power cut" pkgtrial_cut_row aarch64
} # gate rows

# gate-slot: riscv64_package_removed_from_the_shell 20
gate_rows_riscv64_package_trial() {
    par "riscv64: package upgrade rolls back after bad boots" pkgtrial_rollback_row riscv64
    par "riscv64: package survives a power cut" pkgtrial_cut_row riscv64
} # gate rows

# gate-slot: x86_package_trial 10
gate_rows_x86_64_package_trial() {
    par "x86_64: package removed from the shell" pkgup_row x86_64 remove
    par "x86_64: package removed from the shell, control" pkgup_row x86_64 keep
    par "x86_64: package upgrade rolls back after bad boots" pkgtrial_rollback_row x86_64
    par "x86_64: package survives a power cut" pkgtrial_cut_row x86_64
} # gate rows
