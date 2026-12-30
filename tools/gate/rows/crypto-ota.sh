# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: host_cfg_row 700
gate_rows_trap_expected_kernel_fault_model_crypto_ota() {
host_job mutant_row "signed version: metadata float accepted canary" signed-meta-float
host_job mutant_row "signed version: index rejects quoted minor canary" signed-index-bare-only
host_job mutant_row "entropy: jitter cycles dropped canary" jitter-cycles-dropped
} # gate rows

# gate-slot: crypto_source_lint_ratchet 10
gate_rows_crypto_source_lint_ratchet() {
# One source per crypto primitive (tools/lint/crypto_source_lint.py): outside
# crates/core/crypto no manifest declares a RustCrypto or dalek crate, no source
# names one and no file #[path]-includes azos_crypto's sources. Ratchet in
# tools/lint/crypto_source_lint.baseline; the row also runs the lint's canaries.
if ci_row_begin "crypto source lint (ratchet)"; then
printf "  %-26s" "crypto source lint (ratchet)..."
if csl_out="$(python3 "${REPO_ROOT}/tools/lint/crypto_source_lint.py" --self-test 2>&1)" \
   && csl_out="$(python3 "${REPO_ROOT}/tools/lint/crypto_source_lint.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$csl_out" | sed -n 1,10p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: board_volume_row 10
gate_rows_board_volume_row() {
board_volume_row() {
    local label="board: volume = topology"
    printf "  %-26s" "${label}..."
    local out
    rm -f $AZOS_OUT/build/disk-board.img $AZOS_OUT/build/disk-board.img.manifest $AZOS_OUT/build/board_manifest.txt $AZOS_OUT/build/board_elfs.list
    # A board volume never carries the test key: the board
    # builds its own ML service from a NAMED key. Two refusals first (no key;
    # the test key named by path), each bound to the line only the refusal
    # prints, then the positive build with a key that is not the test key. The
    # image's MLSRV.ELF is read back and checked by `tools/sign/check_board_keys.py`
    # (the recipe runs it): embeds no test key, hashes to the board table's row,
    # is not the QEMU build.
    mkdir -p $AZOS_OUT/build/board
    # A throwaway pair, not the test key: the board volume is signed with it and
    # `check_board_keys.py sigs` re-verifies every signature with the kernel's
    # own verifier built for the public half.
    python3 -c 'import os, sys; sys.path.insert(0, "tools/sign"); import check_board_keys as c; b = os.path.join(os.environ["AZOS_OUT"], "build", "board"); s = os.urandom(32); open(os.path.join(b, "gate_priv.bin"), "wb").write(s); open(os.path.join(b, "gate_pub.bin"), "wb").write(c.derive_public(s))'
    local gate_keys="TOPOLOGY_PUBKEY_PATH=$AZOS_OUT/build/board/gate_pub.bin TOPOLOGY_PRIVKEY_PATH=$AZOS_OUT/build/board/gate_priv.bin"
    # The gate exports the test key for every other build (line ~39): the
    # no-key case must not inherit it.
    out="$(env -u TOPOLOGY_PUBKEY_PATH -u TOPOLOGY_PRIVKEY_PATH make $AZOS_OUT/build/board/mlsrv.elf DEV_KEYS=1 2>&1)" \
        && { bad; echo "      a board ML service built with DEV_KEYS=1 and no named key"; return; }
    printf '%s\n' "$out" | qgrep -aq "refusing: no topology/config key" \
        || { bad; echo "      DEV_KEYS=1 board build failed, but not with the no-key refusal"; return; }
    out="$(make $AZOS_OUT/build/board/mlsrv.elf TOPOLOGY_PUBKEY_PATH=tools/keys/test_pub.bin 2>&1)" \
        && { bad; echo "      a board ML service built with the test key named by path"; return; }
    printf '%s\n' "$out" | qgrep -aq "names the TEST key" \
        || { bad; echo "      test-key board build failed, but not with the test-key refusal"; return; }
    out="$(make $AZOS_OUT/build/disk-board.img TOPOLOGY_PUBKEY_PATH="$AZOS_OUT/build/board/gate_pub.bin" TOPOLOGY_PRIVKEY_PATH=tools/keys/test_priv.bin 2>&1)" \
        && { bad; echo "      a board volume was signed with the test private key"; return; }
    printf '%s\n' "$out" | qgrep -aq "is the test key\|TEST key" \
        || { bad; echo "      test-key signing failed, but not with the test-key refusal"; return; }
    # shellcheck disable=SC2086
    if ! out="$(make $AZOS_OUT/build/disk-board.img $gate_keys 2>&1)"; then
        bad; echo "      make $AZOS_OUT/build/disk-board.img failed:"
        printf '%s\n' "$out" | grep -aE "ORPHAN|disagree|Error|error|check_board_keys" | sed 's|^|        |'
        return
    fi
    # The volume's own manifest (its .config's topology), not the workspace
    # config's board_manifest.txt.
    local vman=$AZOS_OUT/build/disk-board.img.manifest
    if [ ! -s $vman ] || ! grep -aq "\.ELF" $vman; then
        bad; echo "      $vman is empty — the topology declares no board service"
        return
    fi
    # Manifest lines are `NAME.ELF=build/path.elf`; mdir prints the 8.3 stem
    # and the long name, so match the NAME before `=` with its `.ELF` dropped.
    local missing="" line name stem
    while read -r line; do
        [ -n "$line" ] || continue
        name="${line%%=*}"; stem="${name%.ELF}"
        if ! mdir -i $AZOS_OUT/build/disk-board.img ::/ 2>/dev/null | qgrep -aqi "$stem"; then
            missing="$missing $name"
        fi
    done < $vman
    if [ -n "$missing" ]; then
        bad; echo "      manifest entries not on the built image:$missing"
        return
    fi
    printf '%s\n' "$out" | qgrep -aq "^CONFIG.SIG verified" \
        && printf '%s\n' "$out" | qgrep -aq "^BEHAVIOR.MBL verified" \
        && printf '%s\n' "$out" | qgrep -aq "^POLICY.GGF verified" \
        && printf '%s\n' "$out" | qgrep -aq "^CAPS.TOM/SCHED.TOM verified, bound (counter Some(1))" \
        || { bad; echo "      the board volume's signatures (CONFIG, model data, topology) were not verified under the board key"; return; }
    ok
}
ci_row "board: volume = topology" board_volume_row
} # gate rows

# gate-slot: topology_key_row 30
gate_rows_prod_key_script_row() {
# tools/sign/check_prod_key.sh, which `make vf2/k1/rpi5/build-fleet` run on the
# fleet update key of a release image: a usable key passes; a missing file, a
# short one and the all-zero key are each refused. The row is wired to nothing
# else, so it fails when the script stops telling them apart.
prod_key_script_row() {
    printf "  %-26s" "ota key: check_prod_key.sh..."
    local d why="" f; d="$(mktemp -d)"
    python3 -c "import os,sys; open(sys.argv[1],'wb').write(os.urandom(32)); open(sys.argv[2],'wb').write(bytes(32)); open(sys.argv[3],'wb').write(b'abc')" "$d/good" "$d/zero" "$d/short"
    bash "$REPO_ROOT/tools/sign/check_prod_key.sh" "$d/good" >/dev/null 2>&1 || why="a usable key was refused"
    for f in zero short missing; do
        [ -z "$why" ] || break
        if bash "$REPO_ROOT/tools/sign/check_prod_key.sh" "$d/$f" >/dev/null 2>&1; then why="the $f key was accepted"; fi
    done
    rm -rf "$d"
    if [ -z "$why" ]; then ok; else bad; echo "      $why"; fi
}
ci_row "ota key: check_prod_key.sh" prod_key_script_row
} # gate rows

# gate-slot: host_cfg_row 630
gate_rows_process_random_bench_row() {
process_random_bench_row() {
    local out
    printf "  %-26s" "${1}..."
    if host_cargo out "$REPO_ROOT/tests/host/crypto-tests" test --release --lib -- --ignored --nocapture --exact rng_bench::rng_bench &&
       printf '%s\n' "$out" | qgrep -qF 'test result: ok. 1 passed;'; then
        ok; printf '%s\n' "$out" | sed -n '/^bytes\/call /p; /^[ ]*[0-9][0-9]* |/p'
    else
        bad; printf '%s\n' "$out" | tail -6
    fi
}
host_job process_random_bench_row "bench: process random slot and rekey"
} # gate rows

# gate-slot: host_cfg_row 680
gate_rows_crypto_jitter_credit_canary() {
host_job mutant_row "sha256: hook in programs canary" sha256-hook-in-programs
host_job mutant_row "crypto: jitter credit canary" jitter-no-credit
host_job mutant_row "ecdh: stack left unscrubbed canary" ecdh-no-stack-scrub
host_job mutant_row "stack frame tests skipped when optimised canary" opt-level-cfg-always
host_job mutant_row "ecdh: refusal keeps the earlier secret canary" ecdh-refusal-keeps-secret
host_job mutant_row "ecdh: drop keeps the secret canary" ecdh-drop-keeps-secret
host_job mutant_row "ecdh: scalar range unchecked canary" ecdh-scalar-unchecked
host_job mutant_row "ecdh: peer point unchecked canary" ecdh-peer-unchecked
# On a disk of 4 KiB blocks the backup GPT, or a bare volume, is counted in sectors and looks clear of the records.
host_job mutant_row "crypto: records tail 4Kn gpt canary" seed-tail-gpt-sectors
host_job mutant_row "crypto: records tail 4Kn volume canary" seed-tail-fat-sectors
} # gate rows

# gate-slot: host_cfg_row 685
gate_rows_nic_mac_canaries() {
# A NIC without an address: never one shared by two boards or two NICs, never a group address, never one from an unseeded pool.
host_job mutant_row "nic mac: constant canary" nic-mac-constant
host_job mutant_row "nic mac: unkeyed canary" nic-mac-unkeyed
host_job mutant_row "nic mac: one per board canary" nic-mac-one-per-board
host_job mutant_row "nic mac: group bit canary" nic-mac-group-bit
host_job mutant_row "nic mac: unseeded draw canary" nic-mac-unseeded-draw
host_job mutant_row "nic mac: invented address canary" nic-mac-dwmac-invented
host_job mutant_row "nic mac: lost at a reset canary" nic-mac-given-forgotten
host_job mutant_row "nic mac: unfinished reset canary" nic-mac-reset-unfinished
} # gate rows

# gate-slot: host_cfg_row 690
gate_rows_unseeded_keygen_canary() {
host_job host_canary_row "crypto: unseeded keygen canary" crypto-tests unseeded-keygen-allowed-canary unseeded_keygen_stays_refused
host_job host_canary_row "keys: unseeded keygen canary" syscall-tests unseeded-keygen-allowed-canary a_backend_without_a_root_is_not_ready
host_job mutant_row "entropy: held source never held canary" held-waits-never
host_job mutant_row "entropy: held source one wait short canary" held-waits-one-short
} # gate rows

# gate-slot: host_cfg_row 870
gate_rows_seclog_dropped_record_canary() {
host_job host_canary_row "seclog: dropped record canary" seclog-tests canary-no-gap-check a_dropped_record_is_an_undeclared_gap
host_job host_canary_row "seclog: rewritten record canary" seclog-tests canary-no-chain-check a_rewritten_record_breaks_the_next_seal
host_job host_canary_row "seclog: tpm latch canary" seclog-tests canary-hw-latch pass_a_transient_tpm_refusal_is_retried_and_a_persistent_one_goes_advisory
host_job host_canary_row "seclog: sink claim canary" seclog-tests canary-sink-claim-unmarked pass_a_sink_loss_says_whether_the_sink_was_running
host_job host_canary_row "seclog: tpm readback canary" seclog-tests canary-extend-readback pass_an_extend_the_tpm_took_with_its_answer_lost_is_not_taken_again
host_job mutant_row "seclog: dropped seal published once canary" seclog-publish-once
host_job mutant_row "seclog: urgent seal waits for the period canary" seclog-urgent-waits-period
host_job mutant_row "seclog: urgent budget ignored canary" seclog-urgent-budget-ignored
host_job mutant_row "tpm: kernel measured by its text canary" tpm-image-text
host_job mutant_row "tpm: measurement method misnamed canary" tpm-image-how
host_job mutant_row "tpm: build id measured as the image canary" tpm-image-build
host_job host_canary_row "seclog: reordered pair canary" seclog-tests canary-no-order-check a_reordered_pair_is_reported
host_job host_canary_row "seclog: forged head canary" seclog-tests canary-no-anchor-check a_forged_head_breaks_the_link_to_the_next_boot
host_job host_canary_row "seclog: live anchor canary" seclog-tests canary-no-external-check tool_a_forgery_consistent_with_itself_is_refuted_by_the_live_tpm
host_job host_canary_row "seclog: unverified receipt canary" seclog-tests canary-receipts-all-chained tool_marks_missing_receipt_unverified
host_job host_canary_row "seclog: boot digest canary" seclog-tests canary-no-boot-digest-check edited_digest_is_evidence
# The format's versions (seclog-tests compat.rs): a later minor's class, kind
# and trailing bytes fold and its seal verifies, a trust claim the verifier
# does not know is refused, a line of another major is refused by name.
host_job host_canary_row "seclog: later minor canary" seclog-tests canary-unknown-refused compat_a_later_minor_folds_what_it_adds_and_its_seal_verifies
host_job host_canary_row "seclog: unknown trust canary" seclog-tests canary-trust-claim-skipped compat_a_trust_claim_this_verifier_does_not_know_is_refused
host_job host_canary_row "seclog: later major canary" seclog-tests canary-any-major compat_a_line_of_a_later_major_is_refused_by_name
host_job host_canary_row "seclog: class 31 canary" seclog-tests canary-classes-known-only compat_class_31_round_trips
host_job host_canary_row "seclog: reserved classes canary" seclog-tests canary-classes-known-only compat_reserved_classes_are_opaque
host_job host_canary_row "seclog: backend 3 canary" seclog-tests canary-backend-3-unnamed compat_backend_3_is_named
} # gate rows

# gate-slot: pid_max_dt_row 510
gate_rows_crypto_key_erasure_canary() {
host_job host_canary_row "crypto: DMA stage canary" crypto-tests measure-dma-skipped-canary dma_posture_changes_cdi --test=measure_log
host_job host_canary_row "crypto: DMA counts canary" crypto-tests measure-counts-in-seal-canary counts_preserve_sealing --test=measure_log
# The fast-key-erasure generator behind every random draw: a draw must erase the key it came from and wipe its subkey.
host_job host_canary_row "crypto: key erasure canary" crypto-tests canary-key-kept draw_erases_its_source_key
host_job host_canary_row "crypto: subkey wipe canary" crypto-tests canary-subkey-kept a_dropped_subkey_is_wiped
} # gate rows

# gate-slot: opt_s_canary_row 10
gate_rows_opt_s_canary_row() {
opt_s_canary_row() { at_opt_level s host_canary_row "$@"; }
opt_s_group_row() { at_opt_level s host_group_row "$@"; }
opt_2_group_row() { at_opt_level 2 host_group_row "$@"; }
host_job opt_s_canary_row "crypto: block state wipe canary" crypto-tests canary-block-state-kept,canary-no-stack-scrub block_leaves_keyless_stack --test=crng_stack
host_job opt_s_group_row "crypto: generator stack at opt s" crypto-tests _stack
host_job opt_2_group_row "crypto: generator stack at opt 2" crypto-tests _stack
host_job host_canary_row "crypto: generator scrub canary" crypto-tests canary-no-stack-scrub stack_scrub_clears_call_residue --test=crng_stack
host_job host_canary_row "crypto: hybrid noise name canary" crypto-tests canary-noise-hybrid hybrid_protocol_name_is_refused --test=noise_handshakes
host_job host_canary_row "crypto: rsig kind canary" crypto-tests rsig-canary-kind-ignored a_signature_is_good_for_its_own_payload_kind_only
# The update key set (Kconfig KEY_ROTATION; crypto-tests keyset_tests, ota-tests
# trust_tests): a revoked key and a key below the epoch floor verify nothing, a record
# is the next in sequence and signed by a verifying key, the set is never left empty, and
# the volume's raise-only floor holds when the chain is cut. Each canary skips one rule
# and the named test, alone, goes red. The on build's tests (feature key-rotation) pass
# alone, the off build's run in the suite (the key is the embedded one whatever the
# volume holds), each with a canary of its own.
host_job host_canary_row "keyset: revoked canary" crypto-tests keyset-canary-revoked-accepted a_revoked_key_verifies_no_more_and_cannot_be_added_back
host_job host_canary_row "keyset: epoch canary" crypto-tests keyset-canary-epoch-ignored a_rotation_adds_the_new_key_and_retires_the_old
host_job host_canary_row "keyset: sequence canary" crypto-tests keyset-canary-seq-ignored a_record_is_the_next_in_sequence_and_signed_by_a_verifying_key
host_job host_canary_row "keyset: record signature canary" crypto-tests keyset-canary-record-signature a_replay_stops_at_the_first_bad_record_and_says_where_and_why
host_job host_canary_row "keyset: root-only canary" crypto-tests keyset-canary-root-only a_verifying_key_cannot_sign_a_record
host_job host_canary_row "keyset: last key canary" crypto-tests keyset-canary-last-key a_record_can_never_leave_no_verifying_key
host_job host_canary_row "keyset: cut chain canary" crypto-tests keyset-canary-bootmeta-floor a_cut_chain_keeps_the_floor_the_volume_remembers
# Keys name their algorithm (crypto-tests keystore_tests): id 0 is not read as Ed25519,
# a device key is never wrappable, and a device's signature leaves only once it verifies
# under the key enrolled. Each canary skips one rule and the named test goes red.
host_job host_canary_row "keystore: unnamed algorithm canary" crypto-tests key-alg-unnamed-canary an_unnamed_algorithm_is_refused_not_read_as_ed25519
host_job host_canary_row "keystore: wrappable device key canary" crypto-tests device-key-wrappable-canary a_device_key_is_never_wrappable
host_job host_canary_row "keystore: unverified device signature canary" crypto-tests device-signature-unverified-canary a_device_signature_that_does_not_verify_is_not_let_out
} # gate rows

# gate-slot: opt_s_canary_row 40
gate_rows_keyset_rotate_order_canary() {
host_job host_canary_row "keyset: rotate order canary" crypto-tests keyset-canary-rotate-order a_rotation_can_re_add_a_key_its_floor_drops_the_tombstone_of
host_job host_canary_row "keyset: spliced record canary" crypto-tests keyset-canary-prev-ignored a_record_spliced_from_another_chain_is_refused
host_job host_canary_row "keyset: reordered chain canary" crypto-tests keyset-canary-prev-ignored a_reordered_chain_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 60
gate_rows_keyset_key_role_canary() {
host_job host_canary_row "keyset: key role canary" crypto-tests keyset-canary-role-ignored each_role_verifies_its_own
# The genesis value binds the module key; a record of another layout is refused (crypto-tests keyset_tests).
host_job host_canary_row "keyset: genesis module canary" crypto-tests keyset-canary-genesis-module genesis_binds_the_module_key
host_job host_canary_row "keyset: record format canary" crypto-tests keyset-canary-format-ignored unknown_record_format_refused
host_job host_canary_row "keyset: genesis held key canary" crypto-tests keyset-canary-genesis-raw genesis_uses_held_module_key
} # gate rows

# gate-slot: opt_s_canary_row 80
gate_rows_keyset_record_tool_layout() {
# The record tool writes the layout the device reads, the hash link included (it checks the fixture crypto-tests reads).
if ci_row_begin "keyset: record tool layout"; then
printf "  %-26s" "keyset: record tool layout..."
if kt_out="$(python3 "${REPO_ROOT}/tools/sign/keyset_record.py" --self-test 2>&1)"; then ok
else bad; printf '%s\n' "$kt_out" | sed 's/^/      /'; fi
fi; ci_row_end
} # gate rows

# gate-slot: opt_s_canary_row 420
gate_rows_fuzz_seclog_replay_chain_canary() {
host_job host_canary_row "fuzz: seclog replay chain canary" seclog-tests canary-no-chain-check \
    the_seeds_keep_the_verdicts_of_what_they_are
host_job host_canary_row "fuzz: seclog replay anchor canary" seclog-tests canary-no-external-check \
    the_seeds_keep_the_verdicts_of_what_they_are
} # gate rows

# gate-slot: lazy_host_row 160
gate_rows_logind_credential_kept_canary() {
# logind: the credential is not overwritten after the kernel judged it; a grant the shell did
# not spend stays armed.
host_job host_canary_row "logind: credential kept canary" logind-tests logind-keep-credential-canary \
    the_credential_is_overwritten_whatever_the_verdict
host_job host_canary_row "logind: grant kept canary" logind-tests logind-keep-grant-canary \
    a_shell_that_does_not_start_leaves_no_grant_armed
# The first user of a device that has none.
host_job mutant_row "login: no user opens the console canary" first-user-opens-the-console
host_job mutant_row "login: first user with any code canary" first-user-any-code
host_job mutant_row "login: device code tried without end canary" first-user-code-unlimited
host_job mutant_row "login: first user not on the medium canary" first-user-unwritten
host_job mutant_row "login: unconfirmed first user logs in canary" first-user-unconfirmed-used
host_job mutant_row "login: busy records make a user canary" first-user-busy-not-said
host_job mutant_row "login: busy records a wrong code canary" logind-busy-is-refused
host_job mutant_row "login: no user is an open console canary" logind-first-user-is-open
host_job mutant_row "login: lost first user is nobody yet canary" first-user-lost-is-nobody
host_job mutant_row "login: no login service opens the console canary" console-open-without-login-service
host_job mutant_row "login: terminal drops the device code canary" termd-first-user-no-code
host_job mutant_row "time: recorder heartbeat counts a sleep canary" sink-silent-in-sleep
} # gate rows

# gate-slot: aead_link_enforced 10
gate_rows_aead_link_enforced() {
test_host_features "aead-link(enforced)" \
    "${REPO_ROOT}/tests/host/aead-link-tests" "enforced"
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 30
gate_rows_entropy_policy_row() {
    entropy_policy_row() { # <label> <closed|general|seeded>
        local mode="$2" posture=HARDENED closed=y rng=no log="$CI_LOG_DIR/entropy-policy-$2.log"
        local ENTSEED_RV_KERNEL="$CI_LOG_DIR/entropy-policy-$2.kernel"
        local disk="$CI_LOG_DIR/entropy-policy-$2.img" src="$AZOS_OUT/build/disk.img"
        local flags="qemu,net,CONFIG_ENTROPY_DT_SEED_OFF=y,CONFIG_ENTROPY_CPU_SOURCE_OFF=y"
        flags="$flags,CONFIG_ENTROPY_JITTER_SOURCE_OFF=y,CONFIG_ENTROPY_SEED_SOURCE_OFF=y"
        if [ "$mode" = general ]; then posture=GENERAL; closed=n; fi
        [ "$mode" = seeded ] && rng=yes
        flags="$flags,CONFIG_ENTROPY_UNSEEDED_FAIL_CLOSED=$closed"
        printf "  %-26s" "${1}..."
        mkdir -p "$CI_LOG_DIR"
        kbuild "$flags,CONFIG_SECURITY_$posture=y,CONFIG_ENTROPY_UNSEEDED_WAIT_MS=50" &&
            cp "$KERNEL" "$ENTSEED_RV_KERNEL" && row_disk "$src" "$disk" ||
            { bad; echo "      could not prepare $mode image"; return; }
        par_ready
        entseed_boot riscv64 "$disk" "$log" "$rng" 'Starting scheduler on boot CPU' 240 net
        entseed_log_sane "$log" "$mode" || return
        grep -aqF 'Starting scheduler on boot CPU' "$log" || { bad; echo "      boot incomplete: $log"; return; }
        local serial record
        serial="$(sed -n 's/.*flight recorder resuming at serial \([0-9][0-9]*\).*/\1/p' "$log" | head -1)"
        [ -n "$serial" ] && record="$(printf '::LOG/LOG%05d.BIN' "$serial")" &&
            mcopy -o -i "$disk" "$record" "$disk.rec" ||
            { bad; echo "      could not read this boot's flight recorder: $disk"; return; }
        if ! python3 - "$disk.rec" "$mode" <<'PYREC'
import struct, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
expected = {"closed": [1], "general": [0], "seeded": []}[sys.argv[2]]
decisions = [struct.unpack_from("<I", data, i + 16)[0] for i in range(16, len(data) - 31, 32)
             if data[i + 8] == 3 and data[i + 12:i + 14] == bytes((0x14, 2))]
sys.exit(0 if data.startswith(b"RBL1") and decisions == expected else 1)
PYREC
        then bad; echo "      incorrect degraded decision in $record: $disk.rec"; return; fi
        if [ "$mode" = seeded ]; then
            grep -aqF '[SEC] Stack canary drawn from the entropy pool' "$log" &&
                ! grep -aqF '[ENTROPY] DEGRADED' "$log" || { bad; echo "      seeded decision: $log"; return; }
        else
            grep -aqF '[ENTROPY] unseeded boot recorded durably' "$log" &&
                grep -aqF '[SEC] Stack canary drawn from the UNSEEDED pool' "$log" ||
                { bad; echo "      missing degraded record or weak canary: $log"; return; }
        fi
        if [ "$mode" = closed ]; then
            local elapsed
            elapsed="$(sed -n 's/.*DEGRADED: pool unseeded after \([0-9]*\) ms; network services off.*/\1/p' "$log")"
            [ "${elapsed:-0}" -ge 50 ] && [ "$elapsed" -lt 1500 ] && grep -aqF '[NET] off: entropy pool unseeded' "$log" &&
                ! grep -aqE '\[NET\] Stack ready|Created net-poll task|Auto-recv task created' "$log" ||
                { bad; echo "      deadline or network suppression: $log"; return; }
        else
            grep -aqF '[NET] Stack ready' "$log" && grep -aqF 'Created net-poll task' "$log" ||
                { bad; echo "      missing NIC or poller: $log"; return; }
        fi
        ok; rm -f "$disk" "$disk.rec" "$ENTSEED_RV_KERNEL" "$log"
    }
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 50
gate_rows_riscv64_entropy_deadline_disables_networking() {
    par "riscv64: entropy deadline disables networking" entropy_policy_row "riscv64: entropy deadline disables networking" closed
    par "riscv64: General allows unseeded networking" entropy_policy_row "riscv64: General allows unseeded networking" general
    par "riscv64: seeded boot allows networking" entropy_policy_row "riscv64: seeded boot allows networking" seeded
} # gate rows

# gate-slot: login_row 10
gate_rows_login_row() {
    login_row() { # login_row <label> <rv|arm> <serial|vkbd> <PASS|FAIL>
        local label="$1" isa="$2" via="$3" expect="$4" pass="correct horse"
        printf "  %-26s" "${label}..."
        local slug log fifo img kimg cfg work sock="" seed pub tisa verdict="" t0 pid
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/login-${slug}.log"; fifo="$CI_LOG_DIR/login-${slug}.fifo"
        img="$CI_LOG_DIR/login-${slug}.img"; kimg="$CI_LOG_DIR/login-${slug}-kernel"; work="$CI_LOG_DIR/login-${slug}.d"
        rm -rf "${work:?}"; mkdir -p "$CI_LOG_DIR" "$work"; rm -f "$log" "$fifo" "$img" "$kimg"
        cfg="$(login_cfg "$isa")" || { bad; echo "      could not make a config with CONSOLE_LOGIN on"; return; }
        if [ "$isa" = rv ]; then
            tisa=riscv64
            KCONFIG_CONFIG="$cfg" kbuild "qemu" || { bad; echo "      riscv64 kernel (console login) did not build"; return; }
            cp "$KERNEL" "$kimg"
            row_disk "$AZOS_OUT/build/disk-sh.img" "$img"
        else
            tisa=aarch64
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 kernel (console login) did not build"; return; }
            cp "$A64_IMG" "$kimg"
            row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$img"
        fi
        # The board seed of this copy (a link-key record in tail sector 0),
        # the topology that enrols alice for it.
        dd if=/dev/urandom of="$work/seed" bs=32 count=1 2>/dev/null \
            && python3 tools/sign/companion_pin_provision.py "$img" "$work/seed" \
            || { bad; echo "      could not write a board seed into the volume"; return; }
        seed="$(od -An -tx1 "$work/seed" | tr -d ' \n')"
        pub="$(login_enroll --seed "$seed" --user alice --id 1 --passphrase "$pass")" \
            || { bad; echo "      login_enroll failed"; return; }
        par_shared "make topo-volume" || return 1
        if ! make topo-volume TOPO_IMAGE="$img" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$cfg" TOPO_KCONFIG_AARCH64="$cfg" \
                >"$work/topo.log" 2>&1; then
            bad; echo "      make topo-volume failed; log kept: $work/topo.log"; return
        fi
        if ! mcopy -n -i "$img" ::CAPS.TOM "$work/CAPS.TOM" || ! mcopy -n -i "$img" ::SCHED.TOM "$work/SCHED.TOM" \
           || ! printf '\n[login.alice]\nid = 1\nssh_key = ["%s"]\n' "$pub" >>"$work/CAPS.TOM" \
           || ! python3 tools/sign/gen_config_sig.py "$work/CAPS.TOM" --kconfig "$cfg" --priv tools/keys/test_priv.bin --out "$work/CAPS.SIG" >/dev/null \
           || ! mcopy -o -i "$img" "$work/CAPS.TOM" ::CAPS.TOM || ! mcopy -o -i "$img" "$work/CAPS.SIG" ::CAPS.SIG; then
            bad; echo "      could not enrol alice in the volume's signed topology"; return
        fi
        if [ "$expect" = FAIL ]; then pass="not the passphrase"; fi
        if ! mkfifo "$fifo"; then bad; echo "      mkfifo failed: $fifo"; return; fi
        local vkbd=()
        if [ "$via" = vkbd ]; then
            sock="$CI_LOG_DIR/login-${slug}.mon"; rm -f "$sock"
            vkbd=(-device virtio-keyboard-device -chardev "socket,id=mon0,path=$sock,server=on,wait=off" -mon chardev=mon0,mode=readline)
        fi
        par_ready
        qemu_wait
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 -device virtio-rng-device \
                ${vkbd[@]+"${vkbd[@]}"} <"$fifo" >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 -device virtio-rng-device ${vkbd[@]+"${vkbd[@]}"} <"$fifo" >"$log" 2>&1 &
        fi
        pid=$!
        exec 8>"$fifo"
        t0=$(date +%s)
        lg_alive() {
            kill -0 "$pid" 2>/dev/null || { verdict=exited; return 1; }
            if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then verdict=crash; return 1; fi
            [ $(( $(date +%s) - t0 )) -lt 240 ] || { verdict=timeout; return 1; }
        }
        lg_count() { grep -aoE -- "$1" "$log" 2>/dev/null | wc -l | tr -d ' '; }
        lg_wait() { # lg_wait <ERE> [n]: until the log holds it n times (default 1)
            while lg_alive && [ "$(lg_count "$1")" -lt "${2:-1}" ]; do sleep 0.5; done
            [ -z "$verdict" ]
        }
        lg_sak() { # the secure-attention key
            if [ "$via" = vkbd ]; then python3 tools/gate/qemu_sendkeys.py --raw "$sock" ctrl-alt-delete
            else printf '\035' >&8; fi
        }
        lg_type() { # a line, then Enter
            if [ "$via" = vkbd ]; then python3 tools/gate/qemu_sendkeys.py "$sock" "$1"
            else local i; for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}" >&8; sleep 0.02; done; printf '\r' >&8; fi
        }
        # The script. Each step waits for what the one before it should have
        # made, counted, so an answer from an earlier step is never taken for it.
        lg_wait '\[logind\] users are enrolled' && lg_wait 'press Ctrl\+Alt\+Del' \
        && lg_sak && lg_wait 'login: ' 1 && lg_type alice && lg_wait 'passphrase: ' 1 && lg_type "$pass" \
        && { if [ "$expect" = FAIL ]; then lg_wait 'Login incorrect' 1; else lg_wait 'alice@azos\$ ' 1; fi; } \
        && { [ "$expect" = FAIL ] || { lg_type exit && lg_wait 'press Ctrl\+Alt\+Del' 2 \
            && lg_sak && lg_wait 'login: ' 2 && lg_type alice && lg_wait 'passphrase: ' 2 && lg_type "wrong passphrase" \
            && lg_wait 'Login incorrect' 1 && lg_wait 'login: ' 3 && lg_type alice && lg_wait 'passphrase: ' 3 && lg_type "$pass" \
            && lg_wait 'alice@azos\$ ' 2 && lg_type 'why list -r login' && lg_wait 'login refuse session=0 method=4 attempt=1 reason=1' 1; }; }
        sleep 1
        kill "$pid" 2>/dev/null
        local k; for k in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        exec 8>&-
        rm -f "$fifo" "$img" "$kimg" "$sock"
        local missing="" m
        if [ "$expect" = FAIL ]; then
            # The refusal is there and the shell of the user is not.
            grep -aqF 'Login incorrect' "$log" || missing="$missing [Login incorrect]"
            if grep -aqF 'alice@azos$ ' "$log"; then
                bad; echo "      the canary logged alice in with a wrong passphrase: the row does not discriminate"
                echo "      log kept: $log"; return
            fi
            [ "$verdict" = crash ] && missing="$missing [kernel crash]"
            if [ -z "$missing" ]; then ok; rm -f "$log"; else bad; echo "      missing:$missing"; echo "      log kept: $log"; fi
            return
        fi
        for m in '[logind] users are enrolled' 'press Ctrl+Alt+Del' 'passphrase: ' 'alice@azos$ ' \
                 'Login incorrect' 'login admit session=1 method=4 attempt=1 reason=0' \
                 'login refuse session=0 method=4 attempt=1 reason=1'; do
            grep -aqF -- "$m" "$log" || missing="$missing [$m]"
        done
        # The name is echoed after the prompt. A kernel or service log line can
        # land in the middle of the echo (`login: ali[VIRTIO-BLK] ...`, then
        # `ce`; `login: [inputd] focus 0 -> 0 (trusted path)`, the input
        # server's line for the same chord), so the carriage returns and the
        # log lines are taken out before the name is looked for.
        python3 -c 'import re, sys
t = open(sys.argv[1], "rb").read().decode("latin1")
t = re.sub(r"\[[A-Za-z][A-Za-z0-9-]*\][^\n]*\n", "", t.replace("\r", ""))
sys.exit(0 if "login: alice" in t else 1)' "$log" || missing="$missing [login: alice]"
        # The passphrase is never echoed, never logged.
        grep -aqF -- "$pass" "$log" && missing="$missing [forbidden: the passphrase is in the console log]"
        grep -aqE "$RECOVERY_PROMPT_RE" "$log" && missing="$missing [forbidden: the recovery console took the console]"
        [ "$verdict" = crash ] && missing="$missing [kernel crash]"
        if [ -z "$missing" ]; then ok; rm -f "$log"; else
            bad; echo "      missing:$missing (stopped: ${verdict:-script done})"; echo "      log kept: $log"
        fi
    }
} # gate rows

# gate-slot: login_console_serial_login_isa 10
gate_rows_login_console_serial_login_isa() {
        par_row login_row "login: console (serial, $login_isa)" "$login_isa" serial PASS
        par_row login_row "login: console (keyboard chord, $login_isa)" "$login_isa" vkbd PASS
        par_row login_row "login: wrong passphrase canary ($login_isa)" "$login_isa" serial FAIL
} # gate rows

# gate-slot: sshd_row 10
gate_rows_sshd_row() {
    sshd_row_cfg() { # sshd_row_cfg <rv|arm> <mode> <line it must hold>...: sshd_cfg's, and for a mode that logs in with a console login and its first user
        local cfg out more="" l mode="$2"
        cfg="$(sshd_cfg "$1")" || return 1
        shift 2; out="${cfg%.config}-$mode.config"
        case "$mode" in
            keys|kept|flood|noin|silent|alone|cat|catroot) ;;
            admin|reboot) more='CONFIG_SSHD_ADMIN_TOOLS=y\n' ;;
            adminoff) more='CONFIG_SSHD_ADMIN_TOOLS=n\n' ;;
            loose) more='CONFIG_SSHD_REQUIRE_STRICT_KEX=n\nCONFIG_SSHD_SEALED_REFUSALS=n\n' ;;
            order|orderwrong) more='CONFIG_SSHD_ADMIN_TOOLS=y\nCONFIG_SSHD_ADMIN_PASSPHRASE=y\n' ;;
            usb|usbwrong)
                more='CONFIG_DRV_PCI=y\nCONFIG_USB_HOST=y\nCONFIG_USB_XHCI=y\nCONFIG_USB_STORAGE=y\nCONFIG_USB_STORAGE_VOLUME=y\nCONFIG_USB_ADMIT_WITHOUT_ROWS=n\nCONFIG_USB_APPROVE=y\nCONFIG_SSHD_USB_APPROVE=y\n' ;;
            tpmonce) more='CONFIG_TPM=y\nCONFIG_TPM_TIS_MMIO_DT=y\nCONFIG_DECISION_RECORDS_CONSOLE=y\nCONFIG_DECISION_RECORDS_ENTRIES=1024\n' ;;
            oldcopy|oldboth|tpmnever) more='CONFIG_TPM=y\nCONFIG_TPM_TIS_MMIO_DT=y\n' ;;
            *) out="$cfg" ;;
        esac
        [ "$out" = "$cfg" ] || { cp "$cfg" "$out" && printf "CONFIG_CONSOLE_LOGIN=y\nCONFIG_USERSPACE_LOGIND=y\nCONFIG_CONSOLE_FIRST_USER=y\n$more" >>"$out" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$out" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_CONSOLE_FIRST_USER=y' "$out"; } || return 1
        for l in "$@"; do grep -qxF "$l" "$out" || return 1; done
        printf '%s\n' "$out"
    }
    port_refuses() { # port_refuses <port> [seconds]: the guest refuses a connection. One it answers is none, nor is a guest whose network is not up
        python3 -c '
import socket, sys, time
limit = float(sys.argv[2])
end = time.monotonic() + limit
while time.monotonic() < end:
    try:
        with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5) as s:
            s.settimeout(min(10, limit))
            got = s.recv(64)
    except ConnectionResetError:
        got = b""
    except OSError:
        time.sleep(0.5)
        continue
    sys.exit("the port answers: " + ascii(got) if got else 0)
sys.exit("nobody refused the connection")
' "$1" "${2:-90}" 2>&1
    }
    old_client() { # old_client <port>: a client that offers no strict key exchange. Prints `refused: <why>` or `served`
        python3 -c '
import os, socket, struct, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10)
s.settimeout(20)
f = s.makefile("rb")
def send(payload):
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    s.sendall(struct.pack(">IB", len(payload) + pad + 1, pad) + payload + bytes(pad))
def read():
    n, pad = struct.unpack(">IB", f.read(5))
    return f.read(n - 1)[:n - 1 - pad]
s.sendall(b"SSH-2.0-old\r\n")
if not f.readline().startswith(b"SSH-2.0-"):
    sys.exit("no version")
cipher = b"chacha20-poly1305@openssh.com"
lists = [b"curve25519-sha256", b"ssh-ed25519", cipher, cipher, b"hmac-sha2-256", b"hmac-sha2-256", b"none", b"none", b"", b""]
send(b"\x14" + os.urandom(16) + b"".join(struct.pack(">I", len(x)) + x for x in lists) + bytes(5))
while True:
    m = read()
    if m[0] == 20:
        send(b"\x1e" + struct.pack(">I", 32) + b"\x09" + bytes(31))
    elif m[0] == 1:
        n = struct.unpack(">I", m[5:9])[0]
        sys.exit(print("refused: " + ascii(m[9:9 + n].decode())))
    elif m[0] == 31:
        sys.exit(print("served"))
' "$1" 2>&1
    }
    # The first user's SSH key, from the console (`?` at the login prompt) to the port and back, as ssh_keys_script types it
    # in a running guest. `keys` sets a key, logs in with it, sets another, and removes it while a session of it is open; the
    # first key is then set again, so a refusal is the server's and not a dead network's. The other key with a wrong passphrase
    # changes nothing. `kept` only looks at the second key
    # where `keys` removes it, so its open session and its login go on and the row must say both. `flood` logs in once and then
    # has key exchanges refused, for sshd_logs_judge to read what is left of it; `noin` is `flood` with nobody logged in.
    # Before them a client without strict key exchange is refused, and the sealed log holds a refusal; `loose` is a build that
    # neither asks for that exchange nor seals.
    # `silent` logs in and runs a command while three connections that say nothing have the three places; `alone` is `silent`
    # with nobody logged in, so the first of them must end for its own silence and not for the one that came.
    # `usb` has a stick that waits: its user leaves it for later at the console and allows it in a session, with the
    # passphrase; `usbwrong` is `usb` with another passphrase, so nothing may mount.
    # `admin` turns the machine off over SSH as its first user, who administers it; `adminoff` is `admin` in a build without
    # SSHD_ADMIN_TOOLS, so the order is refused and the machine runs on. `reboot` is `admin` with `power reboot`. `order` gives one that needs the passphrase, and
    # `orderwrong` types another.
    # `preset` is a server from its first boot: the port refuses while there is no user, and while the user has no key; the key
    # logs in and another does not; with the key removed its session ends and the port refuses again. `early` is `preset` with
    # the key set before the port is looked at, and `same` is `preset` with the right key in the place of the wrong one.
    # `package` removes a package its machine has: a command line with the key alone does not, a session with the passphrase does.
    # `packagewrong` types another.
    # `oldset` is the first boot of a machine with a TPM: k1 is set and logs in, the caller's sk_snapshot keeps a copy of the
    # disk, and k1 is removed. `oldback` boots that copy: k1 must not log in, and k2 set then must, so the network lives.
    # `tpmset` sets k1 on a machine with a TPM. `tpmback` boots it again with the first answer of the TPM's count lost: the boot
    # asks again, k1 logs in and the boot's record admits it. `tpmshut` loses every answer: the port stays closed.
    ssh_keys_script() { # ssh_keys_script <log> <pid> <port> <device code> <dir with k1 and k2> <keys|kept|flood|noin|loose|silent|alone|admin|adminoff|reboot|order|orderwrong|usb|usbwrong|preset|early|same|package|packagewrong|oldset|oldback|tpmset|tpmback|tpmshut>: fd 8 is the console
        local log="$1" pid="$2" port="$3" code="$4" dir="$5" mode="$6" from=1 end=$(( $(date +%s) + 400 )) act=remove told='Removed\.'
        local nv; nv="$(sed -n 's/^pub const SSH_KEY_COUNTER_INDEX: u32 = 0x\([0-9A-F_]*\);.*/\1/p' "$REPO_ROOT/crates/drivers/tpm/src/tpm.rs" | tr -d _)"
        [ -n "$nv" ] || { SK_WHY="no SSH_KEY_COUNTER_INDEX in tpm.rs"; return 1; }
        nv="NV index 0x$nv"
        sk_since() { sed -n "$from,\$p" "$log" | LC_ALL=C tr -d '\r'; }
        sk_wait() { # sk_wait <ERE>: until the guest prints it after what was typed last
            while ! sk_since | grep -aE -- "$1" >/dev/null; do
                kill -0 "$pid" 2>/dev/null && [ "$(date +%s)" -lt "$end" ] \
                    && ! grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" || { SK_WHY="waited for: $1"; return 1; }
                sleep 0.5
            done
        }
        sk_type() { # a line, then Enter
            local i; from=$(( $(wc -l <"$log") + 1 ))
            for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}" >&8; sleep 0.02; done; printf '\r' >&8
        }
        sk_sak() { from=$(( $(wc -l <"$log") + 1 )); printf '\035' >&8; }
        sk_later() { # Enter at the question about the stick, where there is one
            case "$mode" in usb|usbwrong) sk_wait 'Enter to decide later' && sk_type '' ;; esac
        }
        sk_key() { # sk_key <key line|show|remove> <ERE> [another passphrase]: at the prompt, until the console says so
            sk_sak && sk_later && sk_wait 'login: ' && sk_type '?' && sk_wait 'Paste the new key' && sk_type "$1" && sk_wait 'your name: ' \
                && sk_type gate && sk_wait 'passphrase: ' && sk_type "${3:-the gate row}" && sk_wait "$2"
        }
        local -a client=(/usr/bin/ssh -F /dev/null -p "$port" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=20 -o ServerAliveInterval=10)
        sk_ssh() { # sk_ssh <k1|k2> <word>: run `echo word` over SSH
            "${client[@]}" -i "$dir/$1" gate@127.0.0.1 "echo $2" </dev/null >"$ROW_DIR/ssh.log" 2>&1
        }
        sk_open() { # sk_open <key>: a session of it that stays open, which answered a command
            local i
            mkfifo "$dir/keys" || { SK_WHY="mkfifo failed"; return 1; }
            exec 9<>"$dir/keys"   # both ways, so a client that is gone is no SIGPIPE here
            "${client[@]}" -tt -i "$dir/$1" gate@127.0.0.1 <"$dir/keys" >"$ROW_DIR/open.log" 2>&1 &
            SK_OPEN=$!
            sleep 3; printf 'echo open-with-%s\r' "$1" >&9
            for i in $(seq 1 40); do
                tr -d '\r' <"$ROW_DIR/open.log" | grep -aE "^open-with-$1" >/dev/null && return 0
                sleep 0.5
            done
            SK_WHY="no open session of $1: $(tr -d '\r' <"$ROW_DIR/open.log" | tr '\n' ' ')"; return 1
        }
        sk_shown() { # sk_shown <ERE>: until the open session prints it
            local i
            for i in $(seq 1 80); do
                tr -d '\r' <"$ROW_DIR/open.log" | grep -aE -- "$1" >/dev/null && return 0
                kill -0 "$SK_OPEN" 2>/dev/null || break
                sleep 0.5
            done
            SK_WHY="the open session did not print: $1"; return 1
        }
        sk_usb() { # sk_usb <passphrase>: the open session allows the stick, and its volume mounts
            printf 'usb\r' >&9; sk_shown '^1  storage on USB [0-9]+, port [0-9]+: ' || return
            if grep -aq 'volume mounted at /usb' "$log"; then SK_WHY="the stick worked before anybody answered"; return 1; fi
            printf 'usb allow 1\r' >&9; sk_shown '^your passphrase: ' || return
            from=$(( $(wc -l <"$log") + 1 )); printf '%s\r' "$1" >&9
            sk_shown 'Your yes is taken|Wrong passphrase' || return
            if grep -aqF -- "$1" "$ROW_DIR/open.log"; then SK_WHY="the session shows the passphrase"; return 1; fi
            if grep -aq 'Wrong passphrase' "$ROW_DIR/open.log"; then
                sleep 10; SK_WHY="wrong passphrase"
                ! grep -aq 'volume mounted at /usb' "$log" || SK_WHY="wrong passphrase, and the stick mounted"
                return 1
            fi
            sk_wait '\[USB\] volume mounted at /usb'
        }
        sk_cat() { # a cat the server starts, lent no folder, opens no file of the volume
            "${client[@]}" -i "$dir/k1" gate@127.0.0.1 'cat /fat/CATME.TXT' </dev/null >"$ROW_DIR/ssh.log" 2>&1
            if grep -aqF 'read by a cat with no folder' "$ROW_DIR/ssh.log"; then SK_WHY="a cat with no folder read the file"; return 1; fi
            tr -d '\r' <"$ROW_DIR/ssh.log" | grep -aE '^cat: ' >/dev/null && return 0
            SK_WHY="cat said: $(tr -d '\r' <"$ROW_DIR/ssh.log" | tr '\n' ' ')"; return 1
        }
        sk_power() { # sk_power <shutdown|reboot>: the first key's user orders it, in a session with the passphrase where the build asks for one
            "${client[@]}" -i "$dir/k1" gate@127.0.0.1 "power $1" </dev/null >"$ROW_DIR/ssh.log" 2>&1
            if grep -aqF 'that asks for your passphrase' "$ROW_DIR/ssh.log"; then
                sleep 3; sk_open k1 || return
                printf 'power %s\r' "$1" >&9; sk_shown '^your passphrase: ' || return
                printf '%s\r' 'the gate row' >&9
            elif grep -aq 'not permitted' "$ROW_DIR/ssh.log"; then
                sleep 5; SK_WHY="power $1 refused"
                kill -0 "$pid" 2>/dev/null && ! grep -aq "\[POWER\] $1 by" "$log" || SK_WHY="power $1 refused, and the machine went off"
                return 1
            fi
            sk_wait "\[POWER\] $1 by tid"
        }
        sk_order_alone() { # sk_order_alone <order> <ERE of its answer>: a client's command line is asked for no passphrase, and starts no such order
            "${client[@]}" -i "$dir/k1" gate@127.0.0.1 "$1" </dev/null >"$ROW_DIR/ssh.log" 2>&1
            grep -aqF 'that asks for your passphrase' "$ROW_DIR/ssh.log" && ! grep -aqE "$2" "$ROW_DIR/ssh.log" && return 0
            SK_WHY="the command line: $(tr -d '\r' <"$ROW_DIR/ssh.log" | tr '\n' ' ')"; return 1
        }
        sk_order() { # sk_order <passphrase>: the open session starts an order that needs it
            printf 'ota rollback\r' >&9; sk_shown '^your passphrase: ' || return
            printf '%s\r' "$1" >&9; sk_shown '^ota[: ]|Wrong passphrase' || return
            if grep -aqF -- "$1" "$ROW_DIR/open.log"; then SK_WHY="the session shows the passphrase"; return 1; fi
            tr -d '\r' <"$ROW_DIR/open.log" | grep -aE '^ota[: ]' >/dev/null && return 0
            SK_WHY="wrong passphrase"; return 1
        }
        sk_listed() { # sk_listed <word> <package id>: how many times the open session has listed the package, after one list more
            printf 'azpkg list\r' >&9; sleep 3; printf 'echo %s\r' "$1" >&9
            sk_shown "^$1" || return
            SK_LISTED="$(tr -d '\r' <"$ROW_DIR/open.log" | grep -acE "^pkg-hello +1\.0\.0 +$2")" || true
        }
        sk_package() { # sk_package <passphrase> <package id>: the open session removes the package
            sk_listed listed-before "$2" || return
            [ "$SK_LISTED" = 1 ] || { SK_WHY="azpkg list does not show the package"; return 1; }
            printf 'azpkg remove %s\r' "$2" >&9; sk_shown '^your passphrase: ' || return
            printf '%s\r' "$1" >&9; sk_shown '^removed: package |^refused: |Wrong passphrase' || return
            if grep -aqF -- "$1" "$ROW_DIR/open.log"; then SK_WHY="the session shows the passphrase"; return 1; fi
            sk_listed listed-after "$2" || return
            case "$SK_LISTED:$(tr -d '\r' <"$ROW_DIR/open.log" | grep -aoE '^removed: package |^refused: .*|Wrong passphrase' | sed -n 1p)" in
                "1:removed: package ") return 0 ;;
                "2:Wrong passphrase") SK_WHY="wrong passphrase" ;;
                *) SK_WHY="listed $SK_LISTED times: $(tr -d '\r' <"$ROW_DIR/open.log" | tr '\n' ' ')" ;;
            esac
            return 1
        }
        sk_ended() { # the server ends the open session, and says why
            local i
            for i in $(seq 1 40); do
                kill -0 "$SK_OPEN" 2>/dev/null || { grep -aF 'the key was removed' "$ROW_DIR/open.log" >/dev/null; return; }
                sleep 0.5
            done
            return 1
        }
        sk_drop() { # what is left of the open session
            [ -z "$SK_OPEN" ] || { exec 9>&-; kill "$SK_OPEN" 2>/dev/null; wait "$SK_OPEN" 2>/dev/null; SK_OPEN=""; }
        }
        sk_in() { # the key logs in; the server may still end the connection before
            local i
            for i in 1 2 3; do sk_ssh "$1" "in-with-$1" && grep -aq "in-with-$1" "$ROW_DIR/ssh.log" && return 0; sleep 3; done
            SK_WHY="$1 did not log in: $(tr -d '\r' <"$ROW_DIR/ssh.log" | tr '\n' ' ')"; return 1
        }
        sk_out() { # sk_out <key> [ERE]: it does not log in, and ssh says why
            ! sk_ssh "$1" "in-with-$1" && ! grep -aq "in-with-$1" "$ROW_DIR/ssh.log" && grep -aqE -- "${2:-.}" "$ROW_DIR/ssh.log" && return 0
            SK_WHY="$1 was not refused: $(tr -d '\r' <"$ROW_DIR/ssh.log" | tr '\n' ' ')"; return 1
        }
        sk_closed() { # nobody has a key, and nothing answers at the port
            local got
            got="$(port_refuses "$port")" || { SK_WHY="with no key, $got"; return 1; }
        }
        sk_record() { # sk_record <admit|refuse>: the boot's record of the SSH key's count. `why` lists the newest, so the console prints it.
            grep -aqE "\[DECISION\] hardening-fallback $1 subject=28 n=[0-2]," "$log" && return 0
            SK_WHY="no $1 record of the SSH key's count on the console"; return 1
        }
        sk_add() { # sk_add <key>: the first one, set at the console, opens the port
            sk_key "$(cat "$dir/$1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key'
        }
        sk_flood() { # a client whose one key exchange method the server does not have; it needs no key
            local i got=0
            for i in $(seq 1 40); do
                "${client[@]}" -o KexAlgorithms=diffie-hellman-group14-sha256 -i "$dir/k2" gate@127.0.0.1 true </dev/null >"$ROW_DIR/flood.log" 2>&1
                grep -aq 'no matching key exchange method' "$ROW_DIR/flood.log" && got=$((got + 1))
            done
            [ "$got" -ge 20 ] || { SK_WHY="$got of 40 key exchanges were refused: $(tr -d '\r' <"$ROW_DIR/flood.log" | tr '\n' ' ')"; return 1; }
        }
        sk_old_client() { # sk_old_client <answer>
            local got; got="$(old_client "$port")"
            [ "$got" = "$1" ] || { SK_WHY="a client without strict key exchange: $got"; return 1; }
        }
        sk_sealed() { # sk_sealed <yes|no>: the kernel's records hold a refused key exchange (method 6), read over SSH with k1
            local held=no
            "${client[@]}" -i "$dir/k1" gate@127.0.0.1 'why list -r login' </dev/null >"$ROW_DIR/ssh.log" 2>&1
            grep -aq ' login admit ' "$ROW_DIR/ssh.log" || { SK_WHY="no login in the records: $(tr -d '\r' <"$ROW_DIR/ssh.log" | tr '\n' ' ')"; return 1; }
            ! grep -aqE ' login refuse .* method=6 ' "$ROW_DIR/ssh.log" || held=yes
            [ "$held" = "$1" ] || { SK_WHY="a refused key exchange in the kernel's records: $held"; return 1; }
        }
        sk_silent() { # three connections at once that got the server's version and say nothing, for as long as the first may keep its place
            local i
            python3 -c '
import socket, sys
held = [socket.create_connection(("127.0.0.1", int(sys.argv[1])), 20) for _ in range(3)]
seen = [b"", b"", b""]
def read(i):
    held[i].settimeout(40)
    try:
        got = held[i].recv(4096)
    except OSError:
        got = b""
    seen[i] += got
    return got
for i in range(3):
    while not seen[i].startswith(b"SSH-2.0-"):
        if not read(i):
            sys.exit("connection %d of 3 got no version" % (i + 1))
print("held", flush=True)
for i in range(3):
    while read(i):
        pass
    print(i, "".join(chr(b) if 32 <= b < 127 else " " for b in seen[i]), flush=True)
' "$port" >"$ROW_DIR/silent.log" 2>&1 &
            SK_SILENT=$!
            for i in $(seq 1 60); do
                grep -q '^held' "$ROW_DIR/silent.log" && { sleep 4; return 0; }
                kill -0 "$SK_SILENT" 2>/dev/null || break
                sleep 0.5
            done
            SK_WHY="three connections were not served at once: $(tr '\n' ' ' <"$ROW_DIR/silent.log")"; return 1
        }
        sk_told() { # why the server ended the first of them: a login came, and took its place
            local why
            wait "$SK_SILENT"; SK_SILENT=""
            why="$(grep '^0 ' "$ROW_DIR/silent.log" | grep -oE 'another session is open|login grace time exceeded')"
            [ "$why" = 'another session is open' ] && return 0
            SK_WHY="the first silent connection ended with: ${why:-no reason}"; return 1
        }
        sk_after() { # the second key is gone: its open session, its login, and then the server still answers another key
            local on=""
            sk_ended || on="its open session was not ended"
            sk_drop; sleep 5
            if sk_ssh k2 in-with-k2 || grep -aq in-with-k2 "$ROW_DIR/ssh.log"; then on="$on, it logs in"; fi
            [ -z "$on" ] || { SK_WHY="k2 is not gone: $on"; return 1; }
            sk_closed && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_in k1 && sk_out k2 'Permission denied'
        }
        if [ "$mode" = flood ] || [ "$mode" = noin ] || [ "$mode" = loose ]; then
            # The volume is read once the guest is stopped: its write-back cache is let out first (FS_WRITEBACK_MAX_AGE_MS).
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' \
                && { [ "$mode" = noin ] || sk_in k1; } \
                && if [ "$mode" = loose ]; then sk_old_client served; else sk_old_client 'refused: '"'strict key exchange required'"; fi \
                && sk_flood && sk_wait 'kex refuse .* count=[0-9]+ ' \
                && case "$mode" in flood) sk_sealed yes ;; loose) sk_sealed no ;; esac \
                && sleep "$(( 10#0$(sed -n 's/^CONFIG_FS_WRITEBACK_MAX_AGE_MS=//p' "$cfg") / 500 + 5 ))"
            return
        fi
        if [ "$mode" = silent ] || [ "$mode" = alone ]; then
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' \
                && sk_silent && { [ "$mode" = alone ] || sk_open k1; } && sk_told
            local rc=$?
            sk_drop
            [ -z "$SK_SILENT" ] || { kill "$SK_SILENT" 2>/dev/null; wait "$SK_SILENT" 2>/dev/null; SK_SILENT=""; }
            return "$rc"
        fi
        if [ "$mode" = cat ] || [ "$mode" = catroot ]; then
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' && sk_add k1 && sk_in k1 && sk_cat
            return
        fi
        if [ "$mode" = admin ] || [ "$mode" = adminoff ] || [ "$mode" = reboot ]; then
            local what=shutdown
            [ "$mode" != reboot ] || what=reboot
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' \
                && sk_in k1 && sk_power "$what"
            local rc=$?
            sk_drop
            return "$rc"
        fi
        if [ "$mode" = order ] || [ "$mode" = orderwrong ]; then
            local pass='the gate row'
            [ "$mode" = order ] || pass='another gate row'
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' \
                && sk_in k1 && sleep 3 && sk_order_alone 'ota rollback' '^ota[: ]' && sleep 3 && sk_open k1 && sk_order "$pass"
            local rc=$?
            sk_drop
            return "$rc"
        fi
        if [ "$mode" = usb ] || [ "$mode" = usbwrong ]; then
            local pass='the gate row'
            [ "$mode" = usb ] || pass='another gate row'
            sk_wait '\[USB\] .* waits for an administrator' && sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' \
                && sleep 3 && sk_open k1 && sk_usb "$pass"
            local rc=$?
            sk_drop
            return "$rc"
        fi
        if [ "$mode" = package ] || [ "$mode" = packagewrong ]; then
            local pass='the gate row' id SK_LISTED=""
            [ "$mode" = package ] || pass='another gate row'
            id="$(cat "$dir/package.id")"
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' && sk_add k1 \
                && sk_in k1 && sleep 3 && sk_order_alone "azpkg remove $id" '^removed: ' && sleep 3 && sk_open k1 && sk_package "$pass" "$id"
            local rc=$?
            sk_drop
            return "$rc"
        fi
        if [ "$mode" = preset ] || [ "$mode" = early ] || [ "$mode" = same ]; then
            local wrong=k2
            [ "$mode" != same ] || wrong=k1
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_closed && sk_sak \
                && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && { [ "$mode" != early ] || sk_add k1; } && sk_closed && sk_add k1 \
                && sk_in k1 && sleep 3 && sk_out "$wrong" 'Permission denied' && sleep 3 && sk_open k1 \
                && sk_key remove 'Removed\.' && sk_wait '\[sshd\] no key is enrolled' \
                && { sk_ended || { SK_WHY="the session of the removed key goes on"; false; }; } && sk_closed
            local rc=$?
            sk_drop
            return "$rc"
        fi
        if [ "$mode" = oldset ]; then
            sk_wait "\[TPM\] SSH key: $nv counts its changes" && sk_wait 'press Ctrl\+Alt\+Del' \
                && sk_wait '\[sshd\] no key is enrolled' && sk_sak && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_add k1 && sk_in k1 && sleep "$(( 10#0$(sed -n 's/^CONFIG_FS_WRITEBACK_MAX_AGE_MS=//p' "$cfg") / 500 + 5 ))" \
                && { sk_snapshot || { SK_WHY="no copy of the disk"; false; }; } \
                && sk_key remove 'Removed\.' && sk_wait '\[sshd\] no key is enrolled' && sk_closed
            return
        fi
        if [ "$mode" = tpmset ]; then
            sk_wait "\[TPM\] SSH key: $nv counts its changes" && sk_wait 'press Ctrl\+Alt\+Del' \
                && sk_wait '\[sshd\] no key is enrolled' && sk_sak && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
                && sk_add k1 && sk_in k1 && sleep "$(( 10#0$(sed -n 's/^CONFIG_FS_WRITEBACK_MAX_AGE_MS=//p' "$cfg") / 500 + 5 ))"
            return
        fi
        if [ "$mode" = tpmback ]; then
            sk_wait '\[CANARY\] armed: tpm-count-lost-once ' && sk_wait "\[TPM\] SSH key: $nv counts its changes, at [1-9]" \
                && sk_wait '\[sshd\] listening on port 22, 1 authorized key' && sk_in k1 && sk_record admit || return
            if sk_since | qgrep -aq "SSH key: $nv cannot be defined or read"; then SK_WHY="the boot gave up on the count"; return 1; fi
            return
        fi
        if [ "$mode" = tpmshut ]; then
            sk_wait '\[CANARY\] armed: tpm-count-lost ' \
                && sk_wait 'SSH key: NV index 0x01500009 cannot be defined or read in 3 tries \(Bus\)' \
                && sk_wait "SSH key: the TPM does not say which key is the last: the first user's logs nobody in until a boot where it does" \
                && sk_wait 'press Ctrl\+Alt\+Del' && sk_closed && sk_out k1
            return
        fi
        if [ "$mode" = oldback ]; then
            sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] (no key is enrolled|listening on port 22)' || return
            if sk_since | qgrep -aq '\[sshd\] listening on port 22'; then
                SK_WHY="the old copy says k1 is enrolled"
                sk_ssh k1 in-with-k1 && grep -aq in-with-k1 "$ROW_DIR/ssh.log" && SK_WHY="the old copy brought k1 back: it logs in"
                return 1
            fi
            sk_closed && sk_add k2 && sk_in k2 && sk_out k1 'Permission denied'
            return
        fi
        [ "$mode" = keys ] || { act=show; told='logs you in over SSH'; }
        sk_wait 'press Ctrl\+Alt\+Del' && sk_wait '\[sshd\] no key is enrolled' && sk_closed && sk_sak \
            && first_user_answers sk_wait sk_type "$code" && sk_wait 'gate@azos\$ ' \
            && sk_key "$(cat "$dir/k1.pub")" 'logs you in over SSH' && sk_wait '\[sshd\] listening on port 22, 1 authorized key' && sk_in k1 \
            && sk_key "$(cat "$dir/k2.pub")" 'Wrong name or passphrase\. Nothing changed' 'another gate row' && sk_in k1 && sk_out k2 'Permission denied' \
            && sk_key "$(cat "$dir/k2.pub")" 'logs you in over SSH' && sleep 5 && sk_out k1 'Permission denied' && sk_in k2 \
            && sleep 3 && sk_open k2 && sk_key "$act" "$told" && sk_after
        local rc=$?
        sk_drop
        return "$rc"
    }
    sshd_logs_fill() { # sshd_logs_fill <image>: a log of refusals 32 bytes short of its 32 KiB, so the first refusal rotates it
        local i
        for i in $(seq 1 1023); do printf 'filler %024d\n' "$i"; done >"$ROW_DIR/SSHAUTH.LOG"
        mcopy -o -i "$1" "$ROW_DIR/SSHAUTH.LOG" ::SSHAUTH.LOG
    }
    sshd_logs_judge() { # sshd_logs_judge <image>: the stopped guest's logs after the flood; SK_WHY says what is wrong
        local f n d="$ROW_DIR/logs"
        mkdir -p "$d"
        SK_WHY="no SSHAUTH.LOG or no SSHAUTH.OLD on the volume"
        for f in SSHAUTH.LOG SSHAUTH.OLD; do mcopy -n -i "$1" "::$f" "$d/$f" 2>/dev/null || return 1; done
        SK_WHY="the refusals did not rotate their log"
        grep -aq '^filler ' "$d/SSHAUTH.OLD" && ! grep -aq '^filler ' "$d/SSHAUTH.LOG" || return 1
        SK_WHY="a login is written where the refusals are"
        ! grep -aq 'login admit' "$d/SSHAUTH.LOG" "$d/SSHAUTH.OLD" || return 1
        n="$(grep -ac '^kex refuse ' "$d/SSHAUTH.LOG")"
        SK_WHY="$n lines for the refused key exchanges: at most 8 wanted, and one with a count="
        [ "$n" -le 8 ] && grep -aqE '^kex refuse .* count=[0-9]+ ' "$d/SSHAUTH.LOG" || return 1
        SK_WHY="no login in SSHLOGIN.LOG"
        mcopy -n -i "$1" ::SSHLOGIN.LOG "$d/SSHLOGIN.LOG" 2>/dev/null && grep -aqE '^login admit user=gate key=' "$d/SSHLOGIN.LOG" || return 1
        SK_WHY="a refusal is written where the logins are"
        ! grep -aq ' refuse ' "$d/SSHLOGIN.LOG" || return 1
        SK_WHY=""
    }
    sshd_qemu() { # sshd_qemu <rv|arm> <kernel> <disk> <console> <log> [qemu args...]: the guest in the background, its pid in SSHD_QPID
        local isa="$1" kimg="$2" img="$3" in="$4" log="$5"; shift 5
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 -device virtio-rng-device "$@" <"$in" >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 -device virtio-rng-device "$@" <"$in" >"$log" 2>&1 &
        fi
        SSHD_QPID=$!
    }
    # The first user's key against an old copy of the disk, on a machine with a TPM (kernel/src/boot/tpm.rs
    # `install_ssh_key_counter`): boot 1 is ssh_keys_script `oldset`, boot 2 `oldback` on the copy, with the same TPM.
    # `oldboth` also puts back the TPM's state of the copy's moment, so k1 must log in again: the copy is a working disk,
    # and only the TPM's count keeps k1 out in `oldcopy`.
    sshd_old_copy() { # inside sshd_row, after qemu_wait; sets ended and SK_WHY
        local tdir="$work/swtpm" boot blog step rc first=oldset second=oldback
        local -a tpm=(-chardev "socket,id=chrtpm,path=$tdir/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis-device,tpmdev=tpm0) lost=() args=()
        case "$mode" in
            tpmonce) first=tpmset; second=tpmback; lost=(-append canary=tpm-count-lost-once) ;;
            tpmnever) first=tpmset; second=tpmshut; lost=(-append canary=tpm-count-lost) ;;
        esac
        sk_snapshot() { cp "$img" "$ROW_DIR/old.img" && { [ "$mode" != oldboth ] || cp "$tdir/tpm2-00.permall" "$ROW_DIR/old.permall"; }; }
        tpm_state_new "$tdir" || { SK_WHY="$TPM_WHY"; return; }
        for boot in 1 2; do
            blog="$ROW_DIR/boot1.log"; step=$first; args=("${tpm[@]}")
            if [ "$boot" = 2 ]; then
                blog="$log"; step=$second; qemu_wait; args+=(${lost[@]+"${lost[@]}"})
                case "$mode" in oldcopy|oldboth)
                    mv "$ROW_DIR/old.img" "$img" || { SK_WHY="no copy of the disk"; return; }
                    [ "$mode" != oldboth ] || cp "$ROW_DIR/old.permall" "$tdir/tpm2-00.permall" || { SK_WHY="no copy of the TPM"; return; } ;;
                esac
            fi
            tpm_swtpm_start "$tdir" "$work/boot$boot.bus" || { SK_WHY="boot $boot: $TPM_WHY"; return; }
            sshd_qemu "$isa" "$kimg" "$img" "$in" "$blog" ${nic[@]+"${nic[@]}"} "${args[@]}"
            pid=$SSHD_QPID
            exec 8>"$in"
            if ssh_keys_script "$blog" "$pid" "$port" "$code" "$work" "$step"; then rc=0; else rc=1; fi
            kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            exec 8>&-
            tpm_swtpm_down
            [ "$rc" = 0 ] || { [ "$boot" = 2 ] || SK_WHY="boot 1: ${SK_WHY:-it stopped}"; return; }
            SK_WHY="$(tpm_bus_verdict "$work/boot$boot.bus")"
            [ -z "$SK_WHY" ] || return
        done
        ended=yes
    }
    # The server and the terminal read their options when they are built (the first user at the console, the administrator's
    # tools, a stick to allow), and the kernel starts only a program whose digest its image table has. A mode with a console: its
    # own two, and a table that names them until `sshd_table_back`, which gives the next row the shared one, dated now so that
    # its kernel is built again.
    sshd_own_programs() { # sshd_own_programs <rv|arm> <config> <directory for sshd.elf and termd.elf> <the table>
        local -a own=(SSHD_ELF_AARCH64="$3/sshd.elf" TERMD_ELF_AARCH64="$3/termd.elf") cfg=(AARCH64_USER_KCONFIG="$2" UTGT_AARCH64="$AZOS_OUT/target/sshd-row-user")
        [ "$1" = rv ] && own=(SSHD_ELF="$3/sshd.elf" TERMD_ELF="$3/termd.elf") && cfg=(RV_USER_KCONFIG="$2" UTGT_RV64="$AZOS_OUT/target/sshd-row-user")
        par_shared "the programs of a row" && [ -f "$2" ] && make "$4" \
            && KCONFIG_CONFIG="$2" make "$3/sshd.elf" "$3/termd.elf" "${own[@]}" "${cfg[@]}" TLSPROBE_TGT="$AZOS_OUT/target/sshd-row" \
            && cp "$4" "$4.shared" && make "$4" "${own[@]}" && ! cmp -s "$4" "$4.shared"
    }
    sshd_starts_why() { # sshd_starts_why <CAPS.TOM>: one more program that the server's row may start
        awk '/^\[/ { row = ($0 == "[task.SSHD.ELF]") } { print } row && /target = "TOOLBOX.ELF"/ { print "    { kind = \"node\", target = \"WHY.ELF\", perm = \"x\" },"; n++ }
             END { exit n != 1 }' "$1" >"$1.new" && mv "$1.new" "$1"
    }
    sshd_cat_holds_root() { # sshd_cat_holds_root <CAPS.TOM>: the canary's `cat` holds the read-only root
        awk '/^\[/ { row = ($0 == "[task.CAT.ELF]") } { print } row && $0 == "caps = [" { print "    { kind = \"node\", target = \"/\", perm = \"lr\" },"; n++ }
             END { exit n != 1 }' "$1" >"$1.new" && mv "$1.new" "$1"
    }
    sshd_table_back() { # sshd_table_back <the table>
        [ -f "$1.shared" ] || return 0
        mv "$1.shared" "$1" && touch "$1"
    }
    sshd_row() { # sshd_row <label> <rv|arm> <login|nologin|canary|keys|kept|flood|noin|loose|silent|alone|admin|adminoff|reboot|order|orderwrong|usb|usbwrong|oldcopy|oldboth|tpmonce|tpmnever>
        # The console's `ssh_key` page goes through Login.offer_key and Login.ssh_key, and from the login service to Keys.ssh_key.
        # `order` goes through Keys.login_confirm, `usb` through Keys.device_answer.
        local label="$1" isa="$2" mode="$3" code="" port="" in=/dev/null SK_WHY="" SK_OPEN="" SK_SILENT="" SSHD_QPID=""
        local -a nic=() needs=(CONFIG_USERSPACE_SSHD=y)
        printf "  %-26s" "${label}..."
        case "$mode" in
            admin|reboot) needs+=(CONFIG_SSHD_ADMIN_TOOLS=y CONFIG_SSHD_USER_SESSION=y) ;;
            adminoff) needs+=('# CONFIG_SSHD_ADMIN_TOOLS is not set') ;;
            flood) needs+=(CONFIG_SSHD_REQUIRE_STRICT_KEX=y CONFIG_SSHD_SEALED_REFUSALS=y) ;;
            loose) needs+=('# CONFIG_SSHD_REQUIRE_STRICT_KEX is not set' '# CONFIG_SSHD_SEALED_REFUSALS is not set') ;;
            order|orderwrong) needs+=(CONFIG_SSHD_ADMIN_PASSPHRASE=y) ;;
            usb|usbwrong) needs+=(CONFIG_USB_APPROVE=y CONFIG_SSHD_USB_APPROVE=y) ;;
            tpmonce) needs+=(CONFIG_TPM_TIS_MMIO_DT=y CONFIG_DECISION_RECORDS_CONSOLE=y CONFIG_DECISION_RECORDS_ENTRIES=1024) ;;
            oldcopy|oldboth|tpmnever) needs+=(CONFIG_TPM_TIS_MMIO_DT=y) ;;
        esac
        case "$mode" in oldcopy|oldboth|tpmonce|tpmnever)
            command -v swtpm >/dev/null 2>&1 || { skip_row "$label"; echo "SKIP (no swtpm on this host: the row needs a TPM)"; return 0; } ;;
        esac
        local log="$ROW_DIR/console.log" img="$ROW_DIR/disk.img" kimg="$ROW_DIR/kernel" work="$ROW_DIR/work" cfg seed pub tisa pid t0 feats=qemu
        mkdir -p "$work"
        [ "$mode" = canary ] && feats="qemu,azos_topology/sshd-open-canary"
        case "$mode" in
            usb|usbwrong) feats="qemu,pci,usb-xhci,usb-storage-volume" ;;
            oldcopy|oldboth|tpmonce|tpmnever) feats="qemu,tpm" ;;
        esac
        [ "$mode" = catroot ] && feats="qemu,azos_topology/uutils-root-canary"
        local own="" table="$AZOS_OUT/build/image_hashes$([ "$isa" = rv ] || echo _aarch64).rs"
        case "$mode" in login|nologin|canary) ;; *)
            own="$work"
            trap 'sshd_table_back "$table"; trap - RETURN' RETURN
            sshd_own_programs "$isa" "$(sshd_row_cfg "$isa" "$mode" "${needs[@]}")" "$own" "$table" >"$work/sshd.log" 2>&1 \
                || { bad; echo "      the row's own server and terminal did not build; log kept: $work/sshd.log"; return; } ;;
        esac
        if [ "$isa" = rv ]; then
            tisa=riscv64; cfg="$(sshd_row_cfg rv "$mode" "${needs[@]}")" || { bad; echo "      could not make a config with ${needs[*]}"; return; }
            KCONFIG_CONFIG="$cfg" kbuild "$feats" || { bad; echo "      riscv64 kernel did not build"; return; }
            cp "$KERNEL" "$kimg"
            row_disk "$AZOS_OUT/build/disk-sh.img" "$img"
        else
            tisa=aarch64; cfg="$(sshd_row_cfg arm "$mode" "${needs[@]}")" || { bad; echo "      could not make a config with ${needs[*]}"; return; }
            AARCH64_CONFIG="$cfg" a64_kbuild "$feats" || { bad; echo "      aarch64 kernel did not build"; return; }
            cp "$A64_IMG" "$kimg"
            row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$img"
        fi
        case "$mode" in
            keys|kept|flood|noin|loose|silent|alone|admin|adminoff|reboot|order|orderwrong|usb|usbwrong|oldcopy|oldboth|tpmonce|tpmnever|cat|catroot)
                code="$(python3 tools/sign/companion_pin_provision.py "$img" random --user-code-out -)" \
                    && /usr/bin/ssh-keygen -q -t ed25519 -N "" -C first -f "$work/k1" && /usr/bin/ssh-keygen -q -t ed25519 -N "" -C second -f "$work/k2" \
                    && port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')" \
                    && mkfifo "$work/console" || { bad; echo "      no board secret, SSH keys, port or console for the row"; return; }
                case "$mode" in flood|noin|loose) sshd_logs_fill "$img" || { bad; echo "      could not fill the log of refusals"; return; } ;; esac
                case "$mode" in cat|catroot)
                    printf 'read by a cat with no folder\n' >"$work/CATME.TXT" && mcopy -o -i "$img" "$work/CATME.TXT" ::CATME.TXT \
                        || { bad; echo "      could not put the file to read on the volume"; return; } ;;
                esac
                in="$work/console"; nic=(-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-device,netdev=net0)
                case "$mode" in usb|usbwrong)
                    printf 'stick says hello\n' >"$work/HELLO.TXT" && usb_stick_image "$work/stick.img" "$work/HELLO.TXT" \
                        || { bad; echo "      the stick image did not build"; return; }
                    local -a stick
                    read -r -a stick <<<"$(usb_stick_args "$work/stick.img")"
                    nic+=("${stick[@]}") ;;
                esac ;;
            *)
                dd if=/dev/urandom of="$work/seed" bs=32 count=1 2>/dev/null \
                    && python3 tools/sign/companion_pin_provision.py "$img" "$work/seed" \
                    || { bad; echo "      could not write a board seed into the volume"; return; }
                seed="$(od -An -tx1 "$work/seed" | tr -d ' \n')"
                pub="$(login_enroll --seed "$seed" --user alice --id 1 --passphrase "test passphrase")" \
                    || { bad; echo "      login_enroll failed"; return; } ;;
        esac
        # The kernel and the topology were made with the row's own programs; the volume gets them too.
        if [ -n "$own" ] && ! { mcopy -o -i "$img" "$own/sshd.elf" ::SSHD.ELF && mcopy -o -i "$img" "$own/termd.elf" ::TERMD.ELF; }; then
            bad; echo "      could not put the row's programs on the volume"; return
        fi
        par_shared "make topo-volume" || return 1
        if ! make topo-volume TOPO_IMAGE="$img" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$cfg" TOPO_KCONFIG_AARCH64="$cfg" \
                >"$work/topo.log" 2>&1; then
            bad; echo "      make topo-volume failed; log kept: $work/topo.log"; return
        fi
        sshd_table_back "$table"; trap - RETURN
        if ! mcopy -n -i "$img" ::CAPS.TOM "$work/CAPS.TOM" || ! mcopy -n -i "$img" ::SCHED.TOM "$work/SCHED.TOM"; then
            bad; echo "      could not read the volume's topology"; return
        fi
        if [ "$mode" = login ] && ! printf '\n[login.alice]\nid = 1\nssh_key = ["%s"]\n' "$pub" >>"$work/CAPS.TOM"; then
            bad; echo "      could not enrol alice"; return
        fi
        # These modes read the kernel's records over SSH, and no login starts `why` unless the signed topology says so: this one does.
        case "$mode" in flood|loose)
            if ! sshd_starts_why "$work/CAPS.TOM"; then bad; echo "      could not let the server start WHY.ELF"; return; fi ;;
        # The kernel grants what the signed topology says, so the canary changes that file too.
        catroot)
            if ! sshd_cat_holds_root "$work/CAPS.TOM"; then bad; echo "      could not give cat the root"; return; fi ;;
        esac
        if ! python3 tools/sign/gen_config_sig.py "$work/CAPS.TOM" --kconfig "$cfg" --priv tools/keys/test_priv.bin --out "$work/CAPS.SIG" >/dev/null \
           || ! mcopy -o -i "$img" "$work/CAPS.TOM" ::CAPS.TOM || ! mcopy -o -i "$img" "$work/CAPS.SIG" ::CAPS.SIG; then
            bad; echo "      could not sign the volume's topology"; return
        fi
        par_ready
        qemu_wait
        local ended=no
        case "$mode" in oldcopy|oldboth|tpmonce|tpmnever)
            sshd_old_copy
            rm -rf "${work:?}/swtpm"
            rm -f "${img:?}" "${kimg:?}" "${ROW_DIR:?}/old.img" "${ROW_DIR:?}/old.permall" "${work:?}/k1" "${work:?}/k2" "${in:?}"
            case "$mode:$ended:$SK_WHY" in
                oldcopy:yes:*|tpmonce:yes:*|tpmnever:yes:*) ok; rm -f "${log:?}" "${ROW_DIR:?}/boot1.log" ;;
                "oldboth:no:the old copy brought k1 back: it logs in") ok; echo "      canary caught: with the TPM put back too, the old copy logs k1 in"
                    rm -f "${log:?}" "${ROW_DIR:?}/boot1.log" ;;
                *) bad; echo "      ${SK_WHY:-the canary passed: the row does not discriminate}"; echo "      logs kept: $ROW_DIR/boot1.log $log" ;;
            esac
            return ;;
        esac
        sshd_qemu "$isa" "$kimg" "$img" "$in" "$log" ${nic[@]+"${nic[@]}"}
        pid=$SSHD_QPID; t0=$(date +%s)
        if [ -n "$code" ]; then
            exec 8>"$in"
            ssh_keys_script "$log" "$pid" "$port" "$code" "$work" "$mode" && ended=yes
            kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            exec 8>&-
            case "$mode:$ended" in flood:yes|noin:yes|loose:yes) sshd_logs_judge "$img" || ended=no ;; esac
            rm -f "${img:?}" "${kimg:?}" "${work:?}/stick.img" "${work:?}/k1" "${work:?}/k2" "${work:?}/keys" "${in:?}"
            case "$mode:$ended:$SK_WHY" in
                "noin:no:no login in SSHLOGIN.LOG") ok; echo "      canary caught: nobody logged in, and the row misses the line"; rm -f "${log:?}" ;;
                "alone:no:the first silent connection ended with: login grace time exceeded") ok; echo "      canary caught: nobody logged in, and the row misses the login"; rm -f "${log:?}" ;;
                loose:yes:*) ok; echo "      canary caught: without the options an old client is served and the kernel's records miss the refusals"; rm -f "${log:?}" ;;
                adminoff:no:"power shutdown refused") ok; echo "      canary caught: without the option nobody turns the machine off over SSH"; rm -f "${log:?}" ;;
                orderwrong:no:"wrong passphrase") ok; echo "      canary caught: another passphrase starts no order"; rm -f "${log:?}" ;;
                usbwrong:no:"wrong passphrase") ok; echo "      canary caught: another passphrase lets nothing in"; rm -f "${log:?}" ;;
                catroot:no:"a cat with no folder read the file") ok; echo "      canary caught: a cat that holds the root reads every file"; rm -f "${log:?}" ;;
                keys:yes:*|flood:yes:*|silent:yes:*|admin:yes:*|reboot:yes:*|order:yes:*|usb:yes:*|cat:yes:*) ok; rm -f "$log" ;;
                "kept:no:k2 is not gone: its open session was not ended, it logs in") ok; echo "      canary caught: a key that was not removed keeps its session and logs in"; rm -f "$log" ;;
                *) bad; echo "      ${SK_WHY:-the canary passed: the row does not discriminate}"; echo "      log kept: $log" ;;
            esac
            return
        fi
        while kill -0 "$pid" 2>/dev/null && [ $(( $(date +%s) - t0 )) -lt 150 ]; do
            grep -aqE "\[sshd\] listening on port|\[sshd\] no \[login.NAME\] row|neverallow rule [0-9]+ \(ssh-row-needs-login\)" "$log" 2>/dev/null && { sleep 3; break; }
            sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$img" "$kimg"
        local listening=0 refused=0 sshd_ran=0
        grep -aq "\[sshd\] no \[login.NAME\] row" "$log" && sshd_ran=1
        grep -aq "\[sshd\] listening on port 22, 1 authorized key(s)" "$log" && listening=1
        grep -aq "neverallow rule [0-9]* (ssh-row-needs-login)" "$log" && refused=1
        case "$mode" in
            login)   [ "$listening" = 1 ] && [ "$refused" = 0 ] && { ok; rm -f "$log"; return; }
                     bad; echo "      listening=$listening refused=$refused; log kept: $log" ;;
            nologin) [ "$listening" = 0 ] && [ "$refused" = 1 ] && { ok; rm -f "$log"; return; }
                     bad; echo "      listening=$listening refused=$refused; log kept: $log" ;;
            canary)  [ "$listening" = 0 ] && [ "$refused" = 0 ] && [ "$sshd_ran" = 1 ] && { ok; echo "      canary caught: the admission did not refuse the open row"; rm -f "$log"; return; }
                     bad; echo "      listening=$listening refused=$refused sshd_ran=$sshd_ran; log kept: $log" ;;
        esac
    }
    # A disk of the system volume and a package volume where one package is staged as the installer stages it. The TEST key
    # signs it, which the signed topology of a development image names. `package.id` is what `azpkg remove` takes.
    staged_package_disk() { # staged_package_disk <system volume> <config> <dir> <seed of the signer>: <dir>/package-disk.img
        local volume="$1" cfg="$2" d="$3" key="$4" id part mib
        part="$(sed -n 's/^CONFIG_PKG_VOLUME_PARTITION="\(.*\)"$/\1/p' "$cfg")"; mib="$(sed -n 's/^CONFIG_PKG_VOLUME_MIB=//p' "$cfg")"
        mkdir -p "$d/staged" && mcopy -n -i "$volume" ::AZPKG.ELF "$d/hello.elf" && printf 'pkg-hello' >>"$d/hello.elf" || return 1
        printf 'format = 1\n[task.PKGHELLO.ELF]\nclass = "best_effort"\npriority = 20\nmem_pages = 32\nstart = false\ncaps = []\n' >"$d/rows.toml"
        printf '[package]\nname = "pkg-hello"\nversion = "1.0.0"\nhardware = ["embedded", "sbc", "desktop", "server"]\nlicence = "Apache-2.0"\nrows = "rows.toml"\n[image."PKGHELLO.ELF"]\npath = "hello.elf"\nlicence = "Apache-2.0"\n' >"$d/package.toml"
        pkgup_tool tools/image/azpkg.py build "$d/package.toml" -o "$d/hello.azpkg" && pkgup_tool tools/image/azpkg.py sign "$d/hello.azpkg" --key "$key" || return 1
        id="$(pkgup_tool tools/image/azpkg.py inspect "$d/hello.azpkg" | sed -n 's/^id  *\([0-9a-f]\{64\}\)$/\1/p')"
        [ -n "$id" ] && printf '%s\n' "$id" >"$d/package.id" || return 1
        cp "$d/hello.azpkg" "$d/staged/$(printf '%s' "${id:0:8}" | tr a-f A-F).AZP" \
            && pkgup_tool tools/image/mkazvol.py create "$d/packages.img" --size "${mib}M" --label packages --root "$d/staged" \
            && pkgup_tool tools/image/make_parted_disk.py --gpt --packages "$part" "$d/packages.img" "$volume" "$d/package-disk.img"
    }
    # The server preset's own machine, logged in to over SSH as its owner does it (tools/gate/preset_release.tsv).
    release_ssh_row() { # release_ssh_row <label> <riscv64|aarch64|x86_64> <preset|early|same|package|packagewrong|admin|reboot|order>
        # The key is set with Login.offer_key and Login.ssh_key, and by the login service with Keys.ssh_key; `package` has its
        # order confirmed by Keys.login_confirm, and `azpkg list` asks Packages.listed.
        local label="$1" isa="$2" mode="$3" port code="" pid i SK_WHY="" SK_OPEN="" SK_SILENT="" ended=no
        local cfg="$ROW_DIR/server.config" log="$ROW_DIR/console.log" vol="$ROW_DIR/server.img"
        printf "  %-26s" "${label}..."
        preset_gated server "$isa" || return
        preset_cell_build server "$isa" "$cfg" "$ROW_DIR/make.log" || { bad; echo "      $PRESET_WHY"; return; }
        grep -qx 'CONFIG_SSHD=y' "$cfg" || { bad; echo "      the server preset has no SSH server on $isa"; return; }
        /usr/bin/ssh-keygen -q -t ed25519 -N "" -C first -f "$ROW_DIR/k1" && /usr/bin/ssh-keygen -q -t ed25519 -N "" -C second -f "$ROW_DIR/k2" \
            && mkfifo "$ROW_DIR/console" || { bad; echo "      no SSH keys or no console for the row"; return; }
        local -a medium=()
        case "$mode" in package|packagewrong)
            local line
            for line in CONFIG_SSHD_ADMIN_PKG_REMOVE=y CONFIG_PKG_VOLUME=y CONFIG_USERSPACE_AZPKG=y; do
                grep -qx "$line" "$cfg" || { bad; echo "      the server preset lost $line on $isa"; return; }
            done
            local volume; volume="$(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -s -C "$REPO_ROOT" print-SYSTEM_VOLUME)"
            staged_package_disk "$volume" "$cfg" "$ROW_DIR" "$REPO_ROOT/tools/keys/test_priv.bin" >"$ROW_DIR/package.log" 2>&1 \
                || { bad; echo "      could not make a disk with a package (log kept: $ROW_DIR/package.log)"; return; }
            medium=(QEMU_MEDIUM="$ROW_DIR/package-disk.img") ;;
        esac
        : >"$log"
        qemu_wait
        par_ready
        port="$(free_tcp_port)"
        local mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" qemu QEMU_SSH_PORT="$port" QEMU_VOLUME="$vol"
            QEMU_ACCEL=tcg QEMU_EXTRA="-display none" ${medium[@]+"${medium[@]}"})
        (exec python3 -c 'import os, sys; os.setpgid(0, 0); os.execvp(sys.argv[1], sys.argv[1:])' "${mk[@]}") <"$ROW_DIR/console" >"$log" 2>&1 &
        pid=$!
        : >"$GATE_PGROUP_DIR/$pid"
        exec 8>"$ROW_DIR/console"
        for i in $(seq 1 600); do
            code="$(sed -n "s/^\[QEMU\] this device's label, asked of its first user: //p" "$log" | tr -d '\r')"
            [ -z "$code" ] && kill -0 "$pid" 2>/dev/null || break
            sleep 0.5
        done
        if [ -z "$code" ]; then SK_WHY="no label was printed"
        else ssh_keys_script "$log" "$pid" "$port" "$code" "$ROW_DIR" "$mode" && ended=yes; fi
        gate_pgroup_kill "$pid"; wait "$pid" 2>/dev/null
        rm -f "${GATE_PGROUP_DIR:?}/$pid"
        exec 8>&-
        rm -f "${vol:?}" "${ROW_DIR:?}/k1" "${ROW_DIR:?}/k2" "${ROW_DIR:?}/packages.img" "${ROW_DIR:?}/package-disk.img"
        case "$mode:$ended:$SK_WHY" in
            preset:yes:*|package:yes:*|admin:yes:*|reboot:yes:*|order:yes:*) ok ;;
            packagewrong:no:"wrong passphrase") ok; echo "      canary caught: another passphrase removes nothing" ;;
            "early:no:with no key, the port answers: b'SSH-2.0-"*) ok; echo "      canary caught: a port that is open is seen" ;;
            "same:no:k1 was not refused: "*in-with-k1*) ok; echo "      canary caught: a key that is let in is no refusal" ;;
            *) bad; echo "      ${SK_WHY:-the canary passed: the row does not discriminate}"; echo "      log kept: $log" ;;
        esac
    }
} # gate rows

# gate-slot: sshd_listens_with_a_login_sshd_isa 10
gate_rows_sshd_listens_with_a_login_sshd_isa() {
        # covers: CONFIG_USERSPACE_SSHD boot
        par_row sshd_row "sshd: listens with a login ($sshd_isa)" "$sshd_isa" login
        par_row sshd_row "sshd: row without login refused ($sshd_isa)" "$sshd_isa" nologin
        par_row sshd_row "sshd: open row canary ($sshd_isa)" "$sshd_isa" canary
        # covers: Login.offer_key good
        # covers: Login.ssh_key good refused
        # covers: Keys.ssh_key good
        par_row sshd_row "sshd: key set and removed at the console ($sshd_isa)" "$sshd_isa" keys
        # covers: Login.ssh_key red
        # covers: Keys.ssh_key red
        par_row sshd_row "sshd: key kept at the console canary ($sshd_isa)" "$sshd_isa" kept
        # covers: CONFIG_SSHD_REQUIRE_STRICT_KEX boot
        # covers: CONFIG_SSHD_SEALED_REFUSALS boot
        par_row sshd_row "sshd: login kept through a flood ($sshd_isa)" "$sshd_isa" flood
        # covers: CONFIG_SSHD_REQUIRE_STRICT_KEX red
        # covers: CONFIG_SSHD_SEALED_REFUSALS red
        par_row sshd_row "sshd: refusals neither asked nor sealed canary ($sshd_isa)" "$sshd_isa" loose
        par_row sshd_row "sshd: flood without a login canary ($sshd_isa)" "$sshd_isa" noin
        par_row sshd_row "sshd: login past silent connections ($sshd_isa)" "$sshd_isa" silent
        par_row sshd_row "sshd: silent connections alone canary ($sshd_isa)" "$sshd_isa" alone
        # covers: CONFIG_SSHD_USER_SESSION boot
        par_row sshd_row "sshd: an administrator turns the machine off ($sshd_isa)" "$sshd_isa" admin
        # covers: CONFIG_SSHD_ADMIN_TOOLS red
        par_row sshd_row "sshd: no administrator's tools canary ($sshd_isa)" "$sshd_isa" adminoff
        par_row sshd_row "sshd: an administrator restarts the machine ($sshd_isa)" "$sshd_isa" reboot
        # covers: Keys.login_confirm good
        # covers: CONFIG_SSHD_ADMIN_PASSPHRASE boot
        par_row sshd_row "sshd: an order with the passphrase ($sshd_isa)" "$sshd_isa" order
        # covers: Keys.login_confirm refused red
        # covers: CONFIG_SSHD_ADMIN_PASSPHRASE red
        par_row sshd_row "sshd: an order with a wrong passphrase canary ($sshd_isa)" "$sshd_isa" orderwrong
        # covers: Keys.device_answer good
        # covers: CONFIG_USB_APPROVE boot
        par_row sshd_row "sshd: a USB stick allowed over SSH ($sshd_isa)" "$sshd_isa" usb
        # covers: Keys.device_answer refused red
        # covers: CONFIG_SSHD_USB_APPROVE red
        # covers: CONFIG_USB_APPROVE red
        par_row sshd_row "sshd: a USB stick with a wrong passphrase canary ($sshd_isa)" "$sshd_isa" usbwrong
        par_row sshd_row "sshd: an old disk copy keeps a removed key out ($sshd_isa)" "$sshd_isa" oldcopy
        par_row sshd_row "sshd: old disk copy with its old TPM canary ($sshd_isa)" "$sshd_isa" oldboth
        par_row sshd_row "sshd: a TPM that fails once opens after the retry ($sshd_isa)" "$sshd_isa" tpmonce
        par_row sshd_row "sshd: a TPM that never answers keeps SSH closed ($sshd_isa)" "$sshd_isa" tpmnever
        par_row sshd_row "sshd: a cat lent no folder reads nothing ($sshd_isa)" "$sshd_isa" cat
        par_row sshd_row "sshd: a cat that holds the root canary ($sshd_isa)" "$sshd_isa" catroot
} # gate rows


# gate-slot: preset_boot_generic_aarch64_hvf_canary 50
gate_rows_held_start() {
    # What a person at the machine reads and answers (tools/gate/screen_row.py), on the preset's own machine.
    screen_row() { # screen_row <label> <what> <preset> <riscv64|aarch64|x86_64> ["<CONFIG_X=y>..."]
        local label="$1" what="$2" preset="$3" isa="$4" lines="${5:-}" cfg out
        printf "  %-26s" "${label}..."
        preset_gated "$preset" "$isa" || return
        cfg="$AZOS_OUT/build/screen-$preset-$isa${lines:+-lines}.config"; out="$CI_LOG_DIR/screen-$what-$isa.out"
        mkdir -p "$CI_LOG_DIR"
        { preset_cell_config "$preset" "$isa" "$cfg" "$out" && preset_cell_lines "$cfg" "$out" "$lines"; } \
            || { bad; echo "      $PRESET_WHY"; return; }
        if ! env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT" build </dev/null >"$out" 2>&1; then
            bad; echo "      make build failed (log kept: $out)"; return
        fi
        par_ready
        if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
            python3 "$REPO_ROOT/tools/gate/screen_row.py" "$what" "$isa" "$cfg" >"$out" 2>&1; then
            ok; rm -f "${out:?}"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    # A desktop of the Separation level, on a machine with no source of random numbers; the canary has one. One kernel for both.
    local hold="CONFIG_ENTROPY_UNSEEDED_FAIL_CLOSED=y CONFIG_ENTROPY_UNSEEDED_HOLD=y"
    par -s "entropy: held start, safe mode and its console (riscv64)" screen_row "entropy: held start, safe mode and its console (riscv64)" held desktop riscv64 "$hold"
    par -s "entropy: held start, safe mode and its console (aarch64)" screen_row "entropy: held start, safe mode and its console (aarch64)" held desktop aarch64 "$hold"
    par -s "entropy: held start, safe mode and its console (x86_64)" screen_row "entropy: held start, safe mode and its console (x86_64)" held desktop x86_64 "$hold"
    par -s "entropy: a seeded start is not held canary (riscv64)" screen_row "entropy: a seeded start is not held canary (riscv64)" held-seeded desktop riscv64 "$hold"
    par -s "entropy: a seeded start is not held canary (aarch64)" screen_row "entropy: a seeded start is not held canary (aarch64)" held-seeded desktop aarch64 "$hold"
    par -s "entropy: a seeded start is not held canary (x86_64)" screen_row "entropy: a seeded start is not held canary (x86_64)" held-seeded desktop x86_64 "$hold"
    # The automotive preset as it is: Separation, no screen.
    par -s "entropy: held start with nothing to open (riscv64)" screen_row "entropy: held start with nothing to open (riscv64)" held-alone automotive riscv64
    par -s "entropy: held start with nothing to open (aarch64)" screen_row "entropy: held start with nothing to open (aarch64)" held-alone automotive aarch64
    par -s "entropy: held start with nothing to open (x86_64)" screen_row "entropy: held start with nothing to open (x86_64)" held-alone automotive x86_64
} # gate rows
