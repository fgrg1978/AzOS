# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: views_row 10
gate_rows_views_row() {
# ── inspect: a view region needs its grant, BOTH ISAs ───────────────────────
#
# The kernel keeps no /proc: the topology wiring a service reads is in a view
# region of the introspection tree (`inspect.names`, `.rpc`, `.mcp`,
# `.components`, `.logins`, `.clock`), granted only to the rows that declare
# it. abitest's `check_views` (the autorun row: the task view, the public and
# the admin regions, no view) prints
#
#   views: public=1 admin=1 views=0
#
# and its `views:` checks: the public and the admin region granted,
# each of the view keys finding no capability, the public region naming
# no task, and a child it starts listed under it in the admin task list when
# the spawn returns, off the list when its reap returns, and reaped. The list
# is read with no wait: the kernel writes a task's row where the task changes.
# Read back: views=0, the `ok` lines naming exactly the `views:` checks of check_views's
# source (tools/gate/abitest_names.py), no `FAIL`. The canary row boots
# `inspect-view-canary` (every published view granted with the public region)
# and must see views>0 and a `... is not granted` check fail; the stale row
# boots `task-view-stale-canary` (a task's row written at the next refresh,
# not where it changes) and must see a task-list check about the child fail.
views_row() { # <label> <isa: rv|arm> <features> <held|canary|stale>
    local label="$1" isa="$2" feats="$3" want="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug log kcopy dcopy
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"; kcopy="$CI_LOG_DIR/${slug}-kernel"; dcopy="$CI_LOG_DIR/${slug}-disk.img"
    rm -f "$log" "$kcopy" "$dcopy"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats) did not build"; return; fi
        cp "$KERNEL" "$kcopy"; row_disk $AZOS_OUT/build/disk-abitest.img "$dcopy"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kcopy" -smp 4 \
            -global virtio-mmio.force-legacy=false -device virtio-rng-device \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats) did not build"; return; fi
        cp "$A64_IMG" "$kcopy"; row_disk $AZOS_OUT/build/disk-aarch64-abitest.img "$dcopy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-abitest.img"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kcopy" -global virtio-mmio.force-legacy=false \
            -drive file="$dcopy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0 fault='panic|\[FATAL\]|AARCH64-TRAP\] unhandled'
    while [ "$i" -lt 180 ]; do
        grep -aqF "views: the child is reaped" "$log" 2>/dev/null && break
        grep -aqiE "$fault" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy" "$dcopy"
    if grep -aqiE "$fault" "$log" 2>/dev/null; then
        bad; echo "      the kernel faulted:"
        grep -aiE -m3 "$fault" "$log" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local line views oks fails names
    line="$(grep -a "\[ABITEST\] views: public=" "$log" | tr -d '\r' | sed -n '1p')"
    if [ -z "$line" ] || ! grep -aqF "views: the child is reaped" "$log"; then
        bad; echo "      abitest never finished its view check"
        echo "      log kept: $log"; return
    fi
    views="$(printf '%s\n' "$line" | sed -n 's/.* views=\([0-9][0-9]*\).*/\1/p')"
    oks="$(grep -a "\[ABITEST\]   ok   views: " "$log" | wc -l | tr -d ' ')"
    fails="$(grep -a "\[ABITEST\]  FAIL  views: " "$log" | tr -d '\r')"
    if [ "$want" = held ]; then
        if names="$(python3 "$REPO_ROOT/tools/gate/abitest_names.py" \
                "$REPO_ROOT/userspace/tests/abitest/src/memory.rs" "views: " "$log" 16 2>&1)" \
           && [ "${views:-x}" = 0 ] && [ -z "$fails" ]; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      want views=0, one ok line per views: check of check_views and no FAIL views lines; read ($oks ok):"
        [ -n "$names" ] && printf '%s\n' "$names" | sed -n '1,8s|^|        |p'
    elif [ "$want" = stale ]; then
        if printf '%s\n' "$fails" | qgrep -qE "task list shows the child|reaped child is off the task list"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary (task rows written at the next refresh) failed no task-list check; read ($oks ok):"
    else
        if [ "${views:-0}" -gt 0 ] 2>/dev/null && printf '%s\n' "$fails" | qgrep -qF "is not granted"; then
            ok; rm -f "$log"; return
        fi
        bad; echo "      the canary (views granted with the public region) granted none; read ($oks ok):"
    fi
    echo "        $line"
    [ -n "$fails" ] && printf '%s\n' "$fails" | sed -n '1,6s|^|        |p'
    echo "      log kept: $log"
}
par_row views_row "inspect: views need their grant"          rv  qemu held
par_row views_row "aarch64 inspect: views need their grant"  arm qemu held
par_row views_row "inspect: views canary"                    rv  qemu,inspect-view-canary canary
par_row views_row "aarch64 inspect: views canary"            arm qemu,inspect-view-canary canary
par_row views_row "inspect: task list stale canary"          rv  qemu,task-view-stale-canary stale
par_row views_row "aarch64 inspect: task list stale canary"  arm qemu,task-view-stale-canary stale
} # gate rows

# gate-slot: host_value_row 10
gate_rows_host_value_row() {
# A host suite built with one Kconfig symbol at another value than the gate's: the
# config is the robot cell's with that line changed, so the limit under test is the
# one set here. With a feature and a test the row is a canary (that test must fail
# alone), else the whole suite must pass.
host_value_row() { # <label> <suite> <SYMBOL=value> [<feature> <test>]
    local label="$1" suite="$2" sym="${3%%=*}" val="${3#*=}" feat="${4:-}" test="${5:-}" out cfg
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    cfg="$AZOS_OUT/target/host-value/${suite}-${sym}-${val}.config"
    mkdir -p "${cfg%/*}"
    { grep -v "^CONFIG_${sym}=" "$ROBOT_PRIMARY_CONFIG"; echo "CONFIG_${sym}=${val}"; } >"$cfg"
    if [ -z "$feat" ]; then
        CARGO_TARGET_DIR="$AZOS_OUT/target/host-value/${suite}-${sym}-${val}" KCONFIG_CONFIG="$cfg" \
            host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release
        if echo "$out" | qgrep -qE "^test result: ok\. [1-9][0-9]* passed" && ! echo "$out" | qgrep -qE "^test result: FAILED"; then ok
        else
            bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|^warning|panicked at|FAILED" | sed 's/^/      /'
        fi
        return
    fi
    CARGO_TARGET_DIR="$AZOS_OUT/target/host-value/${suite}-${sym}-${val}-canary" KCONFIG_CONFIG="$cfg" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release --features "$feat" -- "$test"
    if echo "$out" | qgrep -qE "(test |::)${test} \.\.\. FAILED" \
       && echo "$out" | qgrep -qE "test result: FAILED\. 0 passed; 1 failed"; then
        ok; echo "$out" | grep -m1 -A1 "panicked at" | sed -n 2p | cut -c1-200 | sed 's/^/      canary caught: /'
    else
        bad; echo "      $suite ${sym}=${val} --features $feat: $test did not fail alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: host_cfg_row 10
gate_rows_host_cfg_row() {
# host_cfg_row <label> <suite> <on|off> <test filter>: the suite built with
# RECEIPT_PROVENANCE on or off (a target dir of its own), the filtered tests pass.
host_cfg_row() {
    local label="$1" suite="$2" state="$3" filter="$4" out cfg="$CI_LOG_DIR/$2-receipt-$3.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    receipt_host_cfg "$state" "$cfg" || { bad; echo "      $cfg: olddefconfig lost RECEIPT_PROVENANCE=$state"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-receipt-$state" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release -- "$filter"
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "      $suite (RECEIPT_PROVENANCE=$state): $filter did not pass"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
# host_cfg_canary_row <label> <suite> <on|off> <feature> <test fn>: the same
# build with a gate feature that breaks the behaviour; exactly the test fails.
host_cfg_canary_row() {
    local label="$1" suite="$2" state="$3" feat="$4" test="$5" out cfg="$CI_LOG_DIR/$2-receipt-$3.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    receipt_host_cfg "$state" "$cfg" || { bad; echo "      $cfg: olddefconfig lost RECEIPT_PROVENANCE=$state"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-receipt-$state-canary" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release --features "$feat" -- "$test"
    if echo "$out" | qgrep -qE "(test |::)${test} \.\.\. FAILED" \
       && echo "$out" | qgrep -qE "test result: FAILED\. 0 passed; 1 failed"; then ok
    else
        bad; echo "      $suite (RECEIPT_PROVENANCE=$state) --features $feat: $test did not fail alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: usb_limits_row 280
gate_rows_decisions_reserved_rule_canary() {
# The refusal limiter (crates/core/decision short.rs): held with interrupts off, and never waited for without a bound.
host_job host_canary_row "decisions: limiter irqs on canary" sched-policy-tests limiter-irqs-on-canary limiter_masks_interrupts
host_job host_canary_row "decisions: limiter spins canary" sched-policy-tests limiter-spins-canary busy_limiter_counts_and_returns
host_job host_canary_row "decisions: reserved rule canary" decisions-tests reserved-rule-known-canary reserved_numbers_name_no_rule
} # gate rows

# gate-slot: lazy_host_row 150
gate_rows_decisions_keyed_login_row_canary() {
# canary-keyed-origin: the SSH server's login record loses the user's row.
host_job host_canary_row "decisions: keyed login row canary" decisions-tests canary-keyed-origin \
    a_keyed_login_record_keeps_the_users_row
} # gate rows

# gate-slot: domain_host_row 680
gate_rows_decisions_word_form_canary() {
    host_job mutant_row "why: TPM count attempts hidden canary" ssh-count-fields-hidden
# The word form, the tick scale and the record the view is handed (decisions-tests view.rs).
host_job host_canary_row "decisions: word form canary" decisions-tests prov-words-swap-canary \
    words_are_the_byte_form
host_job host_canary_row "decisions: tick scale canary" decisions-tests ticks-ns-truncate-canary \
    ticks_scale_exactly
host_job host_canary_row "decisions: view record canary" decisions-tests ring,view-record-no-clock-canary \
    the_view_gets_lookups_words
host_job host_canary_row "decisions: memory kill canary" decisions-tests mem-kill-unrecorded-canary \
    a_memory_kill_is_a_record_of_its_victim
host_job host_canary_row "decisions: dma gate canary" decisions-tests dma-gate-unrecorded-canary \
    dma_gate_records_its_function
# The durable receipt keeps every number whole (the first two saturated to 32 bits
# and the third cut to 40 before the versioned layout), and a refusal the
# recorder cannot take is counted by rule and reported, a safety one admitted
# into the reserve.
host_job host_canary_row "decisions: compact receipt canary" decisions-tests compact-saturate-canary \
    every_rule_survives_the_compact_round_trip
host_job host_canary_row "decisions: receipt identity canary" decisions-tests compact-identity-canary \
    every_rule_survives_the_compact_round_trip
# The record's versions (decisions-tests compat.rs): a later minor of the full
# form and of the receipt decodes what this reader knows, the bytes past the
# full form are skipped, an unknown critical receipt part refuses the receipt,
# another major is refused by name.
host_job host_canary_row "decisions: later minor canary" decisions-tests canary-decision-exact-version \
    compat_a_later_minor_of_either_form_decodes_what_it_knows
host_job host_canary_row "decisions: trailing bytes canary" decisions-tests canary-decision-exact-length \
    compat_the_bytes_past_the_full_form_are_skipped
host_job host_canary_row "decisions: critical part canary" decisions-tests canary-decision-critical-skipped \
    compat_an_unknown_critical_part_refuses_the_receipt
host_job host_canary_row "decisions: later major canary" decisions-tests canary-decision-any-major \
    compat_a_later_major_is_refused_by_name
} # gate rows

# gate-slot: domain_host_row 740
gate_rows_decisions_receipt_match_canary() {
host_job host_canary_row "decisions: receipt match canary" decisions-tests canary-receipts-all-chained \
    a_receipt_matches_the_sealed_event_it_was_written_for
# The seal mark `why ID` ends its chain with (Kconfig DECISD_SEAL_MARK): a seal
# covers the records before its `through`, not the one at it
# (canary-seal-mark-covers-through). The suite's own row runs the `sealmark_`
# tests, the ring given and not (the option on and off).
host_job host_canary_row "decisions: seal mark canary" decisions-tests canary-seal-mark-covers-through \
    sealmark_a_seal_through_the_record_does_not_cover_it
# Re-derivable decisions (tools/forensic/decision_replay): a mutated record is a
# mismatch (canary-trust-verdict: the replay believes the record); a record that
# lacks an input is reported, never guessed (canary-guess-missing); with
# DECISION_SLACK on (`slack`) the sites store their margin and the replay holds
# it to the recomputed one (canary-slack-dropped: the journal drops it). The
# suite's own row is DECISION_SLACK off.
# The fixture log is written from the configured admission cap (RT_DL_CAP_PCT), never
# recorded at one value: the suite passes at two caps other than the default, and the
# canary that expects the default cap's headroom goes red at one of them.
host_job host_value_row "rederive: admission cap 100" decision-replay-tests RT_DL_CAP_PCT=100
host_job host_value_row "rederive: admission cap 60" decision-replay-tests RT_DL_CAP_PCT=60
host_job host_value_row "rederive: pinned cap canary" decision-replay-tests RT_DL_CAP_PCT=100 canary-cap-pinned the_recorded_fixture_replays_with_no_mismatch
host_job host_canary_row "rederive: mutated record canary" decision-replay-tests canary-trust-verdict \
    a_mutated_record_is_a_mismatch
host_job host_canary_row "rederive: missing input canary" decision-replay-tests canary-guess-missing \
    a_missing_input_is_reported_not_guessed
host_job host_canary_row "rederive: slack canary" decision-replay-tests slack,canary-slack-dropped \
    slack_a_refusal_carries_its_margin_only_when_built_in
host_job host_features_row "rederive: slack on" decision-replay-tests slack
} # gate rows

# gate-slot: domain_host_row 760
gate_rows_decisions_resolve_per_task_canary() {
# A receipt resolves to its record for the task it was handed to alone
# (canary-resolve-any-task: the server answers it for any task).
host_job host_canary_row "decisions: resolve per task canary" decisions-tests canary-resolve-any-task \
    why_own_resolves_per_task
} # gate rows

# gate-slot: domain_host_row 790
gate_rows_inspect_decision_counts_admin_only_canary() {
# A dropped record: the counts by rule go on past it, and it is counted by ring.
host_job mutant_row "records: early region without its header canary" records-early-header-lost
host_job mutant_row "inspect: the USB view under another target canary" usb-view-under-device-target
host_job mutant_row "inspect: dropped decision waits canary" inspect-dropped-decision-waits
host_job mutant_row "inspect: dropped records count canary" inspect-dropped-records-halved
# Every Domain's decision counts are in the admin region only
# (decision-metrics-public-canary: the public tree carries them).
host_job host_canary_row "inspect: decision counts admin-only canary" inspect-tests decision-metrics-public-canary \
    public_tree_has_no_decisions
# A gateway's export-only call is answered from the exporting Domains' records
# alone, so a non-exporting Domain's record never reaches a remote peer
# (canary-export-unfiltered: every record is), and a record of no Domain is never
# an export (canary-export-any-subject).
host_job host_canary_row "decisions: export-only gateway canary" decisions-tests canary-export-unfiltered \
    export_call_sees_exported_only
host_job host_canary_row "decisions: export subject canary" decisions-tests canary-export-any-subject \
    export_subject_is_a_domain
} # gate rows

# gate-slot: domain_host_row 810
gate_rows_decisions_provenance_version_canary() {
# The universal receipt's full form is version 2: a decoder that accepts any
# version byte takes a layout it cannot read (provenance-version-skip-canary).
host_job host_canary_row "decisions: provenance version canary" decisions-tests provenance-version-skip-canary \
    receipt_decoder_refuses_another_version_and_reserved_bytes
# RECEIPT_PROVENANCE on and off (the suite reads the symbol through azos_limits,
# so each row builds it under its own configuration): the authority, signer and
# site a caller names are captured with the symbol on (receipt-authority-skip-canary:
# the setter stores nothing) and left clear with it off (receipt-provenance-leak-canary:
# stored anyway).
host_job host_cfg_row "decisions: receipt provenance on" decisions-tests on receipt_provenance_follows_the_symbol
host_job host_cfg_row "decisions: receipt provenance off" decisions-tests off receipt_provenance_follows_the_symbol
host_job host_cfg_canary_row "decisions: receipt authority canary" decisions-tests on receipt-authority-skip-canary \
    receipt_provenance_follows_the_symbol
host_job host_cfg_canary_row "decisions: receipt provenance off canary" decisions-tests off receipt-provenance-leak-canary \
    receipt_provenance_follows_the_symbol
# The image and row a caller names always reach the journal
# (receipt-builder-drops-origin-canary), and the wrappers of the builder write
# what it writes (receipt-wrapper-diverges-canary).
host_job host_canary_row "decisions: receipt builder origin canary" decisions-tests receipt-builder-drops-origin-canary \
    receipt_builder_keeps_the_image_and_the_row
host_job host_canary_row "decisions: receipt wrapper canary" decisions-tests receipt-wrapper-diverges-canary \
    receipt_wrappers_write_what_the_builder_writes
} # gate rows

# gate-slot: noext_host_row 620
gate_rows_inspect_bytes_from_words_canary() {
# `wake-public-tid-canary` (`inspect_metrics.rs`): the public region's wake row carries
# the TID of the task woken, so a reader of the region without the admin right sees
# another Domain's task: the inspect-tests row must fail.
host_job mutant_row "inspect: exit counts swapped canary" exit-counts-swapped
host_job mutant_row "records: shared number moved canary" record-number-moved
host_job mutant_row "accel: bundle word unmarked canary" accel-bundle-unmarked
host_job mutant_row "records: guard number moved canary" guard-number-moved
host_job host_canary_row "inspect: bytes from words canary" inspect-tests bytes-words-len-canary \
    bytes_from_words_read_back
host_job host_canary_row "wake: public TID canary (host)" inspect-tests wake-public-tid-canary \
    a_public_reader_never_sees_a_task_id
} # gate rows

# gate-slot: decisions_ring 10
gate_rows_decisions_ring() {
# The decision journal with the ring built (decisions-tests `ring`, the gate's
# dev cell: DECISION_RECORDS_DEV and DECISION_REFUSALS_DURABLE both on). The
# ring's records claim ids between the durable ones, so a journal keyed by id
# lost a refusal to the next one N ids on; the `journal_` tests pin that the
# last N durable records are held, by id and by query; the `ring_` tests that
# a decision is a record of the substrate's decision ring. The suite's own row
# builds `durable` only, where the ids are dense and the keying cannot show.
if ci_row_begin "decisions(ring)"; then
printf "  %-26s" "decisions(ring)..."
if dr_out=$( (cd "${REPO_ROOT}/tests/host/decisions-tests" && CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/decisions-tests" "$CARGO" test --release --features ring 2>&1) ) \
   && echo "$dr_out" | qgrep -qE "^test result: ok\. [1-9][0-9]* passed"; then
    ok
else
    bad; echo "$dr_out" | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'; ci_debug_dump "decisions-ring" "$dr_out"
fi
fi; ci_row_end

# The decision layer's copies to the sealed security log's ring (decisions-
# tests `seclog`): built from a copy of the gate's host configuration with
# SEC_LOG and SEC_LOG_IMAGE on, so the ring exists; the `seclog_` tests read
# it back after `record` and check the rate cap, the events' lineage and the
# image records. Canary: `canary-no-security-copy` (nothing is copied) must
# turn them red; each lineage and image canary turns its one test red.
if ci_row_begin "decisions(seclog)"; then
printf "  %-26s" "decisions(seclog)..."
ds_cfg="$CI_LOG_DIR/decisions-seclog.config"; mkdir -p "$CI_LOG_DIR"
cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$ds_cfg" 2>/dev/null; printf 'CONFIG_KLOG=y\nCONFIG_SEC_LOG=y\nCONFIG_SEC_LOG_IMAGE=y\n' >>"$ds_cfg"
if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$ds_cfg" python3 -m olddefconfig >/dev/null 2>&1) || ! grep -q '^CONFIG_SEC_LOG=y$' "$ds_cfg" || ! grep -q '^CONFIG_SEC_LOG_IMAGE=y$' "$ds_cfg"; then
    bad; echo "      $ds_cfg: olddefconfig lost SEC_LOG or SEC_LOG_IMAGE"
else
    ds_run() { (cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$ds_cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/decisions-seclog" "$CARGO" test --release --features "seclog$1" -- seclog_ 2>&1); }
    if ds_out=$(ds_run "") && echo "$ds_out" | qgrep -qE "^test result: ok\. 17 passed"; then
        ds_c=$(ds_run ",canary-no-security-copy"); ds_g=$(ds_run ",canary-global-security-bucket")
        ds_one=""
        for ds_pair in canary-lineage-unwritten:seclog_a_tasks_event_names_its_parent_and_domain \
            canary-lineage-any-subject:seclog_an_event_about_no_task_has_no_lineage \
            canary-image-every-exec:seclog_an_image_is_recorded_once_a_boot; do
            ds_o=$(ds_run ",${ds_pair%%:*}")
            echo "$ds_o" | qgrep -qE "^test seclog::${ds_pair#*:} \.\.\. FAILED" \
                && echo "$ds_o" | qgrep -qE "^test result: FAILED\. 16 passed; 1 failed" || ds_one="$ds_one ${ds_pair%%:*}"
        done
        ds_off="$CI_LOG_DIR/decisions-seclog-noimage.config"
        grep -v '^CONFIG_SEC_LOG_IMAGE=' "$ds_cfg" >"$ds_off"; echo '# CONFIG_SEC_LOG_IMAGE is not set' >>"$ds_off"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$ds_off" python3 -m olddefconfig >/dev/null 2>&1)
        ds_offrun() { (cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$ds_off" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/decisions-seclog-noimage" "$CARGO" test --release --features "seclog$1" -- imageoff_ 2>&1); }
        ds_offrun "" | qgrep -qE "^test result: ok\. 1 passed" || ds_one="$ds_one SEC_LOG_IMAGE=n"
        ds_offrun ",canary-image-ignores-option" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed" || ds_one="$ds_one canary-image-ignores-option"
        if echo "$ds_c" | qgrep -qE "^test result: FAILED\. 3 passed; 14 failed" \
            && echo "$ds_g" | qgrep -qE "^test result: FAILED\. 13 passed; 4 failed" && [ -z "$ds_one" ]; then
            ok
        else
            bad; echo "      a canary did not turn its tests red (nothing copied: the ring's readers; shared bucket: exactly four; lineage and image: their one test):${ds_one}"; { echo "$ds_c"; echo "$ds_g"; } | grep "^test result" | sed 's/^/      /'
        fi
    else
        bad; echo "$ds_out" | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'; ci_debug_dump "decisions-seclog" "$ds_out"
    fi
fi
fi; ci_row_end
} # gate rows

# gate-slot: decisions_seal_mark_ring 10
gate_rows_decisions_seal_mark_ring() {
# The seal mark over the substrate's own security ring (decisions-tests
# `seclog`, `sealmark_ring`, the configuration of the row above): a refused
# capture's record is not sealed until a seal past it is published, then
# sealed by that seal; a placement is never carried. Canaries: nothing copied
# (canary-no-security-copy) and a seal through the record covering it
# (canary-seal-mark-covers-through) each turn it red.
if ci_row_begin "decisions(seal mark ring)"; then
printf "  %-26s" "decisions(seal mark ring)..."
dm_cfg="$CI_LOG_DIR/decisions-sealmark.config"; mkdir -p "$CI_LOG_DIR"
cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$dm_cfg" 2>/dev/null; printf 'CONFIG_KLOG=y\nCONFIG_SEC_LOG=y\n' >>"$dm_cfg"
if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$dm_cfg" python3 -m olddefconfig >/dev/null 2>&1) || ! grep -q '^CONFIG_SEC_LOG=y$' "$dm_cfg"; then
    bad; echo "      $dm_cfg: olddefconfig lost SEC_LOG"
else
    dm_run() { (cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$dm_cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/decisions-seclog" "$CARGO" test --release --features "seclog$1" -- sealmark_ring 2>&1); }
    if dm_out=$(dm_run "") && echo "$dm_out" | qgrep -qE "^test result: ok\. 1 passed"; then
        dm_c=$(dm_run ",canary-no-security-copy"); dm_t=$(dm_run ",canary-seal-mark-covers-through")
        if echo "$dm_c" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed" \
            && echo "$dm_t" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed"; then
            ok
        else
            bad; echo "      a canary did not turn the ring's seal mark red:"; { echo "$dm_c"; echo "$dm_t"; } | grep "^test result" | sed 's/^/      /'
        fi
    else
        bad; echo "$dm_out" | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'; ci_debug_dump "decisions-sealmark" "$dm_out"
    fi
fi
fi; ci_row_end

# The security ring alone (Kconfig DECISD_SEAL_MARK, `MemObj klog.sec`), with
# SEC_LOG on and the option on and off: decisions-tests `segment_` attaches a
# region of the build's layout and marks a refused capture sealed through the
# segment alone (off: the packed layout), and topology-tests `decisd_seal_mark`
# finds the built-in row holding klog.sec and never klog.ring. Canary: the
# segment without a header of its own (canary-record-segment-unheaded) turns
# the on run red.
if ci_row_begin "decisions(security segment)"; then
printf "  %-26s" "decisions(security segment)..."
sg_bad=""; mkdir -p "$CI_LOG_DIR"
for sg_mode in on off; do
    sg_cfg="$CI_LOG_DIR/decisions-segment-$sg_mode.config"
    cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$sg_cfg" 2>/dev/null; printf 'CONFIG_KLOG=y\nCONFIG_SEC_LOG=y\n' >>"$sg_cfg"
    [ "$sg_mode" = off ] && printf '# CONFIG_DECISD_SEAL_MARK is not set\n' >>"$sg_cfg"
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$sg_cfg" python3 -m olddefconfig >/dev/null 2>&1) || ! grep -q '^CONFIG_SEC_LOG=y$' "$sg_cfg"; then
        sg_bad="$sg_bad $sg_mode:olddefconfig lost SEC_LOG"; continue
    fi
    sg_want=y; [ "$sg_mode" = off ] && sg_want=n
    if [ "$(grep -c '^CONFIG_DECISD_SEAL_MARK=y$' "$sg_cfg")" != "$( [ $sg_want = y ] && echo 1 || echo 0)" ]; then
        sg_bad="$sg_bad $sg_mode:DECISD_SEAL_MARK is not $sg_want"; continue
    fi
    sg_t="$AZOS_OUT/target/host-canary/decisions-segment-$sg_mode"
    sg_d=$(cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$sg_cfg" CARGO_TARGET_DIR="$sg_t" "$CARGO" test --release --features seclog -- segment_ 2>&1)
    echo "$sg_d" | qgrep -qE "^test result: ok\. 1 passed" || sg_bad="$sg_bad $sg_mode:decisions"
    sg_p=$(cd "${REPO_ROOT}/tests/host/topology-tests" && KCONFIG_CONFIG="$sg_cfg" CARGO_TARGET_DIR="$sg_t-topo" "$CARGO" test --release -- decisd_seal_mark 2>&1)
    echo "$sg_p" | qgrep -qE "^test result: ok\. 2 passed" || sg_bad="$sg_bad $sg_mode:topology"
    if [ "$sg_mode" = on ]; then
        sg_c=$(cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$sg_cfg" CARGO_TARGET_DIR="$sg_t" "$CARGO" test --release --features seclog,canary-record-segment-unheaded -- segment_ 2>&1)
        echo "$sg_c" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed" || sg_bad="$sg_bad on:the unheaded canary stayed green"
    fi
done
if [ -z "$sg_bad" ]; then
    ok
else
    bad; echo "      $sg_bad"; { echo "$sg_d"; echo "$sg_p"; } | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: ktest_row 10
gate_rows_ktest_row() {
    ktest_row() { # ktest_row <label> <isa: rv|arm> <extra features> <expected not-ok names, space separated; a leading + : these at least, others may fail too> [kernel command line] [ERE the log must match] [disk image target]
        local label="$1" isa="$2" extra="$3" want="$4" n_want rcfg atleast=""
        case "$want" in +*) atleast=1; want="${want#+}" ;; esac
        local -a app=(); [ -n "${5:-}" ] && app=(-append "$5")
        # A disk (K1): a private copy of a fresh image, so FAT32 mounts and
        # `fs-wb` runs (the `ktest disk` rows).
        local -a drv=() dimg=
        if [ "$isa" = arm ]; then rcfg="$AARCH64_CONFIG"; else rcfg="${KCONFIG_CONFIG:-$PRIMARY_CONFIG}"; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/ktest-${tag}.log" kimg="$CI_LOG_DIR/kernel-ktest-${tag}"
        rm -f "$log" "$kimg"
        if [ -n "${7:-}" ]; then
            dimg="$CI_LOG_DIR/disk-ktest-${tag}.img"
            fresh_disk "$7" && cp "$7" "$dimg" || { bad; echo "      disk image $7 did not build"; return; }
            drv=(-drive "file=$dimg,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
        fi
        if [ -n "${KTEST_KERNEL:-}" ]; then
            cp "$KTEST_KERNEL" "$kimg"
        elif [ "$isa" = rv ]; then
            kbuild "$KTEST_FEATS$extra" || { bad; echo "      riscv64 --features $KTEST_FEATS$extra did not build"; return; }
            cp "$KERNEL" "$kimg"
        else
            a64_kbuild "$KTEST_FEATS$extra" || { bad; echo "      aarch64 --features $KTEST_FEATS$extra did not build"; return; }
            a64_kernel_check || return
            cp "$A64_IMG" "$kimg" && cp "$A64_KERNEL" "$kimg.elf"
        fi
        [ "$isa" = arm ] && [ -n "${KTEST_KERNEL:-}" ] && [ -f "$KTEST_KERNEL.elf" ] && cp "$KTEST_KERNEL.elf" "$kimg.elf"
        n_want="$(python3 tools/gate/ktest_registry.py count --isa "$isa" --select "$KTEST_FEATS$extra" --config "$rcfg" 2>&1)" \
            || { bad; echo "      the source's test list: $n_want"; rm -f "$kimg" "$kimg.elf"; return; }
        par_ready
        qemu_wait
        stall_setup "$isa" "$tag"
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp "${KTEST_SMP:-4}" ${KTEST_QEMU_EXTRA:-} \
                ${app[@]+"${app[@]}"} ${drv[@]+"${drv[@]}"} ${STALL_ARGS[@]+"${STALL_ARGS[@]}"} </dev/null >"$log" 2>&1 &
        else
            # Kconfig KTEST_SEMIHOSTING_EXIT: the runner's exit status rides
            # on semihosting SYS_EXIT (PSCI SYSTEM_OFF has none).
            "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max,pauth=on -smp "${KTEST_SMP:-4}" ${KTEST_QEMU_EXTRA:-} -nographic \
                -semihosting-config enable=on,target=native \
                -kernel "$kimg" ${app[@]+"${app[@]}"} ${drv[@]+"${drv[@]}"} ${STALL_ARGS[@]+"${STALL_ARGS[@]}"} </dev/null >"$log" 2>&1 &
        fi
        local pid=$! i=0
        if [ "$isa" = rv ]; then stall_watch "$isa" "$kimg" "$log" "$pid"
        else stall_watch "$isa" "$([ -n "${KTEST_KERNEL:-}" ] && echo "$KTEST_KERNEL.elf" || echo "$A64_KERNEL")" "$log" "$pid"; fi
        # The runner powers the machine off; the wait is only a backstop (the
        # late tests take about a minute together).
        while [ "$i" -lt 600 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.5; done
        # QEMU's exit status carries the verdict too (kernel/src/ktest.rs
        # power_off): 0 for a clean run, 1 otherwise, on riscv64 (the
        # sifive_test finisher) and aarch64 (semihosting SYS_EXIT). The row
        # needs BOTH the TAP lines and the status to agree: either one wrong
        # fails it (a failed run that exits 0 was seen once in ~7 runs on
        # riscv64, when OpenSBI's shutdown overwrote the finisher's 1).
        local qrc=timeout
        stall_settle
        if kill -0 "$pid" 2>/dev/null; then kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        else wait "$pid" 2>/dev/null; qrc=$?; fi
        stall_finish
        rm -f ${dimg:+"$dimg"}
        tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
        # KTEST_SKIP_ISA: an `[ISA]` field the kernel read as absent (`poe=probed-absent`) means the
        # CPU model cannot run what the row tests: a skip the allow-list names, never a pass.
        if ktest_isa_absent "$log"; then
            skip_row; echo "skipped (the CPU model lacks what the row tests: [ISA] ${KTEST_SKIP_ISA})"
            rm -f "$log" "$kimg" "$kimg.elf" "$kimg.features"; return
        fi
        local plan why=""
        plan="$(sed -n 's/^1\.\.\([0-9][0-9]*\)$/\1/p' "$log" | sed -n '1p')"
        if [ -z "$plan" ]; then why="no TAP plan line (1..N)"
        elif [ "$plan" != "$n_want" ]; then
            why="plan 1..$plan, the source registers $n_want tests: $(python3 tools/gate/ktest_registry.py verify --isa "$isa" --select "$KTEST_FEATS$extra" --config "$rcfg" --log "$log" 2>&1)"
        else why="$(ktest_tap_why "$log" "$plan" "$atleast" "$want")" || why="the verdict did not run"
        fi
        if [ -z "$why" ] && [ -n "${6:-}" ]; then
            # One pattern per line, all required.
            while IFS= read -r pat; do
                [ -n "$pat" ] && ! grep -aqE "$pat" "$log" && { why="no line matching: $pat"; break; }
            done <<< "$6"
        fi
        # A test that wants CPUs may skip only on a machine without them.
        [ -n "$why" ] || { why="$(ktest_cpu_skip "$log" "${KTEST_SMP:-4}")" && why="skipped for want of CPUs on a -smp ${KTEST_SMP:-4} machine: $why" || why=""; }
        [ -n "$why" ] || { why="$(ktest_host_skip "$log" "${KTEST_QEMU_EXTRA:-}")" && why="skipped for a stopped CPU the log does not show, or a latched start that is not this row's: $why" || why=""; }
        local qwhy=""
        if [ "$qrc" = timeout ]; then qwhy="QEMU did not power off"
        elif [ -z "$want" ] && [ "$qrc" != 0 ]; then qwhy="QEMU exit status $qrc after a clean run"
        elif [ -n "$want" ] && [ "$qrc" != 1 ]; then qwhy="QEMU exit status $qrc after a failed run, not 1"
        fi
        # KTEST_STATUS_CANARY=1 (`canary=ktest-exit-pass`): the TAP lines
        # must hold and the status check must be what fails.
        if [ -z "$why" ] && [ "${KTEST_STATUS_CANARY:-0}" = 1 ]; then
            case "$qwhy" in
            *"after a failed run"*) ok; echo "      the status check fired: $qwhy"; rm -f "$log" "$kimg" "$kimg.elf"; return ;;
            *) why="the status check did not fire on a failed run (QEMU status $qrc)" ;;
            esac
        fi
        [ -z "$why" ] && why="$qwhy"
        if [ -z "$why" ]; then
            ok; if [ -n "$atleast" ]; then ktest_tap_extras "$log" "$want"; fi
            grep -aE '^# (ktest|spin_lock_fifo_bounded|leak):|^#   block ' "$log" | sed 's/^/      /'
            grep -aoE 'kernel reserve = [0-9]+ of [0-9]+ free pages' "$log" | sed 's/^/      memory admission: /'; rm -f "$log" "$kimg" "$kimg.elf" "$kimg.features"; return
        fi
        bad; echo "      $why"
        grep -aE '^(not ok|Bail out!|# ktest:)|KERNEL PANIC' "$log" | sed -n '1,8p' | sed 's/^/      /'
        echo "      log kept: $log"
        echo "      kernel kept: $([ -f "$kimg.elf" ] && echo "$kimg.elf" || echo "$kimg")"
        stall_report
    }
    # The boot prints the irq-thread's line once its reservation and port are held (`irq_thread::thread_main`).
    par "ktest (rv)" ktest_row "ktest (rv)" rv "" "" "" '\[IRQ\] irq-thread up on CPU [0-9]+: budget [0-9]+ % of [0-9]+ us, priority [0-9]+'
    par "ktest native image seed (rv)" ktest_row "ktest native image seed (rv)" rv "" "" "" '^ok [0-9]+ - native_spawn_and_exec_seed_slots[[:space:]]*$'
    KTEST_SMP=4 KTEST_QEMU_EXTRA="-device virtio-rng-device" par "ktest rng vDSO (rv)" ktest_row "ktest rng vDSO (rv)" rv "" "" "" '^\[KTEST\] RNG vDSO ready after generation [1-9][0-9]* advanced to [1-9][0-9]*
^\[KTEST\] RNG slots live on 4 online CPUs'
    # A clock nobody set shows nothing about TAI: the test says so and does not pass.
    KTEST_QEMU_EXTRA="-rtc base=1972-01-01T00:00:00" par "ktest TAI without a seed (rv)" ktest_row "ktest TAI without a seed (rv)" rv "" "" "" '^\[RTC\].*the wall clock stays unset
^ok [0-9]+ - tai_has_the_topology_table_after_boot # SKIP no RTC set the clock'
    # What a batched flush saves, on the unit of each ISA.
    KTEST_QEMU_EXTRA="-device riscv-iommu-pci -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on" \
        par "ktest iommu unmap batch (rv)" ktest_row "ktest iommu unmap batch (rv)" rv ",pci" "" "" '^\[KTEST\] iommu riscv-iommu: unmap [0-9]+ ns with a flush each, [0-9]+ ns with one in 16'
    KTEST_QEMU_EXTRA="-machine iommu=smmuv3 -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on" \
        par "ktest iommu unmap batch (arm)" ktest_row "ktest iommu unmap batch (arm)" arm ",pci" "" "" '^\[KTEST\] iommu smmuv3: unmap [0-9]+ ns with a flush each, [0-9]+ ns with one in 16'
    par "ktest (arm)" ktest_row "ktest (arm)" arm "" "" "" '\[IRQ\] irq-thread up on CPU [0-9]+: budget [0-9]+ % of [0-9]+ us, priority [0-9]+'
} # gate rows

# gate-slot: ktest_disk_rv 10
gate_rows_ktest_disk_rv() {
    par "ktest disk (rv)" ktest_row "ktest disk (rv)" rv "" "" "" "" $AZOS_OUT/build/disk.img
    par "ktest disk (arm)" ktest_row "ktest disk (arm)" arm "" "" "" "" $AZOS_OUT/build/disk-aarch64.img
    par "ktest disk RT-inline canary (rv)" ktest_row "ktest disk RT-inline canary (rv)" rv "" \
        "ioring_fsync_completes_after_flush" "canary=ioring-rt-inline" "$KTEST_RT_IO_REFUSED" $AZOS_OUT/build/disk.img
    par "ktest disk RT-inline canary (arm)" ktest_row "ktest disk RT-inline canary (arm)" arm "" \
        "ioring_fsync_completes_after_flush" "canary=ioring-rt-inline" "$KTEST_RT_IO_REFUSED" $AZOS_OUT/build/disk-aarch64.img
} # gate rows

# gate-slot: ktest_disk_queue_full_canary_arm 10
gate_rows_ktest_disk_queue_full_canary_arm() {
        par "ktest disk queue-full canary (arm)" ktest_row "ktest disk queue-full canary (arm)" arm "" \
            "logger_a_full_queue_refuses_an_effect_and_keeps_the_reserve" "canary=log-queue-full-drops" "" $AZOS_OUT/build/disk-aarch64.img
} # gate rows

# gate-slot: ktest_canaries_rv 10
gate_rows_ktest_canaries_rv() {
    # Both ISAs: `wx-skip` leaves the kernel text writable, so
    # the one text-write path (`text_poke`, W^X kept) refuses NotRx and the
    # SpinWait probe sites stay linked to their fallback
    # (`spin_sites_patched`; rv64 Zawrs/Zihintpause, `-cpu max` LSE).
    par "ktest canaries (rv)" ktest_row "ktest canaries (rv)" rv "$KTEST_CANARIES" \
        "$KTEST_CANARIED mm_zicboz_zero_fill rv_secondary_leaves_boot_root spin_sites_patched" \
        "$KTEST_BOOT_CANARIES,zicboz-skip,secondary-boot-root"
    # aarch64 also: the same refusal leaves the A64_PAN=probe sites the
    # slow-path branch (`a64_pan_sites_patched`).
    par "ktest canaries (arm)" ktest_row "ktest canaries (arm)" arm "$KTEST_CANARIES" \
        "$KTEST_CANARIED a64_pan_sites_patched spin_sites_patched" "$KTEST_BOOT_CANARIES"
} # gate rows

# gate-slot: ktest_rt_probe_canary_rv 10
gate_rows_ktest_rt_probe_canary_rv() {
        par "ktest RT-probe canary (rv)" ktest_row "ktest RT-probe canary (rv)" rv "" \
            "+logger_rt_probe_installed" "canary=rt-probe-skip"
        par "ktest RT-probe canary (arm)" ktest_row "ktest RT-probe canary (arm)" arm "" \
            "+logger_rt_probe_installed" "canary=rt-probe-skip"
} # gate rows

# gate-slot: ktest_row_nodur 10
gate_rows_ktest_row_nodur() {
    # DECISION_REFUSALS_DURABLE=n: no refusal leaves a receipt, so `why` has
    # nothing to resolve. `ktest_row` builds `$KTEST_FEATS`; this builds the
    # kernel without `decisions-durable` and expects the one row red.
    # The kernel is built from a Kconfig with DECISION_REFUSALS_DURABLE off: the
    # cargo `decisions-durable` feature is derived from the .config (ci_cargo.py
    # appends its base features), so leaving it out of --features alone changed
    # nothing and the canary never bit.
    ktest_row_nodur() {
        local KTEST_FEATS="$KTEST_FEATS_NODUR" isa="$2" defc cfg
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-nodur-${isa}.config"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg" \
            && printf "# CONFIG_DECISION_REFUSALS_DURABLE is not set\n" >>"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && ! grep -q "^CONFIG_DECISION_REFUSALS_DURABLE=y" "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with DECISION_REFUSALS_DURABLE off ($cfg)"; return; }
        if [ "$isa" = rv ]; then KCONFIG_CONFIG="$cfg" ktest_row "$@"; else AARCH64_CONFIG="$cfg" ktest_row "$@"; fi
    }
} # gate rows

# gate-slot: ktest_row_nodur 30
gate_rows_ktest_inspect_guard_canary_rv() {
    par "ktest inspect guard canary (rv)" ktest_row "ktest inspect guard canary (rv)" rv "" "inspect_refresh_leaves_interrupts_as_they_were" "canary=usb-refresh-tail-guard"
    par "ktest inspect guard canary (arm)" ktest_row "ktest inspect guard canary (arm)" arm "" "inspect_refresh_leaves_interrupts_as_they_were" "canary=usb-refresh-tail-guard"
    # The ERE pins the test by name: the row is green only if it ran and passed.
    par "ktest anon released page (rv)" ktest_row "ktest anon released page (rv)" rv "" "" "" '^ok [0-9]+ - anon_released_page_is_a_hole_on_every_isa$'
    par "ktest anon released page (arm)" ktest_row "ktest anon released page (arm)" arm "" "" "" '^ok [0-9]+ - anon_released_page_is_a_hole_on_every_isa$'
    par "ktest shared mapping space end (rv)" ktest_row "ktest shared mapping space end (rv)" rv "" "" "" '^ok [0-9]+ - shared_mapping_ends_with_its_space_on_every_isa$'
    par "ktest shared mapping space end (arm)" ktest_row "ktest shared mapping space end (arm)" arm "" "" "" '^ok [0-9]+ - shared_mapping_ends_with_its_space_on_every_isa$'
    par "ktest physical range space end (rv)" ktest_row "ktest physical range space end (rv)" rv "" "" "" '^ok [0-9]+ - physical_range_ends_with_its_space_on_every_isa$'
    par "ktest physical range memory type (rv)" ktest_row "ktest physical range memory type (rv)" rv "" "" "" '^ok [0-9]+ - physical_range_memory_type_is_in_its_leaf_on_every_isa$'
    par "ktest physical range fork (rv)" ktest_row "ktest physical range fork (rv)" rv "" "" "" '^ok [0-9]+ - fork_gives_the_child_only_the_ranges_that_say_so_on_every_isa$'
    par "ktest physical range space end (arm)" ktest_row "ktest physical range space end (arm)" arm "" "" "" '^ok [0-9]+ - physical_range_ends_with_its_space_on_every_isa$'
    par "ktest physical range memory type (arm)" ktest_row "ktest physical range memory type (arm)" arm "" "" "" '^ok [0-9]+ - physical_range_memory_type_is_in_its_leaf_on_every_isa$'
    par "ktest physical range fork (arm)" ktest_row "ktest physical range fork (arm)" arm "" "" "" '^ok [0-9]+ - fork_gives_the_child_only_the_ranges_that_say_so_on_every_isa$'
    par "ktest fork clone shares read-only (rv)" ktest_row "ktest fork clone shares read-only (rv)" rv "" "" "" '^ok [0-9]+ - fork_clone_shares_each_frame_read_only$'
    par "ktest fork clone shares read-only (arm)" ktest_row "ktest fork clone shares read-only (arm)" arm "" "" "" '^ok [0-9]+ - fork_clone_shares_each_frame_read_only$'
    par "ktest blk reap once (rv)" ktest_row "ktest blk reap once (rv)" rv "" "" "" '^ok [0-9]+ - blk_reap_reports_once$'
    par "ktest blk reap once (arm)" ktest_row "ktest blk reap once (arm)" arm "" "" "" '^ok [0-9]+ - blk_reap_reports_once$'
    par "ktest blk reap once canary (rv)" ktest_row "ktest blk reap once canary (rv)" rv "" "blk_reap_reports_once" "canary=blk-reap-unlocked" "" $AZOS_OUT/build/disk.img
    par "ktest blk reap once canary (arm)" ktest_row "ktest blk reap once canary (arm)" arm "" "blk_reap_reports_once" "canary=blk-reap-unlocked" "" $AZOS_OUT/build/disk-aarch64.img
} # gate rows

# gate-slot: ktest_driver_disk_in_use_refuses_unbind_rv 10
gate_rows_ktest_driver_disk_in_use_refuses_unbind_rv() {
    par "ktest driver disk in use refuses unbind (rv)" ktest_row "ktest driver disk in use refuses unbind (rv)" rv "" "" "" '^\[KTEST\] driver records: the disk in use refused its unbind' $AZOS_OUT/build/disk.img
    par "ktest driver disk in use unbind canary (rv)" ktest_row "ktest driver disk in use unbind canary (rv)" rv "" "+driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-ignores-openers" "" $AZOS_OUT/build/disk.img
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind rebind (rv)" ktest_row "ktest driver unbind rebind (rv)" rv "" "" "" '^\[KTEST\] driver records: [1-9][0-9]* device\(s\) unbound and bound again, the disk among them'
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind irq canary (rv)" ktest_row "ktest driver unbind irq canary (rv)" rv "" "driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-leaves-irq"
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver quiesce (rv)" ktest_row "ktest driver quiesce (rv)" rv "" "" "" '^\[KTEST\] driver records: [1-9][0-9]* device\(s\) quiesced and brought back, the disk and the NIC among them'
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver quiesce canary (rv)" ktest_row "ktest driver quiesce canary (rv)" rv "" "driver_records_quiesce_and_bring_back_every_kernel_device" "canary=suspend-leaves-disk-up"
} # gate rows

# gate-slot: suspend_ktest_row 20
gate_rows_ktest_gpio_two_controllers_rv() {
    # Two GPIO controllers behind one interface: the board's and the soft
    # expander (Kconfig GPIO_SOFT_EXPANDER, on in development QEMU kernels).
    # A capability on controller 1 drives its pin and not controller 0's;
    # the canary stamps the badge without the controller.
    par "ktest gpio two controllers (rv)" ktest_row "ktest gpio two controllers (rv)" rv "" "" "" '^\[KTEST\] gpio: two controllers, one interface'
    par "ktest gpio badge canary (rv)" ktest_row "ktest gpio badge canary (rv)" rv ",gpio-badge-canary" "gpio_two_controllers_serve_one_interface"
    # The sensor class's stream: a virtual IMU published at SENSOR_IMU_HZ
    # reaches its reader whole (every acquisition delivered, none skipped, overrun
    # 0). The canary drops every 10th sample in the producer, which the log's own
    # sequence cannot show: the delivered count falls short of the acquisitions.
    par "ktest sensors virtual IMU stream (rv)" ktest_row "ktest sensors virtual IMU stream (rv)" rv "" "" "" '^\[KTEST\] sensors: virtual IMU stream, [0-9]+ acquisitions at [0-9]+ Hz, delivered [0-9]+, overrun 0, gaps 0$'
    par "ktest sensors stream drop canary (rv)" ktest_row "ktest sensors stream drop canary (rv)" rv ",sensor-drop-canary" "sensors_virtual_imu_stream_loses_no_sample"
    par "ktest driver disk in use refuses unbind (arm)" ktest_row "ktest driver disk in use refuses unbind (arm)" arm "" "" "" '^\[KTEST\] driver records: the disk in use refused its unbind' $AZOS_OUT/build/disk-aarch64.img
    par "ktest driver disk in use unbind canary (arm)" ktest_row "ktest driver disk in use unbind canary (arm)" arm "" "+driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-ignores-openers" "" $AZOS_OUT/build/disk-aarch64.img
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind rebind (arm)" ktest_row "ktest driver unbind rebind (arm)" arm "" "" "" '^\[KTEST\] driver records: [1-9][0-9]* device\(s\) unbound and bound again, the disk among them'
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind irq canary (arm)" ktest_row "ktest driver unbind irq canary (arm)" arm "" "driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-leaves-irq"
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver quiesce (arm)" ktest_row "ktest driver quiesce (arm)" arm "" "" "" '^\[KTEST\] driver records: [1-9][0-9]* device\(s\) quiesced and brought back, the disk and the NIC among them'
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver quiesce canary (arm)" ktest_row "ktest driver quiesce canary (arm)" arm "" "driver_records_quiesce_and_bring_back_every_kernel_device" "canary=suspend-leaves-disk-up"
} # gate rows

# gate-slot: suspend_ktest_row 40
gate_rows_ktest_gpio_two_controllers_arm() {
    # Two GPIO controllers behind one interface: the board's and the soft
    # expander (Kconfig GPIO_SOFT_EXPANDER, on in development QEMU kernels).
    # A capability on controller 1 drives its pin and not controller 0's;
    # the canary stamps the badge without the controller.
    par "ktest gpio two controllers (arm)" ktest_row "ktest gpio two controllers (arm)" arm "" "" "" '^\[KTEST\] gpio: two controllers, one interface'
    par "ktest gpio badge canary (arm)" ktest_row "ktest gpio badge canary (arm)" arm ",gpio-badge-canary" "gpio_two_controllers_serve_one_interface"
    # The sensor class's stream: a virtual IMU published at SENSOR_IMU_HZ
    # reaches its reader whole (every acquisition delivered, none skipped, overrun
    # 0). The canary drops every 10th sample in the producer, which the log's own
    # sequence cannot show: the delivered count falls short of the acquisitions.
    par "ktest sensors virtual IMU stream (arm)" ktest_row "ktest sensors virtual IMU stream (arm)" arm "" "" "" '^\[KTEST\] sensors: virtual IMU stream, [0-9]+ acquisitions at [0-9]+ Hz, delivered [0-9]+, overrun 0, gaps 0$'
    par "ktest sensors stream drop canary (arm)" ktest_row "ktest sensors stream drop canary (arm)" arm ",sensor-drop-canary" "sensors_virtual_imu_stream_loses_no_sample"
    par "ktest free_pages in flight canary (rv)" ktest_row "ktest free_pages in flight canary (rv)" rv ",pmm-inflight-canary" "pmm_free_pages_counts_frames_in_flight"
    par "ktest buddy rotate canary (rv)" ktest_row "ktest buddy rotate canary (rv)" rv ",buddy-rotate-hot-canary" "pmm_new_seed_walks_no_list_on_alloc"
    par "ktest kstack reuse canary (rv)" ktest_row "ktest kstack reuse canary (rv)" rv ",kstack-reuse-no-shootdown-canary" "kstack_reused_slot_is_seen_fresh_on_every_cpu"
    par "ktest kheap ceiling canary (rv)" ktest_row "ktest kheap ceiling canary (rv)" rv ",kheap-ceiling-canary" "kheap_never_holds_more_than_its_ceiling"
    par "ktest kmem cache cross type canary (rv)" ktest_row "ktest kmem cache cross type canary (rv)" rv ",kmem-cache-cross-type-canary" "kmem_cache_never_reissues_a_freed_object_as_another_type"
    par "ktest aspace reaped records canary (rv)" ktest_row "ktest aspace reaped records canary (rv)" rv "" "+aspace_made_again_starts_with_no_records" "canary=as-stale-root"
    par "ktest anon slot truth canary (rv)" ktest_row "ktest anon slot truth canary (rv)" rv ",mm-pte-truth-canary" "anon_fault_decides_from_the_slot_not_the_leaf"
    par "ktest fork clone shared write canary (rv)" ktest_row "ktest fork clone shared write canary (rv)" rv ",cow-shared-write-canary" "fork_clone_shares_each_frame_read_only"
    par "ktest cap table cross type canary (rv)" ktest_row "ktest cap table cross type canary (rv)" rv ",cap-table-cross-type-canary" "cap_table_cache_is_type_stable"
    par "ktest task cross type canary (rv)" ktest_row "ktest task cross type canary (rv)" rv ",task-cross-type-canary" "task_slots_hold_tasks_from_the_task_cache"
    par "ktest kmem preload canary (rv)" ktest_row "ktest kmem preload canary (rv)" rv ",kmem-preload-canary" "kmem_preload_fills_and_seals_the_boot_caches"
    par "ktest exec keeps object pages canary (rv)" ktest_row "ktest exec keeps object pages canary (rv)" rv ",budget-exec-zeroes-canary" "budget_exec_keeps_the_object_pages"
    par "ktest free_pages in flight canary (arm)" ktest_row "ktest free_pages in flight canary (arm)" arm ",pmm-inflight-canary" "pmm_free_pages_counts_frames_in_flight"
    par "ktest buddy rotate canary (arm)" ktest_row "ktest buddy rotate canary (arm)" arm ",buddy-rotate-hot-canary" "pmm_new_seed_walks_no_list_on_alloc"
    par "ktest kstack reuse canary (arm)" ktest_row "ktest kstack reuse canary (arm)" arm ",kstack-reuse-no-shootdown-canary" "kstack_reused_slot_is_seen_fresh_on_every_cpu"
    par "ktest kheap ceiling canary (arm)" ktest_row "ktest kheap ceiling canary (arm)" arm ",kheap-ceiling-canary" "kheap_never_holds_more_than_its_ceiling"
    par "ktest kmem cache cross type canary (arm)" ktest_row "ktest kmem cache cross type canary (arm)" arm ",kmem-cache-cross-type-canary" "kmem_cache_never_reissues_a_freed_object_as_another_type"
    par "ktest aspace reaped records canary (arm)" ktest_row "ktest aspace reaped records canary (arm)" arm "" "+aspace_made_again_starts_with_no_records" "canary=as-stale-root"
    par "ktest anon slot truth canary (arm)" ktest_row "ktest anon slot truth canary (arm)" arm ",mm-pte-truth-canary" "anon_fault_decides_from_the_slot_not_the_leaf"
    par "ktest fork clone shared write canary (arm)" ktest_row "ktest fork clone shared write canary (arm)" arm ",cow-shared-write-canary" "fork_clone_shares_each_frame_read_only"
    par "ktest cap table cross type canary (arm)" ktest_row "ktest cap table cross type canary (arm)" arm ",cap-table-cross-type-canary" "cap_table_cache_is_type_stable"
    par "ktest task cross type canary (arm)" ktest_row "ktest task cross type canary (arm)" arm ",task-cross-type-canary" "task_slots_hold_tasks_from_the_task_cache"
    par "ktest kmem preload canary (arm)" ktest_row "ktest kmem preload canary (arm)" arm ",kmem-preload-canary" "kmem_preload_fills_and_seals_the_boot_caches"
    par "ktest exec keeps object pages canary (arm)" ktest_row "ktest exec keeps object pages canary (arm)" arm ",budget-exec-zeroes-canary" "budget_exec_keeps_the_object_pages"
    par "ktest clone against maps in flight canary (rv)" ktest_row "ktest clone against maps in flight canary (rv)" rv ",memobj-map-unrecorded-canary" "memobj_clone_stays_a_snapshot_against_maps_in_flight memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    par "ktest fork inherit against a clone canary (rv)" ktest_row "ktest fork inherit against a clone canary (rv)" rv ",memobj-inherit-unmarked-canary" "memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    par "ktest clone against maps in flight canary (arm)" ktest_row "ktest clone against maps in flight canary (arm)" arm ",memobj-map-unrecorded-canary" "memobj_clone_stays_a_snapshot_against_maps_in_flight memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    par "ktest fork inherit against a clone canary (arm)" ktest_row "ktest fork inherit against a clone canary (arm)" arm ",memobj-inherit-unmarked-canary" "memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    # A PI boost does not pin a thread's memory (pin-effective-priority-canary: the
    # boosted priority is read); a group is asked about its members only
    # (group-member-scan-canary: every task slot is looked at).
    par "ktest boosted thread pin canary (arm)" ktest_row "ktest boosted thread pin canary (arm)" arm ",pin-effective-priority-canary" "a_boosted_thread_does_not_pin_memory"
    par "ktest group member index canary (arm)" ktest_row "ktest group member index canary (arm)" arm ",group-member-scan-canary" "a_group_is_asked_about_its_members_only"
    # The exec's Domain-lock admission locks the caller's Domain
    # (exec-domain-lock-skipped-canary: it does not).
    par "ktest exec Domain lock admission canary (arm)" ktest_row "ktest exec Domain lock admission canary (arm)" arm ",exec-domain-lock-skipped-canary" "exec_admission_locks_the_callers_domain"
    par "ktest wake reason first canary (rv)" ktest_row "ktest wake reason first canary (rv)" rv "" "wq_wake_in_the_block_window_is_kept" "canary=wake-reason-first"
    par "ktest wake reason first canary (arm)" ktest_row "ktest wake reason first canary (arm)" arm "" "wq_wake_in_the_block_window_is_kept" "canary=wake-reason-first"
    par "ktest tid stamp canary (rv)" ktest_row "ktest tid stamp canary (rv)" rv ",tid-stamp-canary" "tid_wake_leaves_a_reused_slot_alone tid_wake_after_read_leaves_a_reused_slot_alone" "" "^not ok [0-9]+ - tid_wake_leaves_a_reused_slot_alone # .*stamped the slot's new task
^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest tid stamp reuse canary (rv)" ktest_row "ktest tid stamp reuse canary (rv)" rv ",tid-reuse-gen-canary" "tid_wake_after_read_leaves_a_reused_slot_alone" "" "^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest tid stamp canary (arm)" ktest_row "ktest tid stamp canary (arm)" arm ",tid-stamp-canary" "tid_wake_leaves_a_reused_slot_alone tid_wake_after_read_leaves_a_reused_slot_alone" "" "^not ok [0-9]+ - tid_wake_leaves_a_reused_slot_alone # .*stamped the slot's new task
^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest tid stamp reuse canary (arm)" ktest_row "ktest tid stamp reuse canary (arm)" arm ",tid-reuse-gen-canary" "tid_wake_after_read_leaves_a_reused_slot_alone" "" "^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest signal stale slot canary (rv)" ktest_row "ktest signal stale slot canary (rv)" rv ",personality-linux" "signal_post_leaves_a_reused_slot_alone" "canary=sig-stale-slot"
    par "ktest signal stale slot canary (arm)" ktest_row "ktest signal stale slot canary (arm)" arm ",personality-linux" "signal_post_leaves_a_reused_slot_alone" "canary=sig-stale-slot"
    par "ktest donation stale slot canary (rv)" ktest_row "ktest donation stale slot canary (rv)" rv ",donation-stale-slot-canary" "donation_boost_leaves_a_reused_slot_alone"
    par "ktest ring owner ended canary (rv)" ktest_row "ktest ring owner ended canary (rv)" rv "" "ring_write_dies_with_owner" "canary=ring-read-unconfirmed" "^not ok [0-9]+ - ring_write_dies_with_owner # .*made for the task that got its slot"
    par "ktest label threads canary (rv)" ktest_row "ktest label threads canary (rv)" rv "" "read_marks_sibling_sends" "canary=label-read-one-thread" "^not ok [0-9]+ - read_marks_sibling_sends # .*went unmarked"
    par "ktest donation stale slot canary (arm)" ktest_row "ktest donation stale slot canary (arm)" arm ",donation-stale-slot-canary" "donation_boost_leaves_a_reused_slot_alone"
    par "ktest ring owner ended canary (arm)" ktest_row "ktest ring owner ended canary (arm)" arm "" "ring_write_dies_with_owner" "canary=ring-read-unconfirmed" "^not ok [0-9]+ - ring_write_dies_with_owner # .*made for the task that got its slot"
    par "ktest label threads canary (arm)" ktest_row "ktest label threads canary (arm)" arm "" "read_marks_sibling_sends" "canary=label-read-one-thread" "^not ok [0-9]+ - read_marks_sibling_sends # .*went unmarked"
    par "ktest unswitched block canary (rv)" ktest_row "ktest unswitched block canary (rv)" rv "" "unswitched_block_returns_running" "canary=unswitched-block-stays"
    par "ktest failed unmap frees canary (rv)" ktest_row "ktest failed unmap frees canary (rv)" rv "" "dma_failed_unmap_keeps_the_frame" "canary=dma-unmap-frees"
    par "ktest failed unmap frees canary (arm)" ktest_row "ktest failed unmap frees canary (arm)" arm "" "dma_failed_unmap_keeps_the_frame" "canary=dma-unmap-frees"
    par "ktest save gate redraw canary (rv)" ktest_row "ktest save gate redraw canary (rv)" rv "" "save_gate_stuck_top_lets_lower_run" "canary=save-gate-no-redraw"
    par "ktest refusal limit canary (rv)" ktest_row "ktest refusal limit canary (rv)" rv "" "refusal_flood_costs_no_other_domain" "canary=refusal-limit-off"
    par "ktest unswitched block canary (arm)" ktest_row "ktest unswitched block canary (arm)" arm "" "unswitched_block_returns_running" "canary=unswitched-block-stays"
    par "ktest ttbr0 holders canary (arm)" ktest_row "ktest ttbr0 holders canary (arm)" arm "" "tlb_shootdown_cross_cpu" "canary=ttbr0-holders-self" "root_holders did not name exactly"
    par "ktest save gate redraw canary (arm)" ktest_row "ktest save gate redraw canary (arm)" arm "" "save_gate_stuck_top_lets_lower_run" "canary=save-gate-no-redraw"
    par "ktest refusal limit canary (arm)" ktest_row "ktest refusal limit canary (arm)" arm "" "refusal_flood_costs_no_other_domain" "canary=refusal-limit-off"
} # gate rows

# gate-slot: ktest_cap_generation_canary_rv 10
gate_rows_ktest_cap_generation_canary_rv() {
    par "ktest cap generation canary (rv)" ktest_row "ktest cap generation canary (rv)" rv "" "cap_slot_restarts_past_its_last_generation" "canary=cap-gen-retire"
    par "ktest cap full record canary (rv)" ktest_row "ktest cap full record canary (rv)" rv "" "cap_table_full_refuses_with_a_record" "canary=cap-full-silent"
    par "ktest stack restart canary (rv)" ktest_row "ktest stack restart canary (rv)" rv "" "restarted_stack_starts_at_top" "canary=stack-restart-deep"
    par "ktest exec grant canary (rv)" ktest_row "ktest exec grant canary (rv)" rv "" "exec_with_a_launch_grant_is_admitted_with_a_record exec_without_a_launch_grant_is_refused_with_a_record" "canary=exec-grant-skip"
    par "ktest pre-freeze image at spawn (rv)" ktest_row "ktest pre-freeze image at spawn (rv)" rv "" "" "" '^ok [0-9]+ - a_pre_freeze_image_is_refused_at_spawn$'
    par "ktest cap generation canary (arm)" ktest_row "ktest cap generation canary (arm)" arm "" "cap_slot_restarts_past_its_last_generation" "canary=cap-gen-retire"
    par "ktest cap full record canary (arm)" ktest_row "ktest cap full record canary (arm)" arm "" "cap_table_full_refuses_with_a_record" "canary=cap-full-silent"
    par "ktest stack restart canary (arm)" ktest_row "ktest stack restart canary (arm)" arm "" "restarted_stack_starts_at_top" "canary=stack-restart-deep"
    par "ktest exec grant canary (arm)" ktest_row "ktest exec grant canary (arm)" arm "" "exec_with_a_launch_grant_is_admitted_with_a_record exec_without_a_launch_grant_is_refused_with_a_record" "canary=exec-grant-skip"
    par "ktest pre-freeze image at spawn (arm)" ktest_row "ktest pre-freeze image at spawn (arm)" arm "" "" "" '^ok [0-9]+ - a_pre_freeze_image_is_refused_at_spawn$'
    par "ktest pi boost racing wake canary (rv)" ktest_row "ktest pi boost racing wake canary (rv)" rv "" "pi_boost_lands_on_a_racing_wake" "canary=pi-boost-stale-bucket"
    par "ktest bound band drift canary (rv)" ktest_row "ktest bound band drift canary (rv)" rv "" "bound_band_follows_pin_and_priority" "canary=bound-band-drift"
    par "ktest slot freed on a wake list canary (rv)" ktest_row "ktest slot freed on a wake list canary (rv)" rv "" "slot_free_sees_wake_list" "canary=slot-free-on-wake-list"
    par "ktest ended task socket canary (rv)" ktest_row "ktest ended task socket canary (rv)" rv "" "ended_task_gets_no_socket" "canary=socket-owner-probe-unset"
    par "ktest pi boost racing wake canary (arm)" ktest_row "ktest pi boost racing wake canary (arm)" arm "" "pi_boost_lands_on_a_racing_wake" "canary=pi-boost-stale-bucket"
    par "ktest bound band drift canary (arm)" ktest_row "ktest bound band drift canary (arm)" arm "" "bound_band_follows_pin_and_priority" "canary=bound-band-drift"
    par "ktest slot freed on a wake list canary (arm)" ktest_row "ktest slot freed on a wake list canary (arm)" arm "" "slot_free_sees_wake_list" "canary=slot-free-on-wake-list"
    par "ktest ended task socket canary (arm)" ktest_row "ktest ended task socket canary (arm)" arm "" "ended_task_gets_no_socket" "canary=socket-owner-probe-unset"
} # gate rows

# gate-slot: ktest_heap_guard_rv 10
gate_rows_ktest_heap_guard_rv() {
    par "ktest heap guard (rv)" ktest_row "ktest heap guard (rv)" rv "" "" "" "$KTEST_GUARD_RE"
    par "ktest heap guard (arm)" ktest_row "ktest heap guard (arm)" arm "" "" "" "$KTEST_GUARD_RE"
    local isa
    for isa in rv arm; do
        par "ktest reclaim rt pin canary ($isa)" ktest_row "ktest reclaim rt pin canary ($isa)" "$isa" "" "reclaim_spares_a_domain_with_a_real_time_task" "canary=reclaim-rt-pin-skip"
    done
    # An image's zeroed pages (kernel/src/smokes/zero_run.rs): taken at launch, left out of a locked program, charged to nobody.
    par "ktest image zeros eager canary (arm)" ktest_row "ktest image zeros eager canary (arm)" arm "" \
        "+untouched_buffer_takes_few_frames one_touch_takes_one_frame" "canary=image-zeros-eager"
    par "ktest image zeros lazy canary (arm)" ktest_row "ktest image zeros lazy canary (arm)" arm "" "+locked_image_is_taken_whole" "canary=image-zeros-lazy"
    par "ktest image zeros uncharged canary (arm)" ktest_row "ktest image zeros uncharged canary (arm)" arm "" \
        "+untouched_buffer_is_charged" "canary=image-zeros-uncharged"
    # A program's stack (kernel/src/smokes/stack_demand.rs): left to its touches, taken whole for a locked or real-time program.
    for isa in rv arm; do
        par "ktest stack whole canary ($isa)" ktest_row "ktest stack whole canary ($isa)" "$isa" "" "+fair_stack_waits_for_touches" "canary=stack-whole"
        par "ktest stack locked canary ($isa)" ktest_row "ktest stack locked canary ($isa)" "$isa" ",mem-locked-canary" "+locked_and_rt_stacks_whole"
    done
    # With reclaim on, a program that finds no frame waits in its fault, then in the trap, and while the machine has frames it is the
    # one that ends.
    ktest_reclaim_row() { # <label> <rv|arm>
        local defc cfg
        defc="$(gate_defc "$([ "$2" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-reclaim-$2.config"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg" \
            && printf 'CONFIG_MM_RECLAIM_COMPRESS=y\n# CONFIG_MM_RECLAIM_OFF is not set\n' >>"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q '^CONFIG_MM_RECLAIM_COMPRESS=y$' "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with MM_RECLAIM_COMPRESS on ($cfg)"; return; }
        local seen=$'^ok [0-9]+ - dry_touch_waits_for_frame$\n^ok [0-9]+ - dry_touch_ends_alone$\n^ok [0-9]+ - asked_caches_come_back$'
        if [ "$2" = rv ]; then KCONFIG_CONFIG="$cfg" ktest_row "$1" "$2" "" "" "" "$seen"
        else AARCH64_CONFIG="$cfg" ktest_row "$1" "$2" "" "" "" "$seen"; fi
    }
    par "ktest reclaim on, no frame (rv)" ktest_reclaim_row "ktest reclaim on, no frame (rv)" rv
    par "ktest reclaim on, no frame (arm)" ktest_reclaim_row "ktest reclaim on, no frame (arm)" arm
} # gate rows

# gate-slot: ktest_row_pie 20
gate_rows_ktest_pan_kernel_page_canary_arm() {
    par "ktest pan kernel page canary (arm)" ktest_row "ktest pan kernel page canary (arm)" arm "" "mm_pan_refuses_an_el1_read_of_a_user_page" "canary=pan-read-kernel-page"
} # gate rows

# gate-slot: ktest_kasan_off_canary_rv 10
gate_rows_ktest_kasan_off_canary_rv() {
    par "ktest kasan off canary (rv)" ktest_row "ktest kasan off canary (rv)" rv "" "$KTEST_KASAN_OFF" "canary=kasan-expected"
    par "ktest kasan off canary (arm)" ktest_row "ktest kasan off canary (arm)" arm "" "kasan_reports_a_read_past_the_end_of_a_block kasan_reports_a_read_through_a_freed_pointer" "canary=kasan-expected"
} # gate rows

# gate-slot: ktest_row_coreoff 20
gate_rows_ktest_core_file_rv() {
    par "ktest core file (rv)" ktest_row "ktest core file (rv)" rv "" "" "" "$KTEST_CORE_RE"
    par "ktest core file (arm)" ktest_row "ktest core file (arm)" arm "" "" "" "$KTEST_CORE_RE"
} # gate rows

# gate-slot: ktest_row_coreoff 50
gate_rows_ktest_heap_leaks_rv() {
    par "ktest heap leaks (rv)" ktest_row "ktest heap leaks (rv)" rv "" "" "" "$KTEST_LEAKS_RE"
    par "ktest heap leaks (arm)" ktest_row "ktest heap leaks (arm)" arm "" "" "" "$KTEST_LEAKS_RE"
} # gate rows

# gate-slot: ktest_row_coreoff 70
gate_rows_ktest_why_durable_off_canary_rv() {
    par "ktest why durable-off canary (rv)" ktest_row_nodur "ktest why durable-off canary (rv)" rv "" "why_resolves_a_refused_reservation"
    par "ktest why durable-off canary (arm)" ktest_row_nodur "ktest why durable-off canary (arm)" arm "" "why_resolves_a_refused_reservation"
} # gate rows

# gate-slot: ktest_row_coreoff 120
gate_rows_ktest_kcall_atomic_canary_rv() {
    par "ktest kcall atomic canary (rv)" ktest_row "ktest kcall atomic canary (rv)" rv ",kcall-atomic-canary" "kernel_endpoint_call_is_refused_under_a_spinlock a_power_read_under_a_spinlock_is_refused"
    par "ktest kcall atomic canary (arm)" ktest_row "ktest kcall atomic canary (arm)" arm ",kcall-atomic-canary" "kernel_endpoint_call_is_refused_under_a_spinlock a_power_read_under_a_spinlock_is_refused"
    par "ktest suspend notice canary (rv)" ktest_row "ktest suspend notice canary (rv)" rv ",notice-no-exec-canary" "suspend_notice_reaches_a_driver"
    par "ktest suspend notice canary (arm)" ktest_row "ktest suspend notice canary (arm)" arm ",notice-no-exec-canary" "suspend_notice_reaches_a_driver"
    par "ktest kcall contain canary (rv)" ktest_row "ktest kcall contain canary (rv)" rv "" "kernel_named_act_call_is_refused_under_containment" "canary=kcall-contain-skip"
    par "ktest kcall contain canary (arm)" ktest_row "ktest kcall contain canary (arm)" arm "" "kernel_named_act_call_is_refused_under_containment" "canary=kcall-contain-skip"
    # A descriptor-form call that carries a deadline waits on the timer
    # (kernel/src/smokes/ipc_user_deadline.rs).
    par "ktest user call deadline handoff canary (rv)" ktest_row "ktest user call deadline handoff canary (rv)" rv ",call-deadline-handoff-canary" "a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_that_times_out_in_the_queue_gets_its_capability_back ipc_chain_withdrawn_ceiling_binds"
    par "ktest user call deadline handoff canary (arm)" ktest_row "ktest user call deadline handoff canary (arm)" arm ",call-deadline-handoff-canary" "a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_that_times_out_in_the_queue_gets_its_capability_back ipc_chain_withdrawn_ceiling_binds"
    par "ktest user call settle once canary (rv)" ktest_row "ktest user call settle once canary (rv)" rv ",call-abandon-answered-canary" "a_user_call_and_its_deadline_settle_once"
    par "ktest user call settle once canary (arm)" ktest_row "ktest user call settle once canary (arm)" arm ",call-abandon-answered-canary" "a_user_call_and_its_deadline_settle_once"
    par "ktest user call queued caps canary (rv)" ktest_row "ktest user call queued caps canary (rv)" rv "" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back" "canary=call-timeout-strands-caps"
    par "ktest user call queued caps canary (arm)" ktest_row "ktest user call queued caps canary (arm)" arm "" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back" "canary=call-timeout-strands-caps"
    par "ktest user call direct handoff canary (rv)" ktest_row "ktest user call direct handoff canary (rv)" rv ",call-wait-always-timed-canary" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_without_a_deadline_takes_the_handoff ipc_chain_withdrawn_ceiling_binds ipc_typed_call_takes_the_fast_path"
    par "ktest user call direct handoff canary (arm)" ktest_row "ktest user call direct handoff canary (arm)" arm ",call-wait-always-timed-canary" "a_user_call_that_times_out_in_the_queue_gets_its_capability_back a_user_call_with_a_deadline_to_a_hung_server_ends_at_it a_user_call_without_a_deadline_takes_the_handoff ipc_chain_withdrawn_ceiling_binds ipc_typed_call_takes_the_fast_path"
    # powermon-mint: the power read's call to the ring-3 INA219 host goes
    # through a capability minted into the reader's own table.
    par "ktest powermon mint canary (rv)" ktest_row "ktest powermon mint canary (rv)" rv "" "a_power_read_leaves_no_capability_with_the_reader" "canary=powermon-mint"
    par "ktest powermon mint canary (arm)" ktest_row "ktest powermon mint canary (arm)" arm "" "a_power_read_leaves_no_capability_with_the_reader" "canary=powermon-mint"
    # powermon-unbounded: a power read waits on a ring-3 host that does not
    # answer for as long as it takes.
    par "ktest powermon unbounded canary (rv)" ktest_row "ktest powermon unbounded canary (rv)" rv "" "a_power_read_of_a_hung_host_is_bounded a_lent_priority_follows_the_lenders_that_remain a_lent_priority_reaches_the_host_in_its_own_class" "canary=powermon-unbounded"
    par "ktest powermon unbounded canary (arm)" ktest_row "ktest powermon unbounded canary (arm)" arm "" "a_power_read_of_a_hung_host_is_bounded a_lent_priority_follows_the_lenders_that_remain a_lent_priority_reaches_the_host_in_its_own_class" "canary=powermon-unbounded"
    # call-no-lend: a waiting reader lends the call task no priority.
    par "ktest powermon no lend canary (rv)" ktest_row "ktest powermon no lend canary (rv)" rv "" "a_power_read_of_a_hung_host_is_bounded a_lent_priority_follows_the_lenders_that_remain a_lent_priority_reaches_the_host_in_its_own_class a_refused_edge_is_busy" "canary=call-no-lend"
    par "ktest powermon no lend canary (arm)" ktest_row "ktest powermon no lend canary (arm)" arm "" "a_power_read_of_a_hung_host_is_bounded a_lent_priority_follows_the_lenders_that_remain a_lent_priority_reaches_the_host_in_its_own_class a_refused_edge_is_busy" "canary=call-no-lend"
    # The classes through the paths a task reaches them by (`kernel/src/boot/sched/ktests/class_cover.rs`): SYS_SCHEDCTL moves a fair
    # caller into RT and into DL and observes the class, the refusals and the preempting wake; a reservation pins its holder's memory;
    # two fair tasks share by weight. Canaries `schedctl-no-move-canary` (the call returns 0 and moves nothing; the self-declaring spinner reaches its class through the same call, so it is `not ok` too), `pin-reserved-canary`,
    # `rt-self-declare-unowned-canary` (a self-declared spinner is never charged) and `eevdf-weight-canary` (every weight pays alike). The runs with SCHED_CLASS_DL=n and SCHED_CLASS_RT=n are in rows/sched.sh.
    local isa
    for isa in rv arm; do
        par "ktest schedctl move canary ($isa)" ktest_row "ktest schedctl move canary ($isa)" "$isa" ",schedctl-no-move-canary" \
            "schedctl_moves_a_fair_caller_into_rt schedctl_moves_a_fair_caller_into_dl a_self_declared_spinner_is_demoted_and_cannot_declare_again"
        par "ktest reservation pin canary ($isa)" ktest_row "ktest reservation pin canary ($isa)" "$isa" ",pin-reserved-canary" \
            "a_reservation_pins_memory_at_a_fair_priority"
        par "ktest self-declare canary ($isa)" ktest_row "ktest self-declare canary ($isa)" "$isa" ",rt-self-declare-unowned-canary" \
            "a_self_declared_spinner_is_demoted_and_cannot_declare_again"
        par "ktest fair share weight canary ($isa)" ktest_row "ktest fair share weight canary ($isa)" "$isa" ",eevdf-weight-canary" \
            "fair_share_follows_the_weights"
    done
} # gate rows

# gate-slot: ktest_row_coreoff 140
gate_rows_ktest_group_mm_lock_pi_canary_rv() {
    # mm-lock-yield: a group mm_lock waiter yields instead of sleeping on the PI mutex.
    par "ktest group mm_lock PI canary (rv)" ktest_row "ktest group mm_lock PI canary (rv)" rv ",mm-lock-yield-canary" "an_rt_waiter_for_the_group_mm_lock_lets_its_holder_run"
    par "ktest group mm_lock PI canary (arm)" ktest_row "ktest group mm_lock PI canary (arm)" arm ",mm-lock-yield-canary" "an_rt_waiter_for_the_group_mm_lock_lets_its_holder_run"
} # gate rows

# gate-slot: ktest_sched_tpidr_canary_arm 10
gate_rows_ktest_sched_tpidr_canary_arm() {
    # arm-tpidr-all-tasks: only a Linux task's TPIDR_EL0 is kept, not a
    # native task's, the old rule (aarch64 only; riscv64's `tp` is in the trap
    # frame, x86_64's FS base is not EL0-writable).
    par "ktest sched tpidr canary (arm)" ktest_row "ktest sched tpidr canary (arm)" arm ",tpidr-foreign-only-canary" "native_tasks_keep_tpidr_el0 new_task_starts_with_tpidr_el0_zero"
    # tls-hygiene: CNTKCTL_EL1's EL0 bits kept and a non-zero TPIDRRO_EL0,
    # standing for their UNKNOWN reset values (QEMU resets both to 0).
    # el0-state-audit: SCTLR_EL1 and MDSCR_EL1 left at the firmware's (QEMU's
    # EL1 reset: SPAN 1, TSCXT 0, TDCC 0). The summary line must name all
    # four, so each register's check is seen to fire.
    par "ktest el0 state canary (arm)" ktest_row "ktest el0 state canary (arm)" arm ",el0-state-canary" "user_visible_state_is_set_on_every_cpu" \
        "" "left unset: TPIDRRO_EL0 CNTKCTL_EL1 SCTLR_EL1 MDSCR_EL1"
    # el0-state-audit: senvcfg written with a stand-in that opens U-mode's
    # cache-block instructions (QEMU resets it to 0, the kernel's value).
    par "ktest el0 state canary (rv)" ktest_row "ktest el0 state canary (rv)" rv ",el0-state-canary" "user_visible_state_is_set_on_every_cpu" \
        "" "left unset: senvcfg"
    par "ktest slab canary (rv)" ktest_row "ktest slab canary (rv)" rv ",slab-freelist-canary" "kheap_slab_selftest"
    par "ktest slab canary (arm)" ktest_row "ktest slab canary (arm)" arm ",slab-freelist-canary" "kheap_slab_selftest"
    par "ktest zone canary (rv)" ktest_row "ktest zone canary (rv)" rv ",zone-share-canary" "mm_zone_no_cross_type_reuse"
    par "ktest zone canary (arm)" ktest_row "ktest zone canary (arm)" arm ",zone-share-canary" "mm_zone_no_cross_type_reuse"
    par "ktest free reserved canary (rv)" ktest_row "ktest free reserved canary (rv)" rv ",pmm-claim-reserved-canary" "mm_reports_bad_free"
    par "ktest free reserved canary (arm)" ktest_row "ktest free reserved canary (arm)" arm ",pmm-claim-reserved-canary" "mm_reports_bad_free"
    par "ktest bad free count canary (rv)" ktest_row "ktest bad free count canary (rv)" rv ",pmm-bad-free-uncounted-canary" "mm_reports_bad_free"
    par "ktest bad free record canary (rv)" ktest_row "ktest bad free record canary (rv)" rv ",inspect,bad-free-unrecorded-canary" "mm_reports_bad_free" \
        "" 'not ok [0-9]+ - mm_reports_bad_free # the refused free left no matching decision record'
    par "ktest bad free count canary (arm)" ktest_row "ktest bad free count canary (arm)" arm ",pmm-bad-free-uncounted-canary" "mm_reports_bad_free"
    par "ktest crash taint canary (rv)" ktest_row "ktest crash taint canary (rv)" rv ",crash-report-omits-bad-frees-canary" "mm_reports_bad_free" \
        "" 'not ok [0-9]+ - mm_reports_bad_free # a counted refused free is not a taint of the next crash entry'
    par "ktest crash taint canary (arm)" ktest_row "ktest crash taint canary (arm)" arm ",crash-report-omits-bad-frees-canary" "mm_reports_bad_free" \
        "" 'not ok [0-9]+ - mm_reports_bad_free # a counted refused free is not a taint of the next crash entry'
    par "ktest page owner (rv)" ktest_row "ktest page owner (rv)" rv ",page-owner" ""
    par "ktest page owner canary (rv)" ktest_row "ktest page owner canary (rv)" rv ",page-owner-unrecorded-canary" "mm_frame_owner_names_site"
    par "ktest page owner live canary (rv)" ktest_row "ktest page owner live canary (rv)" rv ",page-owner-live-canary" "mm_frame_owner_names_site"
    par "ktest page owner (arm)" ktest_row "ktest page owner (arm)" arm ",page-owner" ""
    par "ktest page owner canary (arm)" ktest_row "ktest page owner canary (arm)" arm ",page-owner-unrecorded-canary" "mm_frame_owner_names_site"
    par "ktest page owner live canary (arm)" ktest_row "ktest page owner live canary (arm)" arm ",page-owner-live-canary" "mm_frame_owner_names_site"
    # QoS timer tolerance: `sc::timer_slack_us` gives the stop, deadline and
    # real-time classes the fair class's window (`qos-rt-slack-canary`, a
    # cargo feature: the arm path takes no runtime canary).
    # The fair tree against the ready lists (`kernel/src/boot/sched/ktests/fair_tree.rs`, `fair_tree_ktests`).
    par "ktest fair late unlink canary (rv)" ktest_row "ktest fair late unlink canary (rv)" rv ",eevdf-late-unlink-canary" "fair_unlink_keeps_the_claim zz_no_tree_refusal_since_boot"
    par "ktest fair late unlink canary (arm)" ktest_row "ktest fair late unlink canary (arm)" arm ",eevdf-late-unlink-canary" "fair_unlink_keeps_the_claim zz_no_tree_refusal_since_boot"
    par "ktest fair enqueue priority canary (rv)" ktest_row "ktest fair enqueue priority canary (rv)" rv ",eevdf-place-reread-canary" "fair_enqueue_reads_one_priority"
    par "ktest fair enqueue priority canary (arm)" ktest_row "ktest fair enqueue priority canary (arm)" arm ",eevdf-place-reread-canary" "fair_enqueue_reads_one_priority"
    par "ktest fair take unchecked canary (rv)" ktest_row "ktest fair take unchecked canary (rv)" rv ",eevdf-take-unchecked-canary" "fair_take_leaves_a_reservation fair_take_recovers_a_stale_node"
    par "ktest fair take unchecked canary (arm)" ktest_row "ktest fair take unchecked canary (arm)" arm ",eevdf-take-unchecked-canary" "fair_take_leaves_a_reservation fair_take_recovers_a_stale_node"
    par "ktest fair charge queued canary (rv)" ktest_row "ktest fair charge queued canary (rv)" rv ",eevdf-charge-queued-canary" "fair_tree_follows_the_lists"
    par "ktest fair charge queued canary (arm)" ktest_row "ktest fair charge queued canary (arm)" arm ",eevdf-charge-queued-canary" "fair_tree_follows_the_lists"
    par "ktest cpu token unheld canary (rv)" ktest_row "ktest cpu token unheld canary (rv)" rv ",cpu-token-unheld-canary" "fair_tree_follows_the_lists"
    par "ktest cpu token unheld canary (arm)" ktest_row "ktest cpu token unheld canary (arm)" arm ",cpu-token-unheld-canary" "fair_tree_follows_the_lists"
    par "ktest fair tree augmentation canary (rv)" ktest_row "ktest fair tree augmentation canary (rv)" rv ",eevdf-tree-canary" "fair_tree_follows_the_lists fair_tree_pick_is_the_scan"
    par "ktest fair tree augmentation canary (arm)" ktest_row "ktest fair tree augmentation canary (arm)" arm ",eevdf-tree-canary" "fair_tree_follows_the_lists fair_tree_pick_is_the_scan"
    par "ktest QoS RT slack canary (rv)" ktest_row "ktest QoS RT slack canary (rv)" rv ",qos-rt-slack-canary" "qos_timer_slack_never_real_time qos_timer_slack_rt_task_gets_zero"
    par "ktest QoS RT slack canary (arm)" ktest_row "ktest QoS RT slack canary (arm)" arm ",qos-rt-slack-canary" "qos_timer_slack_never_real_time qos_timer_slack_rt_task_gets_zero"
    # The integrated coalescing path (`timer_sleepers::ktest_coalescing`): the
    # slot's slack is forgotten / the bare deadline is reported as the armed
    # instant. Cargo features again; each must turn the one test red.
    par "ktest QoS fire canary (rv)" ktest_row "ktest QoS fire canary (rv)" rv ",qos-fire-canary" "qos_timer_coalescing_path"
    par "ktest QoS fire canary (arm)" ktest_row "ktest QoS fire canary (arm)" arm ",qos-fire-canary" "qos_timer_coalescing_path"
    par "ktest QoS armed-at canary (rv)" ktest_row "ktest QoS armed-at canary (rv)" rv ",qos-armed-at-canary" "qos_timer_coalescing_path"
    par "ktest QoS armed-at canary (arm)" ktest_row "ktest QoS armed-at canary (arm)" arm ",qos-armed-at-canary" "qos_timer_coalescing_path"
    par "ktest masked exit canary (rv)" ktest_row "ktest masked exit canary (rv)" rv ",exit-irq-masked-canary" "a_task_that_exits_with_interrupts_masked_runs_the_exit_hook_unmasked"
    par "ktest masked exit canary (arm)" ktest_row "ktest masked exit canary (arm)" arm ",exit-irq-masked-canary" "a_task_that_exits_with_interrupts_masked_runs_the_exit_hook_unmasked"
    par "ktest kheap guard hold canary (rv)" ktest_row "ktest kheap guard hold canary (rv)" rv ",kheap-guard-hold-canary" "kheap_guard_quarantine_never_holds_more_than_its_slots"
    par "ktest kheap guard hold canary (arm)" ktest_row "ktest kheap guard hold canary (arm)" arm ",kheap-guard-hold-canary" "kheap_guard_quarantine_never_holds_more_than_its_slots"
    par "ktest tlb local-only canary (rv)" ktest_row "ktest tlb local-only canary (rv)" rv ",tlb-local-only" "tlb_shootdown_cross_cpu"
    par "ktest tlb local-only canary (arm)" ktest_row "ktest tlb local-only canary (arm)" arm ",tlb-local-only" "tlb_shootdown_cross_cpu"
    # The accessors of the running task read the hart id and its slot in one
    # masked window (`scheduler::on_this_hart`); this cargo feature takes the
    # mask off, the old two steps: percpu_accessors_read_masked alone not ok.
    par "ktest percpu accessor canary (rv)" ktest_row "ktest percpu accessor canary (rv)" rv ",percpu-accessor-race-canary" "percpu_accessors_read_masked"
    par "ktest percpu accessor canary (arm)" ktest_row "ktest percpu accessor canary (arm)" arm ",percpu-accessor-race-canary" "percpu_accessors_read_masked"
    par "ktest tlb scan-bound canary (rv)" ktest_row "ktest tlb scan-bound canary (rv)" rv ",tlb-bound-canary" "tlb_shootdown_cross_cpu"
    par "ktest IMU frozen-stamp canary (rv)" ktest_row "ktest IMU frozen-stamp canary (rv)" rv ",sensor-ts-freeze" "sensors_imu_stamped_at_acquisition safety_geofence_breach_latches_estop motor_commander_exit_stops_its_wheels"
    par "ktest IMU frozen-stamp canary (arm)" ktest_row "ktest IMU frozen-stamp canary (arm)" arm ",sensor-ts-freeze" "sensors_imu_stamped_at_acquisition safety_geofence_breach_latches_estop motor_commander_exit_stops_its_wheels"
    # `classes::current` reads the hart id and its slot with interrupts on
    # (the hart-id-then-table audit, front percpu-hazard-b): the one test red.
    par "ktest percpu hazard canary (rv)" ktest_row "ktest percpu hazard canary (rv)" rv ",percpu-hazard-canary" "percpu_hazard_reads_are_masked"
    par "ktest percpu hazard canary (arm)" ktest_row "ktest percpu hazard canary (arm)" arm ",percpu-hazard-canary" "percpu_hazard_reads_are_masked"
    # The riscv64 trap entry clears `sstatus.SUM` after the frame save: a trap
    # taken inside a `UserAccess` window runs its handler with user memory
    # closed (`rv_trap_entry_clears_sum`, kernel/src/entry/riscv64/ext/sum_entry.rs).
    # `rv-sum-entry-canary` leaves the clear out: that test alone goes not ok.
    par "ktest SUM trap entry canary (rv)" ktest_row "ktest SUM trap entry canary (rv)" rv ",rv-sum-entry-canary" "rv_trap_entry_clears_sum"
    # A syscall from a ring-3 task with FS Dirty runs with FS off (kernel/src/entry/riscv64/ext/fs_entry.rs).
    par "ktest FS trap entry canary (rv)" ktest_row "ktest FS trap entry canary (rv)" rv ",rv-fs-entry-canary" "rv_syscall_clears_fs"
} # gate rows

# gate-slot: ktest_runtime_canaries_rv 10
gate_rows_ktest_runtime_canaries_rv() {
    par "ktest runtime canaries (rv)" ktest_row "ktest runtime canaries (rv)" rv "" "$KTEST_RT_CANARIED" "$KTEST_RT_CANARIES"
    par "ktest runtime canaries (arm)" ktest_row "ktest runtime canaries (arm)" arm "" "$KTEST_RT_CANARIED" "$KTEST_RT_CANARIES"
} # gate rows

# gate-slot: ktest_runtime_canaries_rv 20
gate_rows_ktest_sum_switch_canary_rv() {
    # `rv-sum-switch-canary`: the riscv64 context switch keeps the outgoing task's `sstatus.SUM`.
    par "ktest SUM switch canary (rv)" ktest_row "ktest SUM switch canary (rv)" rv ",rv-sum-switch-canary" "rv_context_switch_clears_sum"
} # gate rows

# gate-slot: ktest_runtime_canaries_rv 30
gate_rows_ktest_svade_svadu_rv() {
    # Both tokens in the device tree: the update is off until each hart asks for it by SBI FWFT.
    ktest_svadu_row() { KTEST_QEMU_EXTRA="-cpu rv64,svade=on,svadu=on" ktest_row "$@"; }
    par "ktest svade+svadu (rv)" ktest_svadu_row "ktest svade+svadu (rv)" rv "" "" "" '^\[MM\] PTE A/D update: hardware'
    par "ktest svadu token canary (rv)" ktest_svadu_row "ktest svadu token canary (rv)" rv "" \
        "+rv_hardware_ad_update_is_on_where_trusted" "canary=svadu-token-trust"
} # gate rows

# gate-slot: ktest_runtime_canaries_rv 26
gate_rows_ktest_hv_exit_rv() {
    # A guest exit leaves no guest caller-saved register to the host (kernel/src/entry/riscv64/ext/hv_exit_ktest.rs).
    ktest_h_row() { KTEST_QEMU_EXTRA="-cpu rv64,h=true" ktest_row "$@"; }
    par "ktest hv exit (rv)" ktest_h_row "ktest hv exit (rv)" rv ",CONFIG_VIRT_HOSTED=y" "" "" '^ok [0-9]+ - rv_guest_exit_zeroes_regs$'
    par "ktest hv exit canary (rv)" ktest_h_row "ktest hv exit canary (rv)" rv ",CONFIG_VIRT_HOSTED=y,rv-guest-exit-canary" "rv_guest_exit_zeroes_regs"
    # The same for x0-x30 at EL2 (kernel/src/entry/aarch64/ext/hv_exit_ktest.rs).
    ktest_el2_row() { KTEST_QEMU_EXTRA="-machine virtualization=on" ktest_row "$@"; }
    par "ktest hv exit (arm)" ktest_el2_row "ktest hv exit (arm)" arm ",CONFIG_VIRT_HOSTED=y" "" "" '^ok [0-9]+ - a64_guest_exit_hides_guest_regs$'
    par "ktest hv exit canary (arm)" ktest_el2_row "ktest hv exit canary (arm)" arm ",CONFIG_VIRT_HOSTED=y,a64-guest-exit-canary" "a64_guest_exit_hides_guest_regs"
} # gate rows

# gate-slot: ktest_lockdep_canaries_rv 10
gate_rows_ktest_lockdep_canaries_rv() {
    par "ktest lockdep canaries (rv)" ktest_row "ktest lockdep canaries (rv)" rv "" "$KTEST_LOCKDEP_CANARIED" "$KTEST_LOCKDEP_CANARIES" "$KTEST_LOCKDEP_RE"
    par "ktest lockdep canaries (arm)" ktest_row "ktest lockdep canaries (arm)" arm "" "$KTEST_LOCKDEP_CANARIED" "$KTEST_LOCKDEP_CANARIES" "$KTEST_LOCKDEP_RE"
    # `ipc-handover-abort-no-wake`: an aborted handover leaves its server asleep.
    par "ktest handover abort canary (rv)" ktest_row "ktest handover abort canary (rv)" rv "" "ipc_handover_abort_wakes_the_old_server" "canary=ipc-handover-abort-no-wake"
    par "ktest handover abort canary (arm)" ktest_row "ktest handover abort canary (arm)" arm "" "ipc_handover_abort_wakes_the_old_server" "canary=ipc-handover-abort-no-wake"
    # A64_PAN=probe: `canary=pan-patch-skip` leaves every UserAccess site the
    # slow-path branch (kernel/src/entry/aarch64/pan_patch.rs); only
    # `a64_pan_sites_patched` goes not ok. aarch64 only.
    par "ktest pan-patch-skip canary (arm)" ktest_row "ktest pan-patch-skip canary (arm)" arm "" "a64_pan_sites_patched" "canary=pan-patch-skip"
    # The secondaries' `[SMP] FAILED:` checks: the boot rows turn any
    # `FAILED:` red, these canaries prove each check fires.
    par "ktest tcr canary (arm)" ktest_row "ktest tcr canary (arm)" arm ",a64-secondary-tcr-rebuild-canary" \
        "a64_tcr_is_the_boot_value_on_every_cpu" "" \
        '\[SMP\] FAILED: hart [0-9]+ TCR_EL1=0x[0-9a-f]+, expected the boot CPU'
    par "ktest boot tables canary (arm)" ktest_row "ktest boot tables canary (arm)" arm ",a64-secondary-table-refill-canary" "" "" \
        '\[SMP\] FAILED: a secondary wrote the boot identity tables while they were live'
    par "ktest pac key reuse canary (arm)" ktest_row "ktest pac key reuse canary (arm)" arm ",a64-pac-key-reuse-canary" \
        "a64_user_pac_keys_differ_between_processes"
} # gate rows

# gate-slot: ktest_decision_view_canary_rv 10
gate_rows_ktest_decision_view_canary_rv() {
    # `canary=decision-view-stale` overwrites the admin region's row of a decision after the
    # record (`decision_view_row_is_the_record_lookup_answers`): alone in its boot, because
    # `decision-skip` leaves the test nothing to compare and it skips.
    par "ktest decision view canary (rv)" ktest_row "ktest decision view canary (rv)" rv "" "decision_view_row_is_the_record_lookup_answers" "canary=decision-view-stale"
    par "ktest decision view canary (arm)" ktest_row "ktest decision view canary (arm)" arm "" "decision_view_row_is_the_record_lookup_answers" "canary=decision-view-stale"
    # `canary=irq-thread-skip`: the irq-thread is never created and nothing says so; the ktest of the thread
    # (it exists, holds its reservation, serves the console line) is the one not ok.
    par "ktest irq-thread canary (rv)" ktest_row "ktest irq-thread canary (rv)" rv "" "irq_thread_serves_kernel_lines" "canary=irq-thread-skip"
    par "ktest irq-thread canary (arm)" ktest_row "ktest irq-thread canary (arm)" arm "" "irq_thread_serves_kernel_lines" "canary=irq-thread-skip"
    par "ktest chaos-inert canary (rv)" ktest_row "ktest chaos-inert canary (rv)" rv "" "$KTEST_CHAOS_INERT" "canary=chaos-inert"
    par "ktest chaos-inert canary (arm)" ktest_row "ktest chaos-inert canary (arm)" arm "" "$KTEST_CHAOS_INERT" "canary=chaos-inert"
    # `console_rt_lines_only_append` (an RT task's kernel lines
    # and ring-3 console writes take the append-only console path and never
    # wait for the wire). Its
    # runtime canary `canary=rt-console-own` sends the probe's lines to the
    # wire wait, where RT_CONSOLE_WIRE_CHECK panics: a boot of its own, since
    # the panic ends the run. Not on x86_64: a panic there powers the machine
    # off from another CPU before the ktest's Bail line is out (measured: the
    # report is cut mid-line), so `ktest (x86)` runs the pass side only.
    par "ktest RT console canary (rv)" ktest_row "ktest RT console canary (rv)" rv "" "console_rt_lines_only_append" "canary=rt-console-own"
    par "ktest RT console canary (arm)" ktest_row "ktest RT console canary (arm)" arm "" "console_rt_lines_only_append" "canary=rt-console-own"
    # `canary=rt-console-own-user`: the probe's kernel lines go out (its line
    # 159 must be on the console), then its first ring-3 console write
    # (`uart::console_write_ring3`, what sys_write calls) is sent to the wire
    # wait, and the check must stop the kernel there.
    par "ktest RT console user canary (rv)" ktest_row "ktest RT console user canary (rv)" rv "" "console_rt_lines_only_append" "canary=rt-console-own-user" "probe line 159 from the RT band"
    par "ktest RT console user canary (arm)" ktest_row "ktest RT console user canary (arm)" arm "" "console_rt_lines_only_append" "canary=rt-console-own-user" "probe line 159 from the RT band"
} # gate rows

# gate-slot: ktest_chaos_soak_rv 10
gate_rows_ktest_chaos_soak_rv() {
    par "ktest chaos soak (rv)" ktest_row "ktest chaos soak (rv)" rv "" "" "$KTEST_SOAK" "$KTEST_SOAK_RE"
    par "ktest chaos soak (arm)" ktest_row "ktest chaos soak (arm)" arm "" "" "$KTEST_SOAK" "$KTEST_SOAK_RE"
} # gate rows

# gate-slot: ktest_hold_row 10
gate_rows_ktest_hold_row() {
    ktest_hold_row() { # ktest_hold_row <label> <isa: rv|arm> <expected not-ok names> [kernel command line] [ERE]
        local label="$1" isa="$2" defc cfg tag
        defc="$(gate_defc "$([ "$isa" = arm ] && echo a64 || echo rv)" "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        # Absolute: `azos_limits`' build script resolves KCONFIG_CONFIG from
        # its own crate directory.
        cfg="$(cd "$CI_LOG_DIR" && pwd)/${tag}.config"
        if ! ktest_hold_cfg "$cfg" "$defc"; then
            printf "  %-26s" "${label}..."; bad
            echo "      $cfg: olddefconfig failed or lost LOCKDEP_KTEST, LOCKDEP_HOLD_ENFORCE=y or LOCK_MAX_HOLD_US=$KTEST_HOLD_US"
            return
        fi
        KCONFIG_CONFIG="$cfg" AARCH64_CONFIG="$cfg" KTEST_SMP=1 KTEST_QEMU_EXTRA="-icount shift=0,sleep=off" \
            ktest_row "$label" "$isa" "${KTEST_HOLD_FEAT:-}" "$3" "${4:-}" "${5:-}"
    }
    par "ktest hold bound, -icount (rv)" ktest_hold_row "ktest hold bound, -icount (rv)" rv "" "" "$KTEST_HOLD_RE"
    par "ktest hold bound, -icount (arm)" ktest_hold_row "ktest hold bound, -icount (arm)" arm "" "" "$KTEST_HOLD_RE"
    par "ktest hold bound canary, -icount (rv)" ktest_hold_row "ktest hold bound canary, -icount (rv)" rv \
        "lockdep_spinlock_hold_bounded" "canary=lockdep-hold" "$KTEST_HOLD_CANARY_RE"
    par "ktest hold bound canary, -icount (arm)" ktest_hold_row "ktest hold bound canary, -icount (arm)" arm \
        "lockdep_spinlock_hold_bounded" "canary=lockdep-hold" "$KTEST_HOLD_CANARY_RE"
} # gate rows

# gate-slot: ktest_cpu_row 30
gate_rows_ktest_spin_patch_skip_canary_rv() {
    # The probe sites are rewritten once at boot
    # (kernel/src/boot/spin_patch.rs); the plain ktest rows check every site
    # holds the probe's word (`spin_sites_patched`, `[SPIN] boot patch`).
    #   ktest spin-patch-skip canary (rv|arm)  canary=spin-patch-skip: no
    #                               site is rewritten; QEMU's rv64 has Zawrs
    #                               and Zihintpause, `-cpu max` has LSE, so
    #                               spin_sites_patched alone goes not ok
    par "ktest spin-patch-skip canary (rv)" ktest_row "ktest spin-patch-skip canary (rv)" rv "" \
        "spin_sites_patched" "canary=spin-patch-skip"
    par "ktest spin-patch-skip canary (arm)" ktest_row "ktest spin-patch-skip canary (arm)" arm "" \
        "spin_sites_patched" "canary=spin-patch-skip"
    # A copy helper called by a task with no user page table refuses a
    # user-range VA (the `thread` page fault at 0x14fb8,
    # `copyout_refused_in_kernel_context`).
    #   ktest copyout canary (rv|arm)  canary=copyout-raw-kernel-ctx: the
    #                               floor is not enforced, the test's first
    #                               question answers yes, that test alone is
    #                               not ok (before any copy runs)
    par "ktest copyout canary (rv)" ktest_row "ktest copyout canary (rv)" rv "" \
        "copyout_refused_in_kernel_context" "canary=copyout-raw-kernel-ctx"
    par "ktest copyout canary (arm)" ktest_row "ktest copyout canary (arm)" arm "" \
        "copyout_refused_in_kernel_context" "canary=copyout-raw-kernel-ctx"
} # gate rows

# gate-slot: ktest_status_canary_row 10
gate_rows_ktest_status_canary_row() {
    ktest_status_canary_row() { # ktest_status_canary_row <ktest_row|x86_ktest_row> <its args...>
        local fn="$1"; shift
        KTEST_STATUS_CANARY=1 "$fn" "$@"
    }
    par "ktest exit status canary (rv)" ktest_status_canary_row ktest_row "ktest exit status canary (rv)" rv "" \
        "$KTEST_STATUS_CANARIED" "$KTEST_STATUS_CANARIES"
    par "ktest exit status canary (arm)" ktest_status_canary_row ktest_row "ktest exit status canary (arm)" arm "" \
        "$KTEST_STATUS_CANARIED" "$KTEST_STATUS_CANARIES"
} # gate rows

# gate-slot: ktest_rcu_canaries_rv 10
gate_rows_ktest_rcu_canaries_rv() {
    par "ktest rcu canaries (rv)" ktest_row "ktest rcu canaries (rv)" rv "" "$KTEST_RCU_CANARIED" "$KTEST_RCU_CANARIES"
    par "ktest rcu canaries (arm)" ktest_row "ktest rcu canaries (arm)" arm "" "$KTEST_RCU_CANARIED" "$KTEST_RCU_CANARIES"
} # gate rows

# gate-slot: ktest_hung_canary_rv 10
gate_rows_ktest_hung_canary_rv() {
    host_job host_feature_row "hung: overwritten report still counts" sched-wake-tests "" overwritten_report_still_counts
    host_job mutant_row "hung: drops the previous finding canary" hung-forgets-first-report
    par "ktest hung canary (rv)" ktest_row "ktest hung canary (rv)" rv "" "$KTEST_HUNG_CANARIED" "$KTEST_HUNG_CANARIES"
    par "ktest hung canary (arm)" ktest_row "ktest hung canary (arm)" arm "" "$KTEST_HUNG_CANARIED" "$KTEST_HUNG_CANARIES"
} # gate rows

# gate-slot: ktest_ipc_canary_rv 10
gate_rows_ktest_ipc_canary_rv() {
    par "ktest ipc canary (rv)" ktest_row "ktest ipc canary (rv)" rv "" "$KTEST_IPC_CANARIED" "$KTEST_IPC_CANARIES"
    par "ktest ipc canary (arm)" ktest_row "ktest ipc canary (arm)" arm "" "$KTEST_IPC_CANARIED" "$KTEST_IPC_CANARIES"
} # gate rows

# gate-slot: ktest_ipc_timing_icount_rv 30
gate_rows_ktest_ipc_direct_canary_rv() {
    # `canary=ipc-direct-resv`: any reservation on a hart refuses its IPC direct switches
    # (ipc_fastpath_switches_directly_beside_a_reservation).
    par "ktest ipc direct canary (rv)" ktest_row "ktest ipc direct canary (rv)" rv "" "ipc_fastpath_switches_directly_beside_a_reservation" "canary=ipc-direct-resv"
    host_job host_feature_row "ipc: exchange prefers idle hart" sched-wake-tests "" exchange_prefers_idle_hart
    host_job mutant_row "ipc: exchange forced to boot hart canary" ipc-exchange-boot-hart
    par "ktest ipc direct canary (arm)" ktest_row "ktest ipc direct canary (arm)" arm "" "ipc_fastpath_switches_directly_beside_a_reservation" "canary=ipc-direct-resv"
} # gate rows

# gate-slot: ktest_futex_canary_rv 10
gate_rows_ktest_futex_canary_rv() {
    par "ktest futex canary (rv)" ktest_row "ktest futex canary (rv)" rv "" "$KTEST_FUTEX_CANARIED" "$KTEST_FUTEX_CANARIES"
    par "ktest futex canary (arm)" ktest_row "ktest futex canary (arm)" arm "" "$KTEST_FUTEX_CANARIED" "$KTEST_FUTEX_CANARIES"
} # gate rows

# gate-slot: ktest_kmutex_canary_rv 10
gate_rows_ktest_kmutex_canary_rv() {
    par "ktest kmutex canary (rv)" ktest_row "ktest kmutex canary (rv)" rv "" "$KTEST_KMUTEX_CANARIED" "$KTEST_KMUTEX_CANARIES"
    par "ktest kmutex canary (arm)" ktest_row "ktest kmutex canary (arm)" arm "" "$KTEST_KMUTEX_CANARIED" "$KTEST_KMUTEX_CANARIES"
} # gate rows

# gate-slot: ktest_wait_graph_canary_rv 10
gate_rows_ktest_wait_graph_canary_rv() {
    par "ktest wait-graph canary (rv)" ktest_row "ktest wait-graph canary (rv)" rv "" "$KTEST_WG_CANARIED" "$KTEST_WG_CANARIES"
    par "ktest wait-graph canary (arm)" ktest_row "ktest wait-graph canary (arm)" arm "" "$KTEST_WG_CANARIED" "$KTEST_WG_CANARIES"
} # gate rows

# gate-slot: ktest_sched_canary_rv 10
gate_rows_ktest_sched_canary_rv() {
    par "ktest sched canary (rv)" ktest_row "ktest sched canary (rv)" rv ",personality-linux" "$KTEST_SCHED_CANARIED" "$KTEST_SCHED_CANARIES"
    par "ktest sched canary (arm)" ktest_row "ktest sched canary (arm)" arm ",personality-linux" "$KTEST_SCHED_CANARIED" "$KTEST_SCHED_CANARIES"
} # gate rows

# gate-slot: ktest_sched_canary_rv 20
gate_rows_ktest_linux_personality_rv() {
    par "ktest linux personality (rv)" ktest_row "ktest linux personality (rv)" rv ",personality-linux" ""
    par "ktest linux personality (arm)" ktest_row "ktest linux personality (arm)" arm ",personality-linux" ""
} # gate rows

# gate-slot: ktest_sched_canary_rv 30
gate_rows_ktest_hardened_posture_off_rv() {
    # The canary of `ktest hardened bad free halts`: the plain cell has no PMM_BAD_FREE_HALT, so the armed test fails instead of halting.
    par "ktest hardened bad free canary, posture off (rv)" ktest_row "ktest hardened bad free canary, posture off (rv)" rv "" \
        "mm_refused_free_halts" "canary=pmm-expect-halt" '^not ok [0-9]+ - mm_refused_free_halts # a refused free did not halt'
    par "ktest hardened bad free canary, posture off (arm)" ktest_row "ktest hardened bad free canary, posture off (arm)" arm "" \
        "mm_refused_free_halts" "canary=pmm-expect-halt" '^not ok [0-9]+ - mm_refused_free_halts # a refused free did not halt'
} # gate rows

# gate-slot: netboot_riscv64_u_boot_tftpboot 20
gate_rows_x86_ktest_row() {
    x86_ktest_row() { # x86_ktest_row <label> <extra features or ""> <expected not-ok names> [kernel command line] [disk image target] [ERE the log must match]; X86_KTEST_FEATS: the selection without the robot one
        local label="$1" extra="$2" want="$3" why="" k plan got name atleast=""
        case "$want" in +*) atleast=1; want="${want#+}" ;; esac
        local -a app=(); [ -n "${4:-}" ] && app=(-append "$4")
        local -a drv=(); local dimg=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/ktest-${tag}.log" kimg="$CI_LOG_DIR/kernel-ktest-${tag}"
        local feats="use-robot,ktest,chaos,decisions"
        [ -z "${X86_KTEST_FEATS:-}" ] || feats="$X86_KTEST_FEATS"
        feats="$feats$extra"
        x86_kbuild "$feats" "$kimg" || { bad; echo "      make x86_64 X86_64_SELECT=$feats did not build"; return; }
        local rcfg="$AZOS_OUT/build/x86_64-$(gate_defc x86 "$feats").config" n_want
        case " ${X86_KBUILD_ARGS:-} " in *" X86_64_KCONFIG="*) rcfg="$(printf '%s\n' "$X86_KBUILD_ARGS" | sed 's/.*X86_64_KCONFIG=\([^ ]*\).*/\1/')" ;; esac
        n_want="$(python3 tools/gate/ktest_registry.py count --isa x86 --select "$feats" --config "$rcfg" 2>&1)" \
            || { bad; echo "      the source's test list: $n_want"; rm -f "$kimg" "$kimg.features"; return; }
        if [ -n "${5:-}" ]; then
            dimg="$CI_LOG_DIR/disk-ktest-${tag}.img"
            fresh_disk "$5" && cp "$5" "$dimg" || { bad; echo "      disk image $5 did not build"; return; }
            drv=(-drive "file=$dimg,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0)
        fi
        par_ready
        x86_qemu "$kimg" "$log" 300 "" -smp "${KTEST_SMP:-4}" ${KTEST_QEMU_EXTRA:-} ${app[@]+"${app[@]}"} ${drv[@]+"${drv[@]}"} || { rm -f "$kimg" "$kimg.features" ${dimg:+"$dimg"}; return; }
        rm -f ${dimg:+"$dimg"}
        plan="$(sed -n 's/^1\.\.\([0-9][0-9]*\)$/\1/p' "$log" | sed -n '1p')"
        if [ -z "$plan" ]; then why="no TAP plan line (1..N)"
        elif [ "$plan" != "$n_want" ]; then
            why="plan 1..$plan, the source registers $n_want tests: $(python3 tools/gate/ktest_registry.py verify --isa x86 --select "$feats" --config "$rcfg" --log "$log" 2>&1)"
        else why="$(ktest_tap_why "$log" "$plan" "$atleast" "$want")" || why="the verdict did not run"
        fi
        if [ -z "$why" ] && [ -n "${6:-}" ]; then
            # One pattern per line, all required.
            while IFS= read -r pat; do
                [ -n "$pat" ] && ! grep -aqE "$pat" "$log" && { why="no line matching: $pat"; break; }
            done <<< "$6"
        fi
        # The verdict also rides on QEMU's exit status (isa-debug-exit, see
        # kernel/src/ktest.rs power_off): 1 after a clean run, 3 after a failed one.
        [ -n "$why" ] || { why="$(ktest_cpu_skip "$log" "${KTEST_SMP:-4}")" && why="skipped for want of CPUs on a -smp ${KTEST_SMP:-4} machine: $why" || why=""; }
        [ -n "$why" ] || { why="$(ktest_host_skip "$log" "${KTEST_QEMU_EXTRA:-}")" && why="skipped for a stopped CPU the log does not show, or a latched start that is not this row's: $why" || why=""; }
        local qwhy=""
        if [ "$X86_QRC" = stopped ]; then qwhy="QEMU did not power off"
        elif [ -z "$want" ] && [ "$X86_QRC" != 1 ]; then qwhy="QEMU exit status $X86_QRC after a clean run, not 1"
        elif [ -n "$want" ] && [ "$X86_QRC" != 3 ]; then qwhy="QEMU exit status $X86_QRC after a failed run, not 3"
        fi
        # KTEST_STATUS_CANARY=1: see `ktest_row`.
        if [ -z "$why" ] && [ "${KTEST_STATUS_CANARY:-0}" = 1 ]; then
            case "$qwhy" in
            *"after a failed run"*) ok; echo "      the status check fired: $qwhy"; rm -f "$log" "$kimg" "$kimg.features"; return ;;
            *) why="the status check did not fire on a failed run (QEMU status $X86_QRC)" ;;
            esac
        fi
        [ -z "$why" ] && why="$qwhy"
        if [ -z "$why" ]; then
            ok; if [ -n "$atleast" ]; then ktest_tap_extras "$log" "$want"; fi
            grep -aE '^# (ktest|spin_lock_fifo_bounded|leak):|^#   block ' "$log" | sed 's/^/      /'
            grep -aoE 'kernel reserve = [0-9]+ of [0-9]+ free pages' "$log" | sed 's/^/      memory admission: /'; rm -f "$log" "$kimg" "$kimg.elf" "$kimg.features"; return
        fi
        bad; echo "      $why"
        grep -aE '^(not ok|Bail out!|# ktest:)|KERNEL PANIC' "$log" | sed -n '1,8p' | sed 's/^/      /'
        echo "      log kept: $log"
        echo "      kernel kept: $([ -f "$kimg.elf" ] && echo "$kimg.elf" || echo "$kimg")"
        stall_report
    }
} # gate rows

# gate-slot: ktest_x86 10
gate_rows_ktest_x86() {
    X86_TCG="the VM exits need SVM, which only an AMD host lends a guest" par "ktest (x86)" x86_ktest_row "ktest (x86)" "" "" "" "" "$x86_hv_ok_lines"
    X86_MACHINE=q35 KTEST_QEMU_EXTRA="-device intel-iommu -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on" \
        X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM" par "ktest iommu unmap batch (x86)" x86_ktest_row "ktest iommu unmap batch (x86)" ",pci" "" "" "" '^\[KTEST\] iommu vt-d: unmap [0-9]+ ns with a flush each, [0-9]+ ns with one in 16'
    # As on riscv64 and aarch64: no irq-thread, so the console's COM1 line has no thread to serve it.
    par "ktest irq-thread canary (x86)" x86_ktest_row "ktest irq-thread canary (x86)" "" "irq_thread_serves_kernel_lines" "canary=irq-thread-skip"
} # gate rows

# gate-slot: ktest_x86 30
gate_rows_ktest_ipc_direct_canary_x86() {
    par "ktest ipc direct canary (x86)" x86_ktest_row "ktest ipc direct canary (x86)" "" "ipc_fastpath_switches_directly_beside_a_reservation" "canary=ipc-direct-resv"
    par "ktest user call settle once canary (x86)" x86_ktest_row "ktest user call settle once canary (x86)" ",call-abandon-answered-canary" "a_user_call_and_its_deadline_settle_once"
    par "ktest reclaim rt pin canary (x86)" x86_ktest_row "ktest reclaim rt pin canary (x86)" "" "reclaim_spares_a_domain_with_a_real_time_task" "canary=reclaim-rt-pin-skip"
    par "ktest stack whole canary (x86)" x86_ktest_row "ktest stack whole canary (x86)" "" "+fair_stack_waits_for_touches" "canary=stack-whole"
    par "ktest stack locked canary (x86)" x86_ktest_row "ktest stack locked canary (x86)" ",mem-locked-canary" "+locked_and_rt_stacks_whole"
    par "ktest fair late unlink canary (x86)" x86_ktest_row "ktest fair late unlink canary (x86)" ",eevdf-late-unlink-canary" "fair_unlink_keeps_the_claim zz_no_tree_refusal_since_boot"
    par "ktest group mm_lock PI canary (x86)" x86_ktest_row "ktest group mm_lock PI canary (x86)" ",mm-lock-yield-canary" "an_rt_waiter_for_the_group_mm_lock_lets_its_holder_run"
    par "ktest fair enqueue priority canary (x86)" x86_ktest_row "ktest fair enqueue priority canary (x86)" ",eevdf-place-reread-canary" "fair_enqueue_reads_one_priority"
    par "ktest fair take unchecked canary (x86)" x86_ktest_row "ktest fair take unchecked canary (x86)" ",eevdf-take-unchecked-canary" "fair_take_leaves_a_reservation fair_take_recovers_a_stale_node"
    par "ktest fair charge queued canary (x86)" x86_ktest_row "ktest fair charge queued canary (x86)" ",eevdf-charge-queued-canary" "fair_tree_follows_the_lists"
    par "ktest cpu token unheld canary (x86)" x86_ktest_row "ktest cpu token unheld canary (x86)" ",cpu-token-unheld-canary" "fair_tree_follows_the_lists"
    par "ktest fair tree augmentation canary (x86)" x86_ktest_row "ktest fair tree augmentation canary (x86)" ",eevdf-tree-canary" "fair_tree_follows_the_lists fair_tree_pick_is_the_scan"
    par "ktest inspect guard canary (x86)" x86_ktest_row "ktest inspect guard canary (x86)" "" "inspect_refresh_leaves_interrupts_as_they_were" "canary=usb-refresh-tail-guard"
    par "ktest data alias canary (x86)" x86_ktest_row "ktest data alias canary (x86)" "" "mm_image_data_alias_unmapped" "canary=data-alias-keep,mm-fail-continue"
    par "ktest blk reap once (x86)" x86_ktest_row "ktest blk reap once (x86)" "" "" "" "" '^ok [0-9]+ - blk_reap_reports_once$'
    par "ktest kheap irq token (x86)" x86_ktest_row "ktest kheap irq token (x86)" "" "" "" "" '^ok [0-9]+ - kheap_irq_token_follows_the_interrupt_state$'
    par "ktest masked exit canary (x86)" x86_ktest_row "ktest masked exit canary (x86)" ",exit-irq-masked-canary" "a_task_that_exits_with_interrupts_masked_runs_the_exit_hook_unmasked"
    par "ktest kheap guard hold canary (x86)" x86_ktest_row "ktest kheap guard hold canary (x86)" ",kheap-guard-hold-canary" "kheap_guard_quarantine_never_holds_more_than_its_slots"
    par "ktest kheap irq token canary (x86)" x86_ktest_row "ktest kheap irq token canary (x86)" ",kheap-token-canary" "kheap_irq_token_follows_the_interrupt_state"
    par "ktest free_pages in flight canary (x86)" x86_ktest_row "ktest free_pages in flight canary (x86)" ",pmm-inflight-canary" "pmm_free_pages_counts_frames_in_flight"
    par "ktest free reserved canary (x86)" x86_ktest_row "ktest free reserved canary (x86)" ",pmm-claim-reserved-canary" "mm_reports_bad_free"
    par "ktest bad free count canary (x86)" x86_ktest_row "ktest bad free count canary (x86)" ",pmm-bad-free-uncounted-canary" "mm_reports_bad_free"
    par "ktest crash taint canary (x86)" x86_ktest_row "ktest crash taint canary (x86)" ",crash-report-omits-bad-frees-canary" "mm_reports_bad_free" \
        "" "" 'not ok [0-9]+ - mm_reports_bad_free # a counted refused free is not a taint of the next crash entry'
    par "ktest page owner (x86)" x86_ktest_row "ktest page owner (x86)" ",page-owner,CONFIG_RT_SOFT=y" ""
    par "ktest page owner canary (x86)" x86_ktest_row "ktest page owner canary (x86)" ",page-owner-unrecorded-canary,CONFIG_RT_SOFT=y" "mm_frame_owner_names_site"
    par "ktest page owner live canary (x86)" x86_ktest_row "ktest page owner live canary (x86)" ",page-owner-live-canary,CONFIG_RT_SOFT=y" "mm_frame_owner_names_site"
    par "ktest buddy rotate canary (x86)" x86_ktest_row "ktest buddy rotate canary (x86)" ",buddy-rotate-hot-canary" "pmm_new_seed_walks_no_list_on_alloc"
    par "ktest kstack reuse canary (x86)" x86_ktest_row "ktest kstack reuse canary (x86)" ",kstack-reuse-no-shootdown-canary" "kstack_reused_slot_is_seen_fresh_on_every_cpu"
    # The VM-exit stubs are built without the BHB-clearing loop.
    X86_TCG="the VM exits need SVM, which only an AMD host lends a guest" par "ktest bhb vmexit canary (x86)" x86_ktest_row "ktest bhb vmexit canary (x86)" ",x86-bhb-vmexit-canary" "hv_exit_clears_branch_history"
    # The VM-exit stubs are built without the RSB fill.
    X86_TCG="the VM exits need SVM, which only an AMD host lends a guest" par "ktest rsb vmexit canary (x86)" x86_ktest_row "ktest rsb vmexit canary (x86)" ",x86-rsb-vmexit-canary" "hv_exit_fills_the_return_stack"
    # The VM-exit stubs are built without the guest GPR clear.
    X86_TCG="the VM exits need SVM, which only an AMD host lends a guest" par "ktest gpr vmexit canary (x86)" x86_ktest_row "ktest gpr vmexit canary (x86)" ",x86-gpr-vmexit-canary" "hv_exit_clears_guest_registers"
    # The switch saves the task's FP registers and leaves them in place.
    par "ktest fp scrub canary (x86)" x86_ktest_row "ktest fp scrub canary (x86)" ",lazy-fp-scrub-canary" "x86_task_switch_scrubs_fp"
} # gate rows

# gate-slot: ktest_x86 50
gate_rows_ktest_kheap_ceiling_canary_x86() {
    par "ktest kheap ceiling canary (x86)" x86_ktest_row "ktest kheap ceiling canary (x86)" ",kheap-ceiling-canary" "kheap_never_holds_more_than_its_ceiling"
    par "ktest kmem cache cross type canary (x86)" x86_ktest_row "ktest kmem cache cross type canary (x86)" ",kmem-cache-cross-type-canary" "kmem_cache_never_reissues_a_freed_object_as_another_type"
    par "ktest cap table cross type canary (x86)" x86_ktest_row "ktest cap table cross type canary (x86)" ",cap-table-cross-type-canary" "cap_table_cache_is_type_stable"
    par "ktest task cross type canary (x86)" x86_ktest_row "ktest task cross type canary (x86)" ",task-cross-type-canary" "task_slots_hold_tasks_from_the_task_cache"
    par "ktest kmem preload canary (x86)" x86_ktest_row "ktest kmem preload canary (x86)" ",kmem-preload-canary" "kmem_preload_fills_and_seals_the_boot_caches"
    par "ktest exec keeps object pages canary (x86)" x86_ktest_row "ktest exec keeps object pages canary (x86)" ",budget-exec-zeroes-canary" "budget_exec_keeps_the_object_pages"
    par "ktest clone against maps in flight canary (x86)" x86_ktest_row "ktest clone against maps in flight canary (x86)" ",memobj-map-unrecorded-canary" "memobj_clone_stays_a_snapshot_against_maps_in_flight memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    par "ktest fork inherit against a clone canary (x86)" x86_ktest_row "ktest fork inherit against a clone canary (x86)" ",memobj-inherit-unmarked-canary" "memobj_fork_inherit_books_the_parents_access_and_a_clone_copies"
    par "ktest blk reap once canary (x86)" x86_ktest_row "ktest blk reap once canary (x86)" "" "blk_reap_reports_once" "canary=blk-reap-unlocked" $AZOS_OUT/build/disk-x86_64.img
} # gate rows

# gate-slot: ktest_driver_disk_in_use_refuses_unbind_x86 10
gate_rows_ktest_driver_disk_in_use_refuses_unbind_x86() {
    par "ktest driver disk in use refuses unbind (x86)" x86_ktest_row "ktest driver disk in use refuses unbind (x86)" "" "" "" $AZOS_OUT/build/disk-x86_64.img '^\[KTEST\] driver records: the disk in use refused its unbind'
    par "ktest driver disk in use unbind canary (x86)" x86_ktest_row "ktest driver disk in use unbind canary (x86)" "" "+driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-ignores-openers" $AZOS_OUT/build/disk-x86_64.img
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind rebind (x86)" x86_ktest_row "ktest driver unbind rebind (x86)" "" "" "" "" '^\[KTEST\] driver records: [1-9][0-9]* device\(s\) unbound and bound again, the disk among them'
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver unbind irq canary (x86)" x86_ktest_row "ktest driver unbind irq canary (x86)" "" "driver_records_unbind_and_rebind_each_bound_driver" "canary=unbind-leaves-irq"
    KTEST_QEMU_EXTRA="$SCRATCH_QEMU" par "ktest driver quiesce (x86)" x86_ktest_row "ktest driver quiesce (x86)" "" "" "" "" '^\[KTEST\] driver records: ([1-9][0-9]* device\(s\) quiesced and brought back, the disk and the NIC among them|quiesce refused by a driver without power ops)'
    # Two GPIO controllers behind one interface: the board's and the soft
    # expander (Kconfig GPIO_SOFT_EXPANDER, on in development QEMU kernels).
    # A capability on controller 1 drives its pin and not controller 0's;
    # the canary stamps the badge without the controller.
    par "ktest gpio two controllers (x86)" x86_ktest_row "ktest gpio two controllers (x86)" "" "" "" "" '^\[KTEST\] gpio: two controllers, one interface'
    par "ktest gpio badge canary (x86)" x86_ktest_row "ktest gpio badge canary (x86)" ",gpio-badge-canary" "gpio_two_controllers_serve_one_interface"
    # The sensor class's stream: a virtual IMU published at SENSOR_IMU_HZ
    # reaches its reader whole (every acquisition delivered, none skipped, overrun
    # 0). The canary drops every 10th sample in the producer, which the log's own
    # sequence cannot show: the delivered count falls short of the acquisitions.
    par "ktest sensors virtual IMU stream (x86)" x86_ktest_row "ktest sensors virtual IMU stream (x86)" "" "" "" "" '^\[KTEST\] sensors: virtual IMU stream, [0-9]+ acquisitions at [0-9]+ Hz, delivered [0-9]+, overrun 0, gaps 0$'
    par "ktest sensors stream drop canary (x86)" x86_ktest_row "ktest sensors stream drop canary (x86)" ",sensor-drop-canary" "sensors_virtual_imu_stream_loses_no_sample"
    par "ktest wake reason first canary (x86)" x86_ktest_row "ktest wake reason first canary (x86)" "" "wq_wake_in_the_block_window_is_kept" "canary=wake-reason-first"
    par "ktest tid stamp canary (x86)" x86_ktest_row "ktest tid stamp canary (x86)" ",tid-stamp-canary" "tid_wake_leaves_a_reused_slot_alone tid_wake_after_read_leaves_a_reused_slot_alone" "" "" "^not ok [0-9]+ - tid_wake_leaves_a_reused_slot_alone # .*stamped the slot's new task
^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest tid stamp reuse canary (x86)" x86_ktest_row "ktest tid stamp reuse canary (x86)" ",tid-reuse-gen-canary" "tid_wake_after_read_leaves_a_reused_slot_alone" "" "" "^not ok [0-9]+ - tid_wake_after_read_leaves_a_reused_slot_alone # .*stamped the slot's new task"
    par "ktest signal stale slot canary (x86)" x86_ktest_row "ktest signal stale slot canary (x86)" ",personality-linux" "signal_post_leaves_a_reused_slot_alone" "canary=sig-stale-slot"
    par "ktest donation stale slot canary (x86)" x86_ktest_row "ktest donation stale slot canary (x86)" ",donation-stale-slot-canary" "donation_boost_leaves_a_reused_slot_alone"
    par "ktest ring owner ended canary (x86)" x86_ktest_row "ktest ring owner ended canary (x86)" "" "ring_write_dies_with_owner" "canary=ring-read-unconfirmed" "" "^not ok [0-9]+ - ring_write_dies_with_owner # .*made for the task that got its slot"
    par "ktest label threads canary (x86)" x86_ktest_row "ktest label threads canary (x86)" "" "read_marks_sibling_sends" "canary=label-read-one-thread" "" "^not ok [0-9]+ - read_marks_sibling_sends # .*went unmarked"
    par "ktest unswitched block canary (x86)" x86_ktest_row "ktest unswitched block canary (x86)" "" "unswitched_block_returns_running" "canary=unswitched-block-stays"
    par "ktest failed unmap frees canary (x86)" x86_ktest_row "ktest failed unmap frees canary (x86)" "" "dma_failed_unmap_keeps_the_frame" "canary=dma-unmap-frees"
    par "ktest save gate redraw canary (x86)" x86_ktest_row "ktest save gate redraw canary (x86)" "" "save_gate_stuck_top_lets_lower_run" "canary=save-gate-no-redraw"
    par "ktest refusal limit canary (x86)" x86_ktest_row "ktest refusal limit canary (x86)" "" "refusal_flood_costs_no_other_domain" "canary=refusal-limit-off"
} # gate rows

# gate-slot: asym_y_without_energy_x86 120
gate_rows_ktest_cap_generation_canary_x86() {
    par "ktest cap generation canary (x86)" x86_ktest_row "ktest cap generation canary (x86)" "" "cap_slot_restarts_past_its_last_generation" "canary=cap-gen-retire"
    par "ktest cap full record canary (x86)" x86_ktest_row "ktest cap full record canary (x86)" "" "cap_table_full_refuses_with_a_record" "canary=cap-full-silent"
    par "ktest stack restart canary (x86)" x86_ktest_row "ktest stack restart canary (x86)" "" "restarted_stack_starts_at_top" "canary=stack-restart-deep"
    par "ktest exec grant canary (x86)" x86_ktest_row "ktest exec grant canary (x86)" "" "exec_with_a_launch_grant_is_admitted_with_a_record exec_without_a_launch_grant_is_refused_with_a_record" "canary=exec-grant-skip"
    par "ktest pre-freeze image at spawn (x86)" x86_ktest_row "ktest pre-freeze image at spawn (x86)" "" "" "" "" '^ok [0-9]+ - a_pre_freeze_image_is_refused_at_spawn$'
    par "ktest pi boost racing wake canary (x86)" x86_ktest_row "ktest pi boost racing wake canary (x86)" "" "pi_boost_lands_on_a_racing_wake" "canary=pi-boost-stale-bucket"
    par "ktest bound band drift canary (x86)" x86_ktest_row "ktest bound band drift canary (x86)" "" "bound_band_follows_pin_and_priority" "canary=bound-band-drift"
    par "ktest slot freed on a wake list canary (x86)" x86_ktest_row "ktest slot freed on a wake list canary (x86)" "" "slot_free_sees_wake_list" "canary=slot-free-on-wake-list"
    par "ktest ended task socket canary (x86)" x86_ktest_row "ktest ended task socket canary (x86)" "" "ended_task_gets_no_socket" "canary=socket-owner-probe-unset"
} # gate rows

# gate-slot: asym_y_without_energy_x86 160
gate_rows_ktest_tlb_request_window_canary_x86() {
    par "ktest tlb request window canary (x86)" x86_ktest_row "ktest tlb request window canary (x86)" "" "tlb_request_holder_keeps_its_cpu" "canary=tlb-request-preemptible"
    par "ktest tlb request wait canary (x86)" x86_ktest_row "ktest tlb request wait canary (x86)" "" "tlb_request_wait_takes_interrupts" "canary=tlb-request-wait-masked"
    par "ktest tlb shootdown in irq canary (x86)" x86_ktest_row "ktest tlb shootdown in irq canary (x86)" "" "tlb_no_shootdown_from_an_interrupt" "canary=tlb-shootdown-in-irq"
    # K1: with a disk, and the RT-inline canary (see `ktest disk (rv)`).
    par "ktest disk (x86)" x86_ktest_row "ktest disk (x86)" "" "" "" $AZOS_OUT/build/disk-x86_64.img
    par "ktest disk RT-inline canary (x86)" x86_ktest_row "ktest disk RT-inline canary (x86)" "" \
        "ioring_fsync_completes_after_flush" "canary=ioring-rt-inline" $AZOS_OUT/build/disk-x86_64.img
    # See the riscv64 and aarch64 `ktest why durable-off canary` rows. On
    # x86_64 the cargo features come from the Kconfig expansion
    # (`decisions-durable` is a `base` feature, on while
    # DECISION_REFUSALS_DURABLE=y), so the canary kernel is built from a
    # configuration with the symbol off, into an image and target dir of its own.
    x86_ktest_row_nodur() {
        local def="$CI_LOG_DIR/x86-why-nodur.defconfig" X86_KBUILD_OUT=$AZOS_OUT/build/kernel-x86_64-why-nodur.elf X86_KBUILD_ARGS
        mkdir -p "$CI_LOG_DIR"
        { cat config/defconfigs/${GATE_ROBOT_DEFC_X86}.config; echo "CONFIG_DECISION_REFUSALS_DURABLE=n"; } >"$def"
        X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-why-nodur.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-why-nodur X86_64_IMG=$X86_KBUILD_OUT"
        x86_ktest_row "$@"
    }
    par "ktest why durable-off canary (x86)" x86_ktest_row_nodur "ktest why durable-off canary (x86)" "" "why_resolves_a_refused_reservation"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 30
gate_rows_ktest_heap_guard_x86() {
    par "ktest heap guard (x86)" x86_ktest_row "ktest heap guard (x86)" "" "" "" "" "$KTEST_GUARD_RE"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 70
gate_rows_ktest_kasan_off_canary_x86() {
    par "ktest kasan off canary (x86)" x86_ktest_row "ktest kasan off canary (x86)" "" "$KTEST_KASAN_OFF" "canary=kasan-expected"
} # gate rows

# gate-slot: x86_ktest_row_guardoff 100
gate_rows_ktest_core_file_x86() {
    par "ktest core file (x86)" x86_ktest_row "ktest core file (x86)" "" "" "" "" "$KTEST_CORE_RE"
    par "ktest schedctl move canary (x86)" x86_ktest_row "ktest schedctl move canary (x86)" ",schedctl-no-move-canary" \
        "schedctl_moves_a_fair_caller_into_rt schedctl_moves_a_fair_caller_into_dl a_self_declared_spinner_is_demoted_and_cannot_declare_again"
    par "ktest reservation pin canary (x86)" x86_ktest_row "ktest reservation pin canary (x86)" ",pin-reserved-canary" \
        "a_reservation_pins_memory_at_a_fair_priority"
    par "ktest self-declare canary (x86)" x86_ktest_row "ktest self-declare canary (x86)" ",rt-self-declare-unowned-canary" \
        "a_self_declared_spinner_is_demoted_and_cannot_declare_again"
    par "ktest fair share weight canary (x86)" x86_ktest_row "ktest fair share weight canary (x86)" ",eevdf-weight-canary" \
        "fair_share_follows_the_weights"
} # gate rows

# gate-slot: ktest_leak_note_rv 10
gate_rows_ktest_leak_note_rv() {
    par "ktest leak note (rv)" ktest_row "ktest leak note (rv)" rv "" "" "canary=kheap-leak-kept" "$KTEST_NOTE_RE"
    par "ktest leak note (arm)" ktest_row "ktest leak note (arm)" arm "" "" "canary=kheap-leak-kept" "$KTEST_NOTE_RE"
    par "ktest leak note (x86)" x86_ktest_row "ktest leak note (x86)" "" "" "canary=kheap-leak-kept" "" "$KTEST_NOTE_RE"
    par "ktest heap leaks (x86)" x86_ktest_row "ktest heap leaks (x86)" "" "" "" "" "$KTEST_LEAKS_RE"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 40
gate_rows_ktest_tlb_local_only_canary_x86() {
    par "ktest tlb local-only canary (x86)" x86_ktest_row "ktest tlb local-only canary (x86)" ",tlb-local-only" "tlb_shootdown_cross_cpu"
    # An AP that publishes no CR3 when it comes online (the old step): a CPU
    # that has only run kernel tasks is no target of a kernel-wide shootdown.
    par "ktest tlb join canary (x86)" x86_ktest_row "ktest tlb join canary (x86)" "" \
        "tlb_kernel_shootdown_names_every_online_cpu" "canary=x86-tlb-join-skip"
    par "ktest percpu accessor canary (x86)" x86_ktest_row "ktest percpu accessor canary (x86)" ",percpu-accessor-race-canary" "percpu_accessors_read_masked"
    # tls-hygiene: the old FS-base rule (an equal base is not rewritten, the
    # FS/GS selectors ring 3 loaded stay).
    par "ktest sched tls canary (x86)" x86_ktest_row "ktest sched tls canary (x86)" ",fs-base-cache-canary" "fs_selector_load_keeps_the_next_task_s_fs_base fs_gs_selectors_do_not_follow_a_task"
    par "ktest el0 state canary (x86)" x86_ktest_row "ktest el0 state canary (x86)" ",el0-state-canary" "user_visible_state_is_set_on_every_cpu"
    # CR4.MCE is part of the same per-CPU check; canary `mce-cr4-canary`.
    par "ktest mce cr4 canary (x86)" x86_ktest_row "ktest mce cr4 canary (x86)" ",mce-cr4-canary" "user_visible_state_is_set_on_every_cpu"
    # The same boot carries K1's `ioring-fsync-inline` (an io_ring OP_FSYNC
    # completes in the submit): `ioring_fsync_completes_after_flush`.
    par "ktest fork FP runtime canary (x86)" x86_ktest_row "ktest fork FP runtime canary (x86)" "" \
        "x86_ring3_syscall_fork_fp ioring_fsync_completes_after_flush" "canary=x86-fork-fp-skip,ioring-fsync-inline"
    # The parent waits on its handle cut to 32 bits: the wait answers CapStale, which must be the verdict BAD, not a retry.
    par "ktest fork wait handle canary (x86)" x86_ktest_row "ktest fork wait handle canary (x86)" "" \
        "x86_ring3_syscall_fork_fp" "canary=x86-clone-wait-handle-cut"
    par "ktest chaos-inert canary (x86)" x86_ktest_row "ktest chaos-inert canary (x86)" "" \
        "$KTEST_CHAOS_INERT" "canary=chaos-inert"
    par "ktest low-half alias runtime canary (x86)" x86_ktest_row "ktest low-half alias runtime canary (x86)" "" \
        "x86_low_half_maps_no_ram" "canary=x86-low-alias"
    par "ktest camera encode canary (x86)" x86_ktest_row "ktest camera encode canary (x86)" "" \
        "camera_one_encode_per_frame" "canary=camera-encode-per-consumer"
    par "ktest percpu hazard canary (x86)" x86_ktest_row "ktest percpu hazard canary (x86)" ",percpu-hazard-canary" "percpu_hazard_reads_are_masked"
    # L5: the interrupt-line budget rule is off (see the RT runtime canaries,
    # rv/arm); a storm delivers to a throttled handler.
    par "ktest irq-storm canary (x86)" x86_ktest_row "ktest irq-storm canary (x86)" "" \
        "irq_storm_is_contained" "canary=irq-storm"
    par "ktest geofence stale read canary (x86)" x86_ktest_row "ktest geofence stale read canary (x86)" "" \
        "safety_geofence_breach_latches_estop" "canary=geofence-stale-read"
    # N1 (lockdep-lite): see `ktest lockdep canaries (rv)`.
    par "ktest lockdep canaries (x86)" x86_ktest_row "ktest lockdep canaries (x86)" "" \
        "$KTEST_LOCKDEP_CANARIED" "$KTEST_LOCKDEP_CANARIES"
    # GR3: see `ktest exit status canary (rv)`; x86_64's clean status is 1.
    # microvm has no IOMMU, and the test reads the boot's record of it
    # (`x86_ir_absence_is_recorded`).
    par "ktest exit status canary (x86)" ktest_status_canary_row x86_ktest_row "ktest exit status canary (x86)" "" \
        "$KTEST_STATUS_CANARIED x86_ir_absence_is_recorded" "$KTEST_STATUS_CANARIES"
    # see `ktest rcu canaries (rv)`.
    par "ktest rcu canaries (x86)" x86_ktest_row "ktest rcu canaries (x86)" "" \
        "$KTEST_RCU_CANARIED" "$KTEST_RCU_CANARIES"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 70
gate_rows_ktest_hung_canary_x86() {
    # Kconfig HUNG_DETECT: see `ktest hung canary (rv)`.
    par "ktest hung canary (x86)" x86_ktest_row "ktest hung canary (x86)" "" \
        "$KTEST_HUNG_CANARIED" "$KTEST_HUNG_CANARIES"
    # see `ktest ipc canary (rv)`.
    par "ktest ipc canary (x86)" x86_ktest_row "ktest ipc canary (x86)" "" \
        "$KTEST_IPC_CANARIED" "$KTEST_IPC_CANARIES"
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 90
gate_rows_ktest_futex_canary_x86() {
    # see `ktest futex canary (rv)`.
    par "ktest futex canary (x86)" x86_ktest_row "ktest futex canary (x86)" "" \
        "$KTEST_FUTEX_CANARIED" "$KTEST_FUTEX_CANARIES"
    # see `ktest kmutex canary (rv)`.
    par "ktest kmutex canary (x86)" x86_ktest_row "ktest kmutex canary (x86)" "" \
        "$KTEST_KMUTEX_CANARIED" "$KTEST_KMUTEX_CANARIES"
    par "ktest wait-graph canary (x86)" x86_ktest_row "ktest wait-graph canary (x86)" "" \
        "$KTEST_WG_CANARIED" "$KTEST_WG_CANARIES"
    # N6a + N7: see `ktest sched canary (rv)`.
    par "ktest sched canary (x86)" x86_ktest_row "ktest sched canary (x86)" ",personality-linux" \
        "$KTEST_SCHED_CANARIED" "$KTEST_SCHED_CANARIES"
    par "ktest linux personality (x86)" x86_ktest_row "ktest linux personality (x86)" ",personality-linux" ""
} # gate rows

# gate-slot: ktest_hold_bound_icount_x86 100
gate_rows_ktest_hardened_posture_off_x86() {
    # See `ktest hardened bad free canary, posture off (rv)`.
    par "ktest hardened bad free canary, posture off (x86)" x86_ktest_row "ktest hardened bad free canary, posture off (x86)" "" \
        "mm_refused_free_halts" "canary=pmm-expect-halt" "" '^not ok [0-9]+ - mm_refused_free_halts # a refused free did not halt'
} # gate rows

# gate-slot: receipts_cost_row 10
gate_rows_receipts_cost_row() {
    # Receipts default: DECISION_RECORDS_DEV, the decision
    # ring and every record site, is on in every preset but HWCLASS_EMBEDDED on
    # the condition that it costs at most 1% (10 per mille). The gate kernel is
    # built with it off and on from the same qemu.config and both boot the ipc
    # and shell lanes (ipc-roundtrip, the rings, chan-call, file-ord 64B,
    # pipe, file-dup, spawn+wait) under -icount at one hart, and compares the
    # retired instructions per op where both columns print them, else the
    # guest ns/op (tools/bench/vsbench_cost.sh, which prints the per-lane table;
    # measured: at most 6 per mille, spawn+wait, whose instruction
    # count moves ~1 per mille between two runs of one kernel). At one hart a
    # wake never lands on another CPU, so the migrating-wake record does not
    # fire here: the row bounds the record sites the lanes pass on one CPU.
    # The canary builds the on column with `lockdep` too and must be over. It
    # runs the same comparison at 2 per mille instead of 10: the lane that
    # carried it before (`drv-call`, +13 per mille, the one lane over) is
    # retired, no remaining lane is known to exceed 10 per mille with lockdep
    # (not measured at the time of the change), so the canary is tighter. The bound is
    # the only difference, so the row and its canary share one script and one
    # lane list.
    receipts_cost_row() {
        printf "  %-26s" "bench: receipts cost <= 1%..."
        local out
        if out="$(QEMU="$QEMU" bash "${REPO_ROOT}/tools/bench/vsbench_cost.sh" DECISION_RECORDS_DEV 10 ipc,shell 2>&1)"; then
            ok; printf '%s\n' "$out" | sed -n '/^lane /,$p' | sed 's/^/      /'
        else
            bad; printf '%s\n' "$out" | sed -n '/^lane /,$p;/^vsbench-cost: .*\(fail\|did not\|no lane\|different\|changes nothing\)/p' | sed 's/^/      /'
        fi
    }
    par -s "bench: receipts cost <= 1%" receipts_cost_row
    receipts_cost_canary_row() {
        printf "  %-26s" "bench: receipts cost canary..."
        local out rc=0
        out="$(QEMU="$QEMU" VSBENCH_COST_ON_FEATURES=lockdep bash "${REPO_ROOT}/tools/bench/vsbench_cost.sh" DECISION_RECORDS_DEV 2 ipc,shell 2>&1)" || rc=$?
        if [ "$rc" -eq 1 ] && printf '%s\n' "$out" | qgrep -q '^vsbench-cost: DECISION_RECORDS_DEV is over 2 per mille'; then
            ok
        else
            bad; echo "      CANARY: lockdep in the on column was not over 0.2% (rc=$rc); the row cannot fail:"
            printf '%s\n' "$out" | sed -n '/^lane /,$p' | sed 's/^/      /'
        fi
    }
    par -s "bench: receipts cost canary" receipts_cost_canary_row
} # gate rows

# gate-slot: ktest_row 50
gate_rows_contain_ktest_row() {
    # The real containment worker: a domain's writable shared file mapping is taken down by the degrade edge and given back at the leave.
    # canary=contain-hook-unset: boot registers no edge hook, the worker is never woken, the leaf stays.
    par "ktest contain (rv)" ktest_row "ktest contain (rv)" rv "" "" "" '^ok [0-9]+ - contain_takes_a_writable_shared_file_mapping_down_and_gives_it_back$'
    par "ktest contain (arm)" ktest_row "ktest contain (arm)" arm "" "" "" '^ok [0-9]+ - contain_takes_a_writable_shared_file_mapping_down_and_gives_it_back$'
    par "ktest contain canary (rv)" ktest_row "ktest contain canary (rv)" rv "" "contain_takes_a_writable_shared_file_mapping_down_and_gives_it_back" "canary=contain-hook-unset"
    par "ktest contain canary (arm)" ktest_row "ktest contain canary (arm)" arm "" "contain_takes_a_writable_shared_file_mapping_down_and_gives_it_back" "canary=contain-hook-unset"
} # gate rows
