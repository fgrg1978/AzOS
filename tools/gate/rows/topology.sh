# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: ktest_row 41
gate_rows_user_va_ceiling_canaries_topology() {
    host_job mutant_row "signed version: topology float accepted canary" signed-format-float
    host_job mutant_row "fork: full copy per instance canary" fork-children-charge-instances
    host_job mutant_row "fork: explicit zero treated as absent canary" fork-zero-lost
    host_job mutant_row "vsbench: declared child bound lost canary" vsbench-child-budget-lost
    host_job mutant_row "user ceiling: row key of any minor canary" va-row-minor-unasked
    host_job mutant_row "user ceiling: row key unread canary" va-row-unread
    host_job mutant_row "topology: trees of every row fit canary" trees-sixteen
} # gate rows

# gate-slot: dry_boot_row 10
gate_rows_dry_boot_row() {
# dry_boot_row <label> <smp> <boot marker>: boot the `deadline-hart-canary` kernel on
# <smp> harts, keep its console, and hold `make sim` (tools/gate/azos_sim) of the
# same .config and features on <smp> CPUs to it (`--check-log`). Rows
# "topology: dry boot on N hart(s)".
dry_boot_row() {
    local label="$1" smp="$2" marker="$3" feats="qemu,deadline-hart-canary" slug log out
    kbuild "$feats" || return
    QEMU_KEEP_LOG=1 QEMU_FAIL_RE='\[FATAL\]' qemu_run "$label" "$marker" 60 -smp "$smp"
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"
    printf "  %-26s" "${label}: records..."
    if [ ! -f "$log" ]; then bad; echo "      no boot log to compare with (the boot above did not pass)"; return; fi
    if out="$(cd "$REPO_ROOT" && make -s sim SIM_DEFCONFIG="$KCONFIG_CONFIG" SIM_CPUS="$smp" \
            SIM_SELECT="$feats" SIM_ARGS="--check-log $log" 2>&1)"; then
        ok; rm -f "$log"
    else
        bad; echo "$out" | grep -E "check-log|^error" | sed 's/^/      /'; echo "      boot log kept: $log"
    fi
}
} # gate rows

# gate-slot: neverallow_presets 10
gate_rows_neverallow_presets() {
# Neverallow (tools/lint/check_neverallow.py, `make check-neverallow`): the built-in
# topology of every preset on every ISA, of every defconfig and the micro
# kernel's, against the rules in crates/core/topology/src/neverallow.rs. Host
# builds only. Its canary row builds the same checker with the topology
# feature `neverallow-row-canary` (a ring-3 row that is not an actuation row
# holding a PWM write grant), which it must REFUSE, naming rule 0: a checker
# that admitted it would check nothing; a build error is its own FAIL.
if ci_row_begin "neverallow (presets)"; then
printf "  %-26s" "neverallow (presets)..."
if na_out="$(python3 "${REPO_ROOT}/tools/lint/check_neverallow.py" 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$na_out" | sed -n 1,12p | sed 's/^/      /'
fi
fi; ci_row_end
if ci_row_begin "neverallow (canary)"; then
printf "  %-26s" "neverallow (canary)..."
if na_out="$(python3 "${REPO_ROOT}/tools/lint/check_neverallow.py" --canary 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$na_out" | sed -n 1,12p | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 70
gate_rows_hyp_r7_key_flip_and_site_check_arm() {
# R7: after the lock a static key flips through the monitor's `text_patch`,
# and a word that is no listed site is refused. Canary: the site check skipped.
par "hyp: R7 key flip and site check (arm)" hyp_monitor_row "hyp: R7 key flip and site check (arm)" "hyp-key-flip-probe" pass \
    "[HYP] key flip through the monitor: done" "[HYP] text_patch of a non-site refused"
par "hyp: R7 site-skip canary (arm)" hyp_monitor_row "hyp: R7 site-skip canary (arm)" "hyp-text-site-skip-canary,hyp-key-flip-probe" canary \
    "[HYP] text_patch of a non-site refused"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 90
gate_rows_hyp_r8_keystore_salt_canary_arm() {
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R8 keystore salt canary (arm)" hyp_monitor_row "hyp: R8 keystore salt canary (arm)" "hyp-kdf-salt-canary,hyp-key-root-probe" canary \
    "[HYP] keys: the monitor derives the key the kernel would"
} # gate rows

# gate-slot: boot_good_row 5
gate_rows_boot_held_row() {
# ── A boot that is not confirmed destroys nothing (aarch64) ─────────────────
#
# Five boots of the plain kernel on one volume, the drivers' with the name server, which the topology requires. Set 1 is a signed topology with the logins alice and bob; set 2 has the next
# counter, says bob is erased and makes INADRV.ELF a required row.
#   1  set 1, confirmed: both accounts are in the record, the counter floor is set 1's
#   2  set 2, INADRV.ELF replaced by bytes its digest refuses: the boot is held, names the row, and past the delay plus the
#      steady time it erases no account and raises no floor
#   3  set 1 again: still accepted, so the floor did not move, and the failed boot is counted
#   4  set 2, INADRV.ELF as it was: confirmed, then bob is erased and the floor raised, in that order
#   5  set 1 again: refused as a replay
# Boots 2 and 4 differ in one file, and boots 3 and 5 in nothing but what boot 4 left: each is the other's canary.
boot_held_row() {
    local label="aarch64: what waits for boot-good waits" work="$ROW_DIR/held" img kimg="$ROW_DIR/kernel.img" why="" n c1 a b
    printf "  %-26s" "${label}..."
    mkdir -p "$work"; img="$work/disk.img"
    a64_kbuild "qemu" || { bad; echo "      aarch64 kernel (--features qemu) did not build"; return; }
    cp "$A64_IMG" "$kimg"
    row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$img" \
        && floor_volume arm "$work/sh.img" && mcopy -n -i "$work/sh.img" ::NAMESD.ELF "$work/namesd.elf" \
        && mcopy -o -i "$img" "$work/namesd.elf" ::NAMESD.ELF || { bad; echo "      disk image build failed: $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
    par_shared "make topo-volume" || return 1
    if ! make topo-volume TOPO_IMAGE="$img" TOPO_ISA=aarch64 TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" >"$work/topo.log" 2>&1; then
        bad; echo "      make topo-volume failed; log kept: $work/topo.log"; return
    fi
    a="$(od -An -tx1 tools/keys/test_pub.bin | tr -d ' \n')"; b="$(od -An -tx1 tools/keys/test_module_pub.bin | tr -d ' \n')"
    mcopy -n -i "$img" ::CAPS.TOM "$work/base.tom" && mcopy -n -i "$img" ::INADRV.ELF "$work/ina.elf" \
        || { bad; echo "      the volume has no CAPS.TOM or no INADRV.ELF"; return; }
    c1="$(sed -n 's/^counter = \([0-9][0-9]*\)$/\1/p' "$work/base.tom")"
    { cat "$work/base.tom"; printf '\n[login.alice]\nid = 1\nssh_key = ["%s"]\n\n[login.bob]\nid = 2\nssh_key = ["%s"]\n' "$a" "$b"; } >"$work/1.tom"
    { awk -v c="$((c1 + 1))" '/^counter = /{print "counter = " c; next} {print} /^\[task\.INADRV\.ELF\]$/{print "required = true"}' "$work/base.tom"
      printf '\n[login.alice]\nid = 1\nssh_key = ["%s"]\n\n[login.bob]\nid = 2\nerased = true\n' "$a"; } >"$work/2.tom"
    grep -qx 'required = true' "$work/2.tom" || { bad; echo "      the topology has no row INADRV.ELF to require"; return; }
    for n in 1 2; do
        python3 tools/sign/gen_config_sig.py "$work/$n.tom" --priv tools/keys/test_priv.bin --out "$work/$n.sig" >/dev/null \
            || { bad; echo "      set $n could not be signed"; return; }
    done
    { cat "$work/ina.elf"; printf 'x'; } >"$work/ina.bad"

    held_boot() { # held_boot <n> <set> <INADRV file> <ERE to wait for> <seconds> [seconds after it]
        local log="$work/$1.log" pid i=0
        mcopy -o -i "$img" "$work/$2.tom" ::CAPS.TOM && mcopy -o -i "$img" "$work/$2.sig" ::CAPS.SIG \
            && mcopy -o -i "$img" "$3" ::INADRV.ELF || return 1
        par_ready
        qemu_wait
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 -device virtio-rng-device </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt "$5" ]; do
            grep -aqE "$4|KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        sleep "${6:-1}"
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        ! grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log"
    }
    has() { grep -aqE "$2" "$work/$1.log"; }
    line() { grep -anE "$2" "$work/$1.log" | sed -n '1s/:.*//p'; }
    local good='\[OTA\] Boot marked good' erased='\[ACCOUNTS\] 1 account\(s\) erased' raised="topology counter floor raised $c1 -> $((c1 + 1))"

    if ! held_boot 1 1 "$work/ina.elf" "$good" 300 3; then why="boot 1: the kernel stopped, or the volume took no file"
    elif ! has 1 "$good"; then why="boot 1 was never confirmed"
    elif has 1 '\[ACCOUNTS\]'; then why="boot 1: $(grep -a -m1 '\[ACCOUNTS\]' "$work/1.log")"
    elif ! held_boot 2 2 "$work/ina.bad" '\[OTA\] Boot not confirmed yet: required INADRV\.ELF' 300 25; then why="boot 2: the kernel stopped"
    elif ! has 2 '\[OTA\] Boot not confirmed yet: required INADRV\.ELF'; then why="boot 2 was not held for its required row"
    elif has 2 "$good"; then why="boot 2 was confirmed without its required row"
    elif has 2 "$erased" || has 2 "$raised"; then why="boot 2 was not confirmed and still erased an account or raised the floor"
    elif ! held_boot 3 1 "$work/ina.elf" '\[OTA\] Boot: slot=' 60; then why="boot 3: the kernel stopped"
    elif ! has 3 "source: signed .*\(counter $c1, floor $c1\)"; then why="boot 3 did not accept the older set after a boot that was not confirmed"
    elif ! has 3 '\[OTA\] Boot: slot=A count=2/'; then why="boot 3 does not count the boot that was not confirmed"
    elif ! held_boot 4 2 "$work/ina.elf" "$erased" 300 3; then why="boot 4: the kernel stopped"
    elif ! has 4 "$good" || ! has 4 "$erased" || ! has 4 "$raised"; then why="boot 4: not confirmed, or no account erased, or the floor not raised"
    elif [ "$(line 4 "$erased")" -lt "$(line 4 "$good")" ] || [ "$(line 4 "$raised")" -lt "$(line 4 "$good")" ]; then why="boot 4 erased or raised before it was confirmed"
    elif ! held_boot 5 1 "$work/ina.elf" '\[TOPO\] (REFUSED|source: signed)' 60; then why="boot 5: the kernel stopped"
    elif ! has 5 '\[TOPO\] REFUSED: the signed topology on the volume: Replay'; then why="boot 5 accepted the older set after the floor was raised"
    fi
    rm -f "$img" "$kimg"
    if [ -z "$why" ]; then ok; rm -rf "${work:?}"; return; fi
    bad; echo "      $why"
    grep -aE '\[OTA\]|\[ACCOUNTS\]|\[TOPO\] (REFUSED|source|topology counter)|INADRV' "$work"/*.log | sed "s|^$work/||; s|^|        |" | sed -n '1,24p'
    echo "      logs kept: $work"
}
} # gate rows

# gate-slot: boot_good_row 10
gate_rows_boot_good_row() {
# ── OTA: the boot is marked good, a signed update lands, a bad one rolls back ─
#
# Four rows per ISA (aarch64 and riscv64, the same function each), in the order
# a device meets them:
#
#   <isa>: OTA boot good          the boot is CONFIRMED, and the confirmation is
#                                 on the volume (below)
#   <isa>: OTA update, B confirmed  a signed update arrives over the network on a
#                                 healthy system, B boots on trial, is confirmed,
#                                 and a third boot still runs B
#   <isa>: OTA forged update refused  the same transfer with one bit of the
#                                 signature flipped: nothing is installed
#   <isa>: OTA bad update rolls back  an update whose slot cannot confirm
#                                 exhausts its attempts and the device boots A
#
# **Boot good.** Two properties, one row, and the second is the one that matters.
#
# `sys-wdt` was riscv64-only until the aarch64 row existed: aarch64's `kernel_main`
# created no such task, so nothing on that ISA ever called
# `ota_mark_boot_good`. `ota_boot_validate` still INCREMENTED `boot_count` on
# every boot, so every aarch64 boot printed a higher `count=N/3` than the last
# and, on a board with a second slot installed, the third boot would have
# rolled back to `last_good` — and then done it again, forever, because the
# slot it rolled back to could not mark itself good either. riscv64 had the task
# and a row that proves the mark only after a crash (`boot count: survives a
# crash`); this one proves it on a plain boot, on both ISAs, with the same code.
#
# WHY TWO BOOTS, AND WHY THE SAME DISK. A row that asserted only "[WDT] Phase
# 16 system watchdog running" and "[OTA] Boot marked good" would have passed
# the moment the task was spawned, whether or not the mark reached the
# volume — and a row asserting only the log line would have passed against a
# `BOOTMETA` write that silently failed. The property is a STATE: `boot_count`
# stops climbing. Only a second boot off the volume the first one wrote can
# see it. So both boots share ONE disk copy — that sharing IS the test — while
# the copy itself keeps this row hermetic from every other row, which matters
# because the guest writes this volume.
#
# Measured before the fix (aarch64), on this exact pair of boots: `count=1/3`
# then `count=2/3`, with no `[WDT]` line in either log.
#
# THE WAIT IS 30 SECONDS OF REAL UPTIME and is not negotiable down: the delay
# is `azos_ota::OTA_BOOT_GOOD_DELAY_S`, and shortening it under a test
# feature would prove a delay production never ships. The bound is 300 s: the
# required programs start and run their steady time on an emulated machine that
# may share the host with three more.
#
# Canary (20-10, by hand, reverted; the function is shared, the kernel code is
# too): the `ota_write_boot_meta` of `ota_mark_boot_good` removed -> boot 1
# still prints "[OTA] Boot marked good" and boot 2 reads `count=2/3`: the last
# check goes red on both ISAs ("boot_count CLIMBED", measured). The update and
# rollback rows below go red on the same edit. Bucket (a): discriminates.
boot_good_row() { # boot_good_row <riscv64|aarch64|x86_64>
    local isa="$1" label="$1: OTA boot good" kimg="$ROW_DIR/kernel" disk="$ROW_DIR/disk.img" log1="$ROW_DIR/boot1.log" log2="$ROW_DIR/boot2.log"
    printf "  %-26s" "${label}..."
    floor_kernel "$isa" "" "$kimg" || { bad; echo "      $isa kernel (qemu) did not build"; return; }
    # ONE volume, deliberately shared by both boots below (this row's header), with `boot_count=0` in its BOOTMETA and
    # every program the confirmation waits for.
    floor_volume "$isa" "$disk" || { bad; echo "      the volume did not build"; return; }
    par_ready

    # Boot 1: fresh BOOTMETA. The task must run, and it must mark the boot.
    # `ota_mark_boot_good` writes BOOTMETA and THEN prints, so stopping on the
    # print cannot race the write.
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log1"; then bad; echo "      QEMU did not start (log: $log1)"; return; fi
    otae2e_wait "$log1" '\[OTA\] Boot marked good|!!! KERNEL PANIC !!!|\[FATAL\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled' 300
    otae2e_stop
    if otae2e_trap "$log1"; then
        bad; echo "      boot 1: the kernel panicked or took an exception:"
        grep -aE "KERNEL PANIC|-TRAP|FATAL" "$log1" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi
    # Half one: the task is not merely created, it ENTERED. This line is
    # `system_wdt_task`'s own first statement.
    if ! grep -aqF "[WDT] Phase 16 system watchdog running" "$log1"; then
        bad; echo "      boot 1: sys-wdt never entered — the task was not created,"
        echo "      or was created on a hart nothing drains (check the pin against"
        echo "      this row's -smp):"
        grep -a "SCHED\] Created sys-wdt\|WDT\]" "$log1" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi
    if ! grep -aqF "[OTA] Boot: slot=A count=1/3" "$log1"; then
        bad; echo "      boot 1 did not start from a fresh BOOTMETA (expected count=1/3)"
        echo "      — the disk copy is stale, so boot 2 below would prove nothing:"
        grep -a "OTA] Boot:" "$log1" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi
    # Half two, part one: the mark was reached at all (the hook is installed
    # AND sys-wdt iterated for the delay, not just entered and died).
    if ! grep -aqF "[OTA] Boot marked good (slot=A)" "$log1"; then
        bad; echo "      boot 1: sys-wdt ran but never marked the boot good. Either a required"
        echo "      program is not up, or the hook is not installed, or the task stopped iterating:"
        grep -a "WDT\]\|OTA\]" "$log1" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log1"; return
    fi

    # Boot 2: the SAME volume boot 1 wrote. This is the whole row.
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log2"; then bad; echo "      QEMU did not start (log: $log2)"; return; fi
    otae2e_wait "$log2" '\[OTA\] Boot: slot=' 150
    otae2e_stop
    if otae2e_trap "$log2"; then
        bad; echo "      boot 2: the kernel panicked or took an exception:"
        grep -aE "KERNEL PANIC|-TRAP|FATAL" "$log2" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      logs kept: $log1 $log2"; return
    fi
    # Half two, part two: `boot_count` did NOT climb. Without the mark this
    # reads count=2/3, and at 3/3 a board with a second slot rolls back.
    if ! grep -aqF "[OTA] Boot: slot=A count=1/3" "$log2"; then
        bad; echo "      boot 2: boot_count CLIMBED — the mark boot 1 printed did not"
        echo "      reach the volume, so OTA would still roll this board back:"
        echo "        boot 1: $(grep -a 'OTA] Boot: slot=' "$log1" | tr -d '\r' | sed -n '1p')"
        echo "        boot 2: $(grep -a 'OTA] Boot: slot=' "$log2" | tr -d '\r' | sed -n '1p')"
        echo "      logs kept: $log1 $log2"; return
    fi
    ok; rm -f "${log1:?}" "${log2:?}" "${kimg:?}" "${disk:?}"
}
} # gate rows

# gate-slot: key_set_boot_row 10
gate_rows_key_set_boot_row() {
# ── A signed update on a healthy system, and its forgery ────────────────────
#
# The kernel is built `secure-boot-enforced` against the TEST key (pinned the
# way the secure-boot rows pin it: an absolute `PROD_PUBKEY_PATH`, or the build
# falls back to the all-zero key and verifies nothing), on the volume with a
# signed slot A (`disk-signed`). So every slot that boots here was verified, and
# the transfer is judged by the same key.
#
# good (`<isa>: OTA update, B confirmed`), three boots of one volume:
#   1. A boots, listens, and marks itself good (30 s of real uptime,
#      OTA_BOOT_GOOD_DELAY_S, not shortened). The host sends a 64 KiB payload,
#      version 2, which carries its own signature file (`ota_send.py --sig`). The kernel says
#      the signature is VERIFIED for fw=2, writes slot B and its `KERN_B.SIG`,
#      and moves BOOTMETA:
#      `active_slot=b`, `boot_count=0`.
#   2. B boots on trial: `count=1/3 last_good=A`, its CRC and signature are
#      verified at the boot gate, and after 30 s it is confirmed (`slot=B`).
#   3. A third boot is B again, `count=1/3 last_good=B`: the confirmation
#      reached the volume, `boot_count` did not climb, and the signature still
#      verifies. `last_good=b` and `boot_count=0` on the host's readback.
# forged (`<isa>: OTA forged update refused`): boot 1 only, with one bit of the
# sidecar's scalar flipped (tools/sign/corrupt_sig.py): the kernel REFUSES the
# staged image, `KERN_B.BIN` is not on the volume and BOOTMETA still says A.
# It is the control of the first: a verdict observed only accepting is
# indistinguishable from a verifier that is not there.
#
# Canaries (20-10, by hand, reverted), all bucket (a): good with the sidecar
# corrupted (forged's input) -> red at "the signed update was not installed"
# (BOOTMETA active_slot=a); good with the `ota_write_boot_meta` of
# `ota_mark_boot_good` removed -> red at the last check (boot 3 reads
# `count=2/3 last_good=A`), both ISAs. forged with the sidecar left VALID (an
# installer that accepts the transfer) -> red, "the forged update was not
# refused cleanly" with BOOTMETA `active_slot=b` (riscv64).
# Key set across boots (Kconfig KEY_ROTATION; docs/design key-rotation.md). A kernel with the
# key set on and the test root embedded boots a volume that holds a two-record chain
# (KEYSET.A, signed by tools/keys/test_root_priv.bin through keyset_record.py: two ADDs, of a
# key generated for the run and of the test root's public half): the boot
# replays both ("2 record(s) applied"), BOOTMETA holds min_key_seq=2 and the missing mirror
# KEYSET.B is written from KEYSET.A. Then both mirrors are cut to the first record (what a volume writer leaves): the
# next boot says the chain is shorter than BOOTMETA remembers and applies nothing more.
# Canary: tools/gate canaries are the host ones (trust_tests); this row is the boot of them.
key_set_boot_row() { # key_set_boot_row <riscv64|aarch64>
    local isa="$1" label="$1: key set chain, cut chain refused" kimg disk work
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    work="$CI_LOG_DIR/keyset-$isa"; rm -rf "$work"; mkdir -p "$work"
    kimg="$work/kernel"; disk="$work/disk.img"
    local feats="qemu,secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y,CONFIG_KEY_ROTATION=y"
    # The genesis value binds the module key the kernel embeds: the first record names the same one.
    local modkey="$REPO_ROOT/tools/keys/test_module_pub.bin"
    if [ "$isa" = riscv64 ]; then
        if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" ROOT_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_root_pub.bin" MODULE_PUBKEY_PATH="$modkey" kbuild "$feats"; then
            bad; echo "      riscv64 kernel with the key set did not build"; return
        fi
        cp "$KERNEL" "$kimg"
        make_disk $AZOS_OUT/build/disk.img $AZOS_OUT/build/disk-signed.img
        row_disk $AZOS_OUT/build/disk-signed.img "$disk"
    else
        if ! PROD_PUBKEY_PATH="$OTAE2E_KEY" ROOT_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_root_pub.bin" MODULE_PUBKEY_PATH="$modkey" a64_kbuild "$feats"; then
            bad; echo "      aarch64 kernel with the key set did not build"; return
        fi
        cp "$A64_IMG" "$kimg"
        make_disk $AZOS_OUT/build/disk-aarch64.img $AZOS_OUT/build/disk-aarch64-signed.img
        row_disk $AZOS_OUT/build/disk-aarch64-signed.img "$disk"
    fi
    # Record 1 adds a second test key made for this run (the embedded one is already the set's
    # genesis entry, an ADD of it is Duplicate). Not a ROTATE: KERN_A.SIG is signed by the
    # embedded key, and an enforced boot with that key retired has nothing that verifies slot A.
    local root="$REPO_ROOT/tools/keys/test_root_priv.bin"
    if ! python3 tools/sign/gen_test_key.py --dir "$work" --stem second >/dev/null 2>&1 \
       || ! python3 tools/sign/keyset_record.py add --root-priv "$root" --seq 1 --anchor-key "$OTAE2E_KEY" --module-key "$modkey" --key "$work/second_pub.bin" --epoch 1 --out "$work/r1" >/dev/null 2>&1 \
       || ! python3 tools/sign/keyset_record.py add --root-priv "$root" --seq 2 --prev-record "$work/r1" --key "$REPO_ROOT/tools/keys/test_root_pub.bin" --epoch 1 --out "$work/r2" >/dev/null 2>&1 \
       || ! cat "$work/r1" "$work/r2" >"$work/KEYSET.A" \
       || ! mcopy -o -i "$disk" "$work/KEYSET.A" ::KEYSET.A 2>/dev/null; then
        bad; echo "      could not make the record chain"; return
    fi
    par_ready
    local log1="$work/boot1.log" log2="$work/boot2.log"
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log1"; then bad; echo "      QEMU did not start"; return; fi
    otae2e_wait "$log1" '\[KEYS\] update key set: [0-9]+ record' 150
    otae2e_stop
    if ! grep -aqF "[KEYS] update key set: 2 record(s) applied" "$log1" || [ "$(otae2e_field "$disk" min_key_seq)" != 2 ]; then
        bad; echo "      the two-record chain was not replayed and remembered (min_key_seq=$(otae2e_field "$disk" min_key_seq)):"
        grep -a "KEYS\]" "$log1" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'; echo "      log kept: $log1"; return
    fi
    if ! mcopy -i "$disk" ::KEYSET.B "$work/KEYSET.B" 2>/dev/null || ! cmp -s "$work/KEYSET.A" "$work/KEYSET.B"; then
        bad; echo "      the boot did not write the second mirror of the chain (log kept: $log1)"; return
    fi
    if ! mcopy -o -i "$disk" "$work/r1" ::KEYSET.A 2>/dev/null || ! mcopy -o -i "$disk" "$work/r1" ::KEYSET.B 2>/dev/null; then
        bad; echo "      could not cut the chain"; return
    fi
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log2"; then bad; echo "      QEMU did not start"; return; fi
    otae2e_wait "$log2" '\[KEYS\] the record chain is shorter than BOOTMETA remembers' 150
    otae2e_stop
    if ! grep -aqF "[KEYS] update key set: 1 record(s) applied" "$log2" \
       || ! grep -aqF "shorter than BOOTMETA remembers" "$log2" || otae2e_trap "$log2"; then
        bad; echo "      the cut chain was not refused:"
        grep -a "KEYS\]" "$log2" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'; echo "      log kept: $log2"; return
    fi
    ok; rm -rf "$work"
}

ota_update_row() { # ota_update_row <riscv64|aarch64|x86_64> <good|forged>
    local isa="$1" mode="$2" label
    if [ "$mode" = good ]; then label="$isa: OTA update, B confirmed"; else label="$isa: OTA forged update refused"; fi
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/otae2e-$isa-$mode" kimg disk payload sidecar sent
    rm -rf "$work"; mkdir -p "$work"
    kimg="$work/kernel"; disk="$work/disk.img"; payload="$work/kern_b.bin"; sidecar="$work/KERN_B.SIG"
    PROD_PUBKEY_PATH="$OTAE2E_KEY" floor_kernel "$isa" ",secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y" "$kimg" \
        || { bad; echo "      $isa kernel (qemu,secure-boot-enforced) did not build"; return; }
    floor_volume "$isa" "$disk" signed || { bad; echo "      the volume with the signed slot A did not build"; return; }
    # The payload is not KERN_A.BIN's (other seed), and its version, 2, is above
    # slot A's 1: an update, not a replay.
    if ! python3 -c "import random; random.seed(0x4F544132); open('$payload', 'wb').write(random.randbytes(65536))" \
       || ! python3 tools/sign/sign_ota.py "$payload" --fw-version 2 --priv "$OTAE2E_PRIV" --out "$sidecar" >/dev/null 2>&1; then
        bad; echo "      could not make and sign the update payload"; return
    fi
    if [ "$mode" = forged ] && ! python3 tools/sign/corrupt_sig.py "$sidecar" "$sidecar.bad" >/dev/null 2>&1; then
        bad; echo "      could not corrupt the sidecar"; return
    fi
    # The signature travels with the image (ota_send.py --sig): the volume carries
    # no KERN_B.SIG until the install writes it.
    if [ "$mode" = forged ]; then sidecar="$sidecar.bad"; fi
    if ! otae2e_listen "$disk"; then
        bad; echo "      could not prepare the volume $disk (listener)"; return
    fi
    par_ready

    # Boot 1: A, healthy, receives the update.
    local log1="$work/boot1.log" log2="$work/boot2.log" log3="$work/boot3.log"
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log1" net; then
        bad; echo "      QEMU did not start (log: $log1)"; return
    fi
    if ! otae2e_wait "$log1" '\[OTA\] Listening on port 8080' 150; then
        otae2e_stop; bad; echo "      boot 1: the OTA listener never came up:"
        grep -a "OTA\]\|NET\]\|SECURE-BOOT\]\|PANIC" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    # The receive refuses a push until this boot is confirmed (`ota_recv_allowed_pure`),
    # the forged one too: it must reach the signature check to be refused for it.
    if ! otae2e_wait "$log1" '\[OTA\] Boot marked good \(slot=A\)' 300; then
        otae2e_stop; bad; echo "      boot 1: slot A never confirmed itself, so the system is not healthy:"
        grep -a "OTA\]\|WDT\]" "$log1" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi
    if [ "$mode" = forged ]; then
        otae2e_send "$log1" '\[OTA\] REFUSED: staged image for slot B' "$payload" 2 "$sidecar"
        sent="$OTAE2E_SENT"
        otae2e_stop
        if ! grep -aqE '\[OTA\] REFUSED: staged image for slot B is .*signature' "$log1" \
           || grep -aqE '\[OTA\] (CRC OK|Active slot|Signature VERIFIED)' "$log1" \
           || [ "$(otae2e_field "$disk" active_slot)" != a ] \
           || mdir -i "$disk" ::KERN_B.BIN >/dev/null 2>&1; then
            bad; echo "      the forged update was not refused cleanly (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot)):"
            printf '%s\n' "$sent" | sed 's/^/        sender: /'
            grep -a "\[OTA\]" "$log1" | tr -d '\r' | sed -n '1,14p' | sed 's/^/        /'
            echo "      log kept: $log1 (volume: $disk)"; return
        fi
        ok; rm -rf "$work"; return
    fi
    otae2e_send "$log1" '\[OTA\] Active slot .* B \(fw=2\)' "$payload" 2 "$sidecar"
    sent="$OTAE2E_SENT"
    otae2e_stop
    if ! grep -aqF "[OTA] Signature VERIFIED for staged slot B image (fw=2)" "$log1" \
       || ! grep -aqF "[OTA] CRC OK — 65536 bytes written to slot B" "$log1" \
       || ! grep -aqE '\[OTA\] Active slot .* B \(fw=2\)' "$log1" \
       || [ "$(otae2e_field "$disk" active_slot)" != b ] || [ "$(otae2e_field "$disk" boot_count)" != 0 ]; then
        bad; echo "      the signed update was not installed (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot) boot_count=$(otae2e_field "$disk" boot_count)):"
        printf '%s\n' "$sent" | sed 's/^/        sender: /'
        grep -a "\[OTA\]" "$log1" | tr -d '\r' | sed -n '1,14p' | sed 's/^/        /'
        echo "      log kept: $log1 (volume: $disk)"; return
    fi

    # Boot 2: B on trial; it must verify, and after 30 s be confirmed.
    if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log2"; then
        bad; echo "      QEMU did not start (log: $log2)"; return
    fi
    otae2e_wait "$log2" '\[OTA\] Boot marked good|!!! KERNEL PANIC !!!|\[FATAL\]' 300
    otae2e_stop
    if otae2e_trap "$log2" \
       || ! grep -aqF "[OTA] Boot: slot=B count=1/3 last_good=A" "$log2" \
       || ! grep -aqF "[OTA] Slot B CRC OK (fw=2, size=65536)" "$log2" \
       || ! grep -aqE '\[SECURE-BOOT\] Slot B signature: verified' "$log2" \
       || ! grep -aqF "[OTA] Boot marked good (slot=B)" "$log2"; then
        bad; echo "      slot B did not boot on trial and confirm itself:"
        grep -a "OTA\] Boot\|OTA\] Slot\|SECURE-BOOT\] Slot\|PANIC\|FATAL" "$log2" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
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
       || ! grep -aqF "[OTA] Slot B CRC OK (fw=2, size=65536)" "$log3" \
       || ! grep -aqE '\[SECURE-BOOT\] Slot B signature: verified' "$log3" \
       || [ "$(otae2e_field "$disk" last_good)" != b ]; then
        bad; echo "      the third boot is not a confirmed B (last_good=$(otae2e_field "$disk" last_good)):"
        echo "        boot 2: $(grep -a 'OTA\] Boot: slot=' "$log2" | tr -d '\r' | sed -n '1p')"
        echo "        boot 3: $(grep -a 'OTA\] Boot: slot=' "$log3" | tr -d '\r' | sed -n '1p')"
        echo "      logs kept: $log1 $log2 $log3"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: seclog_row 10
gate_rows_seclog_row() {
# ── The sealed security log, read back and verified ─────────────────────────
#
# The captest kernel and volume (its ungranted ADC channel and forged motor
# handle are capability denials every boot makes: security records), built
# from a copy of the defconfig with SEC_LOG on and a seal every second. The
# row stops QEMU once logd has two periods on the volume and the console has
# shown two seals, reads the KLOGn.TXT files back with mtools and runs the
# forensic tool over them with the console as the witness (QEMU has no TPM:
# forward-only). Pass: @security lines, a seal checked, no EVIDENCE line and
# the verdict incomplete (advisory seals and an unsealed tail are what a
# forward-only boot honestly shows). `tamper` (the row's canary) rewrites one
# digit of the first security event in the files: the verdict must be
# evidence.
seclog_row() { # seclog_row <riscv64|aarch64> <pass|tamper>
    local isa="$1" mode="$2" label="$1: sealed security log verified"
    [ "$mode" = tamper ] && label="$isa: sealed security log tamper canary"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/seclog-$isa-$mode" kernel disk log cfg files out n feats="qemu,captest-row" short=a64
    [ "$isa" = riscv64 ] && short=rv
    rm -rf "$work"; mkdir -p "$work"
    kernel="$work/kernel"; disk="$work/disk.img"; log="$work/boot.log"; cfg="$(cd "$work" && pwd)/seclog.config"
    cp "${REPO_ROOT}/config/defconfigs/$(gate_defc "$short" "$feats").config" "$cfg"
    printf 'CONFIG_SEC_LOG=y\nCONFIG_SEC_LOG_SEAL_S=1\n' >>"$cfg"
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
        || ! grep -q '^CONFIG_SEC_LOG=y$' "$cfg" || ! grep -q '^CONFIG_SEC_LOG_SEAL_S=1$' "$cfg"; then
        bad; echo "      $cfg: olddefconfig lost SEC_LOG or the 1 s seal"; return
    fi
    if [ "$isa" = riscv64 ]; then
        if ! KCONFIG_CONFIG="$cfg" kbuild "$feats"; then bad; echo "      riscv64 kernel ($feats, SEC_LOG) did not build"; return; fi
        cp "$KERNEL" "$kernel"
        row_disk $AZOS_OUT/build/disk-captest.img "$disk"
    else
        if ! AARCH64_CONFIG="$cfg" a64_kbuild "$feats"; then bad; echo "      aarch64 kernel ($feats, SEC_LOG) did not build"; return; fi
        cp "$A64_IMG" "$kernel"
        row_disk $AZOS_OUT/build/disk-aarch64-captest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-captest.img"; return; }
    fi
    par_ready
    if ! otae2e_qemu "$isa" "$kernel" "$disk" "$log"; then bad; echo "      QEMU did not start (log: $log)"; return; fi
    if ! otae2e_wait "$log" 'seclog: seal 2 through' 180 || ! otae2e_wait "$log" '\[logd\] two periods on the volume' 60; then
        otae2e_stop; bad; echo "      no second seal on the console, or logd never wrote two periods:"
        grep -a "SECLOG\|seclog\|logd\|PANIC" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    otae2e_stop
    if otae2e_trap "$log"; then bad; echo "      the boot trapped"; echo "      log kept: $log"; return; fi
    files="$work/export"; mkdir -p "$files"
    for n in 0 1 2 3 4 5 6 7 8 9 A B C D E F; do mtype -i "$disk" "::LOG/KLOG$n.TXT" 2>/dev/null | tr -d '\r' >"$files/KLOG$n.TXT"; done
    if ! grep -aqE '^[0-9]+ [0-9]+ [0-9]+ I @security v6 [0-9]+ [0-9]+ 0 1 [0-9]+ [0-9]+ [0-9a-f]+ event cap-denial ' "$files"/KLOG*.TXT; then
        bad; echo "      the files hold no @security capability denial (log kept: $log, volume: $disk)"; return
    fi
    if [ "$mode" = tamper ]; then
        local f; f="$(grep -alE ' @security v6 [0-9]+ [0-9]+ 0 1 ' "$files"/KLOG*.TXT | sed -n 1p)"
        awk '!done && / @security v6 [0-9]+ [0-9]+ 0 1 / { n = split($0, t, " "); h = t[13]; c = substr(h, 1, 1); t[13] = (c == "0" ? "1" : "0") substr(h, 2); $0 = t[1]; for (i = 2; i <= n; i++) $0 = $0 " " t[i]; done = 1 } { print }' "$f" >"$f.t" && mv "$f.t" "$f"
    fi
    out="$(cd "$REPO_ROOT" && make -s seclog-verify SECLOG_EXPORT="$files" SECLOG_WITNESS="$log" 2>&1)"
    if [ "$mode" = pass ]; then
        if ! echo "$out" | grep -q '^verdict: Incomplete$' || echo "$out" | grep -q '^EVIDENCE' \
           || ! echo "$out" | grep -qE 'seals [0-9]+ \([1-9][0-9]* checked'; then
            bad; echo "      the verifier did not find the log whole and advisory:"
            echo "$out" | sed -n '1,8p' | sed 's/^/        /'; echo "      log kept: $log (export: $files)"; return
        fi
    elif ! echo "$out" | grep -q '^verdict: Evidence$'; then
        bad; echo "      the verifier did not find the rewritten record:"
        echo "$out" | sed -n '1,8p' | sed 's/^/        /'; echo "      log kept: $log (export: $files)"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: ota_loader_slot_row 10
gate_rows_ota_loader_slot_row() {
# The slot the loader ran is not the slot BOOTMETA names (`azos.slot=` on the kernel
# command line, put there by U-Boot's boot.cmd): the boot says so and is never
# confirmed. QEMU boots `-kernel` with `-append azos.slot=b` on a fresh volume,
# whose record names A; after OTA_BOOT_GOOD_DELAY_S + the boot must not have marked
# itself good. The control is every other OTA row: the same boot without the
# argument confirms (`Boot marked good (slot=A)`).
# Canary: `update-canary-running-slot` (host suite row "ota: loader slot canary").
ota_loader_slot_row() { # ota_loader_slot_row <riscv64|aarch64>
    local isa="$1" label="$1: OTA loader slot mismatch"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/otae2e-$isa-loaderslot" kern disk log
    rm -rf "$work"; mkdir -p "$work"
    kern="$work/kernel"; disk="$work/disk.img"; log="$work/boot.log"
    floor_kernel "$isa" "" "$kern" || { bad; echo "      $isa kernel (qemu) did not build"; return; }
    floor_volume "$isa" "$disk" || { bad; echo "      the volume did not build"; return; }
    par_ready
    if ! OTAE2E_APPEND="azos.slot=b" otae2e_qemu "$isa" "$kern" "$disk" "$log"; then
        bad; echo "      QEMU did not start (log: $log)"; return
    fi
    if ! otae2e_wait "$log" '\[SAFE-MODE\] boot-good mark withheld' 150; then
        otae2e_stop; bad; echo "      the boot never said it was not confirmed:"
        grep -a "OTA\]" "$log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    otae2e_stop
    if ! grep -aqE '\[OTA\] The loader ran slot B but BOOTMETA names slot A' "$log" \
       || grep -aqF '[OTA] Boot marked good' "$log" || otae2e_trap "$log"; then
        bad; echo "      the mismatch was not reported, or the boot was confirmed:"
        grep -a "OTA\]" "$log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    ok; rm -rf "$work"
}

ota_rollback_row() { # ota_rollback_row <riscv64|aarch64|x86_64>
    local isa="$1" label="$1: OTA bad update rolls back"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$CI_LOG_DIR/otae2e-$isa-rollback" kok kbad disk payload n log sent
    rm -rf "$work"; mkdir -p "$work"
    kok="$work/kernel-a"; kbad="$work/kernel-b"; disk="$work/disk.img"; payload="$work/kern_b.bin"
    # B first: its cell is the robot's, and what is built last is what the volume's programs are.
    floor_kernel "$isa" ",safe-mode-smoke" "$kbad" || { bad; echo "      $isa kernel (qemu,safe-mode-smoke) did not build"; return; }
    floor_kernel "$isa" "" "$kok" || { bad; echo "      $isa kernel (qemu) did not build"; return; }
    floor_volume "$isa" "$disk" || { bad; echo "      the volume did not build"; return; }
    if ! python3 -c "import random; random.seed(0x4F544133); open('$payload', 'wb').write(random.randbytes(65536))" \
       || ! otae2e_listen "$disk"; then
        bad; echo "      could not prepare the payload and the volume $disk"; return
    fi
    par_ready

    # 1. A takes the update.
    if ! otae2e_qemu "$isa" "$kok" "$disk" "$work/boot1.log" net; then
        bad; echo "      QEMU did not start (log: $work/boot1.log)"; return
    fi
    if ! otae2e_wait "$work/boot1.log" '\[OTA\] Listening on port 8080' 150; then
        otae2e_stop; bad; echo "      boot 1: the OTA listener never came up:"
        grep -a "OTA\]\|NET\]\|PANIC" "$work/boot1.log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $work/boot1.log"; return
    fi
    # Not before the boot is confirmed: the receive refuses a push until then.
    if ! otae2e_wait "$work/boot1.log" '\[OTA\] Boot marked good \(slot=A\)' 300; then
        otae2e_stop; bad; echo "      boot 1: slot A never confirmed itself:"
        grep -a "OTA\]\|WDT\]" "$work/boot1.log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $work/boot1.log"; return
    fi
    otae2e_send "$work/boot1.log" '\[OTA\] Active slot .* B \(fw=2\)' "$payload" 2
    sent="$OTAE2E_SENT"
    otae2e_stop
    if [ "$(otae2e_field "$disk" active_slot)" != b ]; then
        bad; echo "      the update was not installed (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot)):"
        printf '%s\n' "$sent" | sed 's/^/        sender: /'
        grep -a "\[OTA\]" "$work/boot1.log" | tr -d '\r' | sed -n '1,12p' | sed 's/^/        /'
        echo "      log kept: $work/boot1.log (volume: $disk)"; return
    fi

    # 2-4. B boots three times and crashes each time before it can confirm.
    for n in 1 2 3; do
        log="$work/boot-b$n.log"
        if ! otae2e_qemu "$isa" "$kbad" "$disk" "$log"; then bad; echo "      QEMU did not start (log: $log)"; return; fi
        otae2e_wait "$log" 'safe-mode-smoke: deliberate crash|OTA\] Boot marked good' 120
        otae2e_stop
        if ! grep -aqF "[OTA] Boot: slot=B count=$n/3 last_good=A" "$log" \
           || ! grep -aqF "safe-mode-smoke: deliberate crash before the boot is confirmed" "$log" \
           || grep -aqF "[OTA] Boot marked good" "$log"; then
            bad; echo "      slot B boot $n did not count itself $n and crash before confirming:"
            grep -a "OTA\] Boot\|safe-mode-smoke\|PANIC" "$log" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
    done

    # 5. The fourth boot of B: the attempts are out, BOOTMETA goes back to A.
    log="$work/boot-b4.log"
    if ! otae2e_qemu "$isa" "$kbad" "$disk" "$log"; then bad; echo "      QEMU did not start (log: $log)"; return; fi
    otae2e_wait "$log" 'safe-mode-smoke: deliberate crash|OTA\] Boot marked good' 120
    otae2e_stop
    if ! grep -aqE '\[OTA\] Boot loop detected \(max=3\).*rolling back to slot A' "$log" \
       || ! grep -aqF "[OTA] Boot: slot=A count=1/3 last_good=A" "$log" \
       || ! grep -aqF "[BOOTCNT] 3 unconfirmed boot(s) before this one" "$log" \
       || [ "$(otae2e_field "$disk" active_slot)" != a ]; then
        bad; echo "      B's fourth boot did not roll the volume back to A (BOOTMETA active_slot=$(otae2e_field "$disk" active_slot)):"
        grep -a "OTA\] Boot\|BOOTCNT\]\|safe-mode-smoke\|PANIC" "$log" | tr -d '\r' | sed -n '1,10p' | sed 's/^/        /'
        echo "      log kept: $log (volume: $disk)"; return
    fi

    # 6. The loader reads `a`: A boots, counts 2 (the rolled-back boot's mark
    # is still unconfirmed), and confirms itself.
    log="$work/boot-a.log"
    if ! otae2e_qemu "$isa" "$kok" "$disk" "$log"; then bad; echo "      QEMU did not start (log: $log)"; return; fi
    otae2e_wait "$log" '\[OTA\] Boot marked good|!!! KERNEL PANIC !!!|\[FATAL\]' 300
    otae2e_stop
    if otae2e_trap "$log" \
       || ! grep -aqF "[OTA] Boot: slot=A count=2/3 last_good=A" "$log" \
       || ! grep -aqF "[OTA] Boot marked good (slot=A)" "$log" \
       || [ "$(otae2e_field "$disk" active_slot)" != a ] || [ "$(otae2e_field "$disk" last_good)" != a ] \
       || [ "$(otae2e_field "$disk" boot_count)" != 0 ] || [ "$(otae2e_field "$disk" fw_version_b)" != 2 ] \
       || [ "$(mtype -i "$disk" ::CRASH.LOG 2>/dev/null | grep -ac 'safe-mode-smoke: deliberate crash')" -lt 4 ]; then
        bad; echo "      A did not boot again and confirm, with the record of B's failure on the volume:"
        echo "        BOOTMETA: active_slot=$(otae2e_field "$disk" active_slot) last_good=$(otae2e_field "$disk" last_good) boot_count=$(otae2e_field "$disk" boot_count) fw_version_b=$(otae2e_field "$disk" fw_version_b)"
        echo "        CRASH.LOG entries: $(mtype -i "$disk" ::CRASH.LOG 2>/dev/null | grep -ac 'safe-mode-smoke: deliberate crash')"
        grep -a "OTA\] Boot\|PANIC\|FATAL" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'
        echo "      log kept: $log (volume: $disk)"; return
    fi
    ok; rm -rf "$work"
}
} # gate rows

# gate-slot: tcp_accept_ring_row 90
gate_rows_thread_handle_close_keeps_canary() {
par_row thread_objects_row "thread handle: close keeps canary"      rv  qemu,thread-cap-close-keeps-canary closed
} # gate rows

# gate-slot: ml_data_sig_row 10
gate_rows_ml_data_sig_row() {
# ── The model files are verified before the inference service uses them ─────
#
# `/fat/POLICY.GGF` (the GGUF policy of the start-up self-test) sits on the
# USB-exposed FAT volume. The service (`userspace/services/infsrv`) checks it
# against its `DSIG` sidecar (`POLICY.SIG`: the algorithm id and the signature,
# the CONFIG.SIG format and key) before parsing it, always. The behavior loop's
# model, the bundle `/fat/BEHAVIOR.MBL`, carries its signature inside (over its
# manifest, which holds the cost table the admission believes) and is verified
# too. The component manager (`COMPMGR.ELF`, staged on the disk copy:
# the base disks do not carry it) starts the service from its row (`start`, the
# robot preset's USERSPACE_MLSRV), so the rows boot `qemu,use-robot` kernels,
# built from the robot cell, one fresh disk copy per boot.
#
#   signed:   the disk as `make` builds it -- the bundle loaded "(signature
#             verified)", GGUF self-test 3/3.
#   tampered: one byte of POLICY.GGF flipped (offset 40) -- REFUSED for a bad
#             signature, the GGUF parse line absent (the negation anchors on a
#             line only the accepting path prints); and one byte of
#             BEHAVIOR.MBL flipped (offset 40, in the manifest's name: signed
#             bytes) -- REFUSED for a bad signature, the "bundle behavior-mlp"
#             line absent.
#   nosig:    POLICY.SIG deleted -- the policy REFUSED as unsigned, the bundle
#             still loaded (its signature is not a sidecar).
#
# Canary (by hand, both ISAs, before the bundle joined the row):
# `check_signature` answering `Verified` for any sidecar turns the tampered rows
# red (the GGUF parse line printed for a flipped file). The bundle half of the
# tampered row has not been hand-canaried yet: make the loader's signature
# closure in `userspace/services/infsrv/src/bundles.rs` answer true and the
# row must go red (the tampered bundle is "loaded").
ml_data_sig_row() { # <label> <isa: rv|arm> <mode: signed|tampered|nosig>
    local label="$1" isa="$2" mode="$3"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" tmp="$CI_LOG_DIR/${tag}.bin"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img" "$tmp"
    local disk kimg=""
    if [ "$isa" = "rv" ]; then
        disk=$AZOS_OUT/build/disk-envelope.img
        kbuild "qemu,use-robot" || { bad; echo "      riscv64 kernel (qemu,use-robot) did not build"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.elf"; cp "$KERNEL" "$kimg"
    else
        disk=$AZOS_OUT/build/disk-aarch64.img
        a64_kbuild "qemu,use-robot" || { bad; echo "      aarch64 kernel (qemu,use-robot) did not build"; return; }
        kimg="$CI_LOG_DIR/${tag}-kernel.img"; cp "$A64_IMG" "$kimg"
    fi
    # This run's snapshot, made by this run (`fresh_disk`): a `.pristine` left
    # in a reused out dir by an earlier run holds images whose digests the
    # kernel built now does not list, and every spawn on it is refused.
    fresh_disk "$disk" || { bad; echo "      $disk: no snapshot of this run"; return; }
    row_disk "$disk" "$img"
    local mgr=$AZOS_OUT/build/compmgr.elf
    [ "$isa" = "rv" ] || mgr=$AZOS_OUT/build/aarch64/compmgr.elf
    if ! mcopy -o -i "$img" "$mgr" ::COMPMGR.ELF 2>/dev/null; then
        bad; echo "      could not stage $mgr as COMPMGR.ELF on $img"; return
    fi
    local f
    case "$mode" in
        tampered)
            for f in BEHAVIOR.MBL POLICY.GGF; do
                if ! mcopy -n -i "$img" "::$f" "$tmp" 2>/dev/null \
                   || ! python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[40]^=1; open(p,"wb").write(b)' "$tmp" \
                   || ! mcopy -o -i "$img" "$tmp" "::$f" 2>/dev/null; then
                    bad; echo "      could not flip a byte of $f in $img"; return
                fi
            done ;;
        nosig)
            if ! mdel -i "$img" ::POLICY.SIG 2>/dev/null \
               || mdir -i "$img" :: 2>/dev/null | qgrep -qE "^POLICY +SIG"; then
                bad; echo "      could not delete POLICY.SIG from $img"; return
            fi ;;
    esac
    rm -f "$tmp"
    if [ "$isa" = "rv" ]; then
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    fi
    local pid=$! i=0
    # The service prints its serving line after the policy file and the
    # bundles are dealt with.
    while [ "$i" -lt 240 ]; do
        grep -aq "\[infsrv\] serving the Infer interface on endpoint.infer" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img"; [ -n "$kimg" ] && rm -f "$kimg"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      kernel panic or fatal exception:"
        grep -aiE -m3 "panic|\[FATAL\]|AARCH64-TRAP" "$log" | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local why=""
    if ! grep -aqE "\[infsrv\]|\[compmgr\]" "$log"; then
        bad; echo "      the inference service never started (no [infsrv] or [compmgr] line)"
        grep -a "DRVLAUNCH\]\|compmgr\]" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's|^|        |'
        echo "      log kept: $log"; return
    fi
    local bundle='\[infsrv\] bundle behavior-mlp ref='
    case "$mode" in
        signed)
            grep -aqE "${bundle}.*\(signature verified\)" "$log" || why="the behavior bundle was not loaded as verified"
            grep -aq "\[GGUF\] 3/3" "$log" || why="${why:+$why; }GGUF self-test did not pass"
            grep -aq "REFUSED" "$log" && why="${why:+$why; }a signed file was REFUSED" ;;
        tampered|nosig)
            local reason="bad signature in" ; [ "$mode" = nosig ] && reason="no"
            grep -aq "\[GGUF\] /fat/POLICY.GGF REFUSED: ${reason} /fat/POLICY.SIG" "$log" \
                || why="POLICY.GGF not refused (${reason})"
            grep -aq "\[GGUF\] Parsed POLICY.GGF" "$log" && why="${why:+$why; }the policy was parsed"
            if [ "$mode" = tampered ]; then
                grep -aqiE "\[infsrv\] BEHAVIOR.MBL REFUSED: bad signature" "$log" \
                    || why="${why:+$why; }BEHAVIOR.MBL not refused (bad signature)"
                grep -aqE "$bundle" "$log" && why="${why:+$why; }the tampered bundle was loaded"
            else
                grep -aqE "${bundle}.*\(signature verified\)" "$log" \
                    || why="${why:+$why; }the bundle was not loaded without POLICY.SIG"
            fi
            grep -aq "\[infsrv\] serving the Infer interface on endpoint.infer" "$log" \
                || why="${why:+$why; }the service did not go on serving" ;;
    esac
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"
    grep -a "infsrv\]\|GGUF\]" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's|^|        |'
    echo "      log kept: $log"
}
par_row ml_data_sig_row "ml data signed"            rv  signed
par_row ml_data_sig_row "ml data tampered"          rv  tampered
par_row ml_data_sig_row "ml data unsigned"          rv  nosig
par_row ml_data_sig_row "aarch64 ml data signed"    arm signed
par_row ml_data_sig_row "aarch64 ml data tampered"  arm tampered
par_row ml_data_sig_row "aarch64 ml data unsigned"  arm nosig
} # gate rows

# gate-slot: aarch64_ota_boot_good 10
gate_rows_aarch64_ota_boot_good() {
# Defined ~400 lines above, run HERE because it needs `a64_kbuild`, which is
# defined between the two. It rebuilds its own image and leaves $A64_IMG to the
# reset below, so running it last among the aarch64 rows costs nothing.
par "aarch64: OTA boot good" boot_good_row aarch64
par -s "aarch64: what waits for boot-good waits" boot_held_row
} # gate rows

# gate-slot: aarch64_ota_boot_good 30
gate_rows_aarch64_ota_update_b_confirmed() {
par "aarch64: OTA update, B confirmed" ota_update_row aarch64 good
} # gate rows

# gate-slot: aarch64_ota_forged_update_refused 10
gate_rows_aarch64_ota_forged_update_refused() {
par "aarch64: OTA forged update refused" ota_update_row aarch64 forged
} # gate rows

# gate-slot: aarch64_ota_bad_update_rolls_back 10
gate_rows_aarch64_ota_bad_update_rolls_back() {
par "aarch64: OTA bad update rolls back" ota_rollback_row aarch64
par "aarch64: OTA loader slot mismatch" ota_loader_slot_row aarch64
} # gate rows

# gate-slot: aarch64_ota_bad_update_rolls_back 30
gate_rows_aarch64_sealed_security_log_tamper_canary() {
par "aarch64: sealed security log tamper canary" seclog_row aarch64 tamper
} # gate rows

# gate-slot: riscv64_ota_boot_good 10
gate_rows_riscv64_ota_boot_good() {
# The same three OTA scenarios as aarch64's (`ota_update_row`, `ota_rollback_row`,
# defined with `boot_good_row`), on a host port each picks for itself. Each
# builds its own kernels; the plain one goes back after it.
par "riscv64: OTA boot good" boot_good_row riscv64
} # gate rows

# gate-slot: riscv64_tcp_receive_1_mib_slow_reader 20
gate_rows_riscv64_ota_update_b_confirmed() {
par "riscv64: OTA update, B confirmed" ota_update_row riscv64 good
} # gate rows

# gate-slot: riscv64_ota_forged_update_refused 10
gate_rows_riscv64_ota_forged_update_refused() {
par "riscv64: OTA forged update refused" ota_update_row riscv64 forged
} # gate rows

# gate-slot: riscv64_ota_bad_update_rolls_back 10
gate_rows_riscv64_ota_bad_update_rolls_back() {
par "riscv64: OTA bad update rolls back" ota_rollback_row riscv64
par "riscv64: OTA loader slot mismatch" ota_loader_slot_row riscv64
par "riscv64: key set chain, cut chain refused" key_set_boot_row riscv64
par "aarch64: key set chain, cut chain refused" key_set_boot_row aarch64
} # gate rows

# gate-slot: riscv64_ota_bad_update_rolls_back 30
gate_rows_riscv64_sealed_security_log_tamper_canary() {
par "riscv64: sealed security log tamper canary" seclog_row riscv64 tamper
} # gate rows

# gate-slot: topology_key_row 10
gate_rows_topology_key_row() {
# ── Topology/config key: a production build names its key ──────
#
# `crates/core/topology/build.rs` used to embed
# `tools/keys/test_pub.bin` whenever `TOPOLOGY_PUBKEY_PATH` was unset, so a
# board build that forgot the variable verified CONFIG.SIG (and the ML
# service its model sidecars) against the TEST key. It now fails instead,
# unless the build says it is a dev/test one (`dev-key`, which the kernel's `qemu-dev-keys` enables,
# a feature Kconfig turns on only for BUILD_TYPE_DEV on the QEMU board).
# Every other build in this gate runs with the variable exported (top of this
# file), so this row is the only place the refusal itself is observed:
#   (a) topology built WITHOUT the variable and WITHOUT `dev-key` must fail,
#       on the one line the build script prints for exactly that case;
#   (b) the same build with `dev-key` must succeed — (a)'s control, so (a)
#       cannot pass on an unrelated compile error;
#   (c) an explicitly named key that does not exist must fail, not fall back
#       to an all-zero key;
#   (d) the kernel's feature graph: `qemu-dev-keys` enables `dev-key`; `qemu`, `vf2` and `k1` do not.
# Host-target `cargo check` in topology-tests' own workspace (its default
# feature is `dev-key`; `--no-default-features` drops it), in a target dir of
# its own so the suite's own build is not invalidated.
# Canary (by hand): make build.rs's `(None, false)` arm return the
# test key instead of failing — (a) goes red ("the build did not refuse").
topology_key_row() {
    printf "  %-26s" "topology key: no default..."
    local dir="$REPO_ROOT/tests/host/topology-tests" tdir="$AZOS_OUT/target/topokey" out rc why=""
    out="$(cd "$dir" && env -u TOPOLOGY_PUBKEY_PATH CARGO_TARGET_DIR="$tdir" \
           "$CARGO" check --no-default-features 2>&1)"; rc=$?
    if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "azos_topology: no signing key for a production build"; then
        why="(a) the build did not refuse (rc=$rc)"
    fi
    if [ -z "$why" ]; then
        out="$(cd "$dir" && env -u TOPOLOGY_PUBKEY_PATH CARGO_TARGET_DIR="$tdir" "$CARGO" check 2>&1)" \
            || why="(b) the dev-key build failed: $(printf '%s\n' "$out" | grep -m1 -E '^error|error:')"
    fi
    if [ -z "$why" ]; then
        out="$(cd "$dir" && TOPOLOGY_PUBKEY_PATH=/nonexistent/topology_pub.bin CARGO_TARGET_DIR="$tdir" \
               "$CARGO" check --no-default-features 2>&1)"; rc=$?
        if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | qgrep -q "TOPOLOGY_PUBKEY_PATH=/nonexistent/topology_pub.bin cannot be read"; then
            why="(c) a missing named key did not fail the build (rc=$rc)"
        fi
    fi
    if [ -z "$why" ]; then
        local f
        for f in qemu-dev-keys qemu vf2 k1; do
            out="$("$CARGO" tree -e features -p azos_kernel --features "$f" -i azos_topology 2>&1)"
            if ! printf '%s\n' "$out" | qgrep -q 'azos_topology feature "default"'; then
                why="(d) cargo tree --features $f did not list azos_topology"; break
            fi
            if printf '%s\n' "$out" | qgrep -q 'azos_topology feature "dev-key"'; then
                [ "$f" = qemu-dev-keys ] || { why="(d) --features $f enables dev-key"; break; }
            else
                [ "$f" != qemu-dev-keys ] || { why="(d) --features qemu-dev-keys does not enable dev-key"; break; }
            fi
        done
    fi
    if [ -z "$why" ]; then ok; else bad; echo "      $why"; fi
}
ci_row "topology key: no default" topology_key_row
} # gate rows

# gate-slot: opt_host_row 10
gate_rows_opt_host_row() {
# A host suite's tests that read one Kconfig option, run with the option set to
# the line given (the suites' robot cell has it at its default). The row fails
# when the line does not survive `olddefconfig` (a symbol that depends on
# something the cell does not have), so it never passes on the default.
# opt_host_file <suite> <lines>: the configuration of those lines, a file for each set of them.
opt_host_file() { echo "$AZOS_OUT/build/opt-host-$1-${2%%=*}-$(printf '%s' "$2" | cksum | cut -d' ' -f1).config"; }
# opt_host_cfg <suite> <CONFIG_X=val[+CONFIG_Y=val...]>: writes the cell's configuration with the lines set to opt_host_file, whole and
# only when it differs: two rows with the same lines may run at once. Fails when a line does not survive `olddefconfig`.
opt_host_cfg() {
    local suite="$1" opt="$2" one want wants=() OPT_CFG file
    file="$(opt_host_file "$suite" "$opt")"
    OPT_CFG="$(mktemp "$file.XXXXXX")" || return 1
    cat "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" >"$OPT_CFG"
    for one in ${opt//+/ }; do
        want="$one"
        case "$one" in *=n) want="# ${one%%=*} is not set" ;; esac
        wants[${#wants[@]}]="$want"
        echo "$want" >>"$OPT_CFG"
    done
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$OPT_CFG" python3 -m olddefconfig >/dev/null 2>&1) || { echo "      $OPT_CFG did not expand"; return 1; }
    for want in "${wants[@]}"; do
        grep -qxF "$want" "$OPT_CFG" || { echo "      $OPT_CFG lost $want"; return 1; }
    done
    rm -f "${OPT_CFG:?}.old"
    if cmp -s "$OPT_CFG" "$file"; then rm -f "${OPT_CFG:?}"; else mv -f "$OPT_CFG" "$file"; fi
}
opt_host_row() { # <label> <suite> <CONFIG_X=val[+CONFIG_Y=val...]> <test filters, a space between two> [extra cargo test flag]
    local label="$1" suite="$2" opt="$3" filt="$4" out why
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    why="$(opt_host_cfg "$suite" "$opt")" || { bad; echo "$why"; return; }
    OPT_CFG="$(opt_host_file "$suite" "$opt")"
    KCONFIG_CONFIG="$OPT_CFG" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-${opt%%=*}" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release ${5:+"$5"} -- $filt
    if [ -n "$(host_skips_unmet "$out" "$opt")" ]; then
        bad; echo "      $opt is set, yet tests returned early:"; host_skips_unmet "$out" "$opt" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
# preset_host_row <label> <suite> <preset cell> <CONFIG_X=val the preset gives by itself> <tests, a space between two>: host tests over the rows and limits of
# a shipped preset. The row fails when the preset no longer gives the option, so the test never passes on a preset that has it off.
# With a sixth argument, <CONFIG_X=n>, that line is set by hand on the preset, and <CONFIG_X=val ...> is what must come of it.
preset_host_row() {
    local label="$1" suite="$2" cell="$3" want="$4" test="$5" set="${6:-}" cfg out
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    cfg="$AZOS_OUT/build/preset-host-${suite}-${cell}${set:+-${set%%=*}}.config"
    if ! { python3 "$REPO_ROOT/tools/build/gen_defconfigs.py" --print "$cell" >"$cfg" && { [ -z "$set" ] || echo "$set" >>"$cfg"; } \
           && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1); }; then
        bad; echo "      no configuration for $cell"; return
    fi
    grep -qxF "$want" "$cfg" || { bad; echo "      $cell does not give $want"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-${cell}${set:+-${set%%=*}}" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release -- $test
    if [ -n "$(host_skips "$out")" ]; then
        bad; echo "      $cell gives $want, yet the test returned early:"; host_skips "$out" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. $(set -- $test; echo $#) passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
# opt_canary_row <label> <suite> <CONFIG_X=val[+...]> <feature> <test fn>: the same cell with a gate feature that breaks the behaviour; exactly the test fails.
opt_canary_row() {
    local label="$1" suite="$2" opt="$3" feat="$4" test="$5" out why
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    why="$(opt_host_cfg "$suite" "$opt")" || { bad; echo "$why"; return; }
    OPT_CFG="$(opt_host_file "$suite" "$opt")"
    KCONFIG_CONFIG="$OPT_CFG" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/${suite}-${opt%%=*}-canary" \
        host_cargo out "${REPO_ROOT}/tests/host/${suite}" test --release --features "$feat" -- "$test"
    if echo "$out" | qgrep -qE "(test |::)${test} \.\.\. FAILED" \
       && echo "$out" | qgrep -qE "test result: FAILED\. 0 passed; 1 failed"; then
        ok
    else
        bad; echo "      $suite ($opt) --features $feat: $test did not fail alone"
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result|panicked at" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: host_cfg_row 70
gate_rows_partition_isolation_claimed_canary() {
host_job host_feature_row "image: foreign PT_INTERP refused" topology-tests "" refused_image_is_never_kept
host_job host_canary_row "partition: isolation claimed canary" topology-tests partition-claims-isolation-canary partition_without_hardware_not_isolated
host_job host_canary_row "partition: refusal skipped canary" topology-tests partition-refuse-skipped-canary partition_without_hardware_not_isolated
host_job host_canary_row "topology: floor early canary (host)" topology-tests topo-floor-early-canary floor_holds_until_boot_good
host_job host_canary_row "topology: floors early canary (host)" topology-tests topo-floor-early-canary stored_floor_holds_while_pending
host_job host_canary_row "topology: refused mark canary (host)" topology-tests floor-refused-commit-canary refused_boot_good_raises_nothing
host_job mutant_row "topology: built-in row names a CPU canary" builtin-row-names-cpu-3
host_job mutant_row "autorun: a set program sized by its file canary" autorun-set-by-file-name
host_job mutant_row "boot-good: claimed row counts canary" boot-row-claimed-counts
host_job mutant_row "boot-good: facts of another row canary" boot-hold-row-shifted
host_job mutant_row "boot-good: console program not asked canary" boot-hold-console-lost
host_job mutant_row "boot-good: packages not asked canary" boot-hold-package-lost
host_job mutant_row "boot-good: component health not asked canary" boot-hold-extension-lost
host_job mutant_row "boot-good: unhealthy service accepted canary" boot-health-reason-dropped
host_job mutant_row "boot-good: later component reported first canary" boot-health-order-reversed
host_job mutant_row "accounts: erased before the confirmation canary" account-erased-at-boot
host_job mutant_row "accounts: account no record holds canary" account-used-unwritten
host_job mutant_row "accounts: erased at every boot canary" account-erase-every-boot
host_job mutant_row "qemu: Separation not required canary" qemu-separation-not-required
host_job mutant_row "qemu: system volume unsigned canary" system-volume-unsigned
host_job mutant_row "sign: board volume asks no key canary" system-volume-key-unasked
host_job mutant_row "sign: board set under the test key canary" system-volume-test-set
host_job mutant_row "sign: board config under the test key canary" system-volume-test-config
host_job mutant_row "sign: board models under the test key canary" system-volume-test-models
host_job mutant_row "sign: board slot image under the test key canary" slot-image-test-key
host_job mutant_row "sign: volume names no board canary" topo-bind-board-unsaid
host_job mutant_row "fill: restart free canary" fill-restart-free
host_job mutant_row "fill: timer slack free canary" fill-slack-free
host_job mutant_row "fill: instances free canary" fill-instances-free
host_job mutant_row "fill: wake source added canary" fill-wake-free
host_job mutant_row "fill: wake closure added canary" fill-closure-free
host_job mutant_row "pkg: filled rows not replied canary" pkg-reply-filled-dropped
host_job mutant_row "pkg: filled rows not printed canary" pkg-cli-filled-silent
host_job mutant_row "accounts: other-name erase silent canary" account-other-name-silent
host_job mutant_row "accounts: unnamed ids silent canary" account-unnamed-silent
host_job mutant_row "accounts: confirm adds nothing canary" account-confirm-no-settle
host_job mutant_row "accounts: kernel erase silent canary" account-kernel-other-name-silent
host_job mutant_row "accounts: kernel added unused canary" account-kernel-added-unused
host_job mutant_row "accounts: full record silent canary" account-confirm-full-silent
host_job mutant_row "accounts: unnamed entry freed canary" account-unnamed-freed
host_job mutant_row "accounts: cut erase left canary" account-cut-erase-left
host_job mutant_row "accounts: kernel cut erase left canary" account-kernel-cut-erase-left
host_job mutant_row "accounts: unconfirmed secret used canary" account-kernel-unconfirmed-used
host_job mutant_row "accounts: confirm unconfirmed used canary" account-kernel-confirm-unconfirmed-used
host_job mutant_row "accounts: first user from memory canary" first-user-base-memory
host_job mutant_row "accounts: first user unconfirmed used canary" first-user-unconfirmed-now
host_job mutant_row "accounts: first user on damaged record canary" first-user-damaged-base
host_job mutant_row "accounts: half erase told undone canary" account-kernel-half-erase-not
host_job mutant_row "accounts: half erase read wrong canary" account-none-held-always
host_job mutant_row "accounts: two record writers canary" paired-claim-always-free
host_job mutant_row "accounts: first user beside a writer canary" first-user-busy-ignored
host_job mutant_row "accounts: unwritten first user leaves its entry canary" first-user-orphan-left
host_job mutant_row "accounts: entry taken back under its record canary" first-user-record-not-restored
host_job mutant_row "accounts: entry taken back the record may name canary" first-user-rollback-unconditional
host_job mutant_row "accounts: erase reads unclaimed canary" account-kernel-erase-unclaimed
host_job mutant_row "accounts: pair finish unclaimed canary" account-kernel-pair-unclaimed
host_job mutant_row "accounts: first user keeps erased in memory canary" first-user-keeps-erased-in-memory
host_job mutant_row "image budgets: ceiling ignored canary" program-ceiling-ram-only
host_job mutant_row "image budgets: rows read no ceiling canary" program-rows-unbounded
host_job host_canary_row "boot-good: any row holds canary" topology-tests boot-required-any-row-canary ordinary_row_never_holds
host_job host_canary_row "boot-good: crash loop counts canary" topology-tests boot-steady-canary crash_loop_never_counts
} # gate rows

# gate-slot: host_cfg_row 110
gate_rows_coreutils_the_tool_image_holds_no_write_tree_canary() {
# The native basic utilities (userspace/lib/coreutils): each canary puts one bug back, and the
# named test of coreutils-tests must be the one that goes red.
host_job host_canary_row "coreutils: the tool image holds no write tree canary" topology-tests toolbox-write-canary toolbox_holds_no_write_tree
} # gate rows

# gate-slot: host_cfg_row 150
gate_rows_effect_lease_coast_on_gravity_canary() {
# lease-coast-gravity-canary: admission accepts coast on a gravity axis.
host_job host_canary_row "effect lease: coast on gravity canary" topology-tests lease-coast-gravity-canary coast_on_a_gravity_axis_is_refused
} # gate rows

# gate-slot: host_cfg_row 230
gate_rows_coreutils_the_utilities_image_holds_only_files_canary() {
host_job host_canary_row "coreutils: the utilities' image holds only files canary" topology-tests coreutil-grant-canary coreutil_holds_files_and_nothing_else
host_job host_canary_row "coreutils: the utilities' image holds the write trees canary" topology-tests coreutil-write-canary coreutil_holds_files_and_nothing_else
} # gate rows

# gate-slot: host_cfg_row 590
gate_rows_ext4_the_server_s_row_holds_one_more_partition_canary() {
host_job host_canary_row "ext4: the server's row holds one more partition canary" topology-tests ext4d-grant-canary ext4d_holds_its_partition_endpoint_and_region_and_nothing_else
} # gate rows

# gate-slot: host_cfg_row 720
gate_rows_topology_test_image_rows() {
# The test images the gate starts from the shell (tools/lint/test_images.tsv), one build per gate feature:
# the row and the shell's grant are there, and the shell starts nothing the table leaves out.
host_job host_feature_row "topology: test image rows (linux-abi-test)" topology-tests linux-abi-test test_images_have_row_grant
host_job host_feature_row "topology: shell launches listed (linux-abi-test)" topology-tests linux-abi-test shell_launch_tool_or_listed
host_job host_feature_row "topology: test image rows (linux-threads-test)" topology-tests linux-threads-test test_images_have_row_grant
host_job host_feature_row "topology: shell launches listed (linux-threads-test)" topology-tests linux-threads-test shell_launch_tool_or_listed
# The QEMU rows' autorun IPC probe starts its children against IPCTEST.ELF's own row (the QEMU rows `aarch64 ipctest`, `kill: dead client released`).
host_job host_feature_row "topology: IPCTEST.ELF row declares its fork children" topology-tests ipc-endpoint-canary ipctest_row_declares_its_children
host_job opt_host_row "ipc: phase W notifies the borrower" syscall-tests CONFIG_USERSPACE_IPCTEST=y+CONFIG_IPC_PORT_NOTICES=y+CONFIG_MM_WRITE_REVOKE_NOTICE_MS=20 phase_w_notifies_borrower --features=ipc-endpoint-canary
host_job opt_host_row "topology: SDK directory child has its own row" topology-tests CONFIG_USERSPACE_SDKTEST=y+CONFIG_FS_SUBDIR_CAPS=y sdk_child_has_own_row --features=ipc-endpoint-canary
host_job mutant_row "topology: SDK directory child shares its parent row canary" sdkdir-parent-row
host_job mutant_row "topology: real-time IPC lender canary" ipctest-realtime-lender
host_job host_feature_row "topology: QEMU topology with IPCTEST.ELF admitted" topology-tests ipc-endpoint-canary qemu_topology_with_ipctest_admitted
host_job host_feature_row "topology: fork gate admits IPCTEST.ELF's children" topology-tests ipc-endpoint-canary row_admits_ipctest_children
host_job host_feature_row "topology: IPCTEST.ELF budget holds its window" topology-tests ipc-endpoint-canary ipctests_budget_holds_its_window
host_job host_feature_row "topology: port child asks for a free port" topology-tests ipc-endpoint-canary child_ports_free_and_refused
host_job host_canary_row "topology: port child, io port master canary" topology-tests ipc-endpoint-canary,ioport-master-canary \
    child_ports_free_and_refused
} # gate rows

# gate-slot: pid_max_dt_row 450
gate_rows_freshness_option_off_row_canary() {
host_job host_canary_row "freshness: option-off row canary" topology-tests freshness-off-accepts-canary a_freshness_bound_is_refused_in_a_build_without_the_feature
host_job host_canary_row "freshness: zero bound canary" topology-tests freshness-zero-canary a_malformed_freshness_bound_is_refused
host_job host_canary_row "freshness: cite without bound canary" topology-tests freshness-cite-unbound-canary a_citation_requirement_needs_a_bound_and_a_device_that_is_bound
host_job host_canary_row "freshness: row round trip canary" topology-tests freshness-emit-canary a_freshness_bound_round_trips
} # gate rows

# gate-slot: pid_max_dt_row 470
gate_rows_topology_boot_admission_dl_cap_canary() {
host_job host_canary_row "topology: boot admission DL cap canary" topology-tests rt-dl-cap-canary boot_admission_stops_at_the_dl_cap
host_job host_canary_row "topology: edf row without a profile canary" topology-tests edf-noprofile-canary unprofiled_edf_row_is_refused
# The kernel's lines left in the interrupt handler by a refused IRQ thread: beside
# real-time rows with IRQ_INLINE_REFUSES_RT the boot is refused (irq-inline Refuse),
# elsewhere the fallback is an irq-inline record (Admit), not only a console line.
host_job host_canary_row "irq: inline lines run beside rt canary" topology-tests irq-inline-runs-rt-canary \
    inline_lines_refuse_rt_boot
host_job host_canary_row "irq: inline lines unrecorded canary" topology-tests irq-inline-unrecorded-canary \
    inline_lines_are_recorded_elsewhere
# Boot admission books the IRQ thread's share before the rows: a set that fits
# with it is admitted, one that does not is refused at admission (irq-inline,
# cause Booking), in any row order.
host_job host_canary_row "irq: share not booked canary" topology-tests irq-book-skipped-canary \
    irq_share_overfull_refused
host_job host_canary_row "irq: share order canary" topology-tests irq-book-skipped-canary \
    irq_share_any_row_order
# A class of kernel line with an `[irq_thread.CLASS]` row has a thread of its own, and that thread's share is booked beside the rows.
host_job host_canary_row "irq: one thread for every line canary" topology-tests irq-thread-shared-canary \
    class_has_its_thread
host_job host_canary_row "irq: thread rows not booked canary" topology-tests irq-book-skipped-canary \
    thread_share_is_booked
# A fork child is an instance of its row: each image whose profile forks has a row
# that declares them, in the kernels that run it (vsbench's, the Linux rows').
host_job host_feature_row "topology: VSBENCH.ELF row declares its fork children" topology-tests vsbench-row \
    forking_image_row_admits_children
host_job host_feature_row "topology: VSBENCH.ELF row holds its lanes" topology-tests vsbench-row,ipc-endpoint-canary \
    vsbench_row_holds_its_lanes
host_job mutant_row "topology: vsbench kernel without its IPC server canary" vsbench-peer-row-lost
host_job mutant_row "topology: vsbench row without its page tables canary" vsbench-span-tables-lost
host_job mutant_row "topology: spawn lanes without room for the arguments canary" vsbench-args-room-lost
host_job host_feature_row "topology: vsbench topology admitted at 128 MiB" topology-tests vsbench-row,ipc-endpoint-canary \
    vsbench_topology_admitted_128_mib
host_job host_feature_row "topology: Linux rows declare their fork children" topology-tests linux-threads-test \
    forking_image_row_admits_children
} # gate rows

# gate-slot: opt_s_canary_row 20
gate_rows_key_rotation_check_row() {
# The kernel with the key set built in (Kconfig KEY_ROTATION: the set, its chain file, the
# boot's replay, the console's `ota keys`) type-checks on each ISA; the default builds
# above leave it off, so nothing else compiles that code.
key_rotation_check_row() { # <label> <riscv64|aarch64|x86_64>
    local label="$1" isa="$2" out rc=0
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    out="$(cd "$REPO_ROOT" && make check ARCH="$isa" CHECK_SELECT="CONFIG_KEY_ROTATION=y,CONFIG_OTA_SIG_MANDATORY=y" 2>&1)" || rc=$?
    if [ "$rc" = 0 ] && ! printf '%s\n' "$out" | grep -E "^(error|warning)" | qgrep -vqE "$A64_KNOWN_NOISE|^warning: [A-Za-z0-9_-]+@[0-9]|drone-cut-canary|ground-drives-canary|companion_client"; then
        ok
    else
        bad; printf '%s\n' "$out" | grep -m5 -E "^error|^warning|-->" | sed 's/^/      /'
    fi
}
host_job key_rotation_check_row "key rotation: kernel check (riscv64)" riscv64
host_job key_rotation_check_row "key rotation: kernel check (aarch64)" aarch64
host_job key_rotation_check_row "key rotation: kernel check (x86_64)" x86_64
} # gate rows

# gate-slot: opt_s_canary_row 150
gate_rows_pkg_call_grant_ota_badge_canary() {
# packages-call-unbadged-canary: the call right on `endpoint.packages` carries no
# badge, so the installer cannot tell what the caller's `ota` ceiling is.
host_job host_canary_row "azpkg: call grant ota badge canary" topology-tests packages-call-unbadged-canary \
    the_names_import_carries_the_rows_badge
} # gate rows

# gate-slot: opt_s_canary_row 180
gate_rows_boot_counter_record_rewrite_canary() {
# boot-count-wipe-canary: the device record's writer clears the boot counter beside it.
host_job host_canary_row "boot counter: record rewrite canary" topology-tests boot-count-wipe-canary \
    the_boot_counter_survives_a_rewrite_of_the_device_record
# boot-count-torn-canary: a torn boot counter starts again at 1.
host_job host_canary_row "boot counter: torn count canary" topology-tests boot-count-torn-canary \
    a_torn_boot_counter_is_not_restarted_at_one
# The records kept twice: a write whose current copy could not be read starts from zeros; a write goes over the current
# copy; an erasure leaves the copy it replaced.
host_job host_canary_row "boot counter: blind floor write canary" topology-tests floor-write-blind-canary \
    unread_copy_refuses_a_write
host_job host_canary_row "records: in-place write canary" topology-tests records-bank-inplace-canary \
    cut_leaves_before_or_after
host_job host_canary_row "records: in-place key change canary" topology-tests records-bank-inplace-canary \
    cut_key_change_leaves_one
host_job host_canary_row "records: one-copy erase canary" topology-tests account-erase-one-bank-canary \
    erased_secret_in_no_copy
# device-view-canary: the name server's row holds the device view (id, floor, boot count) too.
host_job host_canary_row "inspect: device view holders canary" topology-tests device-view-canary \
    the_device_view_goes_to_the_installer_and_the_rpc_server_only
# The view that names the USB devices: only the rows that ask an administrator about one hold it, by the built-in rows (on a preset
# whose console and SSH server both ask) and by the never-allow rule.
host_job preset_host_row "inspect: USB view holders (server)" topology-tests server-server-riscv64-dev+qemu CONFIG_SSHD_USB_APPROVE=y \
    usb_view_goes_to_who_asks
host_job host_canary_row "topology: any row holds the USB names canary" topology-tests usb-names-any-row-canary \
    usb_names_go_to_named_rows
} # gate rows

# gate-slot: opt_s_canary_row 640
gate_rows_topology_lax_unprovisioned_canary() {
# A signed topology that names a device boots, with an unbound policy, on a device
# with no record (tests/host/topology-tests `signed`); `image_aux` adds
# the headers' offset to `p_vaddr` unchecked (tests/host/linux-abi-tests).
host_job host_canary_row "topology: lax unprovisioned canary" topology-tests topo-lax-unprovisioned-canary \
    a_bound_file_is_refused_on_an_unprovisioned_device_even_when_the_policy_does_not_bind
} # gate rows

# gate-slot: usb_limits_row 40
gate_rows_topology_usb_port_selector_canary() {
host_job opt_host_row "topology: service edge deadlines at 10 ms" topology-tests CONFIG_PROXY_REPLY_TIMEOUT_MS=10 edge_deadline::
host_job opt_host_row "topology: band cap under the deadline cap" topology-tests CONFIG_RT_BAND_CAP_PCT=90 a_row_over_the_band_cap_is_admitted_by_deadline_and_refused_by_the_band
host_job host_canary_row "topology: service edge deadline canary" topology-tests topo-edge-deadline-ignored-canary inadrv_full_wait
host_job host_canary_row "topology: usb port selector canary" topology-tests usb-port-ignored-canary \
    a_usb_row_can_name_the_root_port_of_an_on_board_device
host_job host_canary_row "topology: reserved keys canary" topology-tests topo-reserved-canary \
    reserved_keys_are_refused
host_job host_canary_row "topology: minor registry canary" topology-tests topo-minor-registry-canary \
    read_by_checks_boundary
host_job host_canary_row "topology: effect lowering canary" topology-tests topo-effect-lower-canary \
    an_effect_row_only_raises
host_job host_canary_row "topology: image path canary" topology-tests topo-image-dotdot-canary \
    image_dotdot_refused
host_job host_canary_row "topology: issuer section canary" topology-tests issuer-accept-canary \
    issuer_section_refused
host_job host_canary_row "topology: test signer refused canary" topology-tests test-signer-anyone-canary \
    untrusting_build_refuses_test_key
host_job host_canary_row "topology: deferred filler canary" topology-tests deferred-any-filler-canary \
    only_the_named_filler_fills
host_job host_canary_row "topology: deferred static canary" topology-tests deferred-static-canary \
    deferred_refused_on_static_postures
host_job host_canary_row "topology: unreadable floor canary" topology-tests topo-floor-unreadable-canary \
    unreadable_floor_refuses_every_counter
host_job host_canary_row "topology: missing image silent canary" topology-tests missing-image-silent-canary \
    a_missing_image_is_recorded
host_job host_canary_row "topology: deferred required canary" topology-tests deferred-required-canary \
    deferred_required_refused
host_job host_canary_row "topology: optional image holds boot canary" topology-tests missing-optional-holds-boot-canary \
    optional_image_gap_leaves_boot
host_job host_canary_row "topology: required deferred canary" topology-tests required-deferred-admitted-canary \
    only_system_rows_required
host_job host_canary_row "topology: fill envelope canary" topology-tests fill-envelope-canary \
    fill_may_not_widen_grants
host_job host_canary_row "topology: fill undo canary" topology-tests fill-no-undo-canary \
    rollback_restores_deferred_row
host_job host_canary_row "topology: capdl skip row canary" topology-tests capdl-skip-row-canary \
    capdl_view_lists_every_cap
host_job host_canary_row "topology: usb default rows canary" topology-tests usb-default-rows-canary \
    the_default_topology_admits_the_on_board_usb_ethernet_and_a_dev_build_everything
# The CAPS.TOML version (`format = "major.minor"`): one canary per
# rule (tests/host/topology-tests `format_version`).
host_job host_canary_row "topology: newer major canary" topology-tests topo-major-newer-canary \
    a_newer_major_is_refused_by_name
host_job host_canary_row "topology: newer minor exact canary" topology-tests topo-minor-exact-canary \
    a_newer_minor_skips_an_unknown_opt_key
host_job host_canary_row "topology: unmarked key canary" topology-tests topo-minor-unmarked-canary \
    a_newer_minor_refuses_an_unmarked_unknown_key
host_job host_canary_row "topology: opt non-scalar canary" topology-tests topo-opt-nonscalar-canary \
    a_newer_minor_refuses_an_opt_key_that_is_not_one_scalar
host_job host_canary_row "topology: same version lax canary" topology-tests topo-same-lax-canary \
    the_same_version_is_read_exactly
} # gate rows

# gate-slot: usb_limits_row 290
gate_rows_topology_linux_row_native_only_canary() {
host_job host_canary_row "topology: linux row native-only canary" topology-tests linux-innovation-neverallow-canary a_linux_class_row_is_native_only
host_job host_canary_row "topology: projection endpoint canary" topology-tests neverallow-canary a_projection_endpoint_is_held_by_no_row
host_job host_canary_row "topology: pressure reserve canary" topology-tests pressure-reserve-skipped-canary pressure_needs_its_own_reserve
host_job host_group_row "loader: RELRO range and refusals (host)" sched-wake-tests relro
host_job host_canary_row "loader: RELRO writable canary (host)" sched-wake-tests relro-writable-canary relro_range_seals_native
# The pager keeps the range the loader sealed: no mprotect, munmap or mapping reaches it, a fork's child
# holds it too, the space's end drops it. Canaries `seal-ignored-canary` (nothing overlaps a seal) and
# `clone-seal-dropped-canary` (the child has none).
host_job host_group_row "loader: RELRO sealed (host)" syscall-tests relro_seal
host_job host_group_row "loader: seal set (host)" mm-tests seal_set
host_job host_canary_row "loader: RELRO mprotect canary (host)" syscall-tests seal-ignored-canary relro_mprotect_refused
host_job host_canary_row "loader: RELRO mapping canary (host)" syscall-tests seal-ignored-canary relro_mapping_on_top_refused
host_job host_canary_row "loader: RELRO fork canary (host)" syscall-tests clone-seal-dropped-canary relro_child_holds_the_seal
host_job host_canary_row "loader: seal set canary (host)" mm-tests seal-ignored-canary a_seal_is_made_once
host_job host_canary_row "topology: pressure grant list canary" topology-tests pressure-grant-any-domain-canary pressure_grants_only_its_list
host_job host_canary_row "topology: victim lookup grant canary" topology-tests victim-grant-unchecked-canary pressure_victim_by_grant
host_job host_group_row "loader: ASLR placement and relocation (host)" sched-wake-tests aslr_tests::
host_job host_canary_row "loader: ASLR fixed seed canary (host)" sched-wake-tests aslr-fixed-seed-canary draw_stays_in_places
# The suite's cell has these services off. Both rows set the same lines, so they share one build: the first shows the `linkkey`
# masks, the second the whole authority of each service.
host_job opt_host_row "linkkey: stream services hold no link_dh" topology-tests CONFIG_MCP_BRIDGE=y+CONFIG_ZENOH_GW=y+CONFIG_RPC_QUIC=y+CONFIG_CONSOLE_LOGIN=y+CONFIG_FS_EXT4_RING3=y+CONFIG_VIRT_HOSTED=y+CONFIG_HV_EXAMPLE_GUEST=y \
    no_task_row_may_read_the_board_seed
host_job opt_host_row "topology: rows of the opt-in services" topology-tests CONFIG_MCP_BRIDGE=y+CONFIG_ZENOH_GW=y+CONFIG_RPC_QUIC=y+CONFIG_CONSOLE_LOGIN=y+CONFIG_FS_EXT4_RING3=y+CONFIG_VIRT_HOSTED=y+CONFIG_HV_EXAMPLE_GUEST=y \
    "the_bridge_row the_gateway_row the_relay_row the_login_service_row the_vmmd_row the_example_guest ext4d_holds_its_partition"
} # gate rows

# gate-slot: usb_limits_row 320
gate_rows_sshd_row_with_the_option_on() {
# The row of SSHD.ELF: without SSHD_COREUTIL_EXEC (the suite's own cell) a login
# starts only the read-only tool image; with it, the write one too.
host_job opt_host_row "sshd: row with the option on" topology-tests CONFIG_SSHD=y the_ssh_row
host_job opt_host_row "why: row covers the shipped image" topology-tests CONFIG_USERSPACE_WHY=y+CONFIG_ARCH_RISCV64=y why_row_covers_shipped_image
host_job opt_host_row "lazy: rows with the option on" topology-tests CONFIG_INSPECT=y+CONFIG_LAZY_START=y lazy_
host_job opt_host_row "lazy: rows with the option off" topology-tests CONFIG_LAZY_START=n lazy_
host_job opt_host_row "fill: CPU share ceilings" topology-tests CONFIG_SCHED_DOMAIN_SHARE=y cpu_
host_job preset_host_row "fill: wake sources on a desktop" topology-tests desktop-desktop-riscv64-dev+qemu+gui CONFIG_SUSPEND_FREEZER=y fill_restates_wake_sources
host_job opt_host_row "sshd: row with COREUTIL launch on" topology-tests CONFIG_SSHD=y+CONFIG_SSHD_COREUTIL_EXEC=y the_ssh_row
host_job opt_host_row "sshd: row that answers for USB devices" topology-tests \
    CONFIG_SSHD=y+CONFIG_DRV_PCI=y+CONFIG_USB_XHCI=y+CONFIG_USB_APPROVE=y+CONFIG_SSHD_USB_APPROVE=y the_ssh_row
host_job opt_host_row "sshd: row with the administrator's tools" topology-tests CONFIG_SSHD=y+CONFIG_SSHD_ADMIN_TOOLS=y the_ssh_row
host_job host_canary_row "sshd: COREUTIL launch canary" topology-tests sshd-coreutil-canary \
    the_ssh_row_starts_the_write_tools_only_when_the_option_says_so
# A door needs a lock: the SSH server's row starts only with a login row (admission),
# and the server opens its port only with one.
host_job host_canary_row "sshd: row without login canary" topology-tests sshd-open-canary \
    ssh_starts_only_with_login
host_job host_canary_row "topology: commands from uutils hold the root canary" topology-tests uutils-root-canary \
    commands_hold_what_they_read
host_job preset_host_row "sshd: row that waits for the console's key" topology-tests server-server-riscv64-dev+qemu CONFIG_SSHD=y ssh_starts_only_with_login
} # gate rows

# gate-slot: usb_limits_row 360
gate_rows_sh_launch_of_unshipped_images_canary() {
# The shell holds no grant to start an image the volume does not carry: the
# family tools outside the robot domain, and the images opt-in on every domain
# (TRACECTL, WHY, RG, FD, KIBI) with their USERSPACE_ option off. The suite's
# cell has RG off; the opt row turns it on. The first canary keeps every
# grant, the second counts the opt-in images as carried.
host_job host_canary_row "sh: launch of unshipped images canary" topology-tests sh-unshipped-launch-canary \
    the_shell_launches_only_the_images_the_volume_carries
host_job host_canary_row "sh: launch of opt-in images canary" topology-tests sh-optin-launch-canary \
    the_shell_launches_only_the_images_the_volume_carries
host_job opt_host_row "sh: launch grants with RG on" topology-tests CONFIG_USERSPACE_RG=y \
    the_shell_launches_only_the_images_the_volume_carries
# A small board that keeps decisions and the compositor but ships no DECISD.ELF.
host_job opt_host_row "topology: decision records without their server image" topology-tests \
    CONFIG_USERSPACE_DECISD=n+CONFIG_HWCLASS_EMBEDDED=y+CONFIG_DECISION_RECORDS_DEV=y+CONFIG_DRV_VIRTIO_INPUT=y+CONFIG_CAP_SLOT_EXT=y+CONFIG_INPUTD=y+CONFIG_USERSPACE_INPUTD=y+CONFIG_FB_GENERIC=y+CONFIG_USERSPACE_COMPSRV=y+CONFIG_COMPOSITOR=y only_the_ring3_driver_rows_start
} # gate rows

# gate-slot: suspend_host_row 10
gate_rows_suspend_host_row() {
suspend_host_row() { # <label> <y|n> <suite> <test filter>
    local label="$1" out cfg="$AZOS_OUT/build/suspend-host-row-$2-$3.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    suspend_host_cfg "$cfg" "$2" || { bad; echo "      $cfg lost SUSPEND_FREEZER=$2"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/$3-suspend-$2" \
        host_cargo out "${REPO_ROOT}/tests/host/$3" test --release -- "$4"
    if [ -n "$(host_skips_unmet "$out" "CONFIG_SUSPEND_FREEZER=$2")" ]; then
        bad; echo "      SUSPEND_FREEZER=$2 is set, yet tests returned early:"; host_skips_unmet "$out" "CONFIG_SUSPEND_FREEZER=$2" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m4 -E "^error|test result|panicked at" | sed 's/^/      /'
    fi
}
suspend_host_canary_row() { # <label> <y|n> <suite> <feature> <test fn>
    local cfg="$AZOS_OUT/build/suspend-host-$2-$4.config"
    ci_tier_skips "$1" && return 0
    suspend_host_cfg "$cfg" "$2" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost SUSPEND_FREEZER=$2"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" "$3" "$4" "$5"
}
host_job suspend_host_row "topology: wake sets, freezer on" y topology-tests wake_sets
host_job suspend_host_row "topology: wake sets, freezer off" n topology-tests wake_sets
host_job suspend_host_canary_row "topology: wake closure canary" y topology-tests wake-closure-canary wake_closure_follows_the_calls
host_job suspend_host_canary_row "topology: open wake set canary" y topology-tests wake-open-canary open_wake_set_is_refused
host_job suspend_host_canary_row "topology: wake rollback canary" y topology-tests rollback-wakes-canary rollback_undoes_wake_sources
} # gate rows

# gate-slot: lazy_host_row 10
gate_rows_lazy_host_row() {
lazy_host_row() { # <label> <y|n> <test filter> [suite]
    local label="$1" out cfg="$AZOS_OUT/build/lazy-host-row-$2.config" suite="${4:-topology-tests}"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    lazy_host_cfg "$cfg" "$2" || { bad; echo "      $cfg lost LAZY_START=$2"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/$suite-lazy-$2" \
        host_cargo out "${REPO_ROOT}/tests/host/$suite" test --release -- "$3"
    if [ -n "$(host_skips_unmet "$out" "CONFIG_LAZY_START=$2")" ]; then
        bad; echo "      LAZY_START=$2 is set, yet tests returned early:"; host_skips_unmet "$out" "CONFIG_LAZY_START=$2" | sed -n '1,6s/^/        /p'
    elif echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m4 -E "^error|test result|panicked at" | sed 's/^/      /'
    fi
}
lazy_host_canary_row() { # <label> <y|n> <feature> <test fn> [suite]
    local cfg="$AZOS_OUT/build/lazy-host-$2-$3.config"
    ci_tier_skips "$1" && return 0
    lazy_host_cfg "$cfg" "$2" || { printf "  %-26s" "${1}..."; bad; echo "      $cfg lost LAZY_START=$2"; return; }
    KCONFIG_CONFIG="$cfg" host_canary_row "$1" "${5:-topology-tests}" "$3" "$4"
}
host_job lazy_host_row "lazy start: topology rows, option on" y lazy_
host_job lazy_host_row "lazy start: topology rows, option off" n lazy_
} # gate rows

# gate-slot: lazy_host_row 30
gate_rows_lazy_start_unchecked_row_canary_on() {
host_job lazy_host_canary_row "lazy start: unchecked row canary, on" y lazy-unchecked-canary lazy_refusals_when_on
host_job lazy_host_canary_row "lazy start: unchecked row canary, off" n lazy-unchecked-canary lazy_refused_when_off
host_job lazy_host_canary_row "lazy start: once-only list canary" y lazy-once-only-canary lazy_once_only_table
} # gate rows

# gate-slot: lazy_host_row 50
gate_rows_lazy_start_call_does_not_wake_canary() {
host_job host_canary_row "lazy start: call does not wake canary" compmgr-tests compmgr-lazy-nowake-canary lazy_starts_on_first_call
host_job host_canary_row "topology: row ignores image size" topology-tests image-budget-canary image_and_work_fit_exactly
host_job host_canary_row "compmgr up: fixed budget canary" topology-tests compmgr-budget-canary compmgr_budget
host_job host_canary_row "lazy start: clean end is final canary" compmgr-tests compmgr-lazy-final-canary clean_end_goes_dormant
host_job host_canary_row "lazy start: started at load canary" compmgr-tests compmgr-lazy-eager-canary lazy_starts_on_first_call
host_job host_canary_row "compmgr: scratch skip canary" compmgr-tests compmgr-scratch-skip-canary cut_name_refuses_scratch
host_job host_canary_row "compmgr: watched sleep canary" compmgr-tests compmgr-poll-canary watched_children_sleep_indefinitely
host_job host_canary_row "compmgr: dependency set canary" compmgr-tests compmgr-mask32-canary set_holds_past_32
host_job host_canary_row "compmgr: pending row canary" compmgr-tests compmgr-pending-hard-canary pending_blocks_only_dependents
host_job lazy_host_canary_row "lazy start: class checked late canary" y lazy-unchecked-canary lazy_class_checked_in_admission
} # gate rows

# gate-slot: lazy_host_row 70
gate_rows_topology_receives_dir_skipped_canary() {
host_job host_canary_row "topology: receives_dir skipped canary" topology-tests receives-dir-skipped-canary receives_dir_is_per_row
host_job host_canary_row "topology: scratch shared canary" topology-tests shared-scratch-canary scratch_is_private_per_row
host_job host_canary_row "topology: swap volume kind canary" topology-tests swap-volume-kind-canary swap_volume_is_plain_azvol
host_job host_group_row "topology: swap grants" topology-tests swap_grants::
host_job host_canary_row "topology: swap grant any row canary" topology-tests swap-grant-any-row-canary grant_needs_backed_row
# The scratch rows with Kconfig SHARED_TMP on and off: private /tmp/<IMAGE> per row, or /tmp shared.
shared_tmp_host_row() { # <label> <y|n>
    local label="$1" out cfg="$AZOS_OUT/build/shared-tmp-host-$2.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$cfg"
    if [ "$2" = y ]; then echo 'CONFIG_SHARED_TMP=y' >>"$cfg"; else echo '# CONFIG_SHARED_TMP is not set' >>"$cfg"; fi
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1)
    if [ "$2" = y ]; then grep -qxF 'CONFIG_SHARED_TMP=y' "$cfg"; else grep -qxF '# CONFIG_SHARED_TMP is not set' "$cfg"; fi \
        || { bad; echo "      $cfg lost SHARED_TMP=$2"; return; }
    KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/topology-tests-shared-tmp-$2" \
        host_cargo out "${REPO_ROOT}/tests/host/topology-tests" test --release -- scratch
    if echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m4 -E "^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job shared_tmp_host_row "topology: private scratch (SHARED_TMP=n)" n
host_job shared_tmp_host_row "topology: shared /tmp (SHARED_TMP=y)" y
# A private scratch is requested where there is no component manager: Kconfig resolves SHARED_TMP to y.
unmanaged_scratch_host_row() { # <label>
    local label="$1" out cfg="$AZOS_OUT/build/unmanaged-scratch-host.config"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$cfg"
    printf '%s\n' '# CONFIG_USERSPACE_COMPMGR is not set' '# CONFIG_SHARED_TMP is not set' >>"$cfg"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) || { bad; echo "      $cfg did not expand"; return; }
    if grep -qxF 'CONFIG_USERSPACE_COMPMGR=y' "$cfg" || ! grep -qxF 'CONFIG_SHARED_TMP=y' "$cfg"; then
        bad; echo "      $cfg: without the component manager SHARED_TMP did not resolve to y"; return
    fi
    if KCONFIG_CONFIG="$cfg" CARGO_TARGET_DIR="$AZOS_OUT/target/host-canary/topology-tests-unmanaged-scratch" \
        host_cargo out "${REPO_ROOT}/tests/host/topology-tests" test --release -- private_scratch_requires_compmgr \
        && echo "$out" | qgrep -qE "test result: ok\. [1-9][0-9]* passed; 0 failed"; then ok
    else
        bad; echo "$out" | grep -m4 -E "^error|test result|panicked at" | sed 's/^/      /'
    fi
}
host_job unmanaged_scratch_host_row "topology: private scratch asked without the component manager"
host_job mutant_row "topology: erased login kept by a clear canary" clear-keeps-erased-logins
host_job host_canary_row "topology: narrowed rows hold the root canary" topology-tests narrowed-root-canary narrowed_rows_hold_their_dir
} # gate rows

# gate-slot: lazy_host_row 120
gate_rows_topology_login_name_width_canary() {
# login-name-width-canary: a [login.NAME] wider than the keys interface carries is admitted.
host_job host_canary_row "topology: login name width canary" topology-tests login-name-width-canary \
    a_login_name_wider_than_the_keys_interface_is_refused
# The account record: a known id under another name is that account; an erased secret stays; a floor raise clears the record.
host_job host_canary_row "accounts: id reuse canary" topology-tests account-id-reuse-canary \
    known_id_needs_same_name
host_job host_canary_row "accounts: erase canary" topology-tests account-erase-skip-canary \
    erased_account_leaves_no_secret
host_job host_canary_row "accounts: floor raise canary" topology-tests account-floor-wipe-canary \
    floor_raise_keeps_the_accounts
host_job host_canary_row "floors: write keeps accounts canary" topology-tests account-floor-wipe-canary floor_write_keeps_the_accounts
# topology-early-read-canary: a boot step asks for the topology before the install and nobody is told.
host_job host_canary_row "topology: early read canary" topology-tests topology-early-read-canary \
    early_read_is_kept --test=install_order
# topology-no-release-key-canary: a robot topology nobody can release a stop under is written without a warning.
host_job host_canary_row "topology: no operator key canary" topology-tests topology-no-release-key-canary \
    robot_without_operator_warns
# neverallow-canary: the rules find nothing, so an unmasked keys grant passes.
host_job host_canary_row "topology: keys grant mask canary" topology-tests neverallow-canary \
    a_keys_grant_is_masked_and_the_session_ops_are_the_ssh_servers
} # gate rows

# gate-slot: domain_host_row 160
gate_rows_aspace_late_store_key_canary() {
host_job zpool_host_canary_row "aspace: late store key canary" as-key-no-gen-canary \
    a_store_that_outlives_its_space_leaves_the_next_space_page_alone
} # gate rows

# gate-slot: domain_host_row 750
gate_rows_topology_decisd_seal_mark_grant_canary() {
# The seal mark is granted the security ring alone (`klog.sec`), never the
# whole record region (`klog.ring`, canary decisd-whole-record-region-canary).
host_job host_canary_row "topology: decisd seal mark grant canary" topology-tests decisd-whole-record-region-canary \
    the_seal_mark_grants_the_security_ring_alone_read_only
# The kernel's record objects (klog.ring, klog.ack, klog.sec) go to their
# designated rows only, a neverallow rule
# (canary record-objects-any-row-canary: a package row's klog.ring is admitted).
host_job host_canary_row "topology: record objects rows canary" topology-tests record-objects-any-row-canary \
    the_record_objects_go_to_their_designated_rows_only
# Only the decision server, the named readers and the auditor role may hold a
# right on endpoint.decisions or its proxy, admission applies it with the option
# off too (canary decision-readers-any-row-canary: a package row's call right is
# admitted).
host_job host_canary_row "topology: decision readers canary" topology-tests decision-readers-any-row-canary \
    only_readers_call_the_decisions
# The input regions go to their designated rows only: the focus page holds the
# stream the input server takes as the drivers' own (canary
# input-regions-any-row-canary: the terminal server's row holds input.focus).
host_job host_canary_row "topology: any row asks for a disk canary" topology-tests install-target-any-row-canary \
    install_target_is_the_installers
host_job host_canary_row "topology: input regions rows canary" topology-tests input-regions-any-row-canary \
    stream_page_is_inputds_alone
# A row that acts as an agent has an egress limit (canary agent-envelope-canary:
# an agent row with no envelope row is admitted).
host_job host_canary_row "topology: agent egress limit canary" topology-tests agent-envelope-canary \
    agent_row_needs_envelope
} # gate rows

# gate-slot: noext_host_row 340
gate_rows_ring_3_irq_selector_shared_line_canary() {
# Ring-3 device authority (crates/core/ipc, crates/drivers/hwbus, crates/drivers/iommu):
# each canary puts one gap back and requires its test to fail alone.
host_job host_canary_row "ring-3: irq selector shared line canary" topology-tests irq-selector-shared-canary \
    a_topology_irq_grant_by_selector_refuses_a_line_a_kernel_device_shares
host_job host_canary_row "nicq: grant by order canary" topology-tests nicq-eth-always-canary eth_names_follow_kconfig
host_job host_canary_row "ring-3: line grant silent canary" topology-tests line-grant-silent-canary \
    a_topology_irq_grant_by_selector_refuses_a_line_a_kernel_device_shares
} # gate rows

# gate-slot: noext_host_row 410
gate_rows_ring_3_dt_master_window_canary() {
host_job host_canary_row "ring-3: dt master window canary" topology-tests dt-unknown-peripheral-canary \
    a_writable_window_on_an_unclassified_or_known_dt_master_needs_the_policy
} # gate rows

# gate-slot: noext_host_row 430
gate_rows_ring_3_io_port_master_canary() {
host_job host_canary_row "ring-3: io port master canary" topology-tests ioport-master-canary \
    a_port_grant_over_a_bus_masters_io_bar_needs_the_policy
host_job host_canary_row "ring-3: firmware ports unchecked canary" topology-tests ioport-firmware-unchecked-canary \
    firmware_ports_get_every_check
} # gate rows

# gate-slot: noext_host_row 450
gate_rows_ring_3_io_port_open_refusal_silent_canary() {
host_job host_canary_row "ring-3: io port open refusal silent canary" topology-tests ioport-open-silent-canary \
    a_port_grant_over_a_bus_masters_io_bar_needs_the_policy
} # gate rows

# gate-slot: noext_host_row 470
gate_rows_ring_3_msi_slot_shared_canary() {
host_job host_canary_row "ring-3: msi slot shared canary" topology-tests msi-slot-shared-canary \
    two_rows_of_one_msi_slot_drive_one_device
host_job host_canary_row "ring-3: msi transfer canary" topology-tests msi-transfer-canary \
    an_msi_slot_cannot_be_handed_on_and_its_rules_hold_with_the_option_off
host_job host_canary_row "ring-3: neverallow always canary" topology-tests neverallow-always-canary \
    an_msi_slot_cannot_be_handed_on_and_its_rules_hold_with_the_option_off
host_job host_canary_row "ring-3: msi register scope canary" topology-tests msi-register-scope-canary \
    a_device_register_grant_is_not_transferable_while_any_row_holds_a_slot
host_job host_canary_row "ring-3: bus actuator ignored canary" topology-tests bus-actuator-ignored-canary \
    bus_actuator_needs_actuation_row
host_job host_canary_row "topology: period one meaning canary" topology-tests period-actuator-only-canary \
    period_us_has_one_meaning
host_job host_canary_row "topology: device allow ignored canary" topology-tests device-allow-ignored-canary \
    a_signed_allowance_is_read
host_job host_canary_row "topology: device allow reason canary" topology-tests device-allow-no-reason-canary \
    an_allowance_needs_a_reason
host_job host_canary_row "topology: early floor ignored canary" topology-tests early-floor-ignored-canary \
    honoured_mark_raises_at_admission
host_job host_canary_row "topology: ops names dropped canary" topology-tests topo-ops-names-dropped-canary \
    device_row_grants_named_class
host_job host_canary_row "topology: early floor always canary" topology-tests early-floor-always-canary \
    unhonoured_mark_waits_boot_good
# The closed safety rule on the signed topology and in the placement
# controller (the list: `# safety-read:` in config/subsys/Kconfig.drivers).
host_job host_canary_row "ring-3: safety-read window canary" topology-tests safety-read-neverallow-canary \
    a_ring3_row_holds_no_window_of_a_safety_read_device
host_job host_canary_row "placement: safety-read move canary" topology-tests placement-safety-read-canary \
    a_safety_read_driver_is_never_moved_by_the_controller
host_job host_canary_row "ring-3: endpoint transfer canary" topology-tests endpoint-transfer-canary \
    only_the_server_of_an_endpoint_holds_it_with_delegate
host_job host_canary_row "ring-3: admission option-off arm canary" topology-tests admission-always-skip-canary \
    admission_with_the_option_off_applies_the_always_rules_only
} # gate rows

# gate-slot: noext_host_row 500
gate_rows_ring_3_msi_slots_per_topology_canary() {
host_job host_canary_row "ring-3: msi slots per topology canary" topology-tests msi-slots-unbounded-canary \
    a_topology_names_no_more_msi_slots_than_the_kernel_keeps_vectors_for
host_job host_canary_row "ring-3: admission option flag canary" topology-tests admission-flag-canary \
    admission_check_refuses_a_row_a_rule_forbids
} # gate rows

# gate-slot: topology_cap_canary 10
gate_rows_topology_cap_canary() {
# Same two-state argument for the topology. The plain run above is a GENERIC
# board topology: it asserts no PWM channel, no GPIO pin the drivetrain owns,
# and — — no motor capability at all. This run is the
# kernel's `qemu` shape, where `pwm.0`/`gpio.0` ARE granted so the
# `userspace: capabilities` scenario can watch them be refused, and where the
# actuation profile declares the drivetrain.
# One run alone proves only half of it: without the first, an unconditional
# grant ships to every deployment; without the second, the refusal stops being
# observable and a deleted guard looks like a missing capability.
test_host_features "topology(cap-canary)" \
    "${REPO_ROOT}/tests/host/topology-tests" "cap-refusal-canary,profile-actuation,ring3-driver-start,qemu-devices"
# The device grants of the canary differ by emitter target: once per ISA.
test_host_features "topology(cap-canary, riscv64)" \
    "${REPO_ROOT}/tests/host/topology-tests" "cap-refusal-canary,profile-actuation,ring3-driver-start,qemu-devices,emit-target-riscv64"
KCONFIG_CONFIG="$ROBOT_AARCH64_CONFIG" test_host_features "topology(cap-canary, aarch64)" \
    "${REPO_ROOT}/tests/host/topology-tests" "cap-refusal-canary,profile-actuation,ring3-driver-start,qemu-devices,emit-target-aarch64"
local x86_label="topology(cap-canary, x86_64)" x86_config="$AZOS_OUT/build/topology-robot-x86.config"
if ! ci_tier_skips "$x86_label"; then
    if gate_config "$GATE_ROBOT_DEFC_X86" "$x86_config" CONFIG_ARCH_X86_64=y; then
        KCONFIG_CONFIG="$x86_config" test_host_features "$x86_label" \
            "${REPO_ROOT}/tests/host/topology-tests" "cap-refusal-canary,profile-actuation,ring3-driver-start,qemu-devices,emit-target-x86_64"
    else
        printf "  %-26s" "${x86_label}..."; bad; echo "      could not expand $GATE_ROBOT_DEFC_X86"
    fi
fi
# The partition row's grants: the gate image's partitions, by GUID, present under `disk-part-row`,
# and (the plain run above) absent everywhere else.
test_host_features "topology(freshness)" \
    "${REPO_ROOT}/tests/host/topology-tests" "effect-freshness"
test_host_features "topology(disk-part)" \
    "${REPO_ROOT}/tests/host/topology-tests" "disk-part-row"
# The right to ask for a blank disk, in a build that has it (the plain run finds it refused).
test_host_features "topology(disk-install)" \
    "${REPO_ROOT}/tests/host/topology-tests" "disk-install-row"
# The kernel placement of the INA219 (no INADRV.ELF row)
# and the gate's `restart` rows (BUZZDRV.ELF always, INADRV.ELF no).
test_host_features "topology(drvplace)" \
    "${REPO_ROOT}/tests/host/topology-tests" "ina219-kernel,ring3-driver-start"
test_host_features "topology(restart)" \
    "${REPO_ROOT}/tests/host/topology-tests" "restart-smoke,ring3-driver-start"
} # gate rows

# gate-slot: auditor_role 10
gate_rows_auditor_role() {
# The auditor contract (Kconfig AUDIT) and its reference auditor
# (USERSPACE_AUDREF), with SEC_LOG on: both on, the contract without its reference
# auditor (`role`), and both off: topology-tests
# `auditor_tests` (the role holds klog.sec alone, a row without it does not;
# the keys need format 9 and the option; AUDREF.ELF's row is the role and its
# grant, or absent), pkg-tests `auditor::` (a certified vendor's auditor row
# is admitted, an uncertified one refused) and decisions-tests `segment_`
# with DECISD_SEAL_MARK off (the segment exists for the auditors alone).
# Canaries, on: auditor-role-any-row-canary and pkg-auditor-ceiling-canary.
if ci_row_begin "auditor(role)"; then
printf "  %-26s" "auditor(role)..."
au_bad=""; mkdir -p "$CI_LOG_DIR"
for au_mode in on role off; do
    au_cfg="$CI_LOG_DIR/auditor-$au_mode.config"
    cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$au_cfg" 2>/dev/null
    printf 'CONFIG_KLOG=y\nCONFIG_SEC_LOG=y\n# CONFIG_DECISD_SEAL_MARK is not set\n' >>"$au_cfg"
    case "$au_mode" in
        on) printf 'CONFIG_AUDIT=y\nCONFIG_USERSPACE_AUDREF=y\n' >>"$au_cfg" ;;
        role) printf 'CONFIG_AUDIT=y\n# CONFIG_USERSPACE_AUDREF is not set\n' >>"$au_cfg" ;;
        off) printf '# CONFIG_AUDIT is not set\n' >>"$au_cfg" ;;
    esac
    if ! (cd "$REPO_ROOT" && KCONFIG_CONFIG="$au_cfg" python3 -m olddefconfig >/dev/null 2>&1) || ! grep -q '^CONFIG_SEC_LOG=y$' "$au_cfg"; then
        au_bad="$au_bad $au_mode:olddefconfig lost SEC_LOG"; continue
    fi
    au_want=0; [ "$au_mode" = on ] && au_want=1
    au_role=1; [ "$au_mode" = off ] && au_role=0
    if [ "$(grep -c '^CONFIG_USERSPACE_AUDREF=y$' "$au_cfg")" != "$au_want" ] || [ "$(grep -c '^CONFIG_AUDIT=y$' "$au_cfg")" != "$au_role" ]; then
        au_bad="$au_bad $au_mode:AUDIT or USERSPACE_AUDREF is not as the mode says"; continue
    fi
    au_t="$AZOS_OUT/target/host-canary/auditor-$au_mode"
    au_p=$(cd "${REPO_ROOT}/tests/host/topology-tests" && KCONFIG_CONFIG="$au_cfg" CARGO_TARGET_DIR="$au_t-topo" "$CARGO" test --release -- auditor_tests:: 2>&1)
    echo "$au_p" | qgrep -qE "^test result: ok\. 3 passed" || au_bad="$au_bad $au_mode:topology"
    au_k=$(cd "${REPO_ROOT}/tests/host/pkg-tests" && KCONFIG_CONFIG="$au_cfg" CARGO_TARGET_DIR="$au_t-pkg" "$CARGO" test --release -- auditor:: 2>&1)
    echo "$au_k" | qgrep -qE "^test result: ok\. 2 passed" || au_bad="$au_bad $au_mode:package"
    au_d=$(cd "${REPO_ROOT}/tests/host/decisions-tests" && KCONFIG_CONFIG="$au_cfg" CARGO_TARGET_DIR="$au_t-dec" "$CARGO" test --release --features seclog -- segment_ 2>&1)
    echo "$au_d" | qgrep -qE "^test result: ok\. 1 passed" || au_bad="$au_bad $au_mode:segment"
    if [ "$au_mode" = on ]; then
        au_c=$(cd "${REPO_ROOT}/tests/host/topology-tests" && KCONFIG_CONFIG="$au_cfg" CARGO_TARGET_DIR="$au_t-topo" "$CARGO" test --release --features auditor-role-any-row-canary -- the_auditor_role_holds_the_security_ring_alone 2>&1)
        echo "$au_c" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed" || au_bad="$au_bad on:the any-row canary stayed green"
        au_c=$(cd "${REPO_ROOT}/tests/host/pkg-tests" && KCONFIG_CONFIG="$au_cfg" CARGO_TARGET_DIR="$au_t-pkg" "$CARGO" test --release --features pkg-auditor-ceiling-canary -- a_certified_vendors_auditor_row_is_admitted_and_no_other 2>&1)
        echo "$au_c" | qgrep -qE "^test result: FAILED\. 0 passed; 1 failed" || au_bad="$au_bad on:the ceiling canary stayed green"
    fi
done
if [ -z "$au_bad" ]; then
    ok
else
    bad; echo "      $au_bad"; { echo "$au_p"; echo "$au_k"; echo "$au_d"; } | grep -m5 -E "^error|panicked at|FAILED|^test result" | sed 's/^/      /'
fi
fi; ci_row_end
} # gate rows

# gate-slot: topology_neverallow_canary 10
gate_rows_topology_neverallow_canary() {
# Neverallow, the host suite's canary: `neverallow::check` finds nothing
# (`neverallow-canary`), so a topology that breaks a rule is admitted. For
# each rule in the table a test that expects its refusal must fail, and no
# test on another matter (neverallow_pins.py reads both from the sources).
# Three buckets: the suite passing means no test pins the rules; a build
# error is its own FAIL.
if ci_row_begin "topology(neverallow-canary)"; then
printf "  %-26s" "topology(neverallow-canary)..."
if na_out=$( (cd "${REPO_ROOT}/tests/host/topology-tests" && "$CARGO" test --release --features neverallow-canary 2>&1) ); then
    bad; echo "      the suite passed with the rules disabled: no test pins them"
elif echo "$na_out" | qgrep -qE "^error(\[E[0-9]+\]|: could not compile)"; then
    bad; echo "      did not compile:"; echo "$na_out" | grep -m3 -E "^error" | sed 's/^/        /'
elif na_why="$(printf '%s\n' "$na_out" | python3 "$REPO_ROOT/tools/gate/neverallow_pins.py" 2>&1)"; then
    ok
else
    bad; echo "$na_why" | sed 's/^/      /'; ci_debug_dump "topology-neverallow" "$na_out"
fi
fi; ci_row_end
} # gate rows

# gate-slot: seccomp_tests_az_modules 110
gate_rows_topology_drvplace_buzzer() {
# The kernel start of the buzzer (`place = "kernel"` on
# its BUZZDRV.ELF row, which is not started at boot).
test_host_features "topology(drvplace buzzer)" \
    "${REPO_ROOT}/tests/host/topology-tests" "buzzer-kernel,ring3-driver-start"
# The family tools' rows, with the drivetrain moved to FLIGHT.ELF
# (one writer per motor still admitted) and with no capabilities (canary).
test_host_features "topology(flight drivetrain)" \
    "${REPO_ROOT}/tests/host/topology-tests" "flight-tool-drivetrain,ring3-driver-start"
test_host_features "topology(family-cap-canary)" \
    "${REPO_ROOT}/tests/host/topology-tests" "family-cap-canary"
} # gate rows

# gate-slot: topology_dry_boot_on_4_harts 10
gate_rows_topology_dry_boot_on_4_harts() {
    # ── The host dry boot against the boot it replays ───────────────────
    #
    # `tools/gate/azos_sim` (`make sim`) admits a topology through the functions the
    # kernel's boot admission calls (`azos_topology::boot_admission`) and prints
    # the decision records the boot would write. These rows hold it to a real
    # boot: the kernel of the row above (a profiled row pinned to CPU 3) on four
    # harts, which admits it, and on one, which halts. The dry boot of the same
    # .config and kernel features on the same CPU count must show the same
    # install verdict, records and refusal (`azos_sim --check-log`), so a dry
    # boot that drifts from the boot (another row set, another CPU count, its
    # own arithmetic) is caught here rather than trusted. Canary: the dry boot
    # built with SIM_EXTRA_FEATURES=sim-cpu-canary in the environment (it admits
    # on one CPU more) turns both rows red.
    par "topology: dry boot on 4 harts" dry_boot_row "topology: dry boot on 4 harts" 4 "named endpoint(s) declared"
} # gate rows

# gate-slot: secure_boot_recovery_scenario 10
gate_rows_secure_boot_recovery_scenario() {
    # RECOVER: the refusal must not be the end of the board.
    #
    # Until this row, `secure-boot-enforced` answered every rejected slot with
    # `loop { wfi() }` — correct as a containment decision and terminal as a
    # product one: a device whose recovery is physical, bricked by a torn OTA
    # write or a flipped bit. Decision 99 keeps the halt as the LAST resort and
    # puts one step in front of it: verify the immutable recovery slot by
    # SIGNATURE, write `active_slot=r` into BOOTMETA (dual records and the
    # legacy single file U-Boot's `env import -t` reads), read it back, and
    # only then reset.
    #
    # WHAT THIS ROW PROVES AND WHAT IT DOES NOT. It proves the KERNEL half:
    # refusal → steer → reset → the next boot verifies slot R. It does NOT
    # prove U-Boot loads KERN_R.BIN — QEMU boots `-kernel` directly, boot.cmd
    # never runs here, and the `active_slot = r` branch (tools/image/boot.cmd:32) is
    # exercised only on real hardware. What the second boot verifies is
    # therefore KERN_R.BIN as a FILE, read by the same kernel image; that is
    # exactly the steer's observable consequence and nothing more.
    #
    # Why the marker cannot be faked by a single boot: the first boot prints
    # "Slot A signature: ..." and can never print a slot-R verdict, because
    # `active_slot` only becomes R by being written to disk and read back on a
    # later boot. So "Slot R signature: verified" in this log IS the reset.
    # The ordering check below pins that rather than assuming it.
    #
    # Its own function rather than `qemu_run`: the property is three lines in
    # order, and `qemu_run` asserts one marker and deletes the log.
    secure_boot_recovery_scenario() {
        local label="secure boot falls to R"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/secure-boot-recovery.log"
        rm -f "$log"

        if [ ! -f $AZOS_OUT/build/disk-recovery.img ]; then
            bad; echo "      $AZOS_OUT/build/disk-recovery.img is missing — the fixture"
            echo "      (unsigned slot A + SIGNED KERN_R.BIN) was not built."; return
        fi
        job_disk $AZOS_OUT/build/disk-recovery.img
        ci_kernel_check || return
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$JDISK",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 240 ]; do
            if grep -aq "SECURE-BOOT] Slot R signature: verified" "$log" 2>/dev/null; then
                break
            fi
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

        # 1. The first boot must have refused slot A for the control's reason.
        #    If this changes, the row stopped testing the fall and started
        #    testing something else.
        if ! grep -aq "FATAL: slot A rejected — signature file absent" "$log" 2>/dev/null; then
            bad; echo "      the first boot did not refuse slot A the way the"
            echo "      control does — this fixture differs from $AZOS_OUT/build/disk.img"
            echo "      by KERN_R.BIN alone, so it must refuse identically:"
            grep -a -m3 "SECURE-BOOT]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi

        # 2. None of the three "cannot fall" answers may appear. Each is a
        #    legitimate halt in its own right, and any of them here means the
        #    fixture is wrong, not that the policy is.
        if grep -aqE "already running the recovery slot|recovery slot R unusable|recovery steer did not persist" "$log" 2>/dev/null; then
            bad; echo "      the kernel refused to fall to recovery:"
            grep -aE -m2 "already running the recovery|recovery slot R unusable|steer did not persist" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi

        # 3. The steer, and 4. the second boot's verdict on R — in that order.
        local steer_ln verify_ln
        steer_ln=$(grep -an "steering the next boot to the recovery slot" "$log" 2>/dev/null | sed -n '1p' | cut -d: -f1)
        verify_ln=$(grep -an "SECURE-BOOT] Slot R signature: verified" "$log" 2>/dev/null | sed -n '1p' | cut -d: -f1)
        if [ -z "$steer_ln" ]; then
            bad; echo "      slot A was refused but the kernel never steered BOOTMETA"
            echo "      at the recovery slot. log kept: $log"; return
        fi
        if [ -z "$verify_ln" ]; then
            bad; echo "      the steer was announced but no second boot followed it:"
            echo "      SBI cold reset did not bring the kernel back, or the"
            echo "      steer did not survive to the next boot's BOOTMETA read."
            echo "      log kept: $log"; return
        fi
        if [ "$verify_ln" -le "$steer_ln" ]; then
            bad; echo "      'Slot R signature: verified' (line $verify_ln) does not follow"
            echo "      the steer (line $steer_ln) — it cannot be the reset's doing."
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
    par "secure boot falls to R" secure_boot_recovery_scenario

    # RECORD THE SLOTS WE ARE NOT RUNNING.
    #
    # `ota_boot_validate_pure` rolled back to `last_good` UNCONDITIONALLY. So
    # an attacker who can write the inactive slot — remote OTA, or a
    # half-finished install — and then induce `max_attempts` failed boots got
    # their image SELECTED, because the rollback never asked whether the slot
    # it was falling back to is signed. The boot gate now verifies every slot
    # it is NOT running and records the failures in BOOTMETA's `bad_slots`;
    # the rollback branch and `ota rollback` both consult it.
    #
    # SCOPE, so nobody reads this row as more than it is: this hardens the
    # rollback/OTA path. It does NOT close F1, the confused deputy — U-Boot
    # picks the slot from a file the kernel does not authenticate, and an
    # attacker whose payload is already executing never runs this code. F1
    # closes in the loader or not at all.
    #
    # Two boots on ONE image, deliberately not hermetic, same shape as
    # `safety: latch survives reboot`: the verdict is written by the first boot
    # and READ by the second, and a single boot cannot tell "recorded" from
    # "recorded durably". The second row is the one that would catch a write
    # that never reached the volume.
    #
    # The refusal itself is host-tested (`rollback_refuses_a_last_good_that_
    # failed_secure_boot`, with its own control and a canary), because
    # provoking a real boot loop here would cost `max_attempts` boots per run.
    # The second boot reads what the first wrote: one job, one copy of the disk.
    secure_boot_unfit_rows() {
    qemu_run "secure boot records unfit B" \
        "unfit slot(s) recorded, mask 0x02" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-badslotb.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0

    # Same image again: the mask must come back off the volume. Asserted on
    # `[OTA] Boot:`, which prints on EVERY boot — the gate's own "recorded"
    # line above prints only when the mask CHANGES, so on this second boot it
    # is correctly silent and cannot be what satisfies this row.
    qemu_run "unfit slot survives reboot" \
        "OTA] Boot: slot=A .* bad_slots=0x02" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-badslotb.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    }
    par "secure boot records unfit B" secure_boot_unfit_rows
} # gate rows

# gate-slot: aarch64_secure_boot_recovery 10
gate_rows_aarch64_secure_boot_recovery() {
    aarch64_secure_boot_recovery() {
        # RECOVER, on aarch64 the reset is PSCI
        # SYSTEM_RESET rather than SBI. Three lines in order, so its own
        # function rather than `a64_qemu_run` (which asserts one marker).
        #
        # WHAT IT PROVES: refusal -> steer -> reset -> the next boot verifies
        # slot R. It does NOT prove a bootloader loads KERN_R.BIN — QEMU boots
        # `-kernel` directly. "Slot R signature: verified" cannot come from a
        # single boot: `active_slot` only becomes R by being written to disk
        # and read back later, so that line IS the reset, and the ordering
        # check below pins it rather than assuming it.
        local label="aarch64 secboot falls to R"
        printf "  %-26s" "${label}..."
        a64_kernel_check || return
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/aarch64-secure-boot-recovery.log"
        rm -f "$log"
        if [ ! -f $AZOS_OUT/build/disk-aarch64-recovery.img ]; then
            bad; echo "      $AZOS_OUT/build/disk-aarch64-recovery.img is missing"; return
        fi
        local img_copy="$CI_LOG_DIR/aarch64-secboot-recovery-kernel.img"
        local disk_copy="$CI_LOG_DIR/aarch64-secboot-recovery-disk.img"
        cp "$A64_IMG" "$img_copy"; row_disk $AZOS_OUT/build/disk-aarch64-recovery.img "$disk_copy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$img_copy" \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk_copy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 360 ]; do
            grep -aq "SECURE-BOOT] Slot R signature: verified" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$img_copy" "$disk_copy"

        # 1. The first boot must have refused slot A for the control's reason.
        if ! grep -aq "FATAL: slot A rejected — signature file absent" "$log" 2>/dev/null; then
            bad; echo "      the first boot did not refuse slot A the way the"
            echo "      control does — this fixture differs from"
            echo "      $AZOS_OUT/build/disk-aarch64.img by KERN_R.BIN/.SIG alone:"
            grep -a -m3 "SECURE-BOOT]" "$log" | tr -d '\r' | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        # 2. None of the three "cannot fall" answers may appear.
        if grep -aqE "already running the recovery slot|recovery slot R unusable|recovery steer did not persist" "$log" 2>/dev/null; then
            bad; echo "      the kernel refused to fall to recovery:"
            grep -aE -m2 "already running the recovery|recovery slot R unusable|steer did not persist" "$log" | tr -d '\r' | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        # 3. The steer, and 4. the second boot's verdict on R — in that order.
        local steer_ln verify_ln
        steer_ln=$(grep -an "steering the next boot to the recovery slot" "$log" 2>/dev/null | sed -n '1p' | cut -d: -f1)
        verify_ln=$(grep -an "SECURE-BOOT] Slot R signature: verified" "$log" 2>/dev/null | sed -n '1p' | cut -d: -f1)
        if [ -z "$steer_ln" ]; then
            bad; echo "      slot A was refused but the kernel never steered BOOTMETA"
            echo "      at the recovery slot. log kept: $log"; return
        fi
        if [ -z "$verify_ln" ]; then
            bad; echo "      the steer was announced but no second boot followed it:"
            echo "      PSCI SYSTEM_RESET did not bring the kernel back, or the"
            echo "      steer did not survive to the next boot's BOOTMETA read."
            echo "      log kept: $log"; return
        fi
        if [ "$verify_ln" -le "$steer_ln" ]; then
            bad; echo "      'Slot R signature: verified' (line $verify_ln) does not"
            echo "      follow the steer (line $steer_ln) — it cannot be the reset's"
            echo "      doing. log kept: $log"; return
        fi
        ok; rm -f "$log"
    }
} # gate rows

# gate-slot: aarch64_secboot_falls_to_r 10
gate_rows_aarch64_secboot_falls_to_r() {
        par "aarch64 secboot falls to R" aarch64_secure_boot_recovery
} # gate rows

# gate-slot: x86_blk_idle_row 20
gate_rows_x86_key_set_boot_row() {
    # The key set across boots on x86_64, as key_set_boot_row on the other two ISAs: a two-record
    # chain replays, BOOTMETA remembers min_key_seq=2 and the second mirror is written; both cut back to one record are
    # refused at the next boot. Not enforced (no signed slot on this volume): the cut leaves the
    # replay's set, and no record applies.
    x86_key_set_boot_row() {
        local label="x86_64: key set chain, cut chain refused" why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local work="$CI_LOG_DIR/keyset-x86_64" root="$REPO_ROOT/tools/keys/test_root_priv.bin"
        local modkey="$REPO_ROOT/tools/keys/test_module_pub.bin"
        rm -rf "$work"; mkdir -p "$work"
        local kimg="$work/kernel" dimg="$work/disk.img" log1="$work/boot1.log" log2="$work/boot2.log"
        PROD_PUBKEY_PATH="$OTAE2E_KEY" ROOT_PUBKEY_PATH="$REPO_ROOT/tools/keys/test_root_pub.bin" MODULE_PUBKEY_PATH="$modkey" \
            x86_kbuild "CONFIG_KEY_ROTATION=y,CONFIG_OTA_SIG_MANDATORY=y" "$kimg" || { bad; echo "      x86_64 kernel with the key set did not build"; return; }
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; return; }
        if ! python3 tools/sign/gen_test_key.py --dir "$work" --stem second >/dev/null 2>&1 \
           || ! python3 tools/sign/keyset_record.py add --root-priv "$root" --seq 1 --anchor-key "$OTAE2E_KEY" --module-key "$modkey" --key "$work/second_pub.bin" --epoch 1 --out "$work/r1" >/dev/null 2>&1 \
           || ! python3 tools/sign/keyset_record.py add --root-priv "$root" --seq 2 --prev-record "$work/r1" --key "$REPO_ROOT/tools/keys/test_root_pub.bin" --epoch 1 --out "$work/r2" >/dev/null 2>&1 \
           || ! cat "$work/r1" "$work/r2" >"$work/KEYSET.A" \
           || ! mcopy -o -i "$dimg" "$work/KEYSET.A" ::KEYSET.A 2>/dev/null; then
            bad; echo "      could not make the record chain"; return
        fi
        par_ready
        x86_qemu "$kimg" "$log1" 150 '\[KEYS\] update key set: [0-9]+ record|KERNEL PANIC' -smp 2 -nic none \
            -drive "file=$dimg,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 || return
        grep -aqF "[KEYS] update key set: 2 record(s) applied" "$log1" || why="the two-record chain was not replayed"
        [ -z "$why" ] && [ "$(otae2e_field "$dimg" min_key_seq)" != 2 ] && why="BOOTMETA does not remember min_key_seq=2"
        [ -z "$why" ] && { mcopy -i "$dimg" ::KEYSET.B "$work/KEYSET.B" 2>/dev/null && cmp -s "$work/KEYSET.A" "$work/KEYSET.B" \
            || why="the boot did not write the second mirror of the chain"; }
        [ -z "$why" ] && { mcopy -o -i "$dimg" "$work/r1" ::KEYSET.A 2>/dev/null && mcopy -o -i "$dimg" "$work/r1" ::KEYSET.B 2>/dev/null \
            || why="could not cut the chain"; }
        if [ -z "$why" ]; then
            x86_qemu "$kimg" "$log2" 150 'shorter than BOOTMETA remembers|KERNEL PANIC' -smp 2 -nic none \
                -drive "file=$dimg,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 || return
            grep -aqF "[KEYS] update key set: 1 record(s) applied" "$log2" && grep -aqF "shorter than BOOTMETA remembers" "$log2" \
                && ! grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log2" || why="the cut chain was not refused (log kept: $log2)"
        fi
        if [ -z "$why" ]; then ok; rm -rf "$work"; return; fi
        bad; echo "      $why"
    }
    par "x86_64: key set chain, cut chain refused" x86_key_set_boot_row
} # gate rows

# gate-slot: asym_y_without_energy_x86 20
gate_rows_asym_y_with_a_topology_model_x86() {
    # A topology's model stands before CPUID's, and the core classes still come from CPUID.
    par "asym y with a topology model (x86)" asym_x86_row "asym y with a topology model (x86)" y "" "energy-topology-model" "$ASYM_X86_NO_MODEL
^\[ENERGY\] mode=performance model=topology domains=2 opps=4 "
} # gate rows

# gate-slot: config_authority_row 10
gate_rows_config_authority_row() {
    # ── config: CONFIG.SIG v2 — a replay is refused, a lost signature latches ──
    #
    # CONFIG.SIG signs the device id (reserved tail sector 2) and a counter with
    # CONFIG.INI's bytes; the device record keeps the lowest counter still
    # accepted (the floor), and it rises when the boot is confirmed. Three boots
    # of ONE volume that has every required program (`floor_volume`),
    # re-provisioned first (its own id, floor 0):
    #   1. counter 2: loads; the boot is confirmed, and only then the kernel
    #      raises the floor 0 -> 2, read back OFF THE IMAGE
    #      (`device_provision.py --show`) too. No latch line.
    #   2. the counter-1 pair, validly signed for this device (an older file
    #      put back): refused as a replay, defaults, e-stop latched with
    #      `estop_is_active=1`, and the durable record written. Floor still 2.
    #   3. CONFIG.SIG deleted: latched again, reason "CONFIG.SIG absent".
    # Canary `cfg-floor-skip` (armed on boot 2 alone, the same kernel): the floor
    # reads as 0 and the older file is loaded. The canary row is green only when
    # boot 1 raised the floor and boot 2 loaded counter 1: any other failure is
    # red in both rows.
    config_authority_row() { # <label> <isa: rv|arm|x86> <expect: PASS|FAIL>
        local label="$1" isa="$2" expect="$3"
        printf "  %-26s" "${label}..."
        local img="$ROW_DIR/volume.img" kimg="$ROW_DIR/kernel" dir="$ROW_DIR/files" log="" why=""
        local raised="[CFG] config counter floor raised 0 -> 2" loaded="[CFG] /fat/CONFIG.SIG v2 verified (counter"
        mkdir -p "$dir"
        topo_kernel "$isa" ",CONFIG_OTA_BOOT_GOOD_DELAY_S=5" "$kimg" || { bad; echo "      $isa kernel did not build"; return; }
        floor_volume "$isa" "$img" || { bad; echo "      the volume did not build"; return; }
        if ! python3 tools/sign/device_provision.py "$img" >/dev/null \
           || ! mcopy -n -i "$img" ::CONFIG.INI "$dir/CONFIG.INI" 2>/dev/null \
           || ! python3 tools/sign/gen_config_sig.py "$dir/CONFIG.INI" --config-sidecar --counter 1 --image "$img" --out "$dir/old.sig" >/dev/null \
           || ! python3 tools/sign/gen_config_sig.py "$dir/CONFIG.INI" --config-sidecar --counter 2 --image "$img" --out "$dir/new.sig" >/dev/null \
           || ! mcopy -o -i "$img" "$dir/new.sig" ::CONFIG.SIG 2>/dev/null; then
            bad; echo "      could not provision and sign $img"; return
        fi
        cfgauth_boot() { # <boot#> <marker (ERE)> <seconds> [command line] -> log path in $log
            log="$ROW_DIR/boot$1.log"
            par_ready
            OTAE2E_APPEND="${4:-}"
            otae2e_qemu "$(floor_isa "$isa")" "$kimg" "$img" "$log" || why="boot $1: QEMU did not start"
            OTAE2E_APPEND=""
            [ -n "$why" ] && return
            otae2e_wait "$log" "$2|KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled" "$3"
            # Past the marker the line that follows it (the durable record) may
            # still be in flight: give it the time a flush takes.
            sleep 2
            otae2e_stop
            otae2e_trap "$log" && why="boot $1: the kernel crashed"
        }
        cfg_floor() { python3 tools/sign/device_provision.py --show "$img" | awk '{print $NF}'; }
        # The boot waits for the required programs and their steady time on an emulated machine that may share the host with three more.
        cfgauth_boot 1 '\[CFG\] config counter floor raised 0 -> 2' 300
        if [ -n "$why" ]; then :
        elif ! grep -aqF "$loaded 2)" "$log"; then why="boot 1: the counter-2 file did not load"
        elif why="$(floor_rose "$log" "$raised")"; [ -n "$why" ]; then why="boot 1: $why"
        elif grep -aqF "E-STOP LATCHED" "$log"; then why="boot 1 latched"
        elif [ "$(cfg_floor)" != 2 ]; then why="boot 1: the image's floor is not 2"
        fi
        if [ -z "$why" ] && ! mcopy -o -i "$img" "$dir/old.sig" ::CONFIG.SIG 2>/dev/null; then why="could not put the older CONFIG.SIG back"; fi
        if [ -z "$why" ] && [ "$expect" = FAIL ]; then
            cfgauth_boot 2 '\[CFG\] /fat/CONFIG.SIG v2 verified|config-authority stop recorded' 120 canary=cfg-floor-skip
            if [ -n "$why" ]; then :
            elif ! grep -aqF "$loaded 1)" "$log"; then why="boot 2: the canary did not load the counter-1 file"
            elif grep -aqE "\[CFG\] REPLAY|E-STOP LATCHED" "$log"; then why="boot 2: the canary refused the file or latched"
            fi
        elif [ -z "$why" ]; then
            cfgauth_boot 2 "config-authority stop recorded" 120
            if [ -n "$why" ]; then :
            elif ! grep -aqF "[CFG] REPLAY: CONFIG.SIG counter 1 is below the floor 2" "$log"; then why="boot 2: the counter-1 file was not refused as a replay"
            elif ! grep -aqF "config authority lost (CONFIG.SIG counter below the floor (replay))" "$log" \
                 || ! grep -aqF "estop_is_active=1" "$log"; then why="boot 2: the replay did not latch the e-stop"
            elif ! grep -aqF "config-authority stop recorded" "$log"; then why="boot 2: the stop was not recorded"
            elif grep -aqF "$loaded" "$log"; then why="boot 2 loaded the replayed file"
            elif [ "$(cfg_floor)" != 2 ]; then why="boot 2 moved the floor"
            fi
            if [ -z "$why" ]; then
                mdel -i "$img" ::CONFIG.SIG 2>/dev/null
                cfgauth_boot 3 "config-authority stop recorded" 120
                if [ -n "$why" ]; then :
                elif ! grep -aqF "config authority lost (CONFIG.SIG absent)" "$log" \
                   || ! grep -aqF "estop_is_active=1" "$log"; then why="boot 3: a deleted CONFIG.SIG did not latch the e-stop"
                fi
            fi
        fi
        if [ -z "$why" ]; then
            ok; [ "$expect" = FAIL ] && echo "      canary red as it must: the older file is loaded over floor 2"
            rm -rf "${dir:?}"; rm -f "${kimg:?}" "${img:?}" "${ROW_DIR:?}"/boot*.log; return
        fi
        rm -f "${kimg:?}"
        bad; echo "      $why"
        grep -a "\[CFG\]\|\[OTA\] Boot" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/      /'
        echo "      logs kept: $ROW_DIR/boot*.log"
    }
    par_row config_authority_row "config: replay refused, lost sig latches"         rv  PASS
    par_row config_authority_row "aarch64 config: replay refused, lost sig latches" arm PASS
    par_row config_authority_row "config: replay, floor skipped (canary)"           rv  FAIL
    par_row config_authority_row "aarch64 config: replay, floor skipped (canary)"   arm FAIL
    par_row config_authority_row "x86_64 config: replay refused, lost sig latches"  x86 PASS
    par_row config_authority_row "x86_64 config: replay, floor skipped (canary)"    x86 FAIL
} # gate rows

# gate-slot: toposign_row 10
gate_rows_toposign_row() {
    # Signed set, then a tampered one. Two boots of copies of one bound image:
    #   1. as bound: "[TOPO] source: signed", installed "from the signed
    #      files", the boot confirmed and then the floor raised 0 -> 1 (the
    #      volume has every required program: `floor_volume`), no
    #      SAFETY_TOPO_SOURCE record;
    #   2. CAPS.TOM with one row's `priority = 17` made 18 (still parses, still
    #      admitted, binding intact: only the signature can refuse it):
    #      REFUSED with Signature(Caps, InvalidSignature), installed "from the
    #      built-in topology", exactly one record, action 2 (fallback invalid),
    #      detail 0x31000000 (signature step, CAPS file).
    # Boot 1's class and task counts must equal boot 2's: the signed files
    # carry the built-in topology.
    # Canary: `topo-verify-skip-canary` installs the tampered file. Its row is green
    # only for that: boot 1 passed and boot 2 took the file.
    toposign_row() { # <label> <isa: rv|arm> <extra features, comma-led or empty> <expect: PASS|FAIL>
        local label="$1" isa="$2" extra="$3" expect="$4"
        printf "  %-26s" "${label}..."
        local kimg="$ROW_DIR/kernel" dir="$ROW_DIR/volume" log="" why="" rec floor installed crashed counts1="" lastlog taken=""
        local raised="[TOPO] topology counter floor raised 0 -> 1"
        mkdir -p "$dir"
        topo_kernel "$isa" "$extra,CONFIG_OTA_BOOT_GOOD_DELAY_S=5" "$kimg" || { bad; echo "      $isa kernel (qemu$extra) did not build"; return; }
        if ! floor_volume "$isa" "$dir/bound.img" TOPO_COUNTER=1; then bad; echo "      the bound volume did not build"; rm -f "${kimg:?}"; return; fi
        mcopy -n -i "$dir/bound.img" ::CAPS.TOM "$dir/CAPS.TOM" 2>/dev/null
        sed 's/^priority = 17$/priority = 18/' "$dir/CAPS.TOM" >"$dir/CAPS.TAMPERED"
        if cmp -s "$dir/CAPS.TOM" "$dir/CAPS.TAMPERED"; then
            bad; echo "      the bound CAPS.TOM has no 'priority = 17' row to tamper with"; rm -f "$kimg"; return
        fi
        cp "$dir/bound.img" "$dir/boot1.img"
        topo_boot "$isa" "$kimg" "$dir/boot1.img" "$ROW_DIR/boot1.log" "$raised" 300
        counts1="$installed"
        if [ -n "$crashed" ]; then why="boot 1: kernel crashed"
        elif ! grep -aqF "[TOPO] source: signed /fat/CAPS.TOM" "$log"; then why="boot 1: the signed set was not installed"
        elif ! grep -aqF "tasks, from the signed files in" "$log"; then why="boot 1: not installed from the signed files"
        elif why="$(floor_rose "$log" "$raised")"; [ -n "$why" ]; then why="boot 1: $why"
        elif [ "$floor" != 1 ]; then why="boot 1: the topology floor on the image is '${floor:-absent}', not 1"
        elif [ "${rec%% *}" != 0 ]; then why="boot 1: SAFETY_TOPO_SOURCE records on the volume ($rec)"
        fi
        if [ -z "$why" ]; then
            cp "$dir/bound.img" "$dir/boot2.img"
            mcopy -o -i "$dir/boot2.img" "$dir/CAPS.TAMPERED" ::CAPS.TOM
            topo_boot "$isa" "$kimg" "$dir/boot2.img" "$ROW_DIR/boot2.log"
            [ -z "$crashed" ] && grep -aqF "[TOPO] source: signed /fat/CAPS.TOM" "$log" && taken=1
            if [ -n "$crashed" ]; then why="boot 2: kernel crashed"
            elif ! grep -aqF "[TOPO] REFUSED: the signed topology on the volume: Signature(Caps, InvalidSignature)" "$log"; then
                why="boot 2: the tampered CAPS.TOM was not refused by its signature"
            elif ! grep -aqF "tasks, from the built-in topology in" "$log"; then why="boot 2: the built-in topology was not installed"
            elif [ "$rec" != "1 2 0x31000000" ]; then why="boot 2: SAFETY_TOPO_SOURCE records on the volume are '$rec', not one fallback-invalid (2) with detail 0x31000000"
            elif [ -z "$counts1" ] || [ "$counts1" != "$installed" ]; then
                why="the signed set installed '$counts1' classes/tasks, the built-in topology '$installed'"
            fi
        fi
        rm -f "$kimg"
        if [ "$expect" = FAIL ]; then
            if [ -n "$taken" ]; then ok; echo "      canary red as it must: $why"; rm -rf "${dir:?}"; rm -f "${ROW_DIR:?}"/boot*.log
            else bad; echo "      the canary kernel did not take the tampered file: ${why:-it was refused}"
                 echo "      logs kept: $ROW_DIR/boot*.log"; fi
            return
        fi
        if [ -z "$why" ]; then
            ok; echo "      signed and built-in: ${counts1% *} classes, ${counts1#* } tasks; floor 0 -> 1; tampered refused, record $rec"
            rm -rf "${dir:?}"; rm -f "${ROW_DIR:?}"/boot*.log; return
        fi
        bad; echo "      $why"
        grep -a "\[TOPO\]\|\[OTA\] Boot" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/      /'
        echo "      logs kept: $ROW_DIR/boot*.log"
    }
    par_row toposign_row "topology: signed set, tampered refused"         rv  ""                         PASS
    par_row toposign_row "topology: tampered, verify skipped (canary)"    rv  ",topo-verify-skip-canary" FAIL
    par_row toposign_row "aarch64 topology: signed set, tampered refused" arm ""                         PASS
    par_row toposign_row "aarch64 topology: verify skipped (canary)"      arm ",topo-verify-skip-canary" FAIL

    # Boot the marked set with a required image absent, then restore both that
    # image and the older signed set on the same volume.
    early_floor_row() { # <label> <pass|canary>
        local label="$1" mode="$2" kimg="$ROW_DIR/kernel" disk="$ROW_DIR/volume.img"
        local AARCH64_CONFIG="$ROW_DIR/hardened.config" extra="" why=""
        local log rec floor installed crashed lastlog
        local -a topo_devices=(-device virtio-rng-device)
        printf "  %-26s" "${label}..."
        cat config/defconfigs/generic-sbc-aarch64-dev+qemu.config >"$AARCH64_CONFIG"
        printf '%s\n' CONFIG_SECURITY_HARDENED=y CONFIG_BOOT_SLOTS=y CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y \
            CONFIG_SAFE_MODE_SET_SIGNED_MINIMAL=y >>"$AARCH64_CONFIG"
        if ! logged env KCONFIG_CONFIG="$AARCH64_CONFIG" python3 -m olddefconfig ||
           ! grep -qx 'CONFIG_TOPOLOGY_EARLY_FLOOR=y' "$AARCH64_CONFIG" ||
           ! grep -qx 'CONFIG_BOOT_SLOTS=y' "$AARCH64_CONFIG" ||
           ! grep -qx 'CONFIG_SECURITY_HARDENED=y' "$AARCH64_CONFIG" ||
           ! grep -qx 'CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y' "$AARCH64_CONFIG" ||
           ! grep -qx 'CONFIG_SAFE_MODE_SET_SIGNED_MINIMAL=y' "$AARCH64_CONFIG"; then
            bad; echo "      the cell needs Hardened with early floor and boot slots"; return
        fi
        [ "$mode" != canary ] || extra=",early-floor-ignored-canary"
        topo_kernel arm "$extra" "$kimg" &&
            floor_volume arm "$disk" TOPO_COUNTER=1 TOPO_FLOOR_NOW=0 &&
            mcopy -n -i "$disk" ::CAPS.TOM "$ROW_DIR/CAPS.OLD" &&
            mcopy -n -i "$disk" ::CAPS.SIG "$ROW_DIR/SIG.OLD" &&
            mcopy -n -i "$disk" ::NAMESD.ELF "$ROW_DIR/NAMESD.ELF" &&
            floor_set arm "$disk" TOPO_COUNTER=2 TOPO_FLOOR_NOW=1 &&
            mdel -i "$disk" ::NAMESD.ELF ||
            { bad; echo "      could not prepare the two signed sets"; return; }

        local missing="[DRVLAUNCH] required image of NAMESD.ELF is missing: safe mode"
        topo_boot arm "$kimg" "$disk" "$ROW_DIR/boot1.log" "$missing" 300
        if [ -n "$crashed" ] || ! grep -aqF '(counter 2, floor 0)' "$log" ||
           ! grep -aqF "$missing" "$log" || grep -aqF '[OTA] Boot marked good' "$log"; then
            why="boot 1 did not install set 2 and stay unconfirmed for NAMESD"
        elif [ "$mode" = canary ]; then
            if [ "$floor" != 0 ] || ! grep -aqF '[TOPO] early-floor mark ignored:' "$log"; then
                why="boot 1 did not leave the early mark pending"
            fi
        elif [ "$floor" != 2 ] || ! grep -aqF 'raised at admission by the signed early-floor mark' "$log"; then
            why="boot 1 did not persist the signed floor before boot-good"
        fi
        if [ -z "$why" ]; then
            mcopy -o -i "$disk" "$ROW_DIR/CAPS.OLD" ::CAPS.TOM &&
                mcopy -o -i "$disk" "$ROW_DIR/SIG.OLD" ::CAPS.SIG &&
                mcopy -o -i "$disk" "$ROW_DIR/NAMESD.ELF" ::NAMESD.ELF ||
                { bad; echo "      could not restore set 1"; return; }
            if [ "$mode" = canary ]; then
                topo_boot arm "$kimg" "$disk" "$ROW_DIR/boot2.log"
                if [ -n "$crashed" ] || ! grep -aqF '(counter 1, floor 0)' "$log" ||
                   ! grep -aqF 'tasks, from the signed files in' "$log"; then
                    why="boot 2 did not accept the older set when the early mark was ignored"
                fi
            else
                topo_boot arm "$kimg" "$disk" "$ROW_DIR/boot2.log" '[TOPO] HALTED: no capability topology installed'
                if [ -n "$crashed" ] || [ "$floor" != 2 ] ||
                   ! grep -aqF '[TOPO] REFUSED: the signed topology on the volume: Replay { counter: 1, floor: 2 }' "$log" ||
                   ! grep -aqF '[TOPO] HALTED: no capability topology installed' "$log" ||
                   [ -n "$installed" ]; then
                    why="boot 2 did not halt on replay of set 1"
                fi
            fi
        fi
        if [ -n "$why" ]; then bad; echo "      $why; logs kept: $ROW_DIR/boot*.log"; return; fi
        ok; rm -f "$kimg" "$disk" "$ROW_DIR"/boot*.log
    }
    par_row -s early_floor_row "topology: Hardened persists the early floor (arm)" pass
    par_row -s early_floor_row "topology: Hardened early floor ignored canary (arm)" canary

    # The RTC sets the clock before the topology is in; a program then reads TAI with the leap seconds of the signed [clock] row.
    boot_tai_row() { # <label> <isa: rv|arm|x86>
        local label="$1" isa="$2" base kimg="$ROW_DIR/kernel" disk="$ROW_DIR/tai.img" caps="$ROW_DIR/CAPS.TOM"
        local log="" rec floor installed crashed lastlog
        printf "  %-26s" "$label..."
        case "$isa" in
            rv) base="$AZOS_OUT/build/disk-abitest.img" ;;
            arm) base="$AZOS_OUT/build/disk-aarch64-abitest.img" ;;
            x86) base="$AZOS_OUT/build/disk-x86_64-abitest.img" ;;
        esac
        topo_kernel "$isa" "" "$kimg" || { bad; echo "      $isa kernel did not build"; return; }
        row_disk "$base" "$disk" && floor_set "$isa" "$disk" TOPO_COUNTER=1 && mcopy -n -i "$disk" ::CAPS.TOM "$caps" \
            || { bad; echo "      the signed volume did not build"; return; }
        awk -v row='leaps = ["1483228800:37"]' '/^leaps = /{next} /^\[clock\]$/{print; print row; found=1; next} {print}
             END{if (!found) print "\n[clock]\n" row}' "$caps" >"$caps.new"
        : >"$ROW_DIR/TAI.TST"
        python3 tools/sign/gen_config_sig.py "$caps.new" --priv tools/keys/test_priv.bin --out "$ROW_DIR/CAPS.SIG" >/dev/null \
            && mcopy -o -i "$disk" "$caps.new" ::CAPS.TOM && mcopy -o -i "$disk" "$ROW_DIR/CAPS.SIG" ::CAPS.SIG \
            && mcopy -o -i "$disk" "$ROW_DIR/TAI.TST" ::TAI.TST || { bad; echo "      the leap table was not signed"; return; }
        topo_boot "$isa" "$kimg" "$disk" "$ROW_DIR/boot.log" "[ABITEST] ALL PASSED"
        if [ -z "$crashed" ] && grep -aqE '\[RTC\].*the wall clock starts there' "$log" \
            && grep -aqF '[TOPO] source: signed /fat/CAPS.TOM' "$log" \
            && grep -aqE 'ok +TAI is UTC and 37 seconds' "$log" && grep -aqF '[ABITEST] ALL PASSED' "$log"; then ok; return; fi
        bad; echo "      no RTC seed, no signed table, or TAI without its seconds; log kept: $log"
    }
    par_row boot_tai_row "abitest: TAI after an early seed (rv)"  rv
    par_row boot_tai_row "abitest: TAI after an early seed (arm)" arm
    par_row boot_tai_row "abitest: TAI after an early seed (x86)" x86

    # ── topology: anti-replay — the binding in the signed CAPS.TOM ──
    #
    # One signature covers both files; CAPS.TOM binds SCHED.TOM's hash, the
    # device id and a counter. Each mode boots files that are validly signed
    # and refused for one binding reason only, and reads the reason back from
    # the console AND from the SAFETY_TOPO_SOURCE record's detail:
    #   replay: counter 2 boots, the boot is confirmed and raises the floor
    #           0 -> 2 (read back off the image); then the counter-1 CAPS.TOM + CAPS.SIG (validly signed
    #           for this device) on the same volume: REFUSED Replay { counter:
    #           1, floor: 2 }, detail 0x91000001, the floor still 2;
    #   sched:  SCHED.TOM swapped for a well-formed one with one class's
    #           time slice changed: REFUSED SchedHashMismatch, 0x72000000;
    #   device: a set bound to another device id: REFUSED WrongDevice,
    #           0x81000000;
    #   floor:  the floor record damaged (one byte of its magic): REFUSED
    #           FloorUnreadable, 0xf0000000, on a kernel with Kconfig
    #           TOPOLOGY_FLOOR_REFUSE_UNREADABLE; its canary is the General
    #           default, where the same set installs.
    # Every refusal falls back to the built-in topology with one record,
    # action 2. Canaries: `topo-replay-canary`, `topo-sched-hash-canary`,
    # `topo-device-canary` each skip the one check. A canary row is green
    # only when the file it is about was installed, for `replay` over a floor of 2.
    toposign_bind_row() { # <label> <isa: rv|arm|x86> <mode: replay|sched|device|floor> <extra features> <expect: PASS|FAIL>
        local label="$1" isa="$2" mode="$3" extra="$4" expect="$5"
        printf "  %-26s" "${label}..."
        local kimg dir log="" why="" rec floor installed crashed want lastlog judged="" sel="$extra"
        kimg="$ROW_DIR/kernel"; dir="$ROW_DIR/volume"
        mkdir -p "$dir"
        # Only the replay needs a confirmed boot; the others share the plain kernel.
        [ "$mode" = replay ] && sel="$extra,CONFIG_OTA_BOOT_GOOD_DELAY_S=5"
        topo_kernel "$isa" "$sel" "$kimg" || { bad; echo "      $isa kernel (qemu$extra) did not build"; return; }
        case "$mode" in
        replay)
            want="Replay { counter: 1, floor: 2 }|1 2 0x91000001"
            # The counter-1 pair for this image's device, then the image bound at 2.
            if ! floor_volume "$isa" "$dir/old.img" TOPO_COUNTER=1; then bad; echo "      topo-volume (counter 1) failed"; return; fi
            mcopy -n -i "$dir/old.img" ::CAPS.TOM "$dir/CAPS.OLD" && mcopy -n -i "$dir/old.img" ::CAPS.SIG "$dir/SIG.OLD"
            cp "$dir/old.img" "$dir/vol.img"
            if ! floor_set "$isa" "$dir/vol.img" TOPO_COUNTER=2; then
                bad; echo "      topo-volume (counter 2) failed"; return
            fi
            topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot1.log" "[TOPO] topology counter floor raised 0 -> 2" 300
            if [ -n "$crashed" ]; then why="boot 1: kernel crashed"
            elif ! grep -aqF "tasks, from the signed files in" "$log"; then why="boot 1: the counter-2 set was not installed"
            elif why="$(floor_rose "$log" "[TOPO] topology counter floor raised 0 -> 2")"; [ -n "$why" ]; then why="boot 1: $why"
            elif [ "$floor" != 2 ]; then why="boot 1: the floor on the image is '${floor:-absent}', not 2"
            fi
            if [ -z "$why" ]; then
                mcopy -o -i "$dir/vol.img" "$dir/CAPS.OLD" ::CAPS.TOM && mcopy -o -i "$dir/vol.img" "$dir/SIG.OLD" ::CAPS.SIG
                topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot2.log"
                [ "$floor" = 2 ] || why="boot 2 moved the floor to '${floor:-absent}'"
            fi ;;
        sched)
            want="SchedHashMismatch|1 2 0x72000000"
            if ! topo_prep "$isa" "$dir/vol.img"; then bad; echo "      make topo-volume failed"; return; fi
            mcopy -n -i "$dir/vol.img" ::SCHED.TOM "$dir/SCHED.TOM"
            awk '!d && /^time_slice_ms = /{sub(/= /, "= 1"); d = 1} {print}' "$dir/SCHED.TOM" >"$dir/SCHED.SWAP"
            if cmp -s "$dir/SCHED.TOM" "$dir/SCHED.SWAP"; then bad; echo "      could not change SCHED.TOM"; return; fi
            mcopy -o -i "$dir/vol.img" "$dir/SCHED.SWAP" ::SCHED.TOM
            topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot2.log" ;;
        device)
            want="WrongDevice|1 2 0x81000000"
            if ! topo_prep "$isa" "$dir/vol.img" TOPO_DEVICE=0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e; then
                bad; echo "      make topo-volume failed"; return
            fi
            topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot2.log" ;;
        floor)
            want="FloorUnreadable|1 2 0xf0000000"
            if ! topo_prep "$isa" "$dir/vol.img"; then bad; echo "      make topo-volume failed"; return; fi
            if ! python3 "$REPO_ROOT/tools/sign/device_provision.py" "$dir/vol.img" --set-topo-floor 1 >/dev/null \
                || ! python3 -c "import sys; f = open(sys.argv[1], 'r+b'); f.seek(-5 * 512, 2); assert f.read(4) == b'KTPF'; f.seek(-5 * 512, 2); f.write(b'X')" "$dir/vol.img"; then
                bad; echo "      could not damage the floor record"; return
            fi
            topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot2.log" ;;
        esac
        if [ -z "$why" ]; then
            judged=1
            if [ -n "$crashed" ]; then why="kernel crashed"; judged=""
            elif [ "$mode" = floor ] && ! grep -aqF "[TOPO] topology counter floor unreadable" "$log"; then why="the boot did not say the floor is unreadable"
            elif ! grep -aqF "[TOPO] REFUSED: the signed topology on the volume: ${want%%|*}" "$log"; then
                why="not refused as ${want%%|*}"
            elif ! grep -aqF "tasks, from the built-in topology in" "$log"; then why="the built-in topology was not installed"
            elif [ "$rec" != "${want#*|}" ]; then why="SAFETY_TOPO_SOURCE records on the volume are '$rec', not '${want#*|}'"
            fi
        fi
        rm -f "$kimg"
        if [ "$expect" = FAIL ]; then
            if [ -n "$judged" ] && grep -aqF "[TOPO] source: signed /fat/CAPS.TOM" "$log" \
                && { [ "$mode" != replay ] || grep -aqF "(counter 1, floor 2)" "$log"; }; then
                 ok; echo "      canary red as it must: $why"; rm -rf "${dir:?}"; rm -f "${ROW_DIR:?}"/boot*.log
            else bad; echo "      the canary kernel did not take the file: ${why:-it was refused}"
                 echo "      logs kept: $ROW_DIR/boot*.log"; fi
            return
        fi
        if [ -z "$why" ]; then
            ok; echo "      refused as ${want%%|*}, record ${want#*|}"
            rm -rf "${dir:?}"; rm -f "${ROW_DIR:?}"/boot*.log; return
        fi
        bad; echo "      $why"
        grep -a "\[TOPO\]\|\[OTA\] Boot" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/      /'
        echo "      logs kept: $ROW_DIR/boot*.log"
    }
    par_row toposign_bind_row "topology: replay refused"                rv  replay ""                        PASS
    par_row toposign_bind_row "topology: replay, floor skipped (canary)" rv replay ",topo-replay-canary"     FAIL
    local floor_isa
    for floor_isa in rv arm; do
        par_row toposign_bind_row "topology: unreadable floor refused ($floor_isa)" "$floor_isa" floor ",CONFIG_TOPOLOGY_FLOOR_REFUSE_UNREADABLE=y" PASS
        par_row toposign_bind_row "topology: unreadable floor taken as 0 (canary, $floor_isa)" "$floor_isa" floor "" FAIL
    done
} # gate rows

# gate-slot: toposign_row 30
gate_rows_topology_wrong_device_refused() {
    par_row toposign_bind_row "topology: wrong device refused"          rv  device ""                        PASS
    par_row toposign_bind_row "topology: device skipped (canary)"       rv  device ",topo-device-canary"     FAIL
    par_row toposign_bind_row "aarch64 topology: replay refused"        arm replay ""                        PASS
    par_row toposign_bind_row "aarch64 topology: replay (canary)"       arm replay ",topo-replay-canary"     FAIL
    par_row toposign_bind_row "x86_64 topology: replay refused"         x86 replay ""                        PASS
    par_row toposign_bind_row "x86_64 topology: replay (canary)"        x86 replay ",topo-replay-canary"     FAIL

    # ── topology: where a row's image is, and what a missing one does ──
    #
    # One signed set per boot, a row the component manager starts chosen from it
    # (tools/gate/rows/topology.d/row_edit.py; the row fails loudly when the set has none), the file
    # on the volume changed, the set signed again with the test key. The boot is judged from the
    # kernel's own lines, up to the one that starts the manager; a boot that never reaches it is
    # red, so a line that is absent is only read when the lines that must be there are.
    #   present:  nothing changed: no row is "not on this volume" (the control of the next two);
    #   missing:  the image is deleted: the row is "not on this volume" and the build says what it
    #             does about a required image (kernel/src/boot/launch.rs `image_missing`);
    #   waits:    the same, with `install = "deferred"` and a filler nobody is: the row "waits for
    #             its image" and the build's reaction to a required image is NOT taken;
    #   path:     the image moved to /fat/ALT/ and the row says `image = "/fat/ALT/NAME"`: it is
    #             on the volume. Canary `launch-fat-only-canary` reads /fat/NAME again: red.
    # Canaries of the launcher itself: `launch-missing-ignored-canary` takes a missing image for a present
    # one (no reaction: `missing` red); `launch-deferred-required-canary` takes a deferred row for a required
    # one (the reaction is taken, no wait: `waits` red).
    # A volume other than the FAT one, and the symlink refusal, need a VFS mount the
    # boot does not make before the manager starts: not judged here.
    imgrow_row() { # <label> <isa: rv|arm> <mode: present|missing|waits|path> <extra features> <expect: PASS|FAIL>
        local label="$1" isa="$2" mode="$3" extra="$4" expect="$5"
        printf "  %-26s" "${label}..."
        local kimg dir log why="" rec floor installed crashed lastlog victim ed="tools/gate/rows/topology.d/row_edit.py"
        kimg="$ROW_DIR/kernel"; dir="$ROW_DIR/volume"
        mkdir -p "$dir"
        topo_kernel "$isa" "$extra" "$kimg" || { bad; echo "      $isa kernel (qemu$extra) did not build"; return; }
        if ! topo_prep "$isa" "$dir/vol.img"; then bad; echo "      make topo-volume failed"; rm -f "$kimg"; return; fi
        if [ "$mode" != present ]; then
            mcopy -n -i "$dir/vol.img" ::CAPS.TOM "$dir/CAPS.TOM" || { bad; echo "      no CAPS.TOM on the bound volume"; rm -f "$kimg"; return; }
            victim="$(python3 "$ed" pick "$dir/CAPS.TOM" --have $(mdir -b -i "$dir/vol.img" :: 2>/dev/null | sed 's|.*/||'))" ||
                { bad; echo "      the bound set has no row whose image is on the volume and that may lose it"; rm -f "$kimg"; return; }
            case "$mode" in
            missing) mdel -i "$dir/vol.img" "::$victim" ;;
            waits)   mdel -i "$dir/vol.img" "::$victim"
                     python3 "$ed" edit "$dir/CAPS.TOM" "$victim" deferred "$dir/CAPS.NEW" ;;
            path)    mcopy -n -i "$dir/vol.img" "::$victim" "$dir/IMAGE.ELF" && mmd -i "$dir/vol.img" ::ALT &&
                     mcopy -i "$dir/vol.img" "$dir/IMAGE.ELF" "::ALT/$victim" && mdel -i "$dir/vol.img" "::$victim"
                     python3 "$ed" edit "$dir/CAPS.TOM" "$victim" path "$dir/CAPS.NEW" ;;
            esac || { bad; echo "      could not change the volume for $victim"; rm -f "$kimg"; return; }
            if [ -f "$dir/CAPS.NEW" ]; then
                python3 tools/sign/gen_config_sig.py "$dir/CAPS.NEW" --priv tools/keys/test_priv.bin --out "$dir/CAPS.NEWSIG" &&
                    mcopy -o -i "$dir/vol.img" "$dir/CAPS.NEW" ::CAPS.TOM && mcopy -o -i "$dir/vol.img" "$dir/CAPS.NEWSIG" ::CAPS.SIG ||
                    { bad; echo "      could not sign the changed set"; rm -f "$kimg"; return; }
            fi
        fi
        topo_boot "$isa" "$kimg" "$dir/vol.img" "$ROW_DIR/boot.log" "[DRVLAUNCH] COMPMGR.ELF started tid="
        rm -f "$kimg"
        local gone="is not on this volume -- the component manager does not start it"
        if [ -n "$crashed" ]; then why="the kernel crashed"
        elif ! grep -aqF "[TOPO] source: signed /fat/CAPS.TOM" "$log"; then why="the signed set was not the one installed"
        elif ! grep -aqF "[DRVLAUNCH] COMPMGR.ELF started tid=" "$log"; then why="the boot never started the component manager"
        else
            case "$mode" in
            present) grep -aqF "$gone" "$log" && why="a row is not on the volume of an unchanged set" ;;
            missing) grep -aqF "[DRVLAUNCH] $victim $gone" "$log" || why="$victim is gone and the launch did not say so"
                     grep -aqE "required image of $victim is missing" "$log" || why="${why:+$why; }no reaction to the missing required image" ;;
            waits)   grep -aqF "[DRVLAUNCH] $victim waits for its image (install = deferred)" "$log" || why="$victim is deferred and did not wait"
                     ! grep -aqE "required image of $victim is missing" "$log" || why="${why:+$why; }the deferred row was taken for a required one" ;;
            path)    grep -aqF "[DRVLAUNCH] $victim $gone" "$log" && why="$victim is under its declared path and was looked for under /fat/" ;;
            esac
        fi
        if [ "$expect" = FAIL ]; then
            if [ -n "$why" ]; then ok; echo "      canary red as it must: $why"; rm -rf "${dir:?}"; rm -f "${log:?}"
            else bad; echo "      the canary kernel behaved as the real one: the row does not discriminate"
                 echo "      log kept: $log"; fi
            return
        fi
        if [ -z "$why" ]; then ok; rm -rf "${dir:?}"; rm -f "${log:?}"; return; fi
        bad; echo "      $why"
        grep -a "\[DRVLAUNCH\]" "$log" | tr -d '\r' | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par_row imgrow_row "topology: image present"                    rv  present ""                          PASS
    par_row imgrow_row "topology: image missing"                    rv  missing ""                          PASS
    par_row imgrow_row "topology: deferred image waits"             rv  waits   ""                          PASS
    par_row imgrow_row "topology: image path off /fat"              rv  path    ""                          PASS
    par_row imgrow_row "topology: image path (canary)"              rv  path    ",launch-fat-only-canary"   FAIL
    par_row imgrow_row "topology: missing image ignored (canary)"   rv  missing ",launch-missing-ignored-canary" FAIL
    par_row imgrow_row "topology: deferred as required (canary)"    rv  waits   ",launch-deferred-required-canary" FAIL
    par_row imgrow_row "aarch64 topology: image present"            arm present ""                          PASS
    par_row imgrow_row "aarch64 topology: image missing"            arm missing ""                          PASS
    par_row imgrow_row "aarch64 topology: deferred image waits"     arm waits   ""                          PASS
    par_row imgrow_row "aarch64 topology: image path off /fat"      arm path    ""                          PASS
    par_row imgrow_row "aarch64 topology: image path (canary)"      arm path    ",launch-fat-only-canary"   FAIL
    par_row imgrow_row "aarch64 topology: missing image (canary)"   arm missing ",launch-missing-ignored-canary" FAIL
    par_row imgrow_row "aarch64 topology: deferred (canary)"        arm waits   ",launch-deferred-required-canary" FAIL

    # A deferred row of the signed set that its package fills runs, and the apply counts the row it
    # filled (a package that only fills adds no row); with a filler no package is, the row waits
    # and the probe never runs. The probe (ABICHILD.ELF with no argument) reads the entropy pool through the grant of
    # its row; the same package under a signer whose warrants do not cover that grant is refused, and its row waits.
    # Fixture: tools/gate/package_row_disk.sh.
    filled_row() { # <label> <isa: rv|arm|x86> <mode: fill|bad-filler|unwarranted>
        local label="$1" isa="$2" mode="$3" log="" why="" rec floor installed crashed lastlog
        local base="$ROW_DIR/package-row" name src elf stop="[abichild] entropy: two draws read, and they differ"
        local -a topo_devices=(-device virtio-rng-device)
        printf "  %-26s" "${label}..."
        name="$(floor_isa "$isa")"
        case "$isa" in
            rv) src="$AZOS_OUT/build/disk-drv.img"; elf="$AZOS_OUT/build/abichild.elf" ;;
            arm) src="$AZOS_OUT/build/disk-aarch64-drv.img"; elf="$AZOS_OUT/build/$name/abichild.elf" ;;
            x86) src="$AZOS_OUT/build/disk-x86_64.img"; elf="$AZOS_OUT/build/$name/abichild.elf" ;;
        esac
        [ "$mode" = fill ] || stop="[DRVLAUNCH] ROWPROBE.ELF waits for its image (install = deferred)"
        floor_kernel "$isa" "" "$base.kernel" || { bad; echo "      the $name kernel did not build"; return; }
        if ! { row_disk "$src" "$base.fat" && floor_set "$isa" "$base.fat"; }; then
            bad; echo "      make topo-volume failed"; return
        fi
        bash tools/gate/package_row_disk.sh "$elf" "$base.fat" "$base.img" "$mode" >"$base.fixture.log" 2>&1 ||
            { bad; echo "      no package volume: $base.fixture.log"; return; }
        rm -f "${base:?}.fat"
        topo_boot "$isa" "$base.kernel" "$base.img" "$ROW_DIR/boot.log" "$stop" 150
        rm -f "${base:?}.img" "${base:?}.kernel" "${base:?}.kernel.features"
        if [ -n "$crashed" ]; then why="the kernel crashed"
        elif ! grep -aqF "$stop" "$log"; then why="no line '$stop'"
        elif [ "$mode" = fill ]; then
            grep -aqF '[PKG] 1 package(s) applied: 1 row(s) merged into the topology (in deferred rows)' "$log" || why="the apply did not count the row it filled"
            ! grep -aqF 'ROWPROBE.ELF waits for its image' "$log" || why="${why:+$why; }the filled row waited"
        elif grep -aqE '\[compmgr\] start ROWPROBE\.ELF|\[abichild\]' "$log"; then why="the row no package fills started"
        fi
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; else bad; echo "      $why; log kept: $log"; fi
    }
    par_row filled_row "riscv64: filled row runs" rv fill
    par_row filled_row "riscv64: unfilled row waits" rv bad-filler
    par_row filled_row "riscv64: unwarranted row waits" rv unwarranted
    par_row filled_row "aarch64: filled row runs" arm fill
    par_row filled_row "aarch64: unfilled row waits" arm bad-filler
    par_row filled_row "aarch64: unwarranted row waits" arm unwarranted
    par_row filled_row "x86_64: filled row runs" x86 fill
    par_row filled_row "x86_64: unfilled row waits" x86 bad-filler
    par_row filled_row "x86_64: unwarranted row waits" x86 unwarranted
} # gate rows

# gate-slot: toposign_row 50
gate_rows_aarch64_topology_wrong_device() {
    par_row toposign_bind_row "aarch64 topology: wrong device"          arm device ""                        PASS
    par_row toposign_bind_row "aarch64 topology: device (canary)"       arm device ",topo-device-canary"     FAIL

    # ── topology: SIGNED_REQUIRED halts without the set ──────────
    #
    # A kernel built with CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED boots the
    # plain disk (no CAPS.TOM/SCHED.TOM): the REFUSED line naming the policy,
    # one durable SAFETY_TOPO_SOURCE record with action 3 (halt missing), the
    # HALTED line as the last line of the boot, and no topology installed
    # (no task, no scheduler: nothing after the halt). Its own .config, as
    # rt7_row builds the panic policies.
    toposign_required_row() { # <label> <isa: rv|arm>
        local label="$1" isa="$2"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug defc base cfg kimg img log why="" pid i rec last
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        defc="$GATE_DEFC_RV"; base=$AZOS_OUT/build/disk.img
        [ "$isa" = arm ] && { defc="$GATE_DEFC_A64"; base=$AZOS_OUT/build/disk-aarch64.img; }
        cfg="$(cd "$CI_LOG_DIR" && pwd)/${slug}.config"
        kimg="$CI_LOG_DIR/${slug}-kernel"; img="$CI_LOG_DIR/${slug}.img"; log="$CI_LOG_DIR/${slug}.log"
        rm -f "$log" "$img" "$kimg"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
        printf '# CONFIG_TOPOLOGY_SOURCE_BUILTIN is not set\n# CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN is not set\nCONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y\n' >>"$cfg"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || { bad; echo "      olddefconfig failed on $cfg"; return; }
        grep -q '^CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y$' "$cfg" \
            || { bad; echo "      $cfg does not carry CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y"; return; }
        if [ "$isa" = rv ]; then
            KCONFIG_CONFIG="$cfg" logged kbuild "qemu" || { bad; echo "      riscv64 SIGNED_REQUIRED kernel did not build"; return; }
            cp "$KERNEL" "$kimg"
        else
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 SIGNED_REQUIRED kernel did not build"; return; }
            cp "$A64_IMG" "$kimg"
        fi
        # From scratch: the record is read back off LOG00000.BIN, and an
        # image an earlier boot wrote (`make` calls it up to date) holds that
        # session's file there (`rt_watchdog_record_row`).
        row_disk "$base" "$img"
        if [ "$isa" = rv ]; then
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
                -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
        else
            par_ready
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
        fi
        pid=$!; i=0
        while [ "$i" -lt 240 ]; do
            grep -aqF "[TOPO] HALTED" "$log" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled|\[TOPO\] Topology installed" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 4   # a boot that went on past the halt would print in this time
        kill "$pid" 2>/dev/null; sleep 1; kill -0 "$pid" 2>/dev/null && kill -9 "$pid"; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        rec="0 0"
        if mcopy -n -i "$img" ::LOG/LOG00000.BIN "$img.rec" 2>/dev/null; then
            rec="$(python3 - "$img.rec" <<'PY'
import sys
b = open(sys.argv[1], 'rb').read()
acts = [b[o + 13] for o in range(16, len(b) - 31, 32) if b[o + 8] == 0x03 and b[o + 12] == 0x1A]
print(len(acts), acts[-1] if acts else 0)
PY
)"
        fi
        rm -f "$img" "$img.rec"
        last="$(tr -d '\r' <"$log" | grep -av '^qemu-system-\|^[[:space:]]*$' | sed -n '$p')"
        if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log"; then why="kernel crashed"
        elif ! grep -aqF "[TOPO] REFUSED: no signed topology on the volume and TOPOLOGY_SOURCE_SIGNED_REQUIRED" "$log"; then why="no refusal naming SIGNED_REQUIRED"
        elif grep -aqF "[TOPO] Topology installed" "$log"; then why="a topology was installed"
        elif [ "$rec" != "1 3" ]; then why="SAFETY_TOPO_SOURCE records on the volume are '$rec', not one halt-missing (3)"
        elif [ "$last" != "[TOPO] HALTED: no capability topology installed — the boot stops here" ]; then
            why="the boot went on past the halt; last line: $last"
        fi
        if [ -z "$why" ]; then ok; echo "      halted before any task, record action 3"; rm -f "$log" "$cfg"; return; fi
        bad; echo "      $why"
        grep -a "\[TOPO\]" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par_row toposign_required_row "topology: SIGNED_REQUIRED halts"         rv
    par_row toposign_required_row "aarch64 topology: SIGNED_REQUIRED halts" arm

    # ── topology: from Separation up QEMU needs the signed set ──────
    #
    # The posture's default first: the gate's QEMU configuration with
    # SECURITY_SEPARATION_STATIC expands to TOPOLOGY_SOURCE_SIGNED_REQUIRED, and
    # with the posture it has, to signed-or-built-in. Then a kernel of that
    # source (the rest of the posture is not this row's) boots a volume
    # `make topo-volume` signed with the test key, as `make build` signs the
    # system volume of such a configuration: intact, the set is installed and
    # nothing halts; with one byte of CAPS.TOM changed, the REFUSED line, one
    # SAFETY_TOPO_SOURCE record with action 4 (halt invalid), the HALTED line
    # and no topology.
    toposign_separation_row() { # <label> <isa: rv|arm> <intact|altered>
        local label="$1" isa="$2" mode="$3"
        printf "  %-26s" "${label}..."
        local defc pcfg cfg kimg img log why="" rec floor installed crashed lastlog
        defc="$GATE_DEFC_RV"; [ "$isa" = arm ] && defc="$GATE_DEFC_A64"
        mkdir -p "$ROW_DIR"
        pcfg="$(cd "$ROW_DIR" && pwd)/posture.config"; cfg="$(cd "$ROW_DIR" && pwd)/required.config"
        kimg="$ROW_DIR/kernel"; img="$ROW_DIR/volume.img"; log="$ROW_DIR/boot.log"
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$pcfg"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$pcfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || { bad; echo "      olddefconfig failed on $pcfg"; return; }
        grep -q '^CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y$' "$pcfg" && grep -q '^CONFIG_BOARD_QEMU=y$' "$pcfg" \
            && { bad; echo "      the gate's QEMU posture already requires the signed set: this row proves nothing"; return; }
        # From the defconfig again: the resolved file above names a topology source, and a named choice outlives a change of level.
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$pcfg"
        printf '# CONFIG_SECURITY_GENERAL is not set\n# CONFIG_SECURITY_HARDENED is not set\nCONFIG_SECURITY_SEPARATION_STATIC=y\n' >>"$pcfg"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$pcfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || { bad; echo "      olddefconfig failed on $pcfg (Separation)"; return; }
        grep -q '^CONFIG_SECURITY_SEPARATION_STATIC=y$' "$pcfg" && grep -q '^CONFIG_BOARD_QEMU=y$' "$pcfg" \
            || { bad; echo "      $pcfg is not a QEMU Separation configuration"; return; }
        grep -q '^CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y$' "$pcfg" \
            || { bad; echo "      QEMU under Separation does not default to TOPOLOGY_SOURCE_SIGNED_REQUIRED"; return; }
        cp "${REPO_ROOT}/config/defconfigs/${defc}.config" "$cfg"
        printf '# CONFIG_TOPOLOGY_SOURCE_BUILTIN is not set\n# CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN is not set\nCONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y\n' >>"$cfg"
        (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            || { bad; echo "      olddefconfig failed on $cfg"; return; }
        if [ "$isa" = rv ]; then
            KCONFIG_CONFIG="$cfg" logged kbuild "qemu" || { bad; echo "      riscv64 SIGNED_REQUIRED kernel did not build"; return; }
            cp "$KERNEL" "$kimg"
        else
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 SIGNED_REQUIRED kernel did not build"; return; }
            cp "$A64_IMG" "$kimg"
        fi
        if ! topo_prep "$isa" "$img" TOPO_KCONFIG_RISCV64="$cfg" TOPO_KCONFIG_AARCH64="$cfg"; then
            bad; echo "      make topo-volume failed"; rm -f "$kimg"; return
        fi
        if [ "$mode" = altered ]; then
            mcopy -n -i "$img" ::CAPS.TOM "$ROW_DIR/CAPS.TOM" && printf '#' >>"$ROW_DIR/CAPS.TOM" \
                && mcopy -o -i "$img" "$ROW_DIR/CAPS.TOM" ::CAPS.TOM \
                || { bad; echo "      could not change CAPS.TOM on the volume"; rm -f "$kimg"; return; }
        fi
        topo_boot "$isa" "$kimg" "$img" "$log" "[TOPO] Topology installed:"
        rm -f "$kimg"
        if [ -n "$crashed" ]; then why="kernel crashed"
        elif [ "$mode" = intact ]; then
            if grep -aqF "[TOPO] HALTED" "$log"; then why="the signed set did not boot"
            elif [ -z "$installed" ]; then why="no topology installed"
            elif ! grep -aF "[TOPO] Topology installed:" "$log" | grep -qF "from the signed files"; then why="the installed topology is not the signed one"
            fi
        else
            if grep -aqF "[TOPO] Topology installed" "$log"; then why="an altered set was installed or fell back"
            elif ! grep -aqF "[TOPO] REFUSED" "$log"; then why="no REFUSED line"
            elif ! grep -aqF "[TOPO] HALTED" "$log"; then why="the boot did not stop"
            elif [ "${rec%% *}" != 1 ] || [ "$(printf '%s' "$rec" | cut -d' ' -f2)" != 4 ]; then why="SAFETY_TOPO_SOURCE records '$rec', not one halt-invalid (4)"
            fi
        fi
        if [ -z "$why" ]; then ok; echo "      Separation on QEMU requires the set; $mode set: $([ "$mode" = intact ] && echo installed || echo halted, action 4)"; return; fi
        bad; echo "      $why"
        grep -a "\[TOPO\]" "$log" | tr -d '\r' | sed -n '1,4p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par_row toposign_separation_row "aarch64 topology: Separation signed set"    arm intact
    par_row toposign_separation_row "aarch64 topology: Separation altered halts" arm altered

    # `node_dh` answers a SPAWNED service only when `SYS_SPAWN_EX` recorded the image
    # measurement. rpcsrv (started by its row once RPC_PEER_NODE is set) prints its node key
    # before anything else can stop it; the canary kernel drops the record, so it refuses.
    spawned_node_key() { # spawned_node_key <label> <rv|arm> <ok|canary>
        local label="$1" isa="$2" mode="$3" cfg pid t0 feats=qemu want
        local log="$ROW_DIR/console.log" img="$ROW_DIR/volume.img" kimg="$ROW_DIR/kernel" seed="$ROW_DIR/seed"
        printf "  %-26s" "${label}..."
        if [ "$mode" = canary ]; then
            feats="qemu,azos_syscall/spawn-measure-skip-canary"; want="[rpcsrv] the kernel issues no node key"
        else
            want="[rpcsrv] node public key"
        fi
        if [ "$isa" = rv ]; then
            cfg="$(gate_config_plus rv "spawn-node-key-rv" CONFIG_USERSPACE_RPCSRV=y CONFIG_RPC_PEER_NODE=2)" || { bad; echo "      no config with RPC_PEER_NODE"; return; }
            KCONFIG_CONFIG="$cfg" kbuild "$feats" || { bad; echo "      riscv64 kernel did not build"; return; }
            cp "$KERNEL" "$kimg"
            row_disk "$AZOS_OUT/build/disk-sh.img" "$img"
        else
            cfg="$(gate_config_plus a64 "spawn-node-key-arm" CONFIG_USERSPACE_RPCSRV=y CONFIG_RPC_PEER_NODE=2)" || { bad; echo "      no config with RPC_PEER_NODE"; return; }
            AARCH64_CONFIG="$cfg" a64_kbuild "$feats" || { bad; echo "      aarch64 kernel did not build"; return; }
            cp "$A64_IMG" "$kimg"
            row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$img"
        fi
        dd if=/dev/urandom of="$seed" bs=32 count=1 2>/dev/null && python3 tools/sign/companion_pin_provision.py "$img" "$seed" >/dev/null \
            || { bad; echo "      could not write a board seed into the volume"; return; }
        rm -f "$seed"
        par_ready
        qemu_wait
        if [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 -device virtio-rng-device </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 -device virtio-rng-device </dev/null >"$log" 2>&1 &
        fi
        pid=$!; t0=$(date +%s)
        while kill -0 "$pid" 2>/dev/null && [ $(( $(date +%s) - t0 )) -lt 120 ]; do
            grep -aqF "$want" "$log" 2>/dev/null && break
            sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$img" "$kimg"
        if grep -aqF "$want" "$log"; then ok; rm -f "$log"; return; fi
        bad; echo "      '$want' never appeared; log kept: $log"
    }
    for isa in rv arm; do
        par_row spawned_node_key "rpcsrv: node_dh answers a spawned service ($isa)" "$isa" ok
        par_row spawned_node_key "rpcsrv: unmeasured spawn canary ($isa)" "$isa" canary
    done
} # gate rows

# gate-slot: sup_row 20
gate_rows_provision_floor_tools_test() {
host_job tools_test_row "crypto-ota: a damaged topology floor is written again" test_device_provision_floor.py
} # gate rows

# gate-slot: aarch64_ota_tampered_bundle_refused 10
gate_rows_aarch64_ota_update_to_another_kernel() {
a64_kbuild "qemu"
par "aarch64: OTA update to another kernel" ota_two_kernels_row aarch64
} # gate rows

# gate-slot: riscv64_ota_tampered_bundle_refused 10
gate_rows_riscv64_ota_update_to_another_kernel() {
kbuild "qemu"
par "riscv64: OTA update to another kernel" ota_two_kernels_row riscv64
} # gate rows
