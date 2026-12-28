# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: entseed_rotate_row 10
gate_rows_entseed_rotate_row() {
# (a) Two consecutive boots on the SAME volume, virtio-rng present: boot 1
# finds no record and PROVISIONS one; boot 2 reads that record, stirs it in
# without crediting it (another source already seeded the pool) and replaces
# it. The proof is on the volume, read from the host: the stored seed differs
# after each boot. The lines are the other half: boot 2's own says it mixed,
# and each says the rewrite was flushed.
# Canary (by hand, reverted): `entropy_seed_store` returns Ok(true)
# without writing -> both boots print "rewritten and flushed" and the host
# readback finds the same seed (here: `absent` after boot 1).
entseed_rotate_row() { # entseed_rotate_row <riscv64|aarch64>
    local isa="$1" label="$1: persisted seed rotates"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local l1="$CI_LOG_DIR/entseed-rotate-$isa-1.log" l2="$CI_LOG_DIR/entseed-rotate-$isa-2.log"
    local disk="$CI_LOG_DIR/entseed-rotate-$isa.img" dsrc stop
    rm -f "$l1" "$l2" "$disk"
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED)'; fi
    row_disk "$dsrc" "$disk"
    par_ready
    local h1 h2
    entseed_boot "$isa" "$disk" "$l1" yes "$stop" 120
    entseed_log_sane "$l1" "boot 1" || return
    h1="$(entseed_show "$disk")"
    entseed_boot "$isa" "$disk" "$l2" yes "$stop" 120
    entseed_log_sane "$l2" "boot 2" || return
    h2="$(entseed_show "$disk")"
    if ! grep -aqF "persisted seed: no valid record in reserved sector 1" "$l1" \
       || ! grep -aqF "persisted seed: rewritten and flushed" "$l1" \
       || [ "${h1%% *}" != valid ]; then
        bad; echo "      boot 1 did not provision a seed on a fresh volume (readback: '$h1'):"
        grep -a "ENTROPY\]" "$l1" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $l1 $l2"; return
    fi
    if ! grep -aqF "persisted seed: mixed 64 bytes, not credited (pool already seeded)" "$l2" \
       || ! grep -aqF "persisted seed: rewritten and flushed" "$l2"; then
        bad; echo "      boot 2 did not mix the seed boot 1 left and replace it:"
        grep -a "ENTROPY\]" "$l2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $l1 $l2"; return
    fi
    if [ "${h2%% *}" != valid ] || [ "$h1" = "$h2" ]; then
        bad; echo "      the stored seed did not change between the two boots:"
        echo "        after boot 1: $h1"; echo "        after boot 2: $h2"
        echo "      logs kept: $l1 $l2"; return
    fi
    ok; rm -f "$l1" "$l2" "$disk"
}

# (c) A board with no entropy device. Boot 0, no record: the pool stays
# unseeded, the sector is left alone, and the boot says so ("nothing honest to
# write"). Then the host provisions a seed. Boot 1: the seed is the only source,
# so it is credited, the pool seeds, the canary is drawn from it, and the seed
# is replaced. Boot 2: again, and the replacement is not the record boot 1 read.
# riscv64 also compares the canary fingerprint (its Phase 16 line); aarch64 has
# no such readback.
# Canary (by hand, reverted): `SeedLoad::Credited` reported but the
# credit flag forced false in `Pool::apply_persisted_seed` -> boot 1 prints
# "pool unseeded after load" and no canary line.
entseed_alone_row() { # entseed_alone_row <riscv64|aarch64>
    local isa="$1" label="$1: persisted seed seeds"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local l0="$CI_LOG_DIR/entseed-alone-$isa-0.log" l1="$CI_LOG_DIR/entseed-alone-$isa-1.log" l2="$CI_LOG_DIR/entseed-alone-$isa-2.log"
    local disk="$CI_LOG_DIR/entseed-alone-$isa.img" dsrc stop
    rm -f "$l0" "$l1" "$l2" "$disk"
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED|pool unseeded)'; fi
    row_disk "$dsrc" "$disk"
    par_ready

    entseed_boot "$isa" "$disk" "$l0" no "$stop" 120
    entseed_log_sane "$l0" "boot 0" || return
    if ! grep -aq "\[ENTROPY\] pool unseeded: no entropy device" "$l0" \
       || ! grep -aqF "persisted seed: pool unseeded — nothing honest to write; sector left as found" "$l0" \
       || [ "$(entseed_show "$disk")" != absent ]; then
        bad; echo "      boot 0 (no device, no record) did not leave the pool unseeded and the sector alone:"
        grep -a "ENTROPY\]" "$l0" | tr -d '\r' | sed 's/^/        /'
        echo "      readback: $(entseed_show "$disk")"; echo "      log kept: $l0"; return
    fi
    if grep -aqF "[SEC] Stack canary drawn from the entropy pool" "$l0"; then
        bad; echo "      boot 0 drew a canary from a pool nothing seeded"; echo "      log kept: $l0"; return
    fi

    python3 "$REPO_ROOT/tools/sign/seed_provision.py" "$disk" >/dev/null || { bad; echo "      could not provision $disk"; return; }
    local p0 h1 h2 fp1 fp2
    p0="$(entseed_show "$disk")"
    entseed_boot "$isa" "$disk" "$l1" no "$stop" 120
    entseed_log_sane "$l1" "boot 1" || return
    h1="$(entseed_show "$disk")"
    entseed_boot "$isa" "$disk" "$l2" no "$stop" 120
    entseed_log_sane "$l2" "boot 2" || return
    h2="$(entseed_show "$disk")"
    local n
    for n in 1 2; do
        local lg="$CI_LOG_DIR/entseed-alone-$isa-$n.log"
        if ! grep -aq "\[ENTROPY\] pool unseeded: no entropy device" "$lg" \
           || ! grep -aqF "persisted seed: mixed 64 bytes, credited (no other source) — pool seeded" "$lg" \
           || ! grep -aqF "persisted seed: rewritten and flushed" "$lg" \
           || ! grep -aqF "[SEC] Stack canary drawn from the entropy pool" "$lg"; then
            bad; echo "      boot $n (provisioned seed, no device) did not seed the pool from the seed:"
            grep -a "ENTROPY\]\|Stack canary" "$lg" | tr -d '\r' | sed 's/^/        /'
            echo "      logs kept: $l0 $l1 $l2"; return
        fi
    done
    if [ "${h1%% *}" != valid ] || [ "${h2%% *}" != valid ] || [ "$p0" = "$h1" ] || [ "$h1" = "$h2" ]; then
        bad; echo "      the stored seed was not replaced at each boot:"
        echo "        provisioned: $p0"; echo "        after boot 1: $h1"; echo "        after boot 2: $h2"
        echo "      logs kept: $l0 $l1 $l2"; return
    fi
    if [ "$isa" = riscv64 ]; then
        fp1="$(grep -a "\[SEC\] Stack canary: from the entropy pool, fingerprint " "$l1" | sed -n 's/.*fingerprint \([0-9a-f]\{6\}\).*/\1/p' | sed -n 1p)"
        fp2="$(grep -a "\[SEC\] Stack canary: from the entropy pool, fingerprint " "$l2" | sed -n 's/.*fingerprint \([0-9a-f]\{6\}\).*/\1/p' | sed -n 1p)"
        if [ -z "$fp1" ] || [ -z "$fp2" ] || [ "$fp1" = "$fp2" ]; then
            bad; echo "      canary fingerprints '$fp1' and '$fp2' (must both exist and differ)"
            echo "      logs kept: $l0 $l1 $l2"; return
        fi
    fi
    ok; rm -f "$l0" "$l1" "$l2" "$disk"
}

# (b) Diskless boots are unchanged apart from one line each. With virtio-rng:
# pool seeded (48 bytes, the pinned figure) and the canary drawn. Without: the
# unseeded line, and no canary drawn. Both print the diskless persisted-seed line.
entseed_diskless_row() { # entseed_diskless_row <riscv64|aarch64>
    local isa="$1" label="$1: seed diskless unchanged"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local l1="$CI_LOG_DIR/entseed-diskless-$isa-rng.log" l2="$CI_LOG_DIR/entseed-diskless-$isa-norng.log" stop
    rm -f "$l1" "$l2"
    par_ready
    if [ "$isa" = riscv64 ]; then stop='Stack canary: '; else stop='WDT\] timer liveness ACTIVE'; fi
    entseed_boot "$isa" - "$l1" yes "$stop" 120
    entseed_log_sane "$l1" "rng boot" || return
    entseed_boot "$isa" - "$l2" no "$stop" 120
    entseed_log_sane "$l2" "no-rng boot" || return
    if ! grep -aqF "[ENTROPY] pool seeded: 48 bytes from virtio-rng" "$l1" \
       || ! grep -aqF "[ENTROPY] persisted seed: no block device — pool as before (diskless)" "$l1" \
       || ! grep -aqF "[SEC] Stack canary drawn from the entropy pool" "$l1"; then
        bad; echo "      diskless boot with virtio-rng changed:"
        grep -a "ENTROPY\]\|Stack canary" "$l1" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $l1 $l2"; return
    fi
    if ! grep -aq "\[ENTROPY\] pool unseeded: no entropy device" "$l2" \
       || ! grep -aqF "[ENTROPY] persisted seed: no block device — pool as before (diskless)" "$l2"; then
        bad; echo "      diskless boot without virtio-rng changed:"
        grep -a "ENTROPY\]" "$l2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $l1 $l2"; return
    fi
    if grep -aqF "[SEC] Stack canary drawn from the entropy pool" "$l2"; then
        bad; echo "      diskless boot without virtio-rng drew a canary from an unseeded pool"
        echo "      logs kept: $l1 $l2"; return
    fi
    ok; rm -f "$l1" "$l2"
}

# (d) An orderly reboot refreshes the seed. `orderly-reboot-smoke` calls
# `sys_reboot`'s handler 3 s into a boot of a fresh volume; `-no-reboot` makes
# QEMU exit on the reset. The seed the boot itself wrote is read from the host
# while the guest is still up, the seed after the exit is read again: they must
# differ, and neither may be absent. Anchored on the volume, not on a console
# line, because a line printed just before the reset can still sit in the
# console's defer buffer (see `orderly_reboot_row`).
# Canary (by hand, reverted): `entropy_seed_refresh_at_power_off` not
# called from the orderly hook -> the two readbacks are equal.
entseed_orderly_row() { # entseed_orderly_row <riscv64|aarch64>
    local isa="$1" label="$1: seed refreshed at reboot"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/entseed-orderly-$isa.log" disk="$CI_LOG_DIR/entseed-orderly-$isa.img" dsrc
    rm -f "$log" "$disk"
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; else dsrc=$AZOS_OUT/build/disk-aarch64.img; fi
    row_disk "$dsrc" "$disk"
    par_ready
    qemu_wait
    if [ "$isa" = riscv64 ]; then
        par_ready
        "$QEMU_RV" --no-zkr -machine virt -nographic -bios default -kernel "${ENTSEED_ORD_RV_KERNEL}" -no-reboot -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic -no-reboot \
            -kernel "${ENTSEED_ORD_A64_IMG}" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0 h1="" h2="" exited=no
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        if [ -z "$h1" ] && grep -aqF "persisted seed: rewritten and flushed" "$log" 2>/dev/null; then
            h1="$(entseed_show "$disk")"
        fi
        grep -aqE "!!! KERNEL PANIC !!!|ORDERLY\] FAIL|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    kill -0 "$pid" 2>/dev/null || exited=yes
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    h2="$(entseed_show "$disk")"
    entseed_log_sane "$log" "orderly boot" || return
    if [ "$exited" != yes ] || ! grep -aqF "[ORDERLY] smoke: sys_reboot" "$log" 2>/dev/null; then
        bad; echo "      the guest did not reach its orderly reboot (exited: $exited):"
        grep -a "ORDERLY\]\|ENTROPY\]" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if [ "${h1%% *}" != valid ] || [ "${h2%% *}" != valid ] || [ "$h1" = "$h2" ]; then
        bad; echo "      the seed did not change across the orderly reboot:"
        echo "        before the reboot: ${h1:-<never read>}"; echo "        after: $h2"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$disk"
}
} # gate rows

# gate-slot: blk_idle_row 10
gate_rows_blk_idle_row() {
blk_idle_row() { # blk_idle_row <riscv64|aarch64>
    local isa="$1" label="$1: blk: idle disk is no stall"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/blk-idle-$isa.log" disk="$CI_LOG_DIR/blk-idle-$isa.img" dsrc stop
    rm -f "$log" "$disk"
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED)'; fi
    row_disk "$dsrc" "$disk"
    par_ready
    entseed_boot "$isa" "$disk" "$log" yes 'the-boot-is-never-stopped-on-a-marker' "$BLK_IDLE_HALF_SECONDS"
    entseed_log_sane "$log" "idle boot" || return
    if ! grep -aqE "$stop" "$log" 2>/dev/null; then
        bad; echo "      the boot did not reach the end of its disk I/O: the row proves nothing"
        echo "      log kept: $log"; return
    fi
    local idle
    idle="$(sed -E -n "/$stop/,\$p" "$log" | grep -acE "guest did not run for")"
    if [ "$idle" != 0 ]; then
        bad; echo "      the driver said the guest did not run $idle time(s) after the boot's disk I/O was over:"
        sed -E -n "/$stop/,\$p" "$log" | grep -aE "guest did not run for" | tr -d '\r' | sed -n '1,4p' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$disk"
}
} # gate rows

# gate-slot: entseed_noheadroom_row 10
gate_rows_entseed_noheadroom_row() {
# (e) The seed is never written into filesystem data. An image built WITHOUT the
# tail headroom (the FAT32 volume is the whole medium) must be left alone: the
# kernel prints the one skip line and the last 8 sectors (inside the volume now), pre-filled with a
# marker, are byte-for-byte what they were. virtio-rng is present, so a rewrite
# would otherwise happen.
# Canary (by hand, reverted): the `seed_tail_check` verdict ignored in
# `install_entropy_seed` -> the skip line is absent and the marker is overwritten.
entseed_noheadroom_row() { # entseed_noheadroom_row <riscv64|aarch64>
    local isa="$1" label="$1: seed spares the filesystem"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/entseed-nohead-$isa.log" disk="$CI_LOG_DIR/entseed-nohead-$isa.img" dsrc stop
    rm -f "$log" "$disk"
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED|skipped)'; fi
    row_disk "$dsrc" "$disk"
    par_ready
    # Drop the 16 tail sectors (the volume now reaches the end of the medium) and
    # fill what is now the last 4 KiB with a marker the kernel must not touch.
    python3 - "$disk" <<'PY'
import sys
p = sys.argv[1]
with open(p, "r+b") as f:
    f.seek(0, 2); n = f.tell() - 16 * 512
    f.truncate(n); f.seek(n - 4096); f.write(b"\xa5" * 4096)
PY
    local before after
    before="$(tail -c 4096 "$disk" | shasum -a 256)"
    entseed_boot "$isa" "$disk" "$log" yes "$stop" 120
    after="$(tail -c 4096 "$disk" | shasum -a 256)"
    entseed_log_sane "$log" "no-headroom boot" || return
    if ! grep -aqF "persisted seed: skipped — reserved tail not usable (FilesystemReaches" "$log"; then
        bad; echo "      the kernel did not refuse a tail inside the filesystem:"
        grep -a "ENTROPY\]" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if [ "$before" != "$after" ]; then
        bad; echo "      the last 4 KiB of the medium changed although the kernel refused the tail"
        echo "      log kept: $log"; return
    fi
    ok; rm -f "$log" "$disk"
}

# (e) A GPT medium laid out to its end (owner batch 6): no reserved tail, the
# backup table is there, so the records live in the AzOS records
# partition. `build/disk-gpt.img` (tools/image/make_parted_disk.py --gpt) carries
# disk.img's FAT32 volume in partition 0 and disk.img's tail, the device
# record included, in the records partition. Two boots of one copy,
# virtio-rng present: boot 1 resolves the records partition with the backup
# GPT verified, reads the device record and provisions a seed; boot 2 reads
# that seed back from the partition and replaces it. On the host the seed is
# in the partition (seed_provision.py follows the GPT), it changed between
# the boots, and the last 33 sectors (backup array and header) are byte for
# byte as built.
# Canary (by hand, reverted): `reserved_tail::verdict` without its records
# partition arm -> boot 1 prints "reserved tail not usable (GptBackupReaches"
# and no records line.
entseed_gpt_row() { # entseed_gpt_row riscv64
    local isa="$1" label="$1: GPT records partition"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local l1="$CI_LOG_DIR/entseed-gpt-$isa-1.log" l2="$CI_LOG_DIR/entseed-gpt-$isa-2.log"
    local disk="$CI_LOG_DIR/entseed-gpt-$isa.img" dsrc=$AZOS_OUT/build/disk-gpt.img stop='Stack canary: '
    rm -f "$l1" "$l2" "$disk"
    row_disk "$dsrc" "$disk"
    par_ready
    local h1 h2 b0 b1 want
    b0="$(tail -c $((33 * 512)) "$disk" | shasum -a 256)"
    entseed_boot "$isa" "$disk" "$l1" yes "$stop" 120
    entseed_log_sane "$l1" "boot 1" || return
    h1="$(entseed_show "$disk")"
    entseed_boot "$isa" "$disk" "$l2" yes "$stop" 120
    entseed_log_sane "$l2" "boot 2" || return
    h2="$(entseed_show "$disk")"
    b1="$(tail -c $((33 * 512)) "$disk" | shasum -a 256)"
    for want in "[DISK] partitions: 2 (GPT)" \
                "[DISK] records: GPT partition 1 LBA " \
                "backup GPT verified" \
                "[CFG] device " \
                "persisted seed: no valid record in reserved sector 1" \
                "persisted seed: rewritten and flushed"; do
        if ! grep -aqF "$want" "$l1"; then
            bad; echo "      boot 1 missing: $want (readback: '$h1')"
            grep -aE "DISK\]|ENTROPY\]|CFG\]" "$l1" | tr -d '\r' | sed 's/^/        /'
            echo "      logs kept: $l1 $l2"; return
        fi
    done
    if [ "${h1%% *}" != valid ]; then
        bad; echo "      no seed in the records partition after boot 1 (readback: '$h1')"
        echo "      logs kept: $l1 $l2"; return
    fi
    if ! grep -aqF "persisted seed: mixed 64 bytes, not credited (pool already seeded)" "$l2" \
       || ! grep -aqF "persisted seed: rewritten and flushed" "$l2"; then
        bad; echo "      boot 2 did not read back and replace the seed boot 1 left:"
        grep -a "ENTROPY\]" "$l2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $l1 $l2"; return
    fi
    if [ "${h2%% *}" != valid ] || [ "$h1" = "$h2" ]; then
        bad; echo "      the stored seed did not change between the two boots:"
        echo "        after boot 1: $h1"; echo "        after boot 2: $h2"
        echo "      logs kept: $l1 $l2"; return
    fi
    if [ "$b0" != "$b1" ]; then
        bad; echo "      the backup GPT (last 33 sectors) changed across the boots"
        echo "      logs kept: $l1 $l2"; return
    fi
    ok; rm -f "$l1" "$l2" "$disk"
}
} # gate rows

# gate-slot: hyp_monitor_row 10
gate_rows_hyp_monitor_row() {
hyp_monitor_row() { # hyp_monitor_row <label> <select> <want: pass|canary> [markers...]
    local label="$1" sel="$2" want="$3"; shift 3
    printf "  %-26s" "${label}..."
    if [ "${HYP_MON_ROWS:-0}" != 1 ]; then skip_row; echo "skip (HYP_MON_ROWS=0)"; return; fi
    local log="$ROW_DIR/console.log"
    # The canary's blob variant (its own `--select` test hook names it).
    case "$sel" in
        *mmu-off*) hyp_mon_blob hyp-mmu-off-canary ;;
        *no-secondary-init*) hyp_mon_blob hyp-no-secondary-init-canary ;;
        *hole-mapped*) hyp_mon_blob hyp-hole-mapped-canary ;;
        *tsc-off*) hyp_mon_blob hyp-tsc-off-canary ;;
        *text-rw*) hyp_mon_blob hyp-text-rw-canary ;;
        *text-site-skip*) hyp_mon_blob hyp-text-site-skip-canary ;;
        *guard-skip*) hyp_mon_blob hyp-guard-skip-canary ;;
        *pin-off*) hyp_mon_blob hyp-pin-off-canary ;;
        *kdf-salt*) hyp_mon_blob hyp-kdf-salt-canary ;;
        *smmu-window*) hyp_mon_blob hyp-smmu-window-canary ;;
        *its-window*) hyp_mon_blob hyp-its-window-canary ;;
        *rd-open*) hyp_mon_blob hyp-rd-open-canary ;;
        *its-skip-mapti*) hyp_mon_blob hyp-its-skip-mapti-canary ;;
        *pt-pool-open*) hyp_mon_blob hyp-pt-pool-open-canary ;;
        *pt-check-skip*) hyp_mon_blob hyp-pt-check-skip-canary ;;
        *secondary-s2*) hyp_mon_blob hyp-secondary-s2-canary ;;
        *cpu-on-leak*) hyp_mon_blob hyp-cpu-on-leak-canary ;;
        *) hyp_mon_blob "" ;;
    esac || {
        local rc=$?
        bad; echo "      the monitor blob for $sel did not build (exit $rc)"
        return "$rc"
    }
    # A canary must build: "did not build" is its own failure (the third bucket),
    # never a canary that bit.
    if ! a64_kbuild "$sel"; then
        bad; echo "      the split kernel ($sel) did not build"; return
    fi
    local img="$ROW_DIR/kernel.img"
    cp "$A64_IMG" "$img" || { bad; echo "      could not copy the kernel image"; return; }
    par_ready
    # HYP_APPEND: the kernel command line (runtime canaries); HYP_WAIT: what ends the wait;
    # HYP_CPU: the -cpu model (cortex-a76 has no FEAT_FGT); HYP_MACHINE: the -M string (iommu=smmuv3);
    # HYP_QEMU: more QEMU options (-icount, -global).
    "$QEMU_A64" -M "${HYP_MACHINE:-virt,virtualization=on,gic-version=3}" -cpu "${HYP_CPU:-max,pauth=on}" -smp 4 -nographic \
        ${HYP_QEMU:-} -kernel "$img" ${HYP_APPEND:+-append "$HYP_APPEND"} >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        grep -aqE "${HYP_WAIT:-\[BOOT\] EL2: +monitor up}|KERNEL PANIC|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -f "$img"
    # A marker starting with `!` is one the canary must print (a canary that bites by
    # name, not by any crash); it is not looked for in a pass row.
    local missing="" seen_all=1
    for m in "$@"; do
        case "$m" in
            '!'*) [ "$want" = canary ] && { grep -aqF "${m#!}" "$log" 2>/dev/null || seen_all=0; } ;;
            *) grep -aqF "$m" "$log" 2>/dev/null || missing="$missing\n        $m" ;;
        esac
    done
    if [ "$want" = canary ]; then
        if [ -n "$missing" ] && [ "$seen_all" = 1 ]; then ok; rm -f "$log"
        elif [ -n "$missing" ]; then bad; echo "      the canary went red without printing its named failure — log kept: $log"
        else bad; echo "      canary did not bite: every marker still present — log kept: $log"; fi
        return
    fi
    if [ -n "$missing" ]; then
        bad; echo "      the split boot did not reach:"; printf "%b\n" "$missing"; echo "      log kept: $log"
    else ok; rm -f "$log"; fi
}
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 60
gate_rows_hyp_r4_text_write_faults_arm() {
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R4 text write faults (arm)" hyp_monitor_row "hyp: R4 text write faults (arm)" "hyp-lock-probe" pass \
    "[HYP] PROBE: writing kernel text" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R4 text-rw canary (arm)" hyp_monitor_row "hyp: R4 text-rw canary (arm)" "hyp-text-rw-canary,hyp-lock-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 80
gate_rows_hyp_r8_guarded_page_arm() {
# R8: a donated page cannot be donated twice, the image cannot be donated,
# both refusals are in the ring, `probe` reports `guarded`, and reading the
# donated page faults.
# Canary: the monitor does everything but the unmap, so the read succeeds.
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R8 guarded page (arm)" hyp_monitor_row "hyp: R8 guarded page (arm)" "hyp-guard-probe" pass \
    "[HYP] guard: the page is donated, a second donation and a page of text are refused" "[HYP] guard: the ring holds" \
    "[HYP] guard: reading the donated page (must fault)" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R8 guard-skip canary (arm)" hyp_monitor_row "hyp: R8 guard-skip canary (arm)" "hyp-guard-skip-canary,hyp-guard-probe" canary \
    "[FATAL] aarch64 kernel page fault"
# R8, the keystore root: a root installed through the keystore is handed to the
# monitor, which derives from it and returns what it derived; the kernel's HKDF
# on the same bytes agrees; a derive request over the root's own page is
# refused and recorded; and reading the root's page faults. Canaries: the
# monitor leaves the salt out (the keys differ), and the monitor does not unmap
# the donated page (the read succeeds).
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R8 keystore root vaulted (arm)" hyp_monitor_row "hyp: R8 keystore root vaulted (arm)" "hyp-key-root-probe" pass \
    "[HYP] keys: the monitor derives the key the kernel would" "[HYP] keys: a request over the root's own page is refused and recorded" \
    "[HYP] keys: reading the vaulted root (must fault)" "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_monitor_up_invariants_arm 100
gate_rows_hyp_r8_keystore_root_readable_canary_arm() {
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R8 keystore root readable canary (arm)" hyp_monitor_row "hyp: R8 keystore root readable canary (arm)" "hyp-guard-skip-canary,hyp-key-root-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_r10_smmu_owned_by_the_monitor_arm 10
gate_rows_hyp_r10_smmu_owned_by_the_monitor_arm() {
HYP_MACHINE="$R10_MACHINE" HYP_QEMU='-global arm-smmuv3.stage=nested' HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R10 smmu owned by the monitor (arm)" hyp_monitor_row "hyp: R10 smmu owned by the monitor (arm)" "hyp-smmu-probe" pass \
    "[IOMMU] smmuv3 at" "[BOOT] EL2:        invariant smmu in force" \
    "[HYP] smmu: a stream outside the table and a mode there is not are refused and recorded" \
    "[HYP] smmu: writing CR0 from EL1 (must fault)" "[FATAL] aarch64 kernel page fault"
HYP_MACHINE="$R10_MACHINE" HYP_QEMU='-global arm-smmuv3.stage=nested' HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R10 smmu window canary (arm)" hyp_monitor_row "hyp: R10 smmu window canary (arm)" "hyp-smmu-window-canary,hyp-smmu-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_r10_its_owned_by_the_monitor_arm 10
gate_rows_hyp_r10_its_owned_by_the_monitor_arm() {
# R10, the GIC: the monitor owns the ITS and the redistributors' LPI table
# pointers. A write to GICR_PROPBASER from EL1 is dropped and recorded (the
# redistributors' first frames are read-only and the monitor carries out the
# other writes), a vector on a device the monitor never mapped and an LPI past
# the table are refused, and a write to the ITS control frame faults.
# Canaries: the control frame left mapped (the write goes through), the
# redistributor frames left writable (the pointer changes), MAPTI skipped (the
# MSI never becomes an LPI: the last row's canary).
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R10 its owned by the monitor (arm)" hyp_monitor_row "hyp: R10 its owned by the monitor (arm)" "hyp-its-probe" pass \
    "[ITS] enabled: base=0x8080000" "[BOOT] EL2:        invariant its in force" \
    "[HYP] its: a write to GICR_PROPBASER from EL1 is dropped and recorded" \
    "[HYP] its: a vector on a device never mapped and an LPI outside the table are refused" \
    "[HYP] its: writing GITS_CBASER from EL1 (must fault)" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R10 its window canary (arm)" hyp_monitor_row "hyp: R10 its window canary (arm)" "hyp-its-window-canary,hyp-its-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_r11_kernel_tables_owned_by_the_monitor_arm 10
gate_rows_hyp_r11_kernel_tables_owned_by_the_monitor_arm() {
# R11, the kernel half's tables (I3): they live in a pool the monitor makes
# read-only for the host, and every word written there goes through pt_set. A
# word that is writable and executable, has no AF, links a table outside the
# pool or of the wrong level, or changes the slot that leads to the kernel's text
# is refused and recorded; a good word is written and cleared; a map and an
# unmap work; and a direct store into a table of the pool faults.
# Canaries: the pool left writable (the last store goes through), and pt_set
# writing any word (the refusals do not happen).
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: R11 kernel tables owned by the monitor (arm)" hyp_monitor_row "hyp: R11 kernel tables owned by the monitor (arm)" "hyp-pt-probe" pass \
    "[BOOT] EL2:        kernel-half tables locked" "[BOOT] EL2:        invariant kernel-tables in force" \
    "[HYP] pt: words that break a rule are refused and recorded" \
    "[HYP] pt: a good word is written and cleared, a stale expectation is raced" \
    "[HYP] pt: a map and an unmap go through the monitor" \
    "[HYP] pt: writing a table of the pool from EL1 (must fault)" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
HYP_APPEND="canary=hyp-fake-allow-degraded" \
par "hyp: R11 pool open canary (arm)" hyp_monitor_row "hyp: R11 pool open canary (arm)" "hyp-pt-pool-open-canary,hyp-pt-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: hyp_h_1_secondary_pe_text_write_faults_arm 10
gate_rows_hyp_h_1_secondary_pe_text_write_faults_arm() {
# Host stage 2 is per PE (VTTBR/VTCR_EL2, HCR_EL2.VM): the monitor attaches the
# live map on every PE it brings up or back, before EL1 runs there. R4 and R8
# again, from the second PE: a write through a stage-1 RW alias of kernel text,
# and a read of a page the boot PE donated, must fault there too. Canary: the
# monitor skips the attach on non-boot PEs, so both go through.
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: H-1 secondary PE text write faults (arm)" hyp_monitor_row "hyp: H-1 secondary PE text write faults (arm)" "hyp-secondary-text-probe" pass \
    "[HYP] PE 1 is online and writes kernel text next" "[HYP] PROBE: writing kernel text" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: H-1 secondary PE text-write canary (arm)" hyp_monitor_row "hyp: H-1 secondary PE text-write canary (arm)" "hyp-secondary-s2-canary,hyp-secondary-text-probe" canary \
    "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: H-1 secondary PE donated page faults (arm)" hyp_monitor_row "hyp: H-1 secondary PE donated page faults (arm)" "hyp-secondary-guard-probe" pass \
    "[HYP] guard: PE 0 donated the probe page" "[HYP] guard: PE 1 reading the donated page (must fault)" "[FATAL] aarch64 kernel page fault"
HYP_WAIT='\[FATAL\] aarch64 kernel page fault|PROBE FAILED' \
par "hyp: H-1 secondary PE donated-page canary (arm)" hyp_monitor_row "hyp: H-1 secondary PE donated-page canary (arm)" "hyp-secondary-s2-canary,hyp-secondary-guard-probe" canary \
    "[FATAL] aarch64 kernel page fault"
} # gate rows

# gate-slot: blk_discard_row 10
gate_rows_blk_discard_row() {
# ── virtio-blk discard reaches the device (virtio 1.2 section 5.2.6.2) ─────
#
# A DISCARD segment carries no flags: `unmap` is WRITE_ZEROES's, and a device
# must answer S_UNSUPP to a discard that sets it (QEMU does). Each refusal
# switched FAT32's discard off until the next mount, so no discard ever
# reached the medium. `blk-discard-smoke` (kernel/src/smokes/storage.rs)
# replaces a file after /fat mounts and syncs, so FAT32 discards the old
# chain; the driver says how the device answered the first discard. The row
# wants `the device took the first one` before `[DISCARDSMOKE] done`.
# Canary (`blk-discard-unmap-canary`, built apart): the segment sets `unmap`
# again; the same boot must print `the device refused the first one`.
blk_discard_row() { # blk_discard_row <label> <rv|arm> <pass|canary>
    local label="$1" isa="$2" want="$3" feats="qemu,blk-discard-smoke"
    [ "$want" = canary ] && feats="$feats,blk-discard-unmap-canary"
    printf "  %-26s" "${label}..."
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" img="$CI_LOG_DIR/${tag}.img" kimg=""
    mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$img"
    if [ "$isa" = "rv" ]; then
        kbuild "$feats" || { bad; echo "      riscv64 kernel ($feats) did not build"; return; }
        row_disk $AZOS_OUT/build/disk.img "$img"
        kimg="$CI_LOG_DIR/${tag}-kernel.elf"; cp "$KERNEL" "$kimg"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    else
        a64_kbuild "$feats" || { bad; echo "      aarch64 kernel ($feats) did not build"; return; }
        row_disk $AZOS_OUT/build/disk-aarch64.img "$img"
        kimg="$CI_LOG_DIR/${tag}-kernel.img"; cp "$A64_IMG" "$kimg"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$img",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqE 'DISCARDSMOKE\] (done|FAIL)|KERNEL PANIC|\[FATAL\]' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img" "$kimg"
    local took refused fin
    took="$(tr -d '\r' <"$log" | grep -ac '^\[VIRTIO-BLK\] discard: the device took the first one$')"
    refused="$(tr -d '\r' <"$log" | grep -ac '^\[VIRTIO-BLK\] discard: the device refused the first one')"
    fin="$(tr -d '\r' <"$log" | grep -ac '^\[DISCARDSMOKE\] done$')"
    if [ "$fin" != 1 ]; then
        bad; echo "      the smoke did not finish:"
        tr -d '\r' <"$log" | grep -aE 'DISCARDSMOKE|VIRTIO-BLK\] (Disk|discard|Error)|PANIC|FATAL' | sed -n 1,6p | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    if [ "$want" = canary ]; then
        if [ "$refused" = 1 ] && [ "$took" = 0 ]; then ok; rm -f "$log"
        else bad; echo "      a discard with unmap set was not refused (took=$took refused=$refused) — log kept: $log"; fi
        return
    fi
    if [ "$took" = 1 ] && [ "$refused" = 0 ]; then ok; rm -f "$log"; return; fi
    bad; echo "      no discard reached the device (took=$took refused=$refused):"
    tr -d '\r' <"$log" | grep -aE 'VIRTIO-BLK\] (Disk|discard)' | sed 's/^/        /'
    echo "      log kept: $log"
}
par_row blk_discard_row "storage: virtio-blk discard (rv)"         rv  pass
par_row blk_discard_row "storage: virtio-blk discard canary (rv)"  rv  canary
par_row blk_discard_row "storage: virtio-blk discard (arm)"        arm pass
par_row blk_discard_row "storage: virtio-blk discard canary (arm)" arm canary
} # gate rows

# gate-slot: aarch64_entropy_row 10
gate_rows_aarch64_entropy_row() {
# ── aarch64: virtio-rng seeds the entropy pool ───────────────────────────
#
# Mirrors the riscv64 entropy row (~2247-2280 in tools/gate/ci_check.sh): a
# device-present boot must print the seeded line AND the pool-drawn canary
# line; a device-absent boot must print neither. Unlike the riscv64 row,
# this does NOT compare two canary fingerprints — aarch64's kernel_main has
# no Phase-16 readback of `stack_canary_fingerprint()` (that print is
# riscv64-only, Phase 16, and out of scope for this task: extracting it
# would be a fourth helper nobody asked for). Instead the byte COUNT is
# read back and pinned to `azos_crypto::entropy::SEED_BYTES` (48) —
# a number read back beats a line matched.
#
# Diskless: `install_entropy()` runs before `blkdev::init()` in both
# kernel_mains.
aarch64_entropy_row() {
    local label="aarch64: entropy seeds pool"
    printf "  %-26s" "${label}..."
    local log_seeded="$CI_LOG_DIR/aarch64-entropy-seeded.log"
    local log_absent="$CI_LOG_DIR/aarch64-entropy-absent.log"
    mkdir -p "$CI_LOG_DIR"; rm -f "$log_seeded" "$log_absent"
    if ! a64_kbuild "qemu"; then
        bad; echo "      the qemu aarch64 kernel did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-entropy.img"
    cp "$A64_IMG" "$img_copy"

    # Boot 1: device present.
    par_ready
    "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" -device virtio-rng-device >"$log_seeded" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aq "WDT\] timer liveness ACTIVE" "$log_seeded" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log_seeded" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -aq "AARCH64-TRAP\] unhandled" "$log_seeded" 2>/dev/null; then
        bad; echo "      device-present boot took an exception:"
        grep -a "AARCH64-TRAP" "$log_seeded" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log_seeded"; return
    fi
    # Read the byte count back — pinned to SEED_BYTES (48), not just matched.
    local n
    n="$(grep -a "\[ENTROPY\] pool seeded: " "$log_seeded" | tr -d '\r' \
         | sed -n 's/.*pool seeded: \([0-9][0-9]*\) bytes.*/\1/p' | sed -n 1p)"
    if [ -z "$n" ] || [ "$n" -ne 48 ]; then
        bad; echo "      device-present boot: expected 48 seeded bytes, read '${n:-none}':"
        grep -a "ENTROPY" "$log_seeded" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log_seeded"; return
    fi
    if ! grep -aq "\[SEC\] Stack canary drawn from the entropy pool" "$log_seeded" 2>/dev/null; then
        bad; echo "      device-present boot: canary was not drawn from the pool:"
        grep -a "Stack canary" "$log_seeded" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log_seeded"; return
    fi

    # Boot 2: no device — the negative half. Absence of the seeded/canary
    # lines is not asserted alone (a crash before this point would also
    # produce that); the boot must still reach a live WDT tick AND print
    # the specific "pool unseeded" line. `-cpu max` has FEAT_RNG, so the CPU
    # source is skipped by its runtime canary: no entropy source at all.
    par_ready
    "$QEMU_A64" -M "virt,gic-version=3" -cpu max,pauth=on -smp 2 -nographic \
        -kernel "$img_copy" -append "canary=entropy-cpu-skip" >"$log_absent" 2>&1 &
    pid=$! i=0
    while [ "$i" -lt 60 ]; do
        grep -aq "WDT\] timer liveness ACTIVE" "$log_absent" 2>/dev/null && break
        grep -aq "AARCH64-TRAP\] unhandled" "$log_absent" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if ! grep -aq "WDT\] timer liveness ACTIVE" "$log_absent" 2>/dev/null; then
        bad; echo "      device-absent boot never reached a live watchdog tick"
        echo "      log kept: $log_absent"; return
    fi
    if ! grep -aq "\[ENTROPY\] pool unseeded: " "$log_absent" 2>/dev/null; then
        bad; echo "      device-absent boot did not print the unseeded line:"
        grep -a "ENTROPY" "$log_absent" | tr -d '\r' | sed 's|^|        |'
        echo "      log kept: $log_absent"; return
    fi
    if grep -aq "\[SEC\] Stack canary drawn from the entropy pool" "$log_absent" 2>/dev/null; then
        bad; echo "      device-absent boot drew a canary from an unseeded pool"
        echo "      log kept: $log_absent"; return
    fi
    ok; rm -f "$log_seeded" "$log_absent" "$img_copy"
}
} # gate rows

# gate-slot: aarch64_watchdog_wired 40
gate_rows_aarch64_entropy_seeds_pool() {
par "aarch64: entropy seeds pool" aarch64_entropy_row
} # gate rows

# gate-slot: aarch64_blk_guest_stop_survives 20
gate_rows_aarch64_blk_idle_disk_is_no_stall() {
    par "aarch64: blk: idle disk is no stall" blk_idle_row aarch64
    par "aarch64: persisted seed rotates" entseed_rotate_row aarch64
    par "aarch64: persisted seed seeds" entseed_alone_row aarch64
    par "aarch64: seed diskless unchanged" entseed_diskless_row aarch64
    par "aarch64: seed spares the filesystem" entseed_noheadroom_row aarch64
} # gate rows

# gate-slot: aarch64_seed_refreshed_at_reboot 10
gate_rows_aarch64_seed_refreshed_at_reboot() {
        par "aarch64: seed refreshed at reboot" entseed_orderly_row aarch64
} # gate rows

# gate-slot: boot_count_row 10
gate_rows_boot_count_row() {
# ── boot count: an unconfirmed boot's count survives the crash ─────
#
# `wdt::CRASH_COUNTER` is `.bss`; its durable copy is OTA BOOTMETA's
# `boot_count` (`/fat/BOOTCNT.BIN` was a second counter for the same
# fact and is gone). `ota_boot_validate` writes count + 1 early in boot and
# `ota_mark_boot_good` (sys-wdt, after OTA_BOOT_GOOD_DELAY_S = 30 s of uptime)
# writes 0. `boot-count-smoke` panics right after the first write when the
# volume had no BOOTMETA.A/.B record, so:
#   boot 1 (fresh volume): records 1, panics;
#   boot 2 (same volume):  must read 1, load it into the in-memory counter
#                          (Phase D prints "Recovering from 1"), hand it to the
#                          recovery decision, and be marked good by sys-wdt;
#   host readback:         the volume's plain BOOTMETA and one of the dual
#                          records must then hold boot_count=0 (`mtype`, not
#                          the kernel's own word for it).
# Hand-rolled like `crash_log_rotation_row`: `qemu_run` fails on any panic.
# Boot 2's negative anchor is the handler's banner only. The wait for the mark
# is 30 s of real uptime by design (see `boot_good_row`), so boot 2's
# bound is 300 s.
boot_count_row() {
    local label="boot count: survives a crash"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log1="$CI_LOG_DIR/boot-count-boot1.log"
    local log2="$CI_LOG_DIR/boot-count-boot2.log"
    local disk_copy="$CI_LOG_DIR/disk-boot-count-run.img"
    rm -f "$log1" "$log2" "$disk_copy"
    if ! kbuild "qemu,boot-count-smoke"; then
        bad; echo "      the boot-count-smoke kernel did not build"; return
    fi
    # Boot 2 is confirmed only with the required programs on the volume.
    floor_volume rv "$disk_copy" || { bad; echo "      the volume did not build"; return; }

    bootcount_bg_boot() { # <log> <max-half-seconds> <stop-regex>
        local out="$1" secs="$2" stop="$3"
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 2 -global virtio-mmio.force-legacy=false \
            -drive file="$disk_copy",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$out" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt "$secs" ]; do
            grep -aqE "$stop" "$out" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        sleep 0.5
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    }

    bootcount_bg_boot "$log1" 120 'PANIC\] Rebooting|PANIC\] Crash log|OTA\] Boot marked good'
    if ! grep -aqF "[BOOTCNT] 0 unconfirmed boot(s) before this one (no BOOTMETA.A/.B record on this volume); this boot recorded as unconfirmed" "$log1" \
       || ! grep -aqF "boot-count-smoke: deliberate crash before the boot is confirmed clean" "$log1"; then
        bad; echo "      boot 1 did not record itself on a fresh volume and then crash:"
        grep -a "BOOTCNT\]\|PANIC\|OTA\] Boot" "$log1" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log1"; return
    fi

    bootcount_bg_boot "$log2" 600 'OTA\] Boot marked good|!!! KERNEL PANIC !!!'
    if grep -aqF "!!! KERNEL PANIC !!!" "$log2"; then
        bad; echo "      boot 2 panicked: it did not find boot 1's record"
        grep -a "BOOTCNT\]\|PANIC" "$log2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2"; return
    fi
    if ! grep -aqF "[BOOTCNT] 1 unconfirmed boot(s) before this one (BOOTMETA boot_count); this boot recorded as unconfirmed" "$log2" \
       || ! grep -aqF "[OTA] Boot: slot=A count=2/3" "$log2" \
       || ! grep -aqF "[RECOVERY] not armed (crash count 1)" "$log2" \
       || ! grep -aqF "[WDT] Recovering from 1 previous crash(es)" "$log2" \
       || ! grep -aqF "[OTA] Boot marked good (slot=A)" "$log2"; then
        bad; echo "      boot 2 did not read 1, load it, and get marked good:"
        grep -a "BOOTCNT\]\|OTA\] Boot\|RECOVERY\]\|WDT\] Recovering\|WDT\] WARNING" "$log2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2"; return
    fi
    local plain dual
    plain="$(mtype -i "$disk_copy" ::BOOTMETA 2>/dev/null | tr -d '\r' | grep -a '^boot_count=')"
    dual="$( { mtype -i "$disk_copy" ::BOOTMETA.A 2>/dev/null; mtype -i "$disk_copy" ::BOOTMETA.B 2>/dev/null; } \
        | tr -d '\r' | grep -a '^boot_count=' | tr '\n' ' ')"
    if [ "$plain" != "boot_count=0" ] || ! printf '%s' "$dual" | qgrep -q 'boot_count=0 '; then
        bad; echo "      after boot 2 the volume holds plain '$plain', dual records '$dual' (want boot_count=0)"
        echo "      logs kept: $log1 $log2 (disk: $disk_copy)"; return
    fi
    ok; rm -f "$log1" "$log2" "$disk_copy"
}
par "boot count: survives a crash" boot_count_row
} # gate rows

# gate-slot: orderly_reboot_row 10
gate_rows_orderly_reboot_row() {
# ── boot count: an orderly reboot is not a crash
#
# An orderly reboot or power-off before sys-wdt confirms the boot voids that
# boot's own unconfirmed mark (`ota_void_unconfirmed_boot`, compare-and-
# decrement) instead of counting it: only crashes and resets count.
# `orderly-reboot-smoke` calls `sys_reboot`'s handler 3 s into a boot on a
# fresh volume. `-no-reboot`: QEMU exits on the reset. Then:
#   host readback:  plain BOOTMETA and one dual record hold boot_count=0 (the
#                   boot wrote 1, the reboot took it back);
#   boot 2:         reads 0 unconfirmed boots, not 1.
# Anchored on the volume and on boot 2, not on boot 1's last lines: a kernel
# line printed just before the reset can still sit in the console's defer
# buffer behind the ring-3 UART owner.
# Canary (by hand, reverted): the hook not installed -> boot 2 reads "1
# unconfirmed", the readback finds boot_count=1.
orderly_reboot_row() { # orderly_reboot_row [canary]
    local label="boot count: orderly reboot" want="${1:-}" app=""
    [ "$want" = canary ] && { label="$label, unmount canary"; app="canary=power-off-unmount-skip"; }
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log1="$CI_LOG_DIR/orderly-boot1${want:+-$want}.log" log2="$CI_LOG_DIR/orderly-boot2${want:+-$want}.log"
    local disk="$CI_LOG_DIR/disk-orderly${want:+-$want}.img"
    rm -f "$log1" "$log2" "$disk"
    if ! kbuild "qemu,orderly-reboot-smoke"; then
        bad; echo "      the orderly-reboot-smoke kernel did not build"; return
    fi
    row_disk $AZOS_OUT/build/disk.img "$disk"
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -no-reboot \
        -smp 2 -global virtio-mmio.force-legacy=false ${app:+-append "$app"} \
        -drive file="$disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 </dev/null >"$log1" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        grep -aqE "!!! KERNEL PANIC !!!|OTA\] Boot marked good|ORDERLY\] FAIL" "$log1" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    local exited=no
    kill -0 "$pid" 2>/dev/null || exited=yes
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    local plain dual
    plain="$(mtype -i "$disk" ::BOOTMETA 2>/dev/null | tr -d '\r' | grep -a '^boot_count=')"
    dual="$( { mtype -i "$disk" ::BOOTMETA.A 2>/dev/null; mtype -i "$disk" ::BOOTMETA.B 2>/dev/null; } \
        | tr -d '\r' | grep -a '^boot_count=' | tr '\n' ' ')"
    if [ "$exited" != yes ] \
       || ! grep -aqF "[BOOTCNT] 0 unconfirmed boot(s) before this one (no BOOTMETA.A/.B record on this volume); this boot recorded as unconfirmed" "$log1" \
       || grep -aqE "!!! KERNEL PANIC !!!|OTA\] Boot marked good" "$log1" \
       || [ "$plain" != "boot_count=0" ] || ! printf '%s' "$dual" | qgrep -q 'boot_count=0 '; then
        bad; echo "      boot 1 (exited on its reboot: $exited) left plain '$plain', dual '$dual' (want boot_count=0):"
        grep -a "BOOTCNT\]\|ORDERLY\]\|OTA\] \(Boot\|orderly\)\|PANIC" "$log1" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log1 (disk: $disk)"; return
    fi
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -no-reboot \
        -smp 2 -global virtio-mmio.force-legacy=false \
        -drive file="$disk",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 </dev/null >"$log2" 2>&1 &
    pid=$! i=0
    while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
        grep -aqE "RECOVERY\] (armed|not armed)" "$log2" 2>/dev/null && break
        i=$((i + 1)); sleep 0.5
    done
    sleep 0.5
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if ! grep -aqF "[BOOTCNT] 0 unconfirmed boot(s) before this one (BOOTMETA boot_count); this boot recorded as unconfirmed" "$log2" \
       || ! grep -aqF "[RECOVERY] not armed (crash count 0)" "$log2"; then
        bad; echo "      boot 2 did not read 0 unconfirmed boots:"
        grep -a "BOOTCNT\]\|RECOVERY\]\|OTA\] Boot" "$log2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2"; return
    fi
    # The boot volume marked clean on the way down: the next mount runs no
    # check (fs-check-mount: a check that misread a settled volume would serve
    # it read-only). The canary leaves it mounted: boot 2 must check it.
    local checked=no
    grep -aqF "[FAT32] check: unclean=" "$log2" && checked=yes
    if [ "$want" = canary ]; then
        if [ "$checked" != yes ]; then
            bad; echo "      canary: the volume left mounted was not checked at the next mount"
            echo "      logs kept: $log1 $log2"; return
        fi
    elif [ "$checked" = yes ] || ! grep -aqF "[ORDERLY] boot volume: unmounted, marked clean" "$log1"; then
        bad; echo "      the orderly reboot did not leave the volume clean (boot 2 checked it: $checked):"
        grep -a "ORDERLY\] boot volume\|FAT32\] check" "$log1" "$log2" | tr -d '\r' | sed 's/^/        /'
        echo "      logs kept: $log1 $log2"; return
    fi
    ok; rm -f "$log1" "$log2" "$disk"
}
par "boot count: orderly reboot" orderly_reboot_row
par "boot count: orderly reboot, unmount canary" orderly_reboot_row canary
} # gate rows

# gate-slot: pstore_row 10
gate_rows_pstore_row() {
# ── pstore: a panic with the FS lock held reaches the next boot ────────────
#
# `write_crash_log` skips /fat/CRASH.LOG when the VFS or FAT32 lock is held,
# so a panic inside the filesystem used to leave no record. The panic handler
# now also writes the entry, lock-free, into a reserved RAM region at the top
# of RAM (kernel/src/pstore.rs, Kconfig PSTORE_SIZE_KB, default 4 on QEMU);
# after /fat mounts and the flight recorder is armed, the next boot checks its
# CRC-32, appends it to CRASH.LOG and clears it. `pstore-smoke` panics with the VFS `FS` lock held on a boot
# that found no record and sets a 200 ms panic reboot delay, so ONE QEMU
# process (no -no-reboot) runs boot 1, the guest-initiated reset (SBI SRST /
# PSCI SYSTEM_RESET) and boot 2. QEMU 11 keeps guest RAM across that reset
# except the blobs it re-copies (the kernel image and, on riscv64, the DTB 2
# MiB below the top of RAM): measured with a bare-metal probe on both ISAs.
# Modes:
#   valid   — boot 2 prints `[PSTORE] recovered ...` with boot 1's panic text,
#             and the volume's CRASH.LOG holds it (`mtype`, not the kernel's
#             own word for it);
#   corrupt — `pstore-corrupt-smoke` flips one payload bit after the CRC:
#             boot 2 must print `record REJECTED ... checksum`, copy none of
#             the text, and note the discarded record in CRASH.LOG.
# Both: exactly one panic banner over both boots, boot 1 skipped its own
# CRASH.LOG write (`FS lock busy`), two `[PSTORE] region reserved` lines, and
# each boot read the region after its `[LOG] flight recorder` line.
pstore_row() { # pstore_row <isa: rv|arm> <mode: valid|corrupt>
    local isa="$1" mode="$2"
    local label="pstore: ${mode} record (${isa})"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local feats="qemu,pstore-smoke" src_disk="$AZOS_OUT/build/disk.img"
    [ "$mode" = corrupt ] && feats="qemu,pstore-corrupt-smoke"
    [ "$isa" = arm ] && src_disk="$AZOS_OUT/build/disk-aarch64.img"
    local log="$CI_LOG_DIR/pstore-${isa}-${mode}.log"
    local disk="$CI_LOG_DIR/disk-pstore-${isa}-${mode}.img"
    local kimg="$CI_LOG_DIR/kernel-pstore-${isa}-${mode}"
    rm -f "$log" "$disk" "$kimg"
    if [ "$isa" = rv ]; then
        if ! kbuild "$feats"; then bad; echo "      riscv64 --features $feats did not build"; return; fi
        cp "$KERNEL" "$kimg"
    else
        if ! a64_kbuild "$feats"; then bad; echo "      aarch64 --features $feats did not build"; return; fi
        cp "$A64_IMG" "$kimg"
    fi
    row_disk "$src_disk" "$disk" || { bad; echo "      make $src_disk failed"; return; }
    par_ready   # the wait below happens in the job, not in the gate
    qemu_wait
    if [ "$isa" = rv ]; then
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 2 \
            -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    else
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
            -kernel "$kimg" -global virtio-mmio.force-legacy=false \
            -drive file="$disk",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 </dev/null >"$log" 2>&1 &
    fi
    local pid=$! i=0 n
    while [ "$i" -lt 240 ]; do
        grep -aqF "[PSTORE-SMOKE] record found this boot" "$log" 2>/dev/null && break
        n="$(grep -acF '!!! KERNEL PANIC !!!' "$log" 2>/dev/null)"
        [ "${n:-0}" = 0 ] || [ "${n:-0}" = 1 ] || break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg"
    # The console starts lines with a carriage return; the anchored patterns
    # below read the log without them.
    tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"

    local want
    for want in "[PSTORE] no record from the previous boot" \
                "[PSTORE-SMOKE] panicking with the VFS FS lock held" \
                "pstore-smoke: deliberate panic with the VFS FS lock held" \
                "[PANIC] pstore record written: " \
                "[PANIC] FS lock busy — skipping crash log dump to /fat/CRASH.LOG" \
                "[PANIC] Rebooting in 200 ms..."; do
        if ! grep -aqF "$want" "$log"; then
            bad; echo "      boot 1 did not print: $want"
            grep -a "PSTORE\|PANIC" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
    done
    n="$(grep -acF '[PSTORE] region reserved: ' "$log")"
    if [ "$n" != 2 ]; then
        bad; echo "      $n '[PSTORE] region reserved' lines, want 2 (boot 1 + the warm reboot):"
        tr -d '\r' < "$log" | tail -5 | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    n="$(grep -acF '!!! KERNEL PANIC !!!' "$log")"
    if [ "$n" != 1 ]; then
        bad; echo "      $n panic banners over both boots, want 1 (boot 2 found no record and panicked again?):"
        grep -a "PSTORE" "$log" | tr -d '\r' | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    # Each boot reads the region only after it started its flight recorder:
    # a rotation of CRASH.LOG is an irreversible effect, refused with no
    # recorder to hold its record.
    if ! awk '/\[PSTORE\] region reserved: /{ boots++; armed = 0 }
              /\[LOG\] flight recorder (armed|unavailable)/{ armed = 1 }
              /\[PSTORE\] (no record from|recovered previous|record REJECTED)/{ reads++; if (!armed) early = 1 }
              END { exit !(boots == 2 && reads == 2 && !early) }' "$log"; then
        bad; echo "      a boot read the pstore region before it started its flight recorder:"
        grep -a "PSTORE\|\[LOG\] flight recorder" "$log" | sed 's/^/        /'
        echo "      log kept: $log"; return
    fi
    local crash
    crash="$(mtype -i "$disk" ::CRASH.LOG 2>/dev/null | tr -d '\r')"
    if [ "$mode" = valid ]; then
        if ! grep -aq "^\[PSTORE\] recovered previous panic into /fat/CRASH.LOG: \[pstore\] \[t=[0-9]*\] hart=[0-9]* .*pstore-smoke: deliberate panic with the VFS FS lock held" "$log" \
           || ! grep -aqF "[PSTORE-SMOKE] record found this boot (valid)" "$log"; then
            bad; echo "      boot 2 did not recover boot 1's record:"
            grep -a "PSTORE" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if ! printf '%s\n' "$crash" | qgrep -aq "^\[pstore\] \[t=[0-9]*\] hart=.*pstore-smoke: deliberate panic with the VFS FS lock held$" \
           || [ "$(printf '%s\n' "$crash" | grep -c .)" != 1 ]; then
            bad; echo "      /fat/CRASH.LOG on the volume does not hold exactly the recovered record:"
            printf '%s\n' "$crash" | sed -n '1,4p' | sed 's/^/        /'
            echo "      log kept: $log (disk: $disk)"; return
        fi
    else
        if grep -aqF "[PSTORE] recovered previous panic" "$log"; then
            bad; echo "      boot 2 ACCEPTED a record whose payload was damaged after its CRC:"
            grep -a "PSTORE" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if ! grep -aq "^\[PSTORE\] record REJECTED: \[pstore\] corrupt record discarded: checksum stored 0x[0-9a-f]\{8\} computed 0x[0-9a-f]\{8\}$" "$log" \
           || ! grep -aqF "[PSTORE] discarded; noted in /fat/CRASH.LOG" "$log" \
           || ! grep -aqF "[PSTORE-SMOKE] record found this boot (rejected)" "$log"; then
            bad; echo "      boot 2 did not reject and report the damaged record:"
            grep -a "PSTORE" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if ! printf '%s\n' "$crash" | qgrep -aq "^\[pstore\] corrupt record discarded: checksum stored 0x" \
           || [ "$(printf '%s\n' "$crash" | grep -c .)" != 1 ] \
           || printf '%s\n' "$crash" | qgrep -aqF "deliberate panic"; then
            bad; echo "      /fat/CRASH.LOG should hold the discard note and none of the damaged text:"
            printf '%s\n' "$crash" | sed -n '1,4p' | sed 's/^/        /'
            echo "      log kept: $log (disk: $disk)"; return
        fi
    fi
    ok; rm -f "$log" "$disk"
}
par "pstore: valid record (rv)" pstore_row rv valid
par "pstore: corrupt record (rv)" pstore_row rv corrupt
par "pstore: valid record (arm)" pstore_row arm valid
par "pstore: corrupt record (arm)" pstore_row arm corrupt
} # gate rows

# gate-slot: host_cfg_row 260
gate_rows_ext4_the_mount_takes_a_short_read_canary() {
host_job host_canary_row "ext4: the mount takes a short read canary" fs-tests endpoint-short-read-canary a_short_read_is_never_served_as_the_file
host_job host_canary_row "ext4: a mid-file failure read as the end canary" fs-tests endpoint-eof-canary a_read_that_fails_mid_file_is_an_error_not_the_end
host_job host_canary_row "ext4: a listed name not one component canary" fs-tests endpoint-name-canary a_listed_name_that_is_not_one_component_is_refused
host_job host_canary_row "ext4: a restarted server's opens kept canary" fs-tests endpoint-epoch-canary a_restarted_server_is_opened_again
host_job host_canary_row "ext4: a key forgets its opener's directory canary" fs-tests endpoint-floor-canary an_open_beneath_a_directory_names_its_floor_to_the_server
} # gate rows

# gate-slot: host_cfg_row 280
gate_rows_ext4_a_key_s_floor_in_stat_listing_and_statfs_canary() {
host_job host_canary_row "ext4: a key's floor in stat, listing and statfs canary" fs-tests endpoint-floor-canary stat_list_statfs_at_floor
host_job host_canary_row "ext4: a key's floor in an open of a link canary" fs-tests endpoint-floor-canary link_resolves_at_the_floor
} # gate rows

# gate-slot: host_cfg_row 310
gate_rows_fs_blk_fua_off_a_commit_ends_with_a_flush() {
host_job host_feature_row "fs: BLK_FUA off, a commit ends with a flush" fs-tests blk-fua-off a_commit_on_a_fua_device_follows_blk_fua
host_job host_feature_row "fs: BLK_FUA off, azvol commits with a flush" fs-tests blk-fua-off an_azvol_commit_on_a_fua_device_follows_blk_fua
host_job host_feature_row "fs: FS_CHECK_FAILED_REFUSE, a damaged stick is refused" fs-tests check-failed-refuse damaged_stick_is_refused
host_job host_canary_row "disk: a 4 KiB disk's table read in sectors canary" fs-tests gpt-512-on-4kn-canary a_4kn_disk_has_the_partitions_of_its_own_table
host_job host_canary_row "fs: a sync on a device without FUA ends without a flush canary" fs-tests sync-without-flush-canary sync_without_fua_ends_with_a_flush
host_job host_canary_row "fs: the durability table drops a native FUA canary" fs-tests fua-silently-dropped-canary meta_commit_with_fua_is_one_fua_write
host_job host_canary_row "fs: azvol commits its superblock without the FUA canary" fs-tests fua-silently-dropped-canary an_azvol_commit_ends_with_the_meta_commit_row
host_job host_canary_row "fs: a backend without the floor serves beneath it canary" fs-tests beneath-default-open-canary a_backend_without_the_floor_serves_only_a_caller_rooted_at_or_above_the_mount
} # gate rows

# gate-slot: host_cfg_row 320
gate_rows_fs_every_fat_device_read_passes_the_f1_probe() {
host_job host_feature_row "fs: every FAT device read passes the F1 probe" fs-tests fat-pi-io-probe every_device_read_is_counted
host_job host_feature_row "fs: a read with no Mutex held counts nothing" fs-tests fat-pi-io-probe no_mutex_means_no_count
host_job host_canary_row "fs: a FAT run read skips the F1 probe canary" fs-tests fat-pi-io-probe,fat-pi-run-unprobed-canary every_device_read_is_counted
} # gate rows

# gate-slot: host_cfg_row 330
gate_rows_fs_a_change_beneath_a_directory_asks_the_server_first_canary() {
host_job host_canary_row "fs: a change beneath a directory asks the server first canary" fs-tests mutate-floor-canary a_change_beneath_a_directory_is_refused_before_the_server_is_asked
host_job host_canary_row "fs: a change by name drops the floor canary" fs-tests mutate-floor-canary a_change_by_name_through_a_backend_that_follows_links_is_refused_beneath_a_floor
} # gate rows

# gate-slot: host_cfg_row 350
gate_rows_fs_the_descriptor_table_skips_0_2_canary() {
host_job host_canary_row "fs: the descriptor table skips 0-2 canary" fs-tests fd-skip-stdio-canary three_files_open_on_descriptors_0_1_and_2
host_job host_canary_row "io: shared writes need the position claim" fs-tests fd-pos-lock-canary shared_runs_never_interleave
host_job host_canary_row "file: a reference without its generation canary" fs-tests file-no-gen-canary closed_file_reference_stays_stale
host_job host_canary_row "file: the owner TID as authority canary" fs-tests file-tid-authority-canary moved_file_keeps_its_reference
host_job host_canary_row "file: restamp into a full task canary" fs-tests file-restamp-quota-canary restamp_checks_both_ends
host_job mutant_row "file: back to an ended owner canary" file-back-asks-nobody
host_job host_canary_row "file: a read at an offset moves the cursor canary" fs-tests file-place-moves-cursor-canary placed_runs_leave_the_cursor
host_job host_canary_row "file: an append handle rewrites canary" fs-tests file-append-rewrites-canary append_handles_only_add
host_job host_canary_row "file: an append handle cuts its file canary" fs-tests file-append-rewrites-canary open_file_sets_its_size
host_job host_canary_row "fs: a rename that must not replace canary" fs-tests rename-noreplace-canary rename_modes_hold
host_job host_canary_row "io: the end of a file is the one its open learned canary" fs-tests seek-end-cached-canary seek_finds_the_current_end
host_job host_canary_row "file: a duplicate is an open of its own canary" fs-tests open-id-per-fd-canary duplicates_are_one_open
host_job host_canary_row "file: every step through the kernel's buffer canary" fs-tests file-io-bounce-always-canary cached_runs_never_bounce
host_job mutant_row "file: a stolen page resolved for ever canary" file-direct-rounds-unbounded
host_job mutant_row "tmpfs: a read needs the kernel's buffer canary" tmpfs-keeps-the-bounce
host_job mutant_row "fat: growth needs the kernel's buffer canary" fat-growth-keeps-the-bounce
host_job mutant_row "fat: a sector given short is written canary" fat-writes-the-short-sector
host_job mutant_row "fat: clusters linked before the bytes are there canary" fat-links-before-the-bytes
host_job mutant_row "file: writers of a file go in any order canary" file-writers-no-turn
host_job mutant_row "file: one writer for every file canary" file-writers-one-for-all
host_job mutant_row "file: a cut lands inside a write canary" file-cut-in-a-turn
host_job mutant_row "file: an unlink lands inside a write canary" file-unlink-in-a-turn
host_job mutant_row "file: an open cuts inside a write canary" file-open-cut-by-the-path
host_job mutant_row "file: a slow server holds the writers up canary" file-readers-take-turns
host_job mutant_row "fat: a stuck device holds the volume up canary" fat-shares-the-turns
host_job mutant_row "file: a moved directory leaves its open files behind canary" rename-dir-forgets-children
host_job mutant_row "file: only a name seen as a directory takes its files along canary" rename-asks-for-a-directory
host_job mutant_row "fat: a page write-back lengthens a cut file canary" fat-page-write-lengthens
host_job mutant_row "fat: an unlink frees clusters under a write canary" fat-unlink-under-a-write
host_job mutant_row "tmpfs: a page write-back lengthens a cut file canary" tmpfs-page-write-lengthens
host_job mutant_row "azvol: a page write-back lengthens a cut file canary" azvol-page-write-lengthens
host_job mutant_row "fat: the recorder waits for its own task's turn canary" fat-handle-write-takes-a-turn
host_job mutant_row "fat: a handle puts a cut size back canary" fat-cut-leaves-the-handle
host_job mutant_row "fat: the recorder writes under a page write canary" fat-handle-write-in-no-turn
host_job mutant_row "fat: a failed write drops another file's pages canary" fat-failed-write-forgets
host_job mutant_row "fat: old pages are chosen out of the turn canary" fat-write-expires-out-of-turn
host_job mutant_row "fat: an unlink takes a directory canary" fat-unlinks-a-directory
host_job mutant_row "file: a cut through a descriptor cuts a new file canary" file-late-key
host_job mutant_row "file: a cut holds the turn of a file that left canary" file-late-name
host_job mutant_row "file: a stat answers for a new file canary" file-stat-late-key
host_job mutant_row "file: pages marked old are written back canary" cache-expire-marks-nothing
host_job mutant_row "mmap: a renamed file's old name is mapped canary" mmap-late-key
host_job mutant_row "fat: a renamed file's handle goes on canary" fat-rename-leaves-the-handle
host_job mutant_row "fat: a handle beneath a renamed directory goes on canary" fat-rename-leaves-the-children
host_job mutant_row "fat: a page write undoes an append canary" fat-append-out-of-turn
host_job mutant_row "fat: an append undoes a page write canary" fat-page-write-out-of-turn
host_job mutant_row "file: cached pages keep the old name canary" cache-rekey-forgets-object
host_job mutant_row "fat: a new run of clusters has no end canary" fat-run-without-an-end
host_job mutant_row "fat: a file grows a cluster per FAT write canary" fat-hangs-one-by-one
host_job mutant_row "fat: a run goes out a sector per command canary" fat-writes-one-by-one
host_job mutant_row "fat: a run written over a gap canary" fat-run-over-a-gap
host_job mutant_row "tmpfs: a write with no bytes evicts a file canary" tmpfs-evicts-for-no-bytes
host_job mutant_row "file: an append cut at a missing page canary" append-copies-direct
host_job mutant_row "tmpfs: a short write keeps the size it asked for canary" tmpfs-short-write-keeps-size
host_job mutant_row "file: a locked copy writes a read-only page canary" resident-copy-faults
host_job mutant_row "file: a page copied onto itself canary" resident-copy-onto-itself
host_job mutant_row "file: a page copied onto itself in pieces canary" resident-copy-compares-the-piece
host_job mutant_row "uaccess: a copy keeps interrupts off for a page canary" uaccess-holds-a-page
host_job mutant_row "file: a short caller misses the cache canary" cache-short-read-is-a-miss
} # gate rows

# gate-slot: host_cfg_row 900
gate_rows_fs_a_directory_opens_as_a_file_canary() {
# The typed files (libsys fs): a `Cap<Dir>` is never opened as a file. The
# refusal is the VFS's; the canary skips its directory check.
host_job host_canary_row "fs: a directory opens as a file canary" fs-tests dir-opens-as-file-canary a_directory_beneath_a_cap_dir_never_opens_as_a_file
host_job host_canary_row "fs: a joined path is opened unchecked canary" fs-tests open-unchecked-join-canary a_joined_open_is_checked
} # gate rows

# gate-slot: host_cfg_row 960
gate_rows_envelope_unlink_canary() {
# The storage-delete and network-egress envelopes (crates/core/actuation/src/effect_gate.rs
# KIND_STORAGE_DELETE / KIND_NET_EGRESS; Documentation/effects.md): the suites
# hold the refusal and its record, each canary removes the check (the gate is
# never asked, or the Domain's row is ignored) and the named test, alone, must
# go red. The QEMU row (a topology that forbids egress for one image) waits for
# the testing week.
host_job host_canary_row "envelope: unlink canary" fs-tests envelope-delete-canary an_unlink_is_asked_once_and_a_refused_one_changes_nothing
host_job host_canary_row "envelope: rename-over canary" fs-tests envelope-delete-canary a_rename_is_a_delete_only_over_a_file
host_job host_canary_row "envelope: truncate canary" fs-tests envelope-delete-canary only_a_cut_below_the_size_is_a_delete
host_job host_canary_row "envelope: snapshot drop canary" fs-tests envelope-delete-canary a_refused_snapshot_drop_leaves_the_snapshot
host_job host_canary_row "name gate: write canary" fs-tests name-gate-canary a_reserved_write_is_refused
host_job host_canary_row "name gate: cut canary" fs-tests name-gate-canary a_reserved_cut_is_refused
host_job host_canary_row "name gate: rename canary" fs-tests name-gate-canary a_reserved_rename_is_refused
host_job host_canary_row "name gate: unlink canary" fs-tests name-gate-canary a_reserved_unlink_is_refused
host_job host_canary_row "name gate: replace canary" fs-tests name-gate-canary a_reserved_replace_is_refused
host_job host_canary_row "name gate: rmdir canary" fs-tests name-gate-canary a_reserved_rmdir_is_refused
host_job mutant_row "name gate: write unasked canary" fs-name-write
host_job mutant_row "name gate: cut unasked canary" fs-name-cut
host_job mutant_row "name gate: rename from unasked canary" fs-name-rename-from
host_job mutant_row "name gate: rename onto unasked canary" fs-name-rename-onto
host_job mutant_row "name gate: unlink unasked canary" fs-name-unlink
host_job mutant_row "name gate: replace unasked canary" fs-name-replace
host_job mutant_row "name gate: rmdir unasked canary" fs-name-rmdir
host_job mutant_row "name gate: typed name canary" fs-name-typed
host_job mutant_row "name gate: mkdir unasked canary" fs-name-mkdir
# Mutants: writes a task holds, the spent descriptor claim, a deleted, renamed or replaced name.
host_job mutant_row "fs: writes held by a task file-writes-held-by-zero canary" file-writes-held-by-zero
host_job mutant_row "fs: writes held by a task file-writes-held-by-any canary" file-writes-held-by-any
host_job mutant_row "fs: writes held by a task file-writes-held-by-zero-tid canary" file-writes-held-by-zero-tid
host_job mutant_row "fs: spent descriptor claim fd-claim-sweep-skipped canary" fd-claim-sweep-skipped
host_job mutant_row "fs: spent descriptor claim fd-claim-restart-before-sweep canary" fd-claim-restart-before-sweep
host_job mutant_row "fs: spent descriptor claim fd-claim-never-restarts canary" fd-claim-never-restarts
host_job mutant_row "fs: spent descriptor claim fd-claim-kernel-sweeps-nothing canary" fd-claim-kernel-sweeps-nothing
host_job host_canary_row "fs: a write makes a deleted name again canary" fs-tests gone-name-comes-back-canary write_makes_no_file
host_job mutant_row "fs: a page of a deleted file fails the volume canary" page-of-a-gone-file-fails
host_job mutant_row "fs: a deleted file is written through its descriptor canary" unlink-tells-nobody
host_job mutant_row "fs: a renamed log is written under its old name canary" rename-tells-nobody
host_job mutant_row "fs: a replaced file is written through its descriptor canary" replace-tells-nobody
host_job mutant_row "fs: an append that waited keeps the old name canary" append-keeps-the-old-name
host_job mutant_row "fs: a file is written under its moved directory's old name canary" rename-dir-tells-no-child
host_job mutant_row "fs: a new file is taken for the deleted one canary" unlink-tells-the-next-file
} # gate rows

# gate-slot: opt_s_canary_row 200
gate_rows_fat32_directory_blind_entry_cache_canary() {
# FAT32 below the root (fs-tests `subdirs`, `power_cut::subdirs_cut`): the entry
# cache that ignores the directory answers a file of the same name in another
# one; a rename across directories as two plain writes can leave both names on
# one chain.
host_job host_canary_row "fat32: directory-blind entry cache canary" fs-tests dir-blind-dcache-canary \
    subdirs::nested_directories_keep_same_named_files_apart
host_job host_canary_row "fat32: unjournaled cross-directory rename canary" fs-tests rename-across-unjournaled-canary \
    a_rename_to_a_free_name_in_another_directory_cut_anywhere_has_one_name_on_the_chain
# A file sector the device would not store: the sync moves its cluster and marks the old one bad (fs-tests `fat_losses`).
host_job host_canary_row "fat32: bad sector stays canary" fs-tests fat-bad-sector-stays-canary \
    bad_sector_moves_its_cluster
# The mount-time check's verdict (fs-tests `power_cut`, `azvol_mount`): damage
# passes on either format, an unclean azvol mount goes unchecked, a recorded
# FAT32 hard error asks for no check.
host_job host_canary_row "fs check: FAT32 damage passes canary" fs-tests fat-check-never-fails-canary \
    s3_a_broken_chain_fails_the_check_and_the_volume_is_served_read_only
host_job host_canary_row "fs: the 4K journal over the FSInfo canary" fs-tests fat-4k-journal-canary large_sectors_read_and_write
host_job host_canary_row "fs check: FAT32 hard error ignored canary" fs-tests fat-hard-error-ignored-canary \
    s3_a_clear_hard_error_bit_asks_for_the_check_and_a_clean_unmount_answers_it
host_job host_canary_row "fs check: azvol damage passes canary" fs-tests azvol-check-never-fails-canary \
    an_unclean_mount_is_checked_and_damage_makes_the_volume_read_only_or_refused
host_job host_canary_row "fs check: azvol unclean unchecked canary" fs-tests azvol-unclean-unchecked-canary \
    an_unclean_mount_is_checked_and_damage_makes_the_volume_read_only_or_refused
# An azvol descriptor names its inode (fs-tests `azvol_mount`): unlink and a new
# file under the name, a rename, a rename over it, a read after the unlink, and
# a discarded create leave it Stale or let it follow, never another file or EOF.
host_job host_canary_row "azvol handle: generation unchecked canary" fs-tests azvol-handle-igen-canary \
    azvol_mount::unlink_recreate_leaves_old_stale
host_job host_canary_row "azvol handle: path kept canary" fs-tests azvol-handle-path-canary \
    azvol_mount::rename_handle_follows_the_file
host_job host_canary_row "azvol handle: freed inode passes canary" fs-tests azvol-handle-free-canary \
    azvol_mount::rename_over_target_stales_it
host_job host_canary_row "azvol handle: read error as EOF canary" fs-tests azvol-read-eof-canary \
    azvol_mount::read_after_unlink_is_stale
host_job host_canary_row "azvol handle: aborted generation reissued canary" fs-tests azvol-abort-igen-canary \
    azvol_mount::aborted_create_never_reissued
# Blocks held for swap are written raw, so no snapshot may be taken over them.
host_job host_canary_row "azvol swap: snapshot while held canary" fs-tests azvol-swap-snapshot-canary \
    azvol_mount::snapshot_refused_while_swap
} # gate rows

# gate-slot: opt_s_canary_row 220
gate_rows_pkg_updates_row() {
# Updates and advisories (`azpkg outdated`, `azpkg upgrade`, Kconfig
# PKG_SEC_FLOOR_ENFORCE): the signed repository index, the report, the upgrade
# through the normal signed path, and the refusal to launch a package below its
# floor. The row passes when the suites do AND the tests that carry each
# property ran; the canaries below turn each check off, one at a time, and
# require exactly the test that carries it to fail.
pkg_updates_row() { # <label>
    local label="$1" out rc=0 t
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    host_cargo out "${REPO_ROOT}/tests/host/pkg-tests" test --release -- index:: upgrade:: tool:: apply:: python:: || rc=$?
    if [ "$rc" = 0 ] && ! echo "$out" | qgrep -q "test result: FAILED"; then
        for t in index::a_tampered_index_is_refused upgrade::upgrade_installs_the_newer_version_in_place_of_the_staged_one \
                 upgrade::an_older_offer_is_not_an_upgrade tool::the_tool_reports_what_is_outdated_and_upgrades_it \
                 apply::a_package_below_its_floor_is_marked_when_the_policy_enforces_floors \
                 apply::floors_come_only_from_a_verified_index_and_only_when_enforced \
                 apply::a_replayed_or_deleted_index_cannot_lift_a_floor \
                 apply::an_upgrade_whose_trial_rolls_back_leaves_the_old_version_applied \
                 apply::a_confirmed_upgrade_removes_the_old_version \
                 apply::the_old_version_keeps_running_while_the_new_one_waits \
                 apply::an_upgrade_that_cannot_be_applied_leaves_the_old_version_applied \
                 upgrade::each_signer_keeps_its_own_index_and_its_own_serial \
                 upgrade::an_index_that_differs_at_the_same_serial_is_refused \
                 upgrade::the_old_version_of_an_upgrade_is_removable_only_when_the_new_one_is_not_there \
                 apply::an_upgrade_the_volume_cannot_snapshot_leaves_the_old_version_applied \
                 index::banks::no_cut_or_torn_sector_of_a_write_loses_a_mark_or_a_floor \
                 index::banks::a_bank_that_fails_is_ignored_never_read_as_zeros \
                 index::banks::a_signer_cannot_evict_another_signers_floors \
                 index::a_remembered_floor_stays_while_an_index_floors_it \
                 apply::a_floor_outlives_a_boot_without_its_package \
                 index::banks::a_boot_that_cannot_read_a_sector_writes_nothing \
                 index::banks::a_rebuild_after_a_loss_outranks_every_bank_that_reads_again \
                 index::banks::the_provisioning_tool_writes_an_empty_bank_the_kernel_reads \
                 index::banks::an_erased_medium_of_a_provisioned_device_is_lost_not_new \
                 apply::past_the_quota_the_mark_rises_and_the_excess_is_recorded \
                 apply::a_failed_write_of_the_marks_is_on_record_and_no_store_is_not \
                 apply::a_boot_that_cannot_read_the_marks_says_so_and_writes_none \
                 apply::a_lost_memory_is_on_record_with_how_it_was_lost \
                 upgrade::an_install_past_the_signers_floor_quota_is_refused \
                 index::the_topology_refuses_exactly_the_key_ids_that_share_a_slot; do
            echo "$out" | qgrep -q "test ${t} \.\.\. ok" || { rc=1; echo "      did not run and pass: $t"; }
        done
    fi
    if [ "$rc" = 0 ]; then
        ok
    else
        bad
        echo "$out" | sed -n 's/^---- \(.*\) stdout ----$/      failed test: \1/p'
        echo "$out" | grep -m6 -E "^GATE TIMEOUT|^error|test result" | sed 's/^/      /'
        ci_debug_dump "pkg-updates" "$out"
    fi
}
host_job pkg_updates_row "azpkg: outdated, upgrade and security floors"
} # gate rows

# gate-slot: opt_s_canary_row 600
gate_rows_usb_volume_stale_descriptor_canary() {
host_job host_canary_row "usb volume: stale descriptor canary" fs-tests usb-volume-stale-fd-canary \
    a_pulled_stick_fails_its_open_files_and_the_next_stick_is_its_own
} # gate rows

# gate-slot: opt_s_canary_row 620
gate_rows_usb_volume_dirty_stick_repaired_canary() {
host_job host_canary_row "usb volume: dirty stick repaired canary" fs-tests fat-removable-repair-canary \
    a_dirty_stick_is_checked_but_repaired_only_when_the_option_is_on
} # gate rows

# gate-slot: opt_s_canary_row 660
gate_rows_tmpfs_full_table_canary() {
# The RAM file systems (`/` and `/tmp` tmpfs) through the VFS
# router: a full entry table hands out its last slot instead of refusing the next
# create (tests/host/fs-tests `tmpfs_rows`; the QEMU twin is the ktest
# `ram_fs_bound_refuses` under `ktest canaries (rv|arm)`).
host_job host_canary_row "tmpfs: full table canary" fs-tests tmpfs-bound-canary \
    a_full_entry_table_refuses_and_the_other_mount_is_unaffected
host_job mutant_row "tmpfs: total ceiling ignored canary" tmpfs-total-ignored
host_job mutant_row "tmpfs: shrunk file keeps its total canary" tmpfs-total-kept
host_job mutant_row "tmpfs: full /tmp blocks / canary" tmpfs-scratch-takes-all
host_job mutant_row "tmpfs: write inside a scratch file refused canary" tmpfs-inside-write-counted
} # gate rows

# gate-slot: lazy_host_row 60
gate_rows_fs_root_reaches_another_scratch_canary() {
host_job subdir_host_canary_row "fs: root reaches another scratch canary" y scratch-reach-canary root_misses_other_scratch
} # gate rows

# gate-slot: noext_host_row 530
gate_rows_fs_a_directory_listing_never_resumes_canary() {
host_job host_canary_row "fs: a directory listing never resumes canary" fs-tests dir-cursor-canary \
    listing_survives_deletions
host_job host_canary_row "fs: two creators lose a name canary" fs-tests fat-dir-unserialised-canary \
    two_creators_in_one_directory_keep_both_names
host_job host_canary_row "fs: two creators of one name canary" fs-tests fat-dir-unserialised-canary \
    two_creators_of_one_name_make_one_entry
host_job host_canary_row "fs: journal slot shared by two ops canary" fs-tests fat-dir-unserialised-canary \
    a_second_journaled_op_never_starts_over_a_pending_record
host_job host_canary_row "fs: a stale handle rewrites another entry canary" fs-tests fat-dir-unserialised-canary \
    a_handle_of_an_unlinked_file_does_not_update_the_entry_that_reused_its_slot
host_job host_canary_row "fs: an unbounded write hole canary" fs-tests fat-hole-unbounded-canary \
    a_hole_past_the_bound_is_refused_before_anything_is_written
host_job host_canary_row "fs: a failed hole keeps its clusters canary" fs-tests fat-hole-unbounded-canary \
    a_hole_that_runs_out_of_space_gives_its_clusters_back
host_job host_canary_row "fs: a name with unrepresentable bytes canary" fs-tests fat-name-bytes-canary \
    a_name_that_is_not_a_short_name_is_refused_at_create
host_job host_canary_row "fs: a name born deleted leaks chains canary" fs-tests fat-name-bytes-canary \
    a_name_born_deleted_costs_no_cluster
host_job host_canary_row "fs: a truncate grow holds a whole-file buffer canary" fs-tests fat-truncate-heap-canary \
    a_grow_takes_no_buffer_of_the_length
host_job host_canary_row "fs: an overlay compares raw bytes canary" fs-tests overlay-raw-compare-canary \
    an_alias_of_a_set_name_reads_the_sets_file
host_job host_canary_row "fs: a dot directory skipped by the check canary" fs-tests fat-low-hardening-canary \
    the_mount_check_walks_a_directory_whose_name_starts_with_a_dot
host_job host_canary_row "fs: a misaligned journal offset replayed canary" fs-tests fat-low-hardening-canary \
    an_overwrite_record_with_a_misaligned_offset_is_discarded
host_job host_canary_row "fs: a name with a slash listed canary" fs-tests fat-low-hardening-canary \
    a_name_with_a_slash_or_a_nul_is_not_listed
host_job host_canary_row "fs: a limited check serves read-write canary" fs-tests fat-low-hardening-canary \
    the_check_verdict_follows_the_policy
host_job host_canary_row "fs: a FAT32 read error is a short file canary" fs-tests fat-short-read-ok-canary \
    bad_sector_is_an_error
host_job host_canary_row "fs: an unreadable directory gets a second entry canary" fs-tests fat-dir-error-empty-canary \
    unreadable_dir_takes_no_name
host_job host_canary_row "fs: a rename over an unreadable directory canary" fs-tests fat-dir-error-empty-canary \
    rename_needs_whole_dir
host_job host_canary_row "fs: an unreadable directory is removed as empty canary" fs-tests fat-dir-error-empty-canary \
    unreadable_dir_is_not_empty
host_job host_canary_row "fs: a listing cut by a read error is complete canary" fs-tests fat-dir-error-empty-canary \
    cut_listing_is_an_error
host_job host_canary_row "fs: a read error is end of file canary" fs-tests vfs-read-error-eof-canary \
    bad_sector_fails_vfs_read
host_job mutant_row "fs: bytes before a read error are lost canary" fs-run-error-loses-bytes
host_job mutant_row "fs: a read error in a long read is the end canary" fs-run-error-is-end
host_job host_canary_row "fs: a short page is cached as zeros canary" fs-tests page-short-fill-canary \
    short_page_is_refused
host_job host_canary_row "fs: a whole-file read takes a prefix canary" fs-tests whole-read-prefix-canary \
    whole_read_all_or_failed
host_job host_canary_row "fs: a create over a name that cannot be read canary" fs-tests create-on-stat-error-canary \
    only_absent_name_is_created
host_job host_canary_row "fs: two appends at one offset canary" fs-tests append-unclaimed-canary \
    two_opens_append_apart
host_job host_canary_row "fs: two writes make a file longer at once canary" fs-tests append-unclaimed-canary growing_writes_take_turns
host_job host_canary_row "fs: a truncate makes a file longer under a write canary" fs-tests append-unclaimed-canary \
    growing_truncate_waits_its_turn
host_job host_canary_row "fs: a write brings an unlinked name back canary" fs-tests gone-name-comes-back-canary \
    unlinked_file_is_stale
host_job host_canary_row "fs: an open file keeps its old name canary" fs-tests gone-name-comes-back-canary \
    open_file_follows_its_name
host_job host_canary_row "fs: a write-back puts the old size back canary" fs-tests fat-inside-write-entry-canary \
    inside_write_keeps_new_size
host_job mutant_row "fs: a page dirtied during a flush is forgotten canary" dirty-page-joins-the-flush
host_job mutant_row "fs: a page dirtied after a drop is forgotten canary" dirty-rows-cleared-after-the-drop
host_job mutant_row "fs: a volume reports its twin's failure canary" write-back-failure-by-type
host_job mutant_row "fs: the number of an open wraps canary" open-number-32-bits
host_job mutant_row "fs: a flush answers for a page whose write failed canary" settle-trusts-the-other
host_job mutant_row "ext4: a name past its block canary" fuzz-ext4-dirent-past-block
host_job host_canary_row "fs: old bytes before the end come back canary" fs-tests cache-old-end-canary write_across_the_end_stays
host_job host_canary_row "fs: an unlink keeps the chain canary" fs-tests fat-unlink-no-free-canary \
    crash_log_and_staged_ota_files_leave_by_their_fat_path
host_job host_canary_row "fs: a failed write cuts by a stale size canary" fs-tests fat-stale-size-cut-canary \
    a_failed_write_does_not_free_the_clusters_another_handle_added
host_job host_canary_row "fs: a handle outlives a removed entry canary" fs-tests fat-stale-handle-canary \
    a_handle_of_a_removed_entry_is_closed_even_when_the_name_comes_back
host_job host_canary_row "fs: an overwrite holds the claim over its data canary" fs-tests fat-write-claim-wide-canary \
    an_overwrite_writes_its_data_before_it_takes_the_volume_claim
} # gate rows

# gate-slot: irq_handlers_on_their_own_stack 20
gate_rows_entropy_scenario() {
    # Entropy: virtio-rng seeds the pool, and the pool
    # reaches a consumer the log can show without revealing it -- the stack
    # canary's fingerprint. Two boots, legacy then modern MMIO transport: each
    # must print the seeded line and the pool-drawn canary line, neither may
    # match QEMU_FAIL_RE, and the two fingerprints must differ. A pool that
    # ignored its seed, or a canary left at the fixed default, prints the same
    # fingerprint twice. Every other row boots without the device and prints
    # "[ENTROPY] pool unseeded" and "[SEC] Stack canary: fixed (pool unseeded)"
    # -- never "FAILED:".
    entropy_scenario() {
        local label="entropy: virtio-rng seeds the pool"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local i log pid n fp legacy fps=""
        par_ready
        for i in 1 2; do
            log="$CI_LOG_DIR/entropy-$i.log"; rm -f "$log"
            if [ "$i" = 1 ]; then legacy=true; else legacy=false; fi
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 4 \
                -global virtio-mmio.force-legacy=$legacy \
                -device virtio-rng-device >"$log" 2>&1 &
            pid=$!
            n=0
            while [ "$n" -lt 120 ]; do
                grep -aq "Starting scheduler on boot CPU" "$log" 2>/dev/null && break
                grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                n=$((n + 1)); sleep 0.5
            done
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            if grep -aqiE "panic|\[FATAL\]" "$log" || grep -aqE "$QEMU_FAIL_RE" "$log"; then
                bad; echo "      boot $i (force-legacy=$legacy) reported failure:"
                grep -aiE -m4 "FAIL|panic" "$log" | sed 's/^/      /'
                echo "      log kept: $log"; return
            fi
            if ! grep -aq "Starting scheduler on boot CPU" "$log"; then
                bad; echo "      boot $i: kernel_main did not complete within 60 s; log kept: $log"; return
            fi
            if ! grep -aq "\[ENTROPY\] pool seeded: " "$log"; then
                bad; echo "      boot $i (force-legacy=$legacy): no seeded line:"
                grep -a -m2 "ENTROPY" "$log" | sed 's/^/      /'
                echo "      log kept: $log"; return
            fi
            fp=$(grep -a "\[SEC\] Stack canary: from the entropy pool, fingerprint " "$log" \
                 | sed -n 's/.*fingerprint \([0-9a-f]\{6\}\).*/\1/p' | sed -n 1p)
            if [ -z "$fp" ]; then
                bad; echo "      boot $i: the canary was not drawn from the pool:"
                grep -a -m2 "Stack canary" "$log" | sed 's/^/      /'
                echo "      log kept: $log"; return
            fi
            fps="$fps $fp"
        done
        set -- $fps
        if [ "$1" = "$2" ]; then
            bad; echo "      both boots printed canary fingerprint $1 (a collision is 1 in 2^24)"
            echo "      logs kept: $CI_LOG_DIR/entropy-1.log $CI_LOG_DIR/entropy-2.log"; return
        fi
        ok; rm -f "$CI_LOG_DIR/entropy-1.log" "$CI_LOG_DIR/entropy-2.log"
    }
    par "entropy: virtio-rng seeds the pool" entropy_scenario
} # gate rows

# gate-slot: riscv64_blk_guest_stop_survives 20
gate_rows_riscv64_blk_idle_disk_is_no_stall() {
    par "riscv64: blk: idle disk is no stall" blk_idle_row riscv64
    par "riscv64: persisted seed rotates" entseed_rotate_row riscv64
    par "riscv64: persisted seed seeds" entseed_alone_row riscv64
    par "riscv64: seed diskless unchanged" entseed_diskless_row riscv64
    par "riscv64: seed spares the filesystem" entseed_noheadroom_row riscv64
    par "riscv64: GPT records partition" entseed_gpt_row riscv64
} # gate rows

# gate-slot: riscv64_seed_refreshed_at_reboot 10
gate_rows_riscv64_seed_refreshed_at_reboot() {
        par "riscv64: seed refreshed at reboot" entseed_orderly_row riscv64
} # gate rows

# gate-slot: embedded64_group 10
gate_rows_embedded64_group() {
    embedded64_group() {
        KERNEL="$EMBEDDED_KERNEL" QEMU_KEEP_LOG=1 qemu_run "embedded: boots in 64 MiB" "Starting scheduler on boot CPU" 60 -smp 4 -m 64M \
            -global virtio-mmio.force-legacy=false -drive file=$AZOS_OUT/build/disk-embedded64-gatekey.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
        embedded_census_row "embedded: census and task view" "$CI_LOG_DIR/embedded-boots-in-64-MiB.log"
    }
} # gate rows

# gate-slot: embedded_boots_in_64_mib 10
gate_rows_embedded_boots_in_64_mib() {
        par "embedded: boots in 64 MiB" embedded64_group
        KERNEL="$EMBEDDED_KERNEL" par_row qemu_run "embedded: boots in 16 MiB" "Starting scheduler on boot CPU" 60 -smp 4 -m 16M \
            -global virtio-mmio.force-legacy=false -drive file=$AZOS_OUT/build/disk-embedded16-gatekey.img,if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: userspace_syscall_abi 10
gate_rows_userspace_syscall_abi() {
    # 180s, not 90: this is the heaviest scenario (boots a disk, mounts FAT32,
    # loads and execs a userspace ELF) and these bounds are WALL CLOCK, so they
    # have to absorb however loaded the machine is. Seen failing at 90s on a
    # busy host while passing in seconds on an idle one.
    par_row qemu_run "userspace: syscall ABI" "SYSCALL_TEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-systest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: secure_boot_rejects_unsigned 10
gate_rows_secure_boot_rejects_unsigned() {
    # CONTROL: no .SIG at all. Asserts the reason as well as the refusal, so
    # this can no longer pass as "no trusted key".
    par_row qemu_run "secure boot rejects unsigned" \
        "FATAL: slot A rejected — signature file absent" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0

    # ACCEPT: the Ed25519 verifier runs over a 256 KiB image and succeeds.
    # This is the only scenario in the whole gate in which the signature verifier is
    # reached at all.
    par_row qemu_run "secure boot accepts signed" "Slot A signature: verified" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-signed.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0

    # REJECT: same image, one bit flipped in the signature scalar. Must fail
    # with SignatureInvalid specifically — SignatureMalformed or
    # PubkeyMismatch here would mean the fixture is broken and the curve
    # arithmetic was skipped again.
    par_row qemu_run "secure boot rejects bad sig" \
        "FATAL: slot A rejected — signature invalid for image contents" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-badsig.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: aarch64_secboot_unsigned 10
gate_rows_aarch64_secboot_unsigned() {
        # CONTROL: no .SIG at all. Bails before any crypto — on its own it
        # proves nothing about the curve, which is why the other two exist.
        par_row a64_qemu_run "aarch64 secboot unsigned" \
            "FATAL: slot A rejected — signature file absent" 180 \
            $AZOS_OUT/build/disk-aarch64.img

        # ACCEPT: the Ed25519 verifier runs over a 256 KiB image and succeeds.
        # The only aarch64 row in the gate in which the signature verifier is reached
        # and returns true.
        par_row a64_qemu_run "aarch64 secboot signed" \
            "Slot A signature: verified" 180 \
            $AZOS_OUT/build/disk-aarch64-signed.img

        # REJECT: same image, one bit flipped in the signature scalar s. Must
        # fail with SignatureInvalid specifically — SignatureMalformed or
        # PubkeyMismatch here would mean the curve arithmetic was skipped.
        par_row a64_qemu_run "aarch64 secboot bad sig" \
            "FATAL: slot A rejected — signature invalid for image contents" 180 \
            $AZOS_OUT/build/disk-aarch64-badsig.img
} # gate rows

# gate-slot: disk_part_row_scenario 10
gate_rows_disk_part_row_scenario() {
    # The partition-scoped `block` capability from ring 3, on a PARTITIONED medium. Every other
    # image is a bare FAT32 medium, so the partition table, the FAT32 mount at
    # a partition's start and a partition-scoped `block` endpoint had host
    # tests and no boot. `build/disk-parted.img` is the captest volume inside
    # partition 0 of a GPT (LBA 2048) with a 64-sector raw partition 1 after
    # it; `disk-part-row` grants autorun partition 1 read/write by its GUID and spawns a
    # probe that reads the refusal back off the flight recorder.
    #
    # captest writes RELATIVE sectors 0 and 63 of partition 1 (io_ring block
    # entries) and is refused relative 64. The row also grants
    # partition 0 READ, and captest reads partition 0's FAT32 boot sector
    # and both partitions' sizes, each entry naming its partition by the
    # endpoint's badge. After QEMU exits the image is read on the host: the two
    # patterns must sit at partition 1's ABSOLUTE start and start + 63, LBA 0
    # must still be the protective MBR and LBA 1 the GPT header, and absolute LBA 0..63 must hold no pattern — a
    # kernel that took the sector as absolute would have written the MBR and
    # LBA 63, and one that skipped the range check would print no scope line.
    #
    # Canaries, run by hand: `partition::resolve`
    # returning the relative sector unchanged turns captest's first write into
    # a refusal-free write of LBA 0 and the host check red; `block_io`
    # admitting every partition request removes the scope line and the record.
    disk_part_row_scenario() {
        local label="disk: partition cap refused from ring 3"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/disk-part-row.log"
        rm -f "$log"
        if ! kbuild "qemu,disk-part-row,captest-row"; then
            bad; echo "      kernel build failed (qemu,disk-part-row)"; return
        fi
        make_disk $AZOS_OUT/build/disk-parted.img
        job_disk $AZOS_OUT/build/disk-parted.img
        local parted="$JDISK"
        par_ready

        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" \
            -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$parted",if=none,format=raw,id=hd0 \
            -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            if grep -aqE "DISKPART\] (NOT )?RECORDED" "$log" 2>/dev/null \
               && grep -aqE "CAPTEST\] (ALL PASSED|FAILED)" "$log" 2>/dev/null; then
                break
            fi
            grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null

        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]" "$log" | sed "s|^|      |"
            echo "      log kept: $log"; return
        fi
        local want
        for want in "[DISK] partitions: 3 (GPT)" \
                    "[DISK]   part 0: LBA 2048 + " \
                    "base LBA 2048" \
                    "[FS] page cache installed: " \
                    "[FS] FAT32 mounted at /fat" \
                    "[AUTORUN][CAP-SEED] minted kind=Endpoint target=block.gpt.ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3b" \
                    "[CAPTEST]   ok   block write(rel 0) [inside the raw partition]" \
                    "[CAPTEST]   ok   block write(rel 64) [one past the end]" \
                    "[CAPTEST] partition checks done" \
                    "partition 0x485edd89 refused write sector 64+1" \
                    "[AUTORUN][CAP-SEED] minted kind=Endpoint target=block.gpt.6abc99bf-8a62-5a9b-a710-e54f0d0aa79f" \
                    "[CAPTEST]   ok   block read(FAT32, rel 0) is its boot sector" \
                    "[CAPTEST]   ok   sectors(raw partition) is its 64 sectors" \
                    "[CAPTEST] block endpoint checks done" \
                    "[DISKPART] RECORDED" \
                    "[CAPTEST] ALL PASSED"; do
            if ! grep -aqF "$want" "$log" 2>/dev/null; then
                bad; echo "      missing: $want"
                grep -aE -m6 "DISK|DISKPART|CAPTEST\].*(FAIL|disk)|FAT32\] Mounted" "$log" | sed "s|^|      |"
                echo "      log kept: $log"; return
            fi
        done
        # The image, read back on the host: where did the two writes land?
        local verdict
        verdict=$(python3 - "$parted" <<'PY'
import struct, sys
d = open(sys.argv[1], "rb").read()
S = 512
mbr = d[:S]
if mbr[510:512] != b"\x55\xaa" or mbr[446 + 4] != 0xEE or d[S:S + 8] != b"EFI PART":
    print("BAD LBA 0 and 1 are no longer the protective MBR and the GPT header"); sys.exit()
start1, last1 = struct.unpack_from("<QQ", d, 2 * S + 128 + 32)
n1 = last1 - start1 + 1
for lba, tag in ((start1, b"AZOS-P3-REL000"), (start1 + 63, b"AZOS-P3-REL063")):
    if d[lba * S:lba * S + len(tag)] != tag:
        print("BAD LBA %d does not hold %s" % (lba, tag.decode())); sys.exit()
if b"AZOS-P3-REL" in d[:64 * S]:
    print("BAD a pattern landed in absolute LBA 0..63"); sys.exit()
if b"AZOS-P3-REL" in d[(start1 + n1) * S:]:
    print("BAD a pattern landed past partition 1"); sys.exit()
print("OK partition 1 at LBA %d holds both patterns" % start1)
PY
)
        case "$verdict" in
            OK*) ;;
            *) bad; echo "      host read-back: ${verdict:-no verdict}"; echo "      log kept: $log"; return ;;
        esac
        ok; rm -f "$log"
    }
    par "disk: partition cap refused from ring 3" disk_part_row_scenario
} # gate rows

# gate-slot: userspace_abi_conformance 10
gate_rows_userspace_abi_conformance() {
    # The `endpoint.demo` check rides in this row rather than in one of its own.
    # `abitest` spawns `EPSRV.ELF`, calls `endpoint.demo` by CAPABILITY
    # (SYS_IPC_CALL, 582 — never by TID), checks the reply carries
    # `w0 + 1` so it cannot have come from zeroed registers or a stale slot,
    # and reaps the server to read its own verdict. Five checks, and
    # `ALL PASSED` is false if any of them fails, so the marker covers them.
    par_row qemu_run "userspace: ABI conformance" "ABITEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    # A ring-3 task refused twice reads its Domain's own receipts 1 and 2 from
    # its vDSO task page (abitest `check_own_receipt`, its first check, and
    # abichild `receipt`). Canary `canary=receipt-global-id`: the receipt is
    # the record's id, a count over every Domain, and the check prints FAIL.
    par_row qemu_run "receipts: a refused task reads its own" "ABITEST]   ok   receipt: its own receipts" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    par_row qemu_run "receipts: a refused task reads its own canary" "ABITEST]  FAIL  receipt: its own receipts" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 -append "canary=receipt-global-id"
} # gate rows

# gate-slot: vdso_write_window_masked 10
gate_rows_vdso_write_window_masked() {
    par_row qemu_run "vdso: write window masked" "ABITEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: userspace_syscall_latency 10
gate_rows_userspace_syscall_latency() {
    # latbench times calls on the wheel and the IMU, which only a robot topology grants.
    par "userspace: syscall latency" kq "qemu,use-robot" "userspace: syscall latency" "LATBENCH] DONE" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-latbench.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: userspace_1_hart_smp_1 10
gate_rows_userspace_1_hart_smp_1() {
    par "userspace: 1 hart (-smp 1)" kq "qemu,use-robot" "userspace: 1 hart (-smp 1)" "LATBENCH] DONE" 180 \
        -smp 1 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-latbench.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: userspace_ipc 10
gate_rows_userspace_ipc() {
    par_row qemu_run "userspace: IPC" "IPCTEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-ipctest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mem_quota_refuses_a_runaway_mapping 10
gate_rows_mem_quota_refuses_a_runaway_mapping() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|map granted (0|256) of 256" \
        par_row qemu_run "mem quota refuses a runaway mapping" "ABITEST] map granted [1-9][0-9]* of 256 pages" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mem_quota_lets_real_work_through 10
gate_rows_mem_quota_lets_real_work_through() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|\[MM\] page-table root" \
        par_row qemu_run "mem quota lets real work through" "ABITEST] map granted 256 of 256 pages" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mm_canary_exit_frees_a_live_root_refused 10
gate_rows_mm_canary_exit_frees_a_live_root_refused() {
    # The refused teardown keeps the frames, and the bill read after it: the exiting task's Domain still pays for them
    # (crates/core/sched/src/scheduler/lifecycle.rs `say_kept_bill`). A Domain charged less is `[MM] FAILED`.
    QEMU_FAIL_RE='\[FATAL\]|\[MM\] FAILED' \
        par_row qemu_run "mm: canary (exit frees a live root) refused" "MM] exit teardown refused: Domain [0-9]* pays on for [1-9][0-9]* pages and [0-9]* bytes of page tables" 90 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mem_locked_row_zero_faults 10
gate_rows_mem_locked_row_zero_faults() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|exits: faults=[1-9]|exec REFUSED" \
        par_row qemu_run "mem: locked row, zero faults" "MEM] locked task [0-9]* exits: faults=0 " 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-uhello.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mem_locked_row_refuses_a_forking_image 10
gate_rows_mem_locked_row_refuses_a_forking_image() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|ABITEST] ALL PASSED" \
        par_row qemu_run "mem: locked row refuses a forking image" "AUTORUN\]\[MEM\] REFUSED: ABITEST.ELF runs under the locked row" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: mem_row_instances_refuse_a_spawn 10
gate_rows_mem_row_instances_refuse_a_spawn() {
    par_row qemu_run "mem: row instances refuse a spawn" "\[MEM\] spawn REFUSED: EPSRV.ELF -- its row already has 1 of 1 live instance(s) (instance refusals: 1)" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-abitest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: x86_64_machine_check_stops_records_halts 130
gate_rows_x86_64_pci_ahci_disk_without_trim() {
    par "x86_64: PCI AHCI disk without TRIM" x86_ahci_row "x86_64: PCI AHCI disk without TRIM" NOTRIM
} # gate rows

# gate-slot: x86_blk_idle_row 10
gate_rows_x86_blk_idle_row() {
    x86_blk_idle_row() { # x86_blk_idle_row <label> <virtio|nvme|ahci>
        local label="$1" drv="$2" why="" tag
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" dimg="$CI_LOG_DIR/disk-x86-${tag}.img"
        local -a dev=(); local machine=microvm found
        rm -f "$kimg" "$kimg.features"
        case "$drv" in
            virtio)
                x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
                dev=(-drive "file=$dimg,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0)
                found='\[VIRTIO-BLK\] Found block device' ;;
            nvme|ahci)
                logged make x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config \
                    X86_64_KCONFIG="$AZOS_OUT/build/x86_64-idle-${tag}.config" \
                    X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-idle-${tag}" X86_64_IMG="$kimg" \
                    && builtin printf '\n' >"$kimg.features" \
                    || { bad; echo "      make x86_64 (the PCI configuration) did not build"; return; }
                if [ "$drv" = nvme ]; then
                    machine=microvm,pcie=on
                    dev=(-drive "file=$dimg,if=none,format=raw,id=idle0" -device nvme,serial=deadbeef,drive=idle0)
                    found='\[NVME\] controller .* ns1'
                else
                    machine=q35
                    dev=(-drive "file=$dimg,if=none,format=raw,id=idle0" -device ich9-ahci,id=ahci -device ide-hd,drive=idle0,bus=ahci.0)
                    found='\[AHCI\] port [0-9]+ .*: [0-9]+ sectors mode=irq'
                fi ;;
        esac
        row_disk $AZOS_OUT/build/disk-x86_64.img "$dimg" \
            || { bad; echo "      $AZOS_OUT/build/disk-x86_64.img did not build"; rm -f "$kimg" "$kimg.features"; return; }
        par_ready
        X86_LINGER=$X86_BLK_IDLE_SECONDS X86_MACHINE=$machine x86_qemu "$kimg" "$log" 150 'azos\$ |KERNEL PANIC' -smp 2 -nic none "${dev[@]}" \
            || { rm -f "$kimg" "$kimg.features" "$dimg"; return; }
        rm -f "$kimg" "$kimg.features" "$dimg"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        [ -z "$why" ] && ! grep -aqE "$found" "$log" && why="the $drv driver did not find its disk: the row proves nothing"
        [ -z "$why" ] && ! grep -aqF '[FS] FAT32 mounted at /fat' "$log" && why="the volume did not mount from the $drv disk: the row proves nothing"
        [ -z "$why" ] && ! grep -aqF 'azos$ ' "$log" && why="the boot did not reach the shell's prompt: the row proves nothing"
        if [ -z "$why" ]; then
            local idle
            idle="$(sed -n '/azos\$ /,$p' "$log" | grep -acE "guest did not run for")"
            if [ "$idle" != 0 ]; then
                why="the driver said the guest did not run $idle time(s) after the boot's disk I/O was over: $(sed -n '/azos\$ /,$p' "$log" | grep -aE 'guest did not run for' | sed -n 1p)"
            fi
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64: blk: idle disk is no stall (virtio-blk)" x86_blk_idle_row "x86_64: blk: idle disk is no stall (virtio-blk)" virtio
    par "x86_64: blk: idle disk is no stall (NVMe)" x86_blk_idle_row "x86_64: blk: idle disk is no stall (NVMe)" nvme
    par "x86_64: blk: idle disk is no stall (AHCI)" x86_blk_idle_row "x86_64: blk: idle disk is no stall (AHCI)" ahci
} # gate rows

# gate-slot: x86_pc_nehalem 20
gate_rows_x86_pc_nehalem_refuses_without_smep() {
    par "x86_pc: Nehalem refuses without SMEP" x86_pc_row "x86_pc: Nehalem refuses without SMEP" Nehalem-v1 \
        '[ISA] FATAL: smep is `require` (Kconfig X86_SMEP_REQUIRE) but this CPU does not implement it; refusing to boot' \
        "[MITIGATE] indirect branches"
} # gate rows

# gate-slot: ipc_census_counters_zero 10
gate_rows_ipc_census_counters_zero() {
    # Chain E commit 3: the placement-histogram audit
    # (`scheduler::hist_check`, compiled by ipc-census) prints HIST_DRIFT when a
    # recorded key and the live one disagree for 10 ms; the IPC hand-off now
    # stores keys crosswise, so a drift here fails the row instead of scrolling.
    QEMU_FAIL_RE="$QEMU_FAIL_RE|mem quota refused=[1-9]|HIST_DRIFT" \
    par_row qemu_run "ipc: census counters zero" "IPCTEST] ALL PASSED" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-ipctest.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: userspace_reflex_reacts 10
gate_rows_userspace_reflex_reacts() {
    # KNOWN GAP, measured twice rather than assumed. This marker proves reflex
    # RAN and logged; it does not prove the motors were COMMANDED. Stubbing
    # `MotorServer::speed` to return 0 without calling `motor_stop` leaves
    # this scenario GREEN.
    #
    # A marker at the actuation gate was tried on the same day and removed: it
    # does not discriminate either. `rt_motor_task` writes the motors every
    # control tick, so a print in `actuation_gate` fires ~2300 times per boot
    # regardless — 2328 in the baseline, 2308 with the typed call stubbed to
    # actuate nothing. A check on it would always pass, which is worse than no
    # check because it reads as coverage.
    #
    # What would work needs one of: caller identity at the gate hook (whose
    # signature is `(id, speed)` and is on the actuation path, so widening it
    # is not a test change), or a marker inside `MotorServer::speed` with
    # the smoke feature plumbed into `crates/core/syscall`. Recorded rather than
    # guessed at.
    par_row qemu_run "userspace: reflex reacts" "reflex] Clear" 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-reflex.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: config_tampered_config_sig_fails_closed 10
gate_rows_config_tampered_config_sig_fails_closed() {
    # The marker names the reason (a v2 sidecar whose signature does
    # not verify), so a refusal for any other reason cannot pass the row.
    par_row qemu_run "config: tampered CONFIG.SIG fails closed" "(CONFIG.SIG did not verify) — fell back to factory defaults" 90 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-configtamper.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: safety_envelope_refuses 10
gate_rows_safety_envelope_refuses() {
    par_row qemu_run "safety: envelope refuses" "ENVELOPE] refused: asked (100,-100) applied (80,-80)" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-envelope.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: safety_envelope_records 10
gate_rows_safety_envelope_records() {
    par_row qemu_run "safety: envelope RECORDS" "ENVSMOKE] RECORDED" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-envelope.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: safety_estop_record_is_durable 10
gate_rows_safety_estop_record_is_durable() {
    par_row qemu_run "safety: estop record is durable" "ENVSMOKE] ESTOP DURABLE" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-envelope.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: fat_barrier_scenario 10
gate_rows_fat_barrier_scenario() {
    # FAT32 journal barriers under a power cut that REORDERS (STOR).
    #
    # The row above cuts at the last flush, which never reorders, so it cannot
    # see a missing ordering barrier. `fat-barrier-smoke` checks BARRIER.DAT
    # right after mount (journal recovery has run), then creates it (1400 B,
    # 3 clusters) and overwrites it (900 B, 2 clusters) through
    # `FileSystem::write_all` and `fsync`, and parks. Boot 1 runs on a write-cache=on disk
    # behind `blklogwrites`; `blklog_crash_image.py --cuts` then lists, for
    # every flush epoch from the first PENDING journal record on, every
    # subset of that epoch's writes grouped by class (journal / FAT / root
    # directory / data), and each distinct image is booted: the check must
    # find the file absent, old or new, its chain sound (no link into a free
    # cluster, EOC at the length its size needs) and the journal idle.
    # Class granularity only; `tests/host/fs-tests` `power_cut::*` enumerates
    # every per-sector subset. Canary, run by hand: delete the first barrier
    # of `journaled` (after the PENDING record) and
    # a cut that keeps only the FAT writes of that epoch prints
    # `FATBARRIER] FAIL ... FREE`.
    fat_barrier_scenario() {
        local label="storage: journal power cuts"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log1="$CI_LOG_DIR/fat-barrier-boot1.log"
        local log2="$CI_LOG_DIR/fat-barrier-cut.log"
        local img="$CI_LOG_DIR/fat-barrier.img"
        local pristine="$CI_LOG_DIR/fat-barrier-pristine.img"
        local wlog="$CI_LOG_DIR/fat-barrier.wlog"
        local crash="$CI_LOG_DIR/fat-barrier-crash.img"
        local cuts="$CI_LOG_DIR/fat-barrier-cuts.txt"
        rm -f "$log1" "$log2" "$img" "$pristine" "$wlog" "$crash" "$cuts"
        if ! kbuild "qemu,fat-barrier-smoke"; then return; fi
        row_disk $AZOS_OUT/build/disk.img "$img"; row_disk $AZOS_OUT/build/disk.img "$pristine"
        if ! qemu-img create -f raw "$wlog" 256M >/dev/null 2>&1; then
            bad; echo "      qemu-img could not create the write log"; return
        fi
        local pid i
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 1 \
            -blockdev "driver=blklogwrites,node-name=d0,file.driver=file,file.filename=$img,log.driver=file,log.filename=$wlog,log-sector-size=512,log-super-update-interval=1" \
            -device virtio-blk-device,drive=d0,write-cache=on >"$log1" 2>&1 &
        pid=$!; i=0
        while [ "$i" -lt 240 ]; do
            grep -aqE "FATBARRIER\] (parked|FAIL)" "$log1" 2>/dev/null && break
            grep -aqiE "panic|\[FATAL\]" "$log1" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.25
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if ! grep -aq "VIRTIO-BLK\] flush: negotiated" "$log1" 2>/dev/null \
           || ! grep -aqF "FATBARRIER] check: BARRIER.DAT absent" "$log1" 2>/dev/null \
           || ! grep -aqF "FATBARRIER] parked" "$log1" 2>/dev/null; then
            bad; echo "      boot 1 did not negotiate FLUSH, start without BARRIER.DAT, or park:"
            grep -a "VIRTIO-BLK\] flush\|FATBARRIER\]" "$log1" | tr -d '\r' | sed "s|^|        |"
            echo "      log kept: $log1"; return
        fi
        if ! python3 tools/image/blklog_crash_image.py --cuts "$pristine" "$wlog" >"$cuts" 2>"$cuts.sum"; then
            bad; echo "      could not list the cut images: $(cat "$cuts.sum")"; return
        fi
        local k cls n=0 absent=0 old=0 new=0
        while read -r k cls; do
            # stdin from /dev/null for both: this loop reads the cut list
            # on stdin, and QEMU (-nographic) would swallow the rest of it.
            python3 tools/image/blklog_crash_image.py --cut "$k" "$cls" "$pristine" "$wlog" "$crash" </dev/null || {
                bad; echo "      could not build cut $k $cls"; return; }
            rm -f "$log2"
            par_ready
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 1 \
                -drive "file=$crash,if=none,format=raw,id=d0" \
                -device virtio-blk-device,drive=d0 </dev/null >"$log2" 2>&1 &
            pid=$!; i=0
            while [ "$i" -lt 240 ]; do
                grep -aqE "FATBARRIER\] (check|FAIL)" "$log2" 2>/dev/null && break
                grep -aqiE "panic|\[FATAL\]" "$log2" 2>/dev/null && break
                kill -0 "$pid" 2>/dev/null || break
                i=$((i + 1)); sleep 0.25
            done
            kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            if ! grep -aqE "FATBARRIER\] check: BARRIER.DAT (absent|old|new), chain sound, journal idle" "$log2"; then
                bad; echo "      cut in epoch $k keeping classes '$cls' ($(cat "$cuts.sum")):"
                grep -a "FATBARRIER\]\|FAT32\] Journal" "$log2" | tr -d '\r' | sed "s|^|        |"
                cp "$log2" "$log2.kept"; echo "      logs kept: $log1 $log2.kept"; return
            fi
            n=$((n + 1))
            grep -aqF "BARRIER.DAT absent" "$log2" && absent=$((absent + 1))
            grep -aqF "BARRIER.DAT old" "$log2" && old=$((old + 1))
            grep -aqF "BARRIER.DAT new" "$log2" && new=$((new + 1))
        done <"$cuts"
        # All three outcomes must have been reached, or the cuts did not span
        # the operations they claim to.
        if [ "$n" -lt 3 ] || [ "$absent" -eq 0 ] || [ "$old" -eq 0 ] || [ "$new" -eq 0 ]; then
            bad; echo "      $n cut boots: absent=$absent old=$old new=$new -- the cuts do not span create + overwrite"
            return
        fi
        ok; echo "      $n cut boots: absent=$absent old=$old new=$new ($(sed 's/^# //' "$cuts.sum"))"
        rm -f "$log1" "$log2" "$img" "$pristine" "$wlog" "$crash" "$cuts" "$cuts.sum"
    }
    par "storage: journal power cuts" fat_barrier_scenario
} # gate rows

# gate-slot: storage_mmc_flush_sdhci 10
gate_rows_storage_mmc_flush_sdhci() {
        QEMU_FAIL_RE="$QEMU_FAIL_RE|MMCSMOKE\] (IRQ )?FAIL" \
            par_row qemu_run "storage: mmc flush (sdhci)" "MMCSMOKE] IRQ PASS" 60 -smp 1 \
            -device sdhci-pci -drive file="$mmc_sd_img",if=none,format=raw,id=sd0 \
            -device sd-card,drive=sd0
} # gate rows

# gate-slot: mmc_flush_canary_row 10
gate_rows_mmc_flush_canary_row() {
    mmc_flush_canary_row() {
        local label="storage: mmc flush canary"
        printf "  %-26s" "${label}..."
        local log="$CI_LOG_DIR/mmc-flush-canary.log" sd="$CI_LOG_DIR/mmc-sd-canary.img"
        rm -f "$log" "$sd"; dd if=/dev/zero of="$sd" bs=1M count=64 2>/dev/null
        if ! logged kbuild "qemu,mmc-flush-canary"; then
            bad; echo "      qemu,mmc-flush-canary kernel did NOT build (row not run)"; return
        fi
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 1 \
            -device sdhci-pci -drive file="$sd",if=none,format=raw,id=sd0 \
            -device sd-card,drive=sd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 120 ]; do
            grep -aqE "MMCSMOKE\] (PASS|FAIL)" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if grep -aqF "MMCSMOKE] FAIL flush answered Ok without reading the card status" "$log"; then
            ok; rm -f "$log" "$sd"
        else
            bad; echo "      a flush that never asks the card was not caught — log kept: $log"
        fi
    }
    par "storage: mmc flush canary" mmc_flush_canary_row
    mmc_poll_canary_row() {
        local label="storage: mmc irq canary"
        printf "  %-26s" "${label}..."
        local log="$CI_LOG_DIR/mmc-poll-canary.log" sd="$CI_LOG_DIR/mmc-sd-poll-canary.img"
        rm -f "$log" "$sd"; dd if=/dev/zero of="$sd" bs=1M count=64 2>/dev/null
        if ! logged kbuild "qemu,mmc-poll-canary"; then
            bad; echo "      qemu,mmc-poll-canary kernel did NOT build (row not run)"; return
        fi
        par_ready
        "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" -smp 1 \
            -device sdhci-pci -drive file="$sd",if=none,format=raw,id=sd0 \
            -device sd-card,drive=sd0 >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 120 ]; do
            grep -aqE "MMCSMOKE\] IRQ (PASS|FAIL)" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        if grep -aqF "MMCSMOKE] IRQ FAIL completions were polled" "$log"; then
            ok; rm -f "$log" "$sd"
        else
            bad; echo "      a driver that never takes the interrupt was not caught — log kept: $log"
        fi
    }
    par "storage: mmc irq canary" mmc_poll_canary_row
} # gate rows

# gate-slot: nvme_boot_row 10
gate_rows_nvme_boot_row() {
    nvme_boot_row() { # nvme_boot_row <riscv64|aarch64>
        local isa="$1" label="nvme: boot disk ($1)"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/nvme-boot-$isa.log" disk="$CI_LOG_DIR/nvme-boot-$isa.img" dsrc kimg feats
        if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; feats=qemu,pci,nvme; else dsrc=$AZOS_OUT/build/disk-aarch64.img; feats=qemu,pci,nvme; fi
        kimg="$(nvme_boot_prepare "$isa" "$feats")" || return
        rm -f "$disk"; row_disk "$dsrc" "$disk"
        nvme_boot_boot "$isa" "$kimg" "$log" "$disk"
        if grep -aqE "EXCEPTION\]|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      kernel fault — log kept: $log"; return
        fi
        if grep -aqE "NVME\] controller [0-9a-f:.]+ ns1 [0-9]+ sectors mode=irq depth=" "$log" \
            && grep -aqF "[FS] FAT32 mounted at /fat" "$log" \
            && grep -aqE "NVME\] by interrupt: [1-9][0-9]* taken, [1-9][0-9]* waits slept \(read ok, flush Ok\(\(\)\), sig 55aa\)" "$log" \
            && grep -aqE "NVME\] prp selftest PASS: 64 sectors in 8 pages" "$log"; then
            ok; rm -f "$log" "$disk"
        else
            bad; echo "      expected NVMe in irq mode, FAT32 mounted from it, waits slept by interrupt, flush Ok, PRP self-test PASS — log kept: $log"
            grep -a "NVME\]\|FS\] FAT32" "$log" | tr -d '\r' | sed 's/^/        /'
        fi
    }
    par "nvme: boot disk (riscv64)" nvme_boot_row riscv64
} # gate rows

# gate-slot: userspace_minimal_rust_elf 10
gate_rows_userspace_minimal_rust_elf() {
    par_row qemu_run "userspace: minimal Rust ELF" "killed: syscall ${uhello_nr:-SYS_IPC_CALL-not-found} not in its profile" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-uhello.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: bench_all_41_measurements 10
gate_rows_bench_all_41_measurements() {
    par_row qemu_run "bench: all 41 measurements" "robot run_all done emitted=41 " 180 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-uhello.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0

    # ── A crashed ring-3 driver is restarted by the component manager ─────
    #
    # `sup_row` (defined beside the aarch64 rows): the INA219 host killed past
    # the manager's restart limit, then the manager itself; its two canaries.
    # covers: svc:ina_drv death
    par_row -s sup_row "userspace: a crashed ring-3 driver is restarted" rv "qemu,sup-smoke" PASS
} # gate rows

# gate-slot: userspace_supervisor_restart_window 10
gate_rows_userspace_supervisor_restart_window() {
        SUP_ROW_CONFIG="$sup_window_cfg" par_row -s sup_row "userspace: supervisor restart window" rv \
            "qemu,sup-window-smoke" WINDOW
} # gate rows

# gate-slot: drivers_buzzer 10
gate_rows_drivers_buzzer() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|\[DRV1\] buzzer FAIL" \
    par_row qemu_run "drivers: buzzer" "DRV1] buzzer PASS" 240 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-drv.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: drivers_ina219_power_monitor 10
gate_rows_drivers_ina219_power_monitor() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|\[DRV1\] ina219 FAIL" \
    par_row qemu_run "drivers: INA219 power monitor" "DRV1] ina219 PASS" 240 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-drv.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: drivers_no_start_flag_no_driver 10
gate_rows_drivers_no_start_flag_no_driver() {
    QEMU_FAIL_RE="$QEMU_FAIL_RE|\[DRV1\] buzzer PASS|\[DRV1\] ina219 FAIL|\[compmgr\] start BUZZDRV\.ELF" \
    par_row qemu_run "drivers: no start flag, no driver" "DRV1] buzzer FAIL: no host of the Buzzer interface" 240 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk-drv.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
} # gate rows

# gate-slot: lat_wake_row 10
gate_rows_lat_wake_row() {
    # ── Worst-case wake-up latency under load (LAT) ──────────────
    #
    # cyclictest/timerlat in the kernel (`kernel/src/lat_smoke.rs`): a
    # priority-1 task on hart 0 sleeps to an absolute 1 ms deadline 2000
    # times while a console spammer, a disk reader and a never-blocking CPU
    # hog share the hart, and prints how late it woke (`[LAT] isa=...
    # max_ns= p99_ns=`). `-smp 1 -icount shift=0,sleep=off`: one ns of
    # virtual time per guest instruction, so the numbers do not move with
    # host load (they are not bit-exact: a virtio-blk completion lands where
    # the host thread delivers it). The verdict line is the kernel's:
    # `[LAT] PASS` when max <= BOUND_NS (100 us, both ISAs,
    # ONESHOT; it was 12 ms, the 10 ms tick plus 20%, while a timer sleeper
    # on a busy hart waited for the next tick — `BOUND_NS`'s doc), `[LAT]
    # FAIL` (only that path prints it) otherwise. The row also requires every
    # load to have run.
    #
    # The canary row builds `lat-canary` (implies the masked-window tracer,
    # `lat-trace`): a task on the same hart masks interrupts for 20 ms three
    # times and prints its site. It must FAIL, and the tracer must name that
    # site as the worst interrupts-masked window both on the console
    # (`[LATTRACE] run irq top1`) and through the introspection tree's
    # `latency/irqsoff` (`[LATTRACE] inspect ...`). Measured by
    # hand when this landed: plain riscv64 max 7.5-8.0 ms, aarch64
    # 9.85 ms; canary 19.8 ms / 19.7 ms with the tracer at the canary line.
    # After ONESHOT (three runs each): riscv64 max 17.9-18.4 us (Sstc),
    # aarch64 11.5-12.8 us. Load paced by lat-rt (20 boots each):
    # riscv64 max 4.4-15.8 us, aarch64 3.6-7.3 us.
    #
    # The periodic-arm canary rows build `oneshot-canary`: the arming from
    # before ONESHOT (no reprogram at block time; aarch64's tick handler
    # programs `now + period` only). They must print `[LAT] FAIL`.
    # The riscv64 canary passed 9 of 20 boots while the smoke's load
    # slept on timers of its own (each such deadline made the tick handler
    # program the nearest sleeper, lat-rt's included); paced by lat-rt it
    # fails 18 of 20 (the 2: the boot's 1 ms rt-motor sleeper on hart 0) and
    # aarch64's 20 of 20. A single riscv64 canary PASS is therefore not yet
    # proof the block-time arm is gone — see kernel/src/lat_smoke.rs.
    # Compile-error bucket: a build failure is its own `FAIL` line below.
    lat_wake_row() { # lat_wake_row <label> <isa: rv|arm> <features> <expect: PASS|CANARY|PERIODIC>
        local label="$1" isa="$2" feats="$3" expect="$4"
        # `kbuild` reports its own failure (compile-error bucket) and counts it.
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log disk kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
        disk="$CI_LOG_DIR/${slug}-disk.img"
        if [ "$isa" = rv ]; then
            row_disk $AZOS_OUT/build/disk-ipctest.img "$disk"
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            # The riscv64 PERIODIC canary measures on hart 1 (kernel/src/lat_smoke.rs
            # HART), away from the boot's 1 kHz sleepers on hart 0.
            local smp=1; [ "$expect" = PERIODIC ] && smp=2
            "$QEMU_RV" -machine virt -nographic -bios default -smp "$smp" -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 480 ]; do
            grep -aqE '\[LAT\] (PASS|FAIL) ' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        # The console starts some lines with a bare CR: anchor on a copy
        # without them, never on the raw log.
        local clean="$log.txt"
        tr -d '\r' <"$log" >"$clean"
        local result load
        result="$(grep -a '^\[LAT\] isa=' "$clean" | sed -n 1p)"
        load="$(grep -a '^\[LAT\] load ' "$clean" | sed -n 1p)"
        if grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      the kernel stopped:"; grep -aiE -m3 'panic|\[FATAL\]|AARCH64-TRAP' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if [ -z "$result" ]; then
            bad; echo "      no [LAT] result within the timeout — log kept: $log"; return
        fi
        # Every load ran and the disk never failed: a run with an idle hart
        # measures a different thing (an idle hart re-arms its timer). The
        # PERIODIC canary runs the CPU hog alone (kernel/src/lat_smoke.rs: the
        # paced spam and disk interrupts reprogrammed the comparator and hid
        # the missing arm in 3 boots of 5), so it must show exactly that.
        local want_load='spam_lines=[1-9][0-9]* disk_reads=[1-9][0-9]* disk_errors=0 hog_rounds=[1-9]'
        [ "$expect" = PERIODIC ] && want_load='spam_lines=0 disk_reads=0 disk_errors=0 hog_rounds=[1-9]'
        if ! printf '%s\n' "$load" | qgrep -qE "$want_load"; then
            bad; echo "      the load did not all run: ${load:-no load line}"
            echo "      log kept: $log"; return
        fi
        # A `lat-fat` kernel counts FAT32 device
        # I/O the FAT writer issued while it held a Mutex (`[LAT] fat
        # pi_io=`; it takes none itself, so any is FAT32's own). It
        # must be 0; the PICANARY rows (a Mutex held across each FAT update,
        # the VF shape) must count some. Anchored on the whole value.
        # `pi_io_all` counts the same for EVERY task (the exec
        # bounce buffer and KERNEL_FD_TABLE were the last two, from
        # MLSRV.ELF's spawn and its file opens);
        # it must be 0 too. A PISITE:<lock> canary row puts that one lock back
        # as a Mutex held across its I/O: pi_io_all > 0 and a
        # `[LAT] fat pi_io_site` line naming <lock>.
        local pi_io="" pi_io_all=""
        case "$feats" in *lat-fat*|*fat-mutate-pi-canary*)
            pi_io="$(grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] fat pi_io=\([0-9][0-9]*\) pi_io_all=[0-9][0-9]*$/\1/p')"
            pi_io_all="$(grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] fat pi_io=[0-9][0-9]* pi_io_all=\([0-9][0-9]*\)$/\1/p')"
            if [ -z "$pi_io" ] || [ -z "$pi_io_all" ]; then
                bad; echo "      no '[LAT] fat pi_io=<n> pi_io_all=<n>' line"; echo "      log kept: $log"; return
            fi ;;
        esac
        # virtio-blk waits for a completion with
        # no driver Mutex held (`BLK_LOCK` only around submit/reap). A
        # `lat-fat` kernel prints `[LAT] blk waits=<n> waits_locked=<n>`;
        # the PASS rows need waits > 0 and waits_locked = 0, the BLKCANARY
        # rows (`BLK_LOCK` held across the wait again) waits_locked > 0.
        local blk_line="" blk_locked=""
        case "$feats" in *lat-fat*|*blk-lock-wait-canary*)
            blk_line="$(grep -a '^\[LAT\] blk waits=' "$clean" | sed -n 1p)"
            blk_locked="$(printf '%s\n' "$blk_line" | sed -n 's/^\[LAT\] blk waits=[1-9][0-9]* waits_locked=\([0-9][0-9]*\)$/\1/p')"
            if [ -z "$blk_locked" ]; then
                bad; echo "      no '[LAT] blk waits=<n> waits_locked=<n>' line: ${blk_line:-none}"; echo "      log kept: $log"; return
            fi ;;
        esac
        # FAT32 device I/O the FAT writer issued with
        # preemption off (`[LAT] fat preempt_off_io=`, a count: it does not
        # follow host load). Every `lat-fat` kernel these rows boot must
        # print 0; the `FAT spinlock canary` rows below must count some.
        case "$feats" in *lat-fat*|*fat-mutate-pi-canary*|*fat-mutate-spin-canary*|*blk-lock-wait-canary*)
            local np_io
            np_io="$(grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n '1s/^\[LAT\] fat preempt_off_io=\([0-9][0-9]*\) preempt_off_io_all=[0-9][0-9]*$/\1/p')"
            if [ "$np_io" != 0 ]; then
                bad; echo "      FAT device I/O with preemption off, or no '[LAT] fat preempt_off_io=<n> preempt_off_io_all=<n>' line: preempt_off_io=${np_io:-none}"
                echo "      log kept: $log"; return
            fi ;;
        esac
        if [ "$expect" = BLKCANARY ]; then
            if [ "$blk_locked" != 0 ]; then
                ok; echo "      completion waits with BLK_LOCK held: ${blk_line#\[LAT\] } (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the BLK_LOCK canary counted no locked wait: ${blk_line#\[LAT\] }"
                echo "      log kept: $log"
            fi
            return
        fi
        if [ -n "$blk_locked" ] && [ "$blk_locked" != 0 ]; then
            bad; echo "      virtio-blk waited for the device with BLK_LOCK held (F1): ${blk_line#\[LAT\] }"
            echo "      log kept: $log"; return
        fi
        case "$expect" in PISITE:*)
            local want_lock="${expect#PISITE:}"
            if [ "$pi_io_all" != 0 ] \
               && grep -aqE "^\[LAT\] fat pi_io_site tid=[0-9]+ outer=0x[0-9a-f]+\(${want_lock}\) " "$clean"; then
                ok; echo "      FAT device I/O under ${want_lock} held as a Mutex: pi_io_all=${pi_io_all} (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the ${want_lock} canary did not show: pi_io_all=${pi_io_all}"
                grep -a '^\[LAT\] fat pi_io_site' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return ;;
        esac
        if [ "$expect" = PICANARY ]; then
            if [ "$pi_io" != 0 ]; then
                ok; echo "      FAT device I/O under a held Mutex: pi_io=${pi_io} (canary)"; rm -f "$log" "$clean"
            else
                bad; echo "      the Mutex canary counted no FAT I/O under it: pi_io=${pi_io}"
                echo "      log kept: $log"
            fi
            return
        fi
        if [ -n "$pi_io" ] && [ "$pi_io" != 0 ]; then
            bad; echo "      FAT device I/O under a held Mutex (F1): pi_io=${pi_io}"
            echo "      log kept: $log"; return
        fi
        if [ -n "$pi_io_all" ] && [ "$pi_io_all" != 0 ]; then
            bad; echo "      FAT device I/O under a held Mutex by some task (F1): pi_io_all=${pi_io_all}"
            grep -a '^\[LAT\] fat pi_io_site' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if [ "$expect" = PASS ]; then
            if grep -aq '^\[LAT\] PASS ' "$clean"; then
                ok; echo "      ${result#\[LAT\] }"
                [ -n "$pi_io" ] && grep -a '^\[LAT\] fat pi_io=' "$clean" | sed -n '1s/^\[LAT\] /      /p'
                grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n '1s/^\[LAT\] /      /p'
                [ -n "$blk_line" ] && printf '      %s\n' "${blk_line#\[LAT\] }"
                rm -f "$log" "$clean"
            else
                bad; echo "      ${result}"; grep -a '^\[LAT\] FAIL ' "$clean" | sed 's/^/      /'
                echo "      log kept: $log"
            fi
            return
        fi
        # PERIODIC (ONESHOT canary): the kernel built with the timer
        # arming from before the one-shot change must fail the bound. Anchored
        # on the line only the failure path prints.
        if [ "$expect" = PERIODIC ]; then
            if grep -aq '^\[LAT\] FAIL ' "$clean"; then
                ok; echo "      ${result#\[LAT\] }"; rm -f "$log" "$clean"
            else
                bad; echo "      the periodic arming did not fail the row: ${result}"
                echo "      log kept: $log"
            fi
            return
        fi
        # CANARY: the verdict is FAIL, and the tracer names the canary's own
        # site as the worst masked window, on the console and in the
        # introspection tree.
        local site
        site="$(grep -a '^\[LATCANARY\] masked ' "$clean" | sed -n 's/.* site=\([^ ]*\)$/\1/p' | sed -n 1p)"
        if [ -z "$site" ]; then
            bad; echo "      the canary task never masked (no [LATCANARY] line) — log kept: $log"; return
        fi
        if ! grep -aq '^\[LAT\] FAIL ' "$clean"; then
            bad; echo "      a ${site} masked window did not fail the row: ${result}"
            echo "      log kept: $log"; return
        fi
        if ! grep -a '^\[LATTRACE\] run irq top1 ' "$clean" | qgrep -qF " site=${site} "; then
            bad; echo "      the tracer's worst irq site is not the canary's (${site}):"
            grep -a '^\[LATTRACE\] run irq top1 ' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        if ! grep -a '^\[LATTRACE\] inspect latency/irqsoff/start = ' "$clean" | qgrep -qxF "[LATTRACE] inspect latency/irqsoff/start = ${site}"; then
            bad; echo "      the introspection tree's latency/irqsoff does not name the canary site (${site}):"
            grep -a '^\[LATTRACE\] inspect latency/irqsoff' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        ok; rm -f "$log" "$clean"
    }
} # gate rows

# gate-slot: fat_lat_canary_row 10
gate_rows_fat_lat_canary_row() {
    # ── Wake-up latency under FAT32 writes (VF) ──────────────────
    #
    # The lat smoke with `lat-fat`: its disk load rewrites /fat/LATFAT.BIN
    # (6 KiB: chain allocation, free, journal barriers) every 1.37 ms, not
    # paced by lat-rt, while lat-rt (priority 1, same hart) measures its
    # wake-ups against the same 100 us bound. The cause these rows pin:
    # `FAT_MUTATE` (crates/fs/src/fat32.rs) was a `SpinLock`, so the
    # allocator's FAT scan and entry writes, each a virtio-blk round trip,
    # ran with preemption off on the writer's hart — and under -icount the
    # length followed host load: one cause of the intermittent `rt7: panic
    # contain` row, whose contained panic appends CRASH.LOG on the control
    # hart. Then a `Mutex` (VF), measured (tracer on): preempt-off max riscv64
    # 9.93 ms -> 11.5 us, aarch64 1.70 ms -> 11.4 us; wake max riscv64
    # 9.79 ms -> 9.2 us, aarch64 1.25 ms -> 8.1 us. Now (FM) no lock at all
    # across the FAT update's I/O: per-FAT-sector claims (see below).
    #
    # The canary rows build `fat-mutate-spin-canary` (the `SpinLock` back,
    # with the tracer): the FAT writer issues device I/O with preemption off
    # (`[LAT] fat preempt_off_io=` > 0; the rows above require 0). Compile
    # errors: the build's own FAIL line.
    fat_lat_canary_row() { # fat_lat_canary_row <label> <isa: rv|arm> <features>
        local label="$1" isa="$2" feats="$3"
        if [ "$isa" = rv ]; then kbuild "$feats" || return; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug log disk kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/${slug}.log"; rm -f "$log"
        disk="$CI_LOG_DIR/${slug}-disk.img"
        if [ "$isa" = rv ]; then
            row_disk $AZOS_OUT/build/disk-ipctest.img "$disk"
            kimg="$CI_LOG_DIR/${slug}-kernel.elf"; cp "$KERNEL" "$kimg"
            "$QEMU_RV" -machine virt -nographic -bios default -smp 1 -icount shift=0,sleep=off \
                -kernel "$kimg" -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        else
            if ! a64_kbuild "$feats"; then
                bad; echo "      the aarch64 kernel (--features $feats) did not build"; return
            fi
            row_disk $AZOS_OUT/build/disk-aarch64-ipctest.img "$disk" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-ipctest.img"; return; }
            kimg="$CI_LOG_DIR/${slug}-kernel.img"; cp "$A64_IMG" "$kimg"
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 1 \
                -icount shift=0,sleep=off -nographic -kernel "$kimg" \
                -global virtio-mmio.force-legacy=false \
                -drive file="$disk",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        fi
        local pid=$! i=0
        while [ "$i" -lt 480 ]; do
            grep -aqE '\[LAT\] (PASS|FAIL) ' "$log" 2>/dev/null && { sleep 1; break; }
            grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; sleep 2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$disk" "$kimg"
        local clean="$log.txt" result top max
        tr -d '\r' <"$log" >"$clean"
        result="$(grep -a '^\[LAT\] isa=' "$clean" | sed -n 1p)"
        if [ -z "$result" ] || grep -aqiE 'panic|\[FATAL\]|AARCH64-TRAP\] unhandled' "$clean"; then
            bad; echo "      no [LAT] result, or the kernel stopped — log kept: $log"; return
        fi
        if ! grep -a '^\[LAT\] load ' "$clean" | qgrep -qE 'disk_reads=[1-9][0-9]* disk_errors=0 hog_rounds=[1-9]'; then
            bad; echo "      the FAT writer or the hog did not run:"; grep -a '^\[LAT\] load ' "$clean" | sed 's/^/      /'
            echo "      log kept: $log"; return
        fi
        # The verdict is a COUNT (BR): FAT device I/O the FAT writer
        # issued with preemption off. The window's LENGTH is not a verdict:
        # under -icount the virtual clock still runs while the host serves
        # the virtio-blk request (and jumps to the next timer when the hart
        # idles), so the same kernel measured 61 us to 3.5 ms against the
        # 100 us bound depending on host load. Length and `[LAT]` verdict
        # are printed for information only.
        local np_line np_io
        np_line="$(grep -a '^\[LAT\] fat preempt_off_io=' "$clean" | sed -n 1p)"
        np_io="$(printf '%s\n' "$np_line" | sed -n 's/^\[LAT\] fat preempt_off_io=\([0-9][0-9]*\) preempt_off_io_all=[0-9][0-9]*$/\1/p')"
        if [ -z "$np_io" ] || [ "$np_io" = 0 ]; then
            bad; echo "      the FAT spinlock canary counted no FAT I/O with preemption off: ${np_line:-no '[LAT] fat preempt_off_io=' line}"
            echo "      log kept: $log"; return
        fi
        top="$(grep -a '^\[LATTRACE\] run preempt top1 ' "$clean" | sed -n 1p)"
        max="$(printf '%s\n' "$top" | sed -n 's/.* max_ns=\([0-9]*\) .*/\1/p')"
        ok; echo "      FAT device I/O with preemption off: preempt_off_io=${np_io} (canary)"
        echo "      info: ${result#\[LAT\] }"; echo "      info: preempt-off max ${max:-?} ns at ${top##* site=}"
        rm -f "$log" "$clean"
    }
    # lat-fat counts PI across I/O for every task: the exec bounce buffer and
    # KERNEL_FD_TABLE are taken by MLSRV.ELF's spawn and opens,
    # robot programs, so these rows boot the robot cell.
    par_row -s lat_wake_row "lat: riscv64 wake-up, FAT writes" rv "qemu,use-robot,lat-fat" PASS
    par_row -s fat_lat_canary_row "lat: riscv64 FAT spinlock canary" rv "qemu,fat-mutate-spin-canary"
    par_row -s lat_wake_row "lat: aarch64 wake-up, FAT writes" arm "qemu,use-robot,lat-fat" PASS
    par_row -s fat_lat_canary_row "lat: aarch64 FAT spinlock canary" arm "qemu,fat-mutate-spin-canary"
    # `FAT_MUTATE` (a Mutex held across the
    # FAT update's virtio-blk I/O) is gone; FAT-sector claims (fat32.rs
    # `fat_sector_claim`) hold nothing across I/O. The rows above require
    # `pi_io=0`; these canaries hold a Mutex across each FAT update again
    # and must count the I/O under it.
    par_row -s lat_wake_row "lat: riscv64 FAT PI-across-I/O canary" rv "qemu,fat-mutate-pi-canary" PICANARY
    par_row -s lat_wake_row "lat: aarch64 FAT PI-across-I/O canary" arm "qemu,fat-mutate-pi-canary" PICANARY
} # gate rows

# gate-slot: fat_lat_canary_row 30
gate_rows_lat_riscv64_exec_bounce_pi_across_i_o_canary() {
    # For every task, the exec/spawn bounce
    # buffer is a claim (no Mutex held across its read) and KERNEL_FD_TABLE is never held across
    # a descriptor's device I/O. The PASS rows above require `pi_io_all=0`;
    # each canary puts one of them back and the site must name it.
    par_row -s lat_wake_row "lat: riscv64 EXEC_BOUNCE PI-across-I/O canary" rv "qemu,use-robot,lat-fat,exec-bounce-pi-canary" PISITE:EXEC_BOUNCE
    par_row -s lat_wake_row "lat: aarch64 EXEC_BOUNCE PI-across-I/O canary" arm "qemu,use-robot,lat-fat,exec-bounce-pi-canary" PISITE:EXEC_BOUNCE
    par_row -s lat_wake_row "lat: riscv64 KERNEL_FD_TABLE PI-across-I/O canary" rv "qemu,use-robot,lat-fat,fd-table-pi-canary" PISITE:KERNEL_FD_TABLE
    par_row -s lat_wake_row "lat: aarch64 KERNEL_FD_TABLE PI-across-I/O canary" arm "qemu,use-robot,lat-fat,fd-table-pi-canary" PISITE:KERNEL_FD_TABLE
} # gate rows

# gate-slot: usb_mount_row 10
gate_rows_usb_mount_row() {
    # The volume mounts from the stick's partition and reads.
    usb_mount_row() { # usb_mount_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-mount-$2" stick
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_QEMU_EXTRA="$(usb_stick_args "$stick")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted" \
            ushell_row "$1" "$2" "$3" PASS \
            "#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT" 150 \
            "[USB] mass storage" "[USB] volume mounted at /usb: FAT32 at LBA 2048 (1 partition(s))" "stick says hello"
        rm -rf "$dir"
    }
    # The topology's [usb.*] rows reach the core: with the development topology
    # ending in a deny-all (`usb-deny-test`) the stick is never offered to the
    # mass-storage driver, and the refusal is told on the console.
    usb_deny_row() { # usb_deny_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-deny-$2" stick
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_QEMU_EXTRA="$(usb_stick_args "$stick")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|\[USB\] mass storage|volume mounted" \
            ushell_row "$1" "$2" "$3" PASS \
            "#wait \[USB\] admission refused" 150 \
            "[USB] admission refused an interface"
        rm -rf "$dir"
    }
    # A listed device is admitted and an unlisted one refused, in one boot: the
    # topology names mass-storage interfaces (`usb-listed-test`) and ends with a
    # deny-all (`usb-deny-test`), the xHCI carries a stick and a keyboard. The
    # stick mounts; the keyboard's interface is refused and the console names
    # the device, its class and the decision record (stored: the line carries no
    # "not stored"). The canary (`usb-admit-all-canary`) admits every
    # interface whatever the rows say: no refusal is told.
    usb_listed_row() { # usb_listed_row <label> <rv|arm> <features> <PASS|FAIL>
        local dir="$CI_LOG_DIR/usb-listed-$2-$4" stick
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_QEMU_EXTRA="$(usb_stick_args "$stick") -device usb-kbd,bus=xhci.0" \
            USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted|admission refused an interface: 46f4:0001" \
            ushell_row "$1" "$2" "$3" "$4" \
            "#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT" 150 \
            "[USB] mass storage" "[USB] volume mounted at /usb: FAT32 at LBA 2048 (1 partition(s))" "stick says hello" \
            "re:\[USB\] admission refused an interface: 0627:0001 class 03:01:01 on root port [0-9]+: no \[usb\.\*\] row admits it \(decision record usb-authorize\)"
        rm -rf "$dir"
    }
    # Crash-log export: the shell copies CRASH.LOG and CRASH.OLD to the stick
    # through its /usb write tree; the orderly power-off ejects the volume.
    # Then, on the host: the two files are on the stick with their bytes and
    # the volume's FAT[1] says it was shut down cleanly. The records are made
    # with `echo` (a fresh volume has no crash log); the check reads them from
    # the stick image, not from the guest's output.
    usb_export_row() { # usb_export_row <label> <check label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-export-$3" stick got
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_QEMU_EXTRA="$(usb_stick_args "$stick")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|eject FAILED|volume not mounted" \
            ushell_row "$1" "$3" "$4" PASS \
            "#wait \[USB\] volume (mounted|not mounted)
echo usb-row-crash-42 > /fat/CRASH.LOG
echo usb-row-older-54 > /fat/CRASH.OLD
cat /fat/CRASH.LOG > /usb/CRASH.LOG
cat /fat/CRASH.OLD > /usb/CRASH.OLD
!power shutdown
#wait POWER\] shutdown by
#wait \[ORDERLY\] usb volume" 200 \
            "[USB] volume mounted at /usb" "[ORDERLY] usb volume: written back, marked clean, synchronize cache ok" \
            "[POWER] shutdown by tid"
        printf "  %-26s" "$2..."
        got="$(mtype -i "$stick@@1M" ::CRASH.LOG 2>&1 | tr -d '\r') / $(mtype -i "$stick@@1M" ::CRASH.OLD 2>&1 | tr -d '\r')"
        if [ "$got" = "usb-row-crash-42 / usb-row-older-54" ] && python3 - "$stick" <<'PY'
import sys
b = open(sys.argv[1], 'rb').read()
p = 2048 * 512
rsvd = int.from_bytes(b[p + 14:p + 16], 'little')
fat1 = int.from_bytes(b[p + rsvd * 512 + 4:p + rsvd * 512 + 8], 'little')
sys.exit(0 if fat1 & 0x0800_0000 else 1)
PY
        then
            ok; rm -rf "$dir"
        else
            bad; echo "      on the stick: ${got:-nothing} (or the volume is not marked clean)"; echo "      stick kept: $stick"
        fi
    }
} # gate rows

# gate-slot: usb_mount_row 30
gate_rows_usb_unplug_row() {
    # Pulled out with a file read from it: the volume is retired, the path
    # names nothing, the kernel goes on (no fault, the shell answers).
    usb_unplug_row() { # usb_unplug_row <label> <rv|arm> <features>
        local dir="$CI_LOG_DIR/usb-unplug-$2" stick
        rm -rf "$dir"; mkdir -p "$dir/files"; stick="$dir/stick.img"
        printf 'stick says hello\n' >"$dir/files/HELLO.TXT"
        if ! usb_stick_image "$stick" "$dir/files/HELLO.TXT"; then printf "  %-26s" "$1..."; bad; echo "      the stick image did not build"; return; fi
        USH_MON=1 USH_QEMU_EXTRA="$(usb_stick_args "$stick")" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|volume not mounted" \
            ushell_row "$1" "$2" "$3" PASS \
            "#wait \[USB\] volume (mounted|not mounted)
cat /usb/HELLO.TXT
#mon device_del id=stickdev
#wait \[USB\] volume at /usb retired
cat /usb/HELLO.TXT
echo after-unplug-ok" 200 \
            "stick says hello" "[USB] volume at /usb retired: the stick is gone" "/usb/HELLO.TXT: no such file" \
            "after-unplug-ok"
        rm -rf "$dir"
    }
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 20
gate_rows_usb_stick_volume_mounted_beside_fat_ush_isa() {
        # USB mass storage with its volume (helpers above `usb_stick_image`).
        # The USB features are not `base` ones: a gate build names them.
        par_row usb_mount_row "usb: stick volume mounted beside /fat ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume"
        par_row usb_deny_row "usb: stick refused by the topology rows ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume,usb-deny-test"
        par_row usb_listed_row "usb: a listed device is admitted, an unlisted one refused and recorded ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume,usb-listed-test,usb-deny-test" PASS
        par_row usb_listed_row "usb: listed and unlisted devices canary ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume,usb-listed-test,usb-deny-test,usb-admit-all-canary" FAIL
        par "usb: crash log exported to the stick ($ush_isa)" usb_export_row \
            "usb: crash log exported to the stick ($ush_isa)" "usb: exported log on the stick, volume clean ($ush_isa)" \
            "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume"
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 40
gate_rows_usb_pulled_stick_retires_its_volume_ush_isa() {
        par_row usb_unplug_row "usb: pulled stick retires its volume ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-storage-volume"
} # gate rows

# gate-slot: ext4_a_ring_3_volume_through_the_vfs_ush_isa 10
gate_rows_ext4_a_ring_3_volume_through_the_vfs_ush_isa() {
            USH_DISK=ext4 USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|\[EXT4D\] refused" par_row ushell_row "ext4: a ring-3 volume through the VFS ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_FS_EXT4_RING3=y" PASS \
                "$ext4_script" 200 \
                "[EXT4] volume ext4 (partition 20dea7a0-c65c-537e-bd98-035a9b51b9ce) mounted read-only at /ext4, served by EXT4D.ELF on endpoint.ext4" \
                "[EXT4D] serving a read-only ext4 volume on endpoint.ext4" \
                "lost+found" "hello from ext4" "1000 3000 15000" "the needle is here"
            # The same kernel on the disk without the ext4 partition: the server is told unneeded once, never started, and no
            # grant of its row is refused. The canary starts it.
            local ext4_absent="[EXT4] EXT4D.ELF not needed: volume ext4: partition 20dea7a0-c65c-537e-bd98-035a9b51b9ce is on no disk, or on two, not mounted"
            USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|CAP-SEED\] REFUSED kind=Endpoint target=block\.gpt\.20dea7a0" par_row ushell_row \
                "ext4: no partition, the server is not needed ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_FS_EXT4_RING3=y" PASS \
                "echo ext4-absent-ok" 150 "$ext4_absent" "ext4-absent-ok"
            USH_QEMU_EXTRA="-append canary=ext4-absent-starts" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT" par_row ushell_row \
                "ext4: no partition, server started canary ($ush_isa)" "$ush_isa" "$ush_feat,CONFIG_FS_EXT4_RING3=y" FAIL \
                "echo ext4-absent-ok" 150 "$ext4_absent" "ext4-absent-ok"
} # gate rows

# gate-slot: sh_ps_and_the_inference_service_ush_isa 20
gate_rows_sh_redirect_into_a_fat_subdirectory_ush_isa() {
        # A file in a FAT subdirectory: create and write (`>`), append (`>>`),
        # read (`<`). The VFS named a FAT32 file by its root-directory 8.3 name
        # and refused any path below the root (the redirect failed with
        # `Io(Write)`); the key is now the path. The typed lines carry none of
        # the counts, so a marker is the file's own bytes read back.
        USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "sh: redirect into a FAT subdirectory ($ush_isa)" "$ush_isa" "$ush_feat" PASS \
            "mkdir /fat/D1
echo subdir-ok > /fat/D1/A.TXT
wc < /fat/D1/A.TXT
echo ab >> /fat/D1/A.TXT
wc < /fat/D1/A.TXT" 150 \
            "1 1 10" "2 2 13"
} # gate rows

# gate-slot: linux_runtime_canary_in_kernel_personality_ush_isa 20
gate_rows_linux_caps_canary_row_granted_fat_ush_isa() {
        USH_DISK=lxabi USH_FORBID="$RECOVERY_PROMPT_RE" par_row ushell_row "linux: caps canary, row granted /fat ($ush_isa)" "$ush_isa" "$ush_feat,linux-abi-caps-canary" FAIL \
            "lxhello
echo after-lx" 120 \
            "openat refused by the capability check" "lx: create outside caps refused ok" "lx: done failures=0"
} # gate rows

# gate-slot: con_row 10
gate_rows_con_row() {
    con_row() { # con_row <label> <rv|arm|x86> <kernel> <disk> <append> <PASS|FAIL> <script> <limit-s> <marker>...
        local label="$1" isa="$2" kern="$3" disk="$4" app="$5" expect="$6" script="$7" limit="$8"; shift 8
        printf "  %-26s" "${label}..."
        local slug log fifo img kimg
        slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        log="$CI_LOG_DIR/con-${slug}.log"; fifo="$CI_LOG_DIR/con-${slug}.fifo"
        img="$CI_LOG_DIR/con-${slug}.img"; kimg="$CI_LOG_DIR/con-${slug}-kernel"
        mkdir -p "$CI_LOG_DIR"; rm -f "$log" "$fifo" "$img" "$kimg"
        if [ -z "$kern" ] || [ ! -f "$kern" ]; then bad; echo "      the kernel did not build"; return; fi
        if [ ! -f "$disk" ]; then bad; echo "      no volume $disk"; return; fi
        cp "$disk" "$img"; cp "$kern" "$kimg"
        if ! mkfifo "$fifo"; then bad; echo "      mkfifo failed: $fifo"; return; fi
        par_ready
        qemu_wait
        local qa=(); [ -n "$app" ] && qa=(-append "$app")
        if [ "$isa" = x86 ]; then
            "$QEMU_X86" -M microvm -cpu max -m 256M -nographic -no-reboot \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -kernel "$kimg" ${qa[@]+"${qa[@]}"} \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 <"$fifo" >"$log" 2>&1 &
        elif [ "$isa" = rv ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -smp 4 ${qa[@]+"${qa[@]}"} \
                -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 <"$fifo" >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic \
                -kernel "$kimg" ${qa[@]+"${qa[@]}"} -global virtio-mmio.force-legacy=false \
                -drive file="$img",if=none,format=raw,id=hd0 \
                -device virtio-blk-device,drive=hd0 <"$fifo" >"$log" 2>&1 &
        fi
        local pid=$! t0 verdict="" line i
        exec 8>"$fifo"
        t0=$(date +%s)
        con_alive() {
            kill -0 "$pid" 2>/dev/null || { verdict=exited; return 1; }
            if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then verdict=crash; return 1; fi
            [ $(( $(date +%s) - t0 )) -lt "$limit" ] || { verdict=timeout; return 1; }
        }
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            if [ "${line#\#wait }" != "$line" ]; then
                while con_alive && ! grep -aqE "${line#\#wait }" "$log"; do sleep 0.5; done
                [ -n "$verdict" ] && break; continue
            fi
            if [ "${line#\#sleep }" != "$line" ]; then sleep "${line#\#sleep }"; continue; fi
            for ((i = 0; i < ${#line}; i++)); do printf '%s' "${line:i:1}" >&8; sleep 0.02; done
            printf '\r' >&8
        done <<< "$script"
        sleep 1
        kill "$pid" 2>/dev/null
        for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        exec 8>&-
        rm -f "$fifo" "$img" "$kimg"
        local missing="" forbidden="" m
        for m in "$@"; do grep -aqF -- "$m" "$log" || missing="$missing [$m]"; done
        if [ -n "${CON_FORBID:-}" ] && grep -aqE -- "$CON_FORBID" "$log"; then
            forbidden="$(grep -aE -m1 -- "$CON_FORBID" "$log" | tr -d '\r')"
        fi
        if [ "$verdict" = crash ]; then missing="$missing [kernel crash]"; fi
        if [ "$expect" = FAIL ]; then
            if [ -n "$missing" ] || [ -n "$forbidden" ]; then
                ok; echo "      canary failed as it must:${missing}${forbidden:+ forbidden: $forbidden}"; rm -f "$log"
            else
                bad; echo "      the canary build passed: the row does not discriminate"; echo "      log kept: $log"
            fi
            return
        fi
        if [ -z "$missing" ] && [ -z "$forbidden" ]; then
            ok; rm -f "$log"
        else
            bad
            [ -n "$missing" ] && echo "      missing:$missing (stopped: ${verdict:-script done})"
            [ -n "$forbidden" ] && echo "      forbidden line printed: $forbidden"
            echo "      log kept: $log"
        fi
    }
} # gate rows

# gate-slot: console_shell_canary_plain_spawn_rv 10
gate_rows_console_shell_canary_plain_spawn_rv() {
    CON_FORBID="$RECOVERY_PROMPT_RE" \
        par_row con_row "console: shell canary, plain spawn (rv)" rv "$con_k" $AZOS_OUT/build/disk-sh.img "" FAIL \
        "#wait has the console" 90 \
        "[compmgr] start TERMD.ELF tid=" "[CONSOLE] user shell tid="
} # gate rows

# gate-slot: console_init_ignored_under_secure_boot_rv 10
gate_rows_console_init_ignored_under_secure_boot_rv() {
    CON_FORBID='\[compmgr\] start TOOLBOX.ELF|the console program of this boot' \
        par_row con_row "console: init= ignored under secure boot (rv)" rv "$con_k" $AZOS_OUT/build/disk-signed.img "init=/fat/TOOLBOX.ELF" PASS \
        "#wait recovery console" 120 \
        "Slot A signature: verified" "[CMDLINE] init=/fat/TOOLBOX.ELF" "[CONSOLE] init=/fat/TOOLBOX.ELF ignored: secure boot is on"
} # gate rows

# gate-slot: console_init_canary_check_compiled_out_rv 10
gate_rows_console_init_canary_check_compiled_out_rv() {
    CON_FORBID='\[compmgr\] start TOOLBOX.ELF|the console program of this boot' \
        par_row con_row "console: init= canary, check compiled out (rv)" rv "$con_k" $AZOS_OUT/build/disk-signed.img "init=/fat/TOOLBOX.ELF" FAIL \
        "#wait recovery console|has the console|TOOLBOX.ELF started" 120 \
        "[CONSOLE] init=/fat/TOOLBOX.ELF ignored: secure boot is on"
} # gate rows

# gate-slot: usb_mount_row 80
gate_rows_release_back_after_a_power_cut_desktop() {
# The desktop preset comes back after the machine stopped without warning (tools/gate/preset_release.tsv),
# on the preset's own machine. Its console is locked: a person there writes only to /tmp, which is memory, and may not
# ask for a check of the volume. What the person leaves on the volume is their account. Boot 1 makes it and the row ends
# QEMU: the power is cut with the volume mounted and written. Boot 2, on that volume, finds it was not shut down cleanly,
# its check at mount finds nothing lost and nothing broken, and the account logs in (a volume without it asks for a new
# user, and the row never reaches the shell). A program's own file across a cut is `ntest: power cut`'s. Canary: boot 1
# powers off from the shell instead, so boot 2 finds a clean volume and the check never says unclean.
release_cut_row() { # release_cut_row <label> <rv|arm|x86> <PASS|FAIL>
    local s1="echo boot1-ok" m1="re:^boot1-ok"
    if [ "$3" = FAIL ]; then
        s1="!power shutdown
#wait \[POWER\] shutdown by"
        m1="[POWER] shutdown by tid"
    fi
    USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" release_two_boots "$1" desktop "$2" "$3" kept \
        "$s1" "$m1" "echo boot2-ok" "re:^boot2-ok" \
        "re:\[FAT32\] check: unclean=true .*complete=true .*lost=0 .*broken=0([^0-9]|$)"
}
# A person logged in at the desktop's locked console turns the machine off with a command; the tool refuses its other
# orders there. Canary: the machine is never turned off.
release_off_row() { # release_off_row <label> <rv|arm|x86> <PASS|FAIL>
    local s="power sched_hz 500"
    [ "$3" = FAIL ] || s="$s
!power shutdown
#wait \[POWER\] shutdown by"
    USH_PRESET=desktop USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|sched_hz set" ushell_row "$1" "$2" - "$3" "$s" 300 \
        "power: this console takes" "[POWER] shutdown by tid"
}
par -s "release: turned off from the console (desktop x86_64)" release_off_row "release: turned off from the console (desktop x86_64)" x86 PASS
par -s "release: turned off from the console (desktop x86_64) canary" release_off_row "release: turned off from the console (desktop x86_64) canary" x86 FAIL
par -s "release: turned off from the console (desktop aarch64)" release_off_row "release: turned off from the console (desktop aarch64)" arm PASS
par -s "release: turned off from the console (desktop aarch64) canary" release_off_row "release: turned off from the console (desktop aarch64) canary" arm FAIL
par -s "release: back after a power cut (desktop x86_64)" release_cut_row "release: back after a power cut (desktop x86_64)" x86 PASS
par -s "release: back after a power cut (desktop x86_64) canary" release_cut_row "release: back after a power cut (desktop x86_64) canary" x86 FAIL
par -s "release: back after a power cut (desktop aarch64)" release_cut_row "release: back after a power cut (desktop aarch64)" arm PASS
par -s "release: back after a power cut (desktop aarch64) canary" release_cut_row "release: back after a power cut (desktop aarch64) canary" arm FAIL
} # gate rows
