# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: blk_stall_row 10
gate_rows_blk_stall_row() {
blk_stall_row() { # blk_stall_row <label> <riscv64|aarch64> <kernel image> <pass|canary>
    local label="$1" isa="$2" kimg="$3" want="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" disk="$CI_LOG_DIR/${tag}.img" dsrc stop
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED)'; fi
    local try=0 tries=1 verdict=""
    [ "$want" = canary ] && tries=$BLK_STALL_TRIES
    # The volume is made once, before par_ready (a parallel row may not touch
    # build/ after it); each try boots a fresh copy.
    rm -f "$dsrc"; make_disk "$dsrc"
    par_ready
    while [ "$try" -lt "$tries" ]; do
        try=$((try + 1))
        rm -f "$log" "$disk"; cp "$dsrc" "$disk"
        blk_stall_qemu "$isa" "$kimg" "$disk" "$log"
        local pid=$! i=0 stops=0 done_boot=no
        # Every stop is spent before the boot's end marker is looked at: the
        # marker can follow the disk's discovery within one poll, and a row
        # that broke on it first stopped the guest zero times. The boot keeps
        # reading the volume long after (the manager loads its images), so
        # the stops land on commands in flight.
        while [ "$i" -lt 1200 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|block I/O disabled" "$log" 2>/dev/null && break
            if [ "$stops" -ge "$BLK_STALL_STOPS" ] && grep -aqE "$stop" "$log" 2>/dev/null; then done_boot=yes; break; fi
            if [ "$stops" -lt "$BLK_STALL_STOPS" ] && grep -aqF "[VIRTIO-BLK] Found block device" "$log" 2>/dev/null; then
                # Stopped as a whole process, as a loaded host does; the guest
                # sees its clock jump when it runs again.
                kill -STOP "$pid" 2>/dev/null; sleep 1.2; kill -CONT "$pid" 2>/dev/null
                stops=$((stops + 1)); sleep 0.25
                continue
            fi
            i=$((i + 1)); sleep 0.1
        done
        [ "$done_boot" = yes ] && sleep 1
        kill -CONT "$pid" 2>/dev/null; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        local dead=no
        # Dead, or a command out of its budget (with the reset policy the
        # first timeout resets the disk instead of latching it: the canary
        # sees the timed-out command either way).
        grep -aqE "block I/O disabled|\[BLK\] (device is dead|command at sector)" "$log" 2>/dev/null && dead=yes
        if [ "$want" = canary ]; then
            [ "$dead" = yes ] && { verdict=canary-red; break; }
            continue
        fi
        # want pass
        if grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      the kernel panicked or trapped after $stops stop(s):"
            grep -aE -m3 "PANIC|AARCH64-TRAP|FATAL" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if [ "$dead" = yes ]; then
            bad; echo "      the disk was latched dead after $stops stop(s) of the guest:"
            grep -aE "VIRTIO-BLK\]|\[BLK\]" "$log" | tr -d '\r' | sed -n '1,6p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if [ "$done_boot" != yes ] || ! grep -aqF "persisted seed: rewritten and flushed" "$log" 2>/dev/null; then
            bad; echo "      the boot did not finish its disk I/O after $stops stop(s) (stopped at try $try):"
            grep -a "ENTROPY\]\|VIRTIO-BLK\]" "$log" | tr -d '\r' | sed -n '1,6p' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        if [ "$stops" -lt 3 ] || ! grep -aqF "[VIRTIO-BLK] guest did not run for" "$log" 2>/dev/null; then
            bad; echo "      the stops were not seen by the driver ($stops stop(s); no 'guest did not run' line): the row proves nothing"
            echo "      log kept: $log"; return
        fi
        verdict=pass; break
    done
    if [ "$want" = canary ]; then
        if [ "$verdict" = canary-red ]; then
            ok; echo "      without the stall credit the stopped guest timed its disk out (canary)"; rm -f "$log" "$disk"
        else
            bad; echo "      the canary kernel survived $tries boots with $BLK_STALL_STOPS stops each: the stops do not catch a command in flight"
            echo "      log kept: $log"
        fi
        return
    fi
    ok; rm -f "$log" "$disk"
}
} # gate rows

# gate-slot: blk_reset_row 10
gate_rows_blk_reset_row() {
# (g) The device timeout policy (azos_drv_api::recovery):
# a command out of its budget resets the disk once, the next
# timeout latches it dead. Booted on the `blk-stall-canary` kernel (no stall
# credit), whose budgets the host's stops of the guest DO run out: the stops
# are the fault injection. `once`: the guest is stopped until one stop lands
# on a command in flight; the driver must reset the device
# (`[VIRTIO-BLK] device reset and programmed again`, the `[BLK] virtio-blk
# timed out ... back in service` record line), not latch it, and the disk
# must serve the boot after it (a read the boot makes from the volume, after
# the reset line: the FAT32 mount, the signed config, the persisted seed; a
# reset that came after all of them proves nothing and the boot is tried
# again). `twice`: the guest is stopped until the disk latches;
# exactly one reset must come before the latch (`[BLK] virtio-blk timed out
# again ... latched dead`, `block I/O disabled`). Each is the other's canary:
# DEVICE_TIMEOUT_RESETS=0 (latch at the first timeout) fails `once`, a reset
# forever fails `twice`. A boot whose stops caught no command is tried again,
# up to BLK_STALL_TRIES boots.
blk_reset_row() { # blk_reset_row <label> <riscv64|aarch64> <kernel image> <once|twice>
    local label="$1" isa="$2" kimg="$3" mode="$4"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
    local log="$CI_LOG_DIR/${tag}.log" disk="$CI_LOG_DIR/${tag}.img" dsrc stop
    if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; stop='Stack canary: '; else dsrc=$AZOS_OUT/build/disk-aarch64.img; stop='persisted seed: (rewritten|REWRITE FAILED)'; fi
    local reset_re='\[VIRTIO-BLK\] device reset and programmed again' latch_re='block I/O disabled'
    local served_re='\[FS\] FAT32 mounted|CONFIG\.SIG v2 verified|persisted seed: rewritten and flushed'
    rm -f "$dsrc"; make_disk "$dsrc"
    par_ready
    local try=0 resets=0 latched=no
    while [ "$try" -lt "$BLK_STALL_TRIES" ]; do
        try=$((try + 1))
        rm -f "$log" "$disk"; cp "$dsrc" "$disk"
        blk_stall_qemu "$isa" "$kimg" "$disk" "$log"
        local pid=$! i=0 stops=0
        while [ "$i" -lt 1200 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
            resets=$(grep -acE "$reset_re" "$log" 2>/dev/null); resets=${resets:-0}
            grep -aqE "$latch_re" "$log" 2>/dev/null && latched=yes || latched=no
            [ "$latched" = yes ] && break
            if [ "$mode" = once ] && [ "$resets" -ge 1 ]; then
                # The boot's end: what it read after the reset is in the log.
                grep -aqE "$stop" "$log" 2>/dev/null && sed -n "/$reset_re/,\$p" "$log" | grep -aqE "$stop" && break
            elif [ "$stops" -lt "$BLK_STALL_STOPS" ] && grep -aqF "[VIRTIO-BLK] Found block device" "$log" 2>/dev/null; then
                kill -STOP "$pid" 2>/dev/null; sleep 1.2; kill -CONT "$pid" 2>/dev/null
                stops=$((stops + 1)); sleep 0.5
                continue
            fi
            i=$((i + 1)); sleep 0.1
        done
        sleep 1
        kill -CONT "$pid" 2>/dev/null; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        resets=$(grep -acE "$reset_re" "$log" 2>/dev/null); resets=${resets:-0}
        grep -aqE "$latch_re" "$log" 2>/dev/null && latched=yes || latched=no
        if grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled|\[FATAL\]" "$log" 2>/dev/null; then
            bad; echo "      the kernel panicked or trapped after $stops stop(s):"
            grep -aE -m3 "PANIC|AARCH64-TRAP|FATAL" "$log" | tr -d '\r' | sed 's/^/        /'
            echo "      log kept: $log"; return
        fi
        # No stop caught a command in flight (or, for `twice`, only one of
        # them did): another boot.
        [ "$resets" -eq 0 ] && [ "$latched" = no ] && continue
        [ "$mode" = twice ] && [ "$resets" -eq 1 ] && [ "$latched" = no ] && continue
        # `once`: a reset after the boot's last read of the volume shows
        # nothing about the disk after it.
        [ "$mode" = once ] && [ "$resets" -eq 1 ] && [ "$latched" = no ] \
            && ! sed -n "/$reset_re/,\$p" "$log" | grep -aqE "$served_re" && continue
        break
    done
    local lines; lines="$(grep -aE "VIRTIO-BLK\]|\[BLK\]" "$log" | tr -d '\r' | sed -n '1,8p' | sed 's/^/        /')"
    if [ "$latched" = no ] && { [ "$resets" -eq 0 ] || [ "$mode" = twice ]; } && [ "$resets" -le 1 ]; then
        bad; echo "      $BLK_STALL_TRIES boots, the stops did not catch enough commands in flight ($resets reset(s)): the row proves nothing"
        echo "      log kept: $log"; return
    fi
    if [ "$mode" = once ]; then
        if [ "$latched" = yes ] || [ "$resets" -ne 1 ]; then
            bad; echo "      one timeout must reset the disk and leave it alive ($resets reset(s), latched=$latched):"
            echo "$lines"; echo "      log kept: $log"; return
        fi
        if ! grep -aqE "\[BLK\] virtio-blk timed out after [0-9]+ ms: device reset, back in service" "$log" \
            || ! sed -n "/$reset_re/,\$p" "$log" | grep -aqE "$served_re"; then
            bad; echo "      the reset left no record, or the disk did not serve the boot after it:"
            echo "$lines"; echo "      log kept: $log"; return
        fi
        ok; echo "      one timeout: the disk was reset and served the rest of the boot"; rm -f "$log" "$disk"; return
    fi
    if [ "$latched" != yes ] || [ "$resets" -ne 1 ] \
        || ! grep -aqE "\[BLK\] virtio-blk timed out again after [0-9]+ ms with its resets spent: latched dead" "$log"; then
        bad; echo "      a second timeout must latch the disk after exactly one reset ($resets reset(s), latched=$latched):"
        echo "$lines"; echo "      log kept: $log"; return
    fi
    ok; echo "      one reset, then the next timeout latched the disk dead and said so"; rm -f "$log" "$disk"
}
} # gate rows

# gate-slot: aarch64_blk_guest_stop_survives 10
gate_rows_aarch64_blk_guest_stop_survives() {
    par "aarch64: blk: guest stop survives" blk_stall_row "aarch64: blk: guest stop survives" aarch64 "$ENTSEED_A64_IMG" pass
} # gate rows

# gate-slot: aarch64_blk_guest_stop_canary 10
gate_rows_aarch64_blk_guest_stop_canary() {
        par "aarch64: blk: guest stop canary" blk_stall_row "aarch64: blk: guest stop canary" aarch64 "$BLKSTALL_CAN_A64_IMG" canary
        par "aarch64: blk: timeout resets once" blk_reset_row "aarch64: blk: timeout resets once" aarch64 "$BLKSTALL_CAN_A64_IMG" once
        par "aarch64: blk: second timeout latches" blk_reset_row "aarch64: blk: second timeout latches" aarch64 "$BLKSTALL_CAN_A64_IMG" twice
} # gate rows

# gate-slot: opt_s_canary_row 390
gate_rows_nvme_doorbell_stride_canary() {
# NVMe (azos_nvme): each mutant puts one queue or command encoding bug back.
host_job mutant_row "nvme: doorbell stride canary" nvme-doorbell-stride
host_job mutant_row "block: refused DMA run offered twice canary" dma-free-offered-twice
host_job mutant_row "nvme: full as empty canary" nvme-full-empty
host_job mutant_row "nvme: phase flip canary" nvme-no-phase-flip
host_job mutant_row "nvme: NLB count canary" nvme-nlb-count
} # gate rows

# gate-slot: noext_host_row 570
gate_rows_nvme_a_flush_with_a_declared_cache_is_not_nothing_canary() {
host_job host_canary_row "nvme: a flush with a declared cache is not nothing canary" nvme-tests canary-vwc-flush \
    a_flush_answered_invalid_opcode_is_nothing_to_flush_only_without_a_volatile_cache
host_job host_canary_row "nvme: pages freed before RDY drops canary" nvme-tests canary-free-before-rdy \
    pages_are_freed_only_after_rdy_dropped
host_job host_canary_row "nvme: copy_out span canary" nvme-tests canary-copy-span \
    a_copy_out_span_must_lie_inside_the_slot
host_job host_canary_row "nvme: doorbell during a reset canary" nvme-tests canary-ring-while-resetting \
    no_doorbell_is_rung_while_the_controller_is_being_reset
} # gate rows

# gate-slot: riscv64_blk_guest_stop_survives 10
gate_rows_riscv64_blk_guest_stop_survives() {
    par "riscv64: blk: guest stop survives" blk_stall_row "riscv64: blk: guest stop survives" riscv64 "$ENTSEED_RV_KERNEL" pass
} # gate rows

# gate-slot: riscv64_blk_guest_stop_canary 10
gate_rows_riscv64_blk_guest_stop_canary() {
        par "riscv64: blk: guest stop canary" blk_stall_row "riscv64: blk: guest stop canary" riscv64 "$BLKSTALL_CAN_RV_KERNEL" canary
        par "riscv64: blk: timeout resets once" blk_reset_row "riscv64: blk: timeout resets once" riscv64 "$BLKSTALL_CAN_RV_KERNEL" once
        par "riscv64: blk: second timeout latches" blk_reset_row "riscv64: blk: second timeout latches" riscv64 "$BLKSTALL_CAN_RV_KERNEL" twice
} # gate rows

# gate-slot: nvme_reset_row 10
gate_rows_nvme_reset_row() {
    # The NVMe boot disk's reset after a timeout (`dev_reset_verdict`): a lost
    # completion (`nvme-completion-drop`) in a Kconfig CHAOS kernel. The
    # lost one is the first after boot init, whichever command it is (a
    # write-back, often), and its timeout is found by the next command that
    # waits: the shell lists /fat until the reset line, then reads a file no
    # boot step reads (HELLO.TXT: its sectors come from the disk, not the
    # page cache), whose text proves the disk served after the reset.
    nvme_reset_row() { # nvme_reset_row <riscv64|aarch64> <once|twice>
        local isa="$1" mode="$2" label rate dsrc kimg
        if [ "$mode" = once ]; then label="nvme: timeout resets once ($isa)"; rate=1:1; else label="nvme: second timeout latches ($isa)"; rate=1; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/nvme-reset-$mode-$isa.log" disk="$CI_LOG_DIR/nvme-reset-$mode-$isa.img"
        local kcopy="$CI_LOG_DIR/kernel-nvme-reset-$mode-$isa"
        if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; else dsrc=$AZOS_OUT/build/disk-aarch64.img; fi
        kimg="$(nvme_boot_prepare "$isa" qemu,pci,nvme,chaos)" || return
        cp "$kimg" "$kcopy"
        fresh_disk "$dsrc" || return
        cp "$dsrc.pristine" "$disk"
        local fifo="$CI_LOG_DIR/nvme-reset-$mode-$isa.fifo" reset_re='\[NVME\] controller reset and brought up again'
        rm -f "$log" "$fifo"; mkfifo "$fifo" || { bad; echo "      mkfifo failed: $fifo"; return; }
        par_ready
        nvme_qemu "$isa" "$kcopy" "$log" "$disk" "chaos=nvme-completion-drop:$rate" "$fifo"
        local pid=$!
        exec 9>"$fifo"
        dev_boot_shell "$pid" "$log" 120 "$reset_re" "ls /fat" "cat /fat/HELLO.TXT" \
            "Hello from AzOS FAT32|nvme timed out again"
        exec 9>&-
        rm -f "$disk" "$kcopy" "$fifo"
        dev_reset_verdict "$mode" "$log" BLK nvme "$reset_re" 'Hello from AzOS FAT32'
    }
    par "nvme: timeout resets once (riscv64)" nvme_reset_row riscv64 once
    par "nvme: second timeout latches (riscv64)" nvme_reset_row riscv64 twice
    par "nvme: timeout resets once (aarch64)" nvme_reset_row aarch64 once
    par "nvme: second timeout latches (aarch64)" nvme_reset_row aarch64 twice
} # gate rows

