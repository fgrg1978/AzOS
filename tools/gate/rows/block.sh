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
    row_disk "$dsrc" "$disk.built" || { bad; return; }
    par_ready
    while [ "$try" -lt "$tries" ]; do
        try=$((try + 1))
        rm -f "$log" "$disk"; ci_clone "$disk.built" "$disk"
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
# the kernel has BLK_LATCH_RESETS_SPENT; DEVICE_TIMEOUT_RESETS=0 (latch at the first timeout) fails `once`, a reset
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
    row_disk "$dsrc" "$disk.built" || { bad; return; }
    par_ready
    local try=0 resets=0 latched=no
    while [ "$try" -lt "$BLK_STALL_TRIES" ]; do
        try=$((try + 1))
        rm -f "$log" "$disk"; ci_clone "$disk.built" "$disk"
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
host_job mutant_row "drivers-tests: a sleep that leaves the test clock canary" test-clock-sleep-still
host_job mutant_row "drivers-tests: parallel sleeps add up canary" test-clock-sleeps-add-up
host_job mutant_row "drivers-tests: frozen test clock shared canary" test-clock-frozen-thread-shared
host_job mutant_row "drivers-tests: timed-out wait leaves the test clock canary" test-clock-wait-still
host_job mutant_row "drivers-tests: a test reads the host clock canary" test-clock-host-read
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
host_job host_canary_row "nvme: Do Not Retry ignored canary" nvme-tests canary-dnr-ignored \
    a_failure_is_retried_unless_the_controller_says_not_to
host_job host_canary_row "nvme: reset with no abort first canary" drivers-tests nvme-reset-first-canary \
    a_late_command_is_aborted_once_before_the_reset
host_job host_canary_row "block: a disk every reset cures is given up canary" drv-api-tests latch-after-one-canary \
    a_disk_that_every_reset_cures_is_never_given_up
host_job host_canary_row "block: resets in a row are never set back canary" drv-api-tests latch-row-kept-canary \
    a_disk_that_answers_only_its_resets_is_given_up
host_job host_canary_row "block queue: one dispatch lock for every queue canary" drivers-tests blk-single-dispatch-lock-canary \
    two_queues_start_together
host_job host_canary_row "block queue: a tag freed meanwhile is missed canary" drivers-tests blk-freed-tag-missed-canary \
    a_freed_tag_is_seen
host_job host_canary_row "block queue: a passing failure ends the request canary" drivers-tests blk-no-retry-canary \
    a_failure_the_device_says_may_pass_is_tried_again
host_job host_canary_row "block: data disks share a queue canary" drivers-tests data-disk-shared-queue-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: an installer's disk is open unasked canary" drivers-tests install-open-unasked-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: a disk with data is offered to an installer canary" drivers-tests install-any-disk-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: an installer's disk outlives it canary" drivers-tests install-open-outlives-holder-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: a volume on a disk being erased canary" drivers-tests install-erase-mounted-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: repair writes any sector canary" drivers-tests repair-any-sector-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block queue: a disk's own server waits for it canary" drivers-tests blk-self-wait-canary \
    a_server_never_waits_itself
host_job host_canary_row "block: an installer takes another disk's GUID canary" drivers-tests install-twin-named-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
# What becomes of a disk with data (Kconfig choice BLK_INSTALL_USED): one for each value, and one for the question's words.
host_job mutant_row "block: used disk opened unerased canary" install-used-not-separate
host_job mutant_row "block: one yes for both ignored canary" install-used-one-yes-ignored
host_job mutant_row "block: empty disks only ignored canary" install-used-never-ignored
host_job mutant_row "block: erase not said in the question canary" install-used-both-unsaid
# A yes is for one disk and for the time of its question: another stick in the same device is asked about again.
host_job mutant_row "block: a yes to an erase never ends canary" install-yes-never-ends
host_job mutant_row "block: an erase under way ends with its yes canary" install-yes-ends-midway
host_job mutant_row "block: another stick is erased canary" install-erase-any-stick
host_job mutant_row "block: a disk of another size is erased canary" install-erase-any-size
host_job mutant_row "block: the disk looked at once canary" install-erase-looks-once
# A yes to a blank disk opens it only as it was shown, and whoever asked and the person hear when it is not.
host_job mutant_row "block: a written disk is opened as blank canary" install-open-not-looked-at
host_job mutant_row "block: another stick is opened canary" install-open-any-stick
host_job mutant_row "block: another stick is written canary" install-write-any-stick
host_job mutant_row "block: the next disk is called used canary" install-next-disk-used
# A request carries the disk it was found for, and keeps its place from the next one until it is over.
host_job mutant_row "block: a request goes to the next disk canary" data-disk-next-in-place
host_job mutant_row "block: the place of a disk in use is given away canary" data-disk-place-in-use
host_job mutant_row "block: a new disk does not wait for a place canary" data-disk-held-is-full
host_job mutant_row "block: a new disk waits where nobody leaves canary" data-disk-waits-for-nobody
host_job mutant_row "block: a swapped disk is told as a no canary" install-swap-told-as-no
host_job mutant_row "block: an opened disk goes unsaid canary" install-opened-unsaid
host_job mutant_row "install: a swapped disk is said as a no canary" install-swap-said-as-no
host_job mutant_row "install: the list has no tag canary" install-list-without-tag
host_job mutant_row "block: two disks have one tag canary" disk-tag-of-the-id-alone
host_job mutant_row "nvme: ordinary commands on the urgent queue canary" nvme-urgent-queue-shared
host_job mutant_row "block queue: built in place closed canary" blk-init-broken
host_job mutant_row "block queue: built in place with a slot in use canary" blk-init-busy
host_job mutant_row "nvme: weighted arbitration assumed canary" nvme-weighted-assumed
host_job mutant_row "nvme: queue priority not sent canary" nvme-priority-dropped
# A driver of one device keeps its vector when a second device's goes back, and a disk whose work ends with no interrupt is said once.
host_job host_canary_row "irq: refused device takes the vector canary" drivers-tests one-vector-any-canary refused_device_keeps_the_first
host_job mutant_row "virtio-net: refused NIC disarms canary" net-refused-nic-disarms
host_job mutant_row "virtio-snd: refused card disarms canary" snd-refused-card-disarms
host_job mutant_row "irq: imsic route tells nobody canary" imsic-route-tells-nobody
host_job mutant_row "irq: its route tells nobody canary" its-route-tells-nobody
host_job mutant_row "irq: apic route tells nobody canary" apic-route-tells-nobody
host_job mutant_row "irq: x86 token is message data canary" apic-token-is-message-data
host_job mutant_row "block: slow disk said silent canary" irq-watch-counts-slow
host_job mutant_row "block: silent row never ends canary" irq-watch-keeps-row
host_job mutant_row "block: silent disk said twice canary" irq-watch-repeats
host_job mutant_row "ahci: silent disk unsaid canary" ahci-silent-disk-unsaid
# Another disk on the port gets none of the commands of the one that was there.
host_job mutant_row "ahci: a swapped disk is written canary" ahci-swap-unseen
host_job mutant_row "ahci: a disk swapped beside commands is written canary" ahci-swap-unseen-beside
host_job mutant_row "ahci: a swap under an error is forgotten canary" ahci-swap-forgotten
host_job mutant_row "ahci: any disk after a link reset canary" ahci-relink-any-disk
host_job mutant_row "nvme: silent disk unsaid canary" nvme-silent-disk-unsaid
host_job mutant_row "ahci: urgent command not marked canary" ahci-urgent-unmarked
host_job mutant_row "ahci: no slot kept for an urgent command canary" ahci-urgent-slot-not-kept
host_job mutant_row "ahci: priority assumed of every disk canary" ahci-priority-assumed
host_job mutant_row "block queue: driver not told of an urgent request canary" blk-urgent-not-told
host_job mutant_row "nvme: sleep past the ceiling canary" nvme-sleep-past-ceiling
host_job mutant_row "nvme: sleep in a state of unknown latency canary" nvme-sleep-unreported
host_job mutant_row "nvme: sleep in an operational state canary" nvme-sleep-operational
host_job mutant_row "ahci: link sleep assumed canary" ahci-link-sleep-assumed
host_job mutant_row "ahci: sleeping link taken for a dead one canary" ahci-reset-of-sleeping-link
host_job mutant_row "nvme: a sanitize with other namespaces beside it canary" nvme-sanitize-others-erased
host_job mutant_row "nvme: a format that reaches every namespace canary" nvme-format-others-erased
host_job mutant_row "nvme: namespaces nobody listed forgotten canary" nvme-unlisted-namespaces-ignored
host_job mutant_row "nvme: a failed sanitize that cannot be left canary" nvme-sanitize-no-way-back
host_job mutant_row "nvme: a format without the erase canary" nvme-format-keeps-data
host_job mutant_row "nvme: a failed sanitize taken for a done one canary" nvme-sanitize-failure-is-done
host_job mutant_row "ahci: sanitize assumed of every disk canary" ahci-sanitize-assumed
host_job mutant_row "ahci: sanitize sent without its key canary" ahci-sanitize-unkeyed
host_job mutant_row "ahci: a failed sanitize is never left canary" ahci-sanitize-failure-kept
host_job mutant_row "block: a disk that lies about its erase is believed canary" erase-own-believed
host_job mutant_row "block: an erase under way is begun again canary" erase-own-begun-twice
host_job mutant_row "block: a disk found erasing itself is dropped canary" erase-own-unfinished-ignored
host_job mutant_row "install: an erase nobody waits for holds the disk canary" erase-own-left-erasing
host_job mutant_row "block: no zeros after a disk's own erase canary" erase-own-no-zeros
host_job mutant_row "block: an erase that stands still is waited for canary" erase-own-waits-for-ever
host_job mutant_row "install: how far an erase is goes unsaid canary" erase-part-unsaid
host_job mutant_row "install: all or only the tables erased goes unsaid canary" erase-whole-unsaid
host_job mutant_row "block queue: a failed flush taken for a failed write canary" blk-preflush-as-write
# The installer (userspace/lib/install), and the one answer of the kernel it goes by.
host_job mutant_row "install: the table's first sector goes with the rest canary" install-table-with-the-rest
host_job mutant_row "install: a table over an image still in the cache canary" install-table-not-waited-for
host_job mutant_row "install: old bytes taken for the machine's records canary" install-records-kept
host_job mutant_row "install: two installations share a disk name canary" install-one-name-for-all
host_job mutant_row "install: the image is not read back canary" install-not-read-back
host_job mutant_row "install: asks about a disk that is too small canary" install-size-after-asking
host_job mutant_row "install: a no is taken for a yes canary" install-no-ignored
host_job mutant_row "install: one yes for both asked twice canary" install-used-asked-to-erase-only
host_job mutant_row "install: a table the kernel refused is left canary" install-refused-table-left
host_job mutant_row "install: a 4 KiB disk's table in sectors canary" install-512-always
host_job mutant_row "block: an installer's failed flush reads as no table canary" install-lost-write-as-no-table
host_job host_canary_row "block: a volume follows the place to the next disk canary" drivers-tests data-disk-any-life-canary \
    blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue
host_job host_canary_row "block: the first of two partitions with one GUID canary" topology-tests registry-twin-first-canary \
    a_partition_is_granted_by_its_guid_until_its_disk_is_taken_out
host_job host_canary_row "swap: a row takes a partition of any type canary" topology-tests swap-any-type-canary \
    boot_partition_found_by_guid
host_job host_canary_row "block: capabilities outlive their disk canary" topology-tests registry-handles-outlive-disk-canary \
    a_partition_is_granted_by_its_guid_until_its_disk_is_taken_out
host_job host_canary_row "block: a dead disk's capability still counts canary" topology-tests endpoint-block-gen-unchecked-canary \
    a_partition_is_granted_by_its_guid_until_its_disk_is_taken_out
host_job host_canary_row "ahci: a controller is published before its bind canary" drivers-tests ahci-up-before-bind-canary \
    a_refused_controller_is_never_seen_by_the_interrupt_arm_and_is_dropped_by_its_bind
host_job host_canary_row "ahci: only the first disk is asked canary" drivers-tests ahci-first-disk-only-canary \
    every_disk_of_the_hba_is_asked_for_the_boot_partition
host_job host_canary_row "ahci: a stuck port's page is shared canary" drivers-tests ahci-shared-fis-page-canary \
    a_port_that_does_not_stop_keeps_its_page_to_itself
host_job host_canary_row "ahci: interface CRC error taken for the disk canary" drivers-tests ahci-crc-as-disk-canary \
    an_interface_crc_error_resets_the_link_and_may_be_retried
host_job host_canary_row "nvme: doorbell past BAR 0 canary" nvme-tests canary-regs-past-bar \
    doorbell_past_bar0_refused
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
        # A short budget: the row waits for it to run out, and for the Abort's second.
        kimg="$(nvme_boot_prepare "$isa" qemu,pci,nvme,chaos,CONFIG_BLK_CMD_BUDGET_MS=500,CONFIG_BLK_FLUSH_BUDGET_MS=2000,CONFIG_BLK_LATCH_RESETS_SPENT=y)" || return
        cp "$kimg" "$kcopy"
        fresh_disk "$dsrc" || return
        row_disk "$dsrc" "$disk"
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
    # A second disk: the boot is from NVMe, and a virtio-blk disk beside it is reached by ring 3
    # through `block.gpt.<GUID>` alone (`disk-data-row`). captest reads its boot sector and writes its
    # last sector; the host then finds the mark on that image, at the partition's absolute end, and not on the boot disk.
    blk_data_disk_row() { # blk_data_disk_row <label> [canary]
        local label="$1" canary="${2:-}" why="" want
        local -a says=('[CAPTEST] ALL PASSED')
        # A partition's endpoint answers what an installer asks: captest finds it, and nothing else fails.
        [ -z "$canary" ] || says=('[CAPTEST]  FAIL  used() of a partition is refused' '[CAPTEST]  FAIL  blank() of a partition is refused' \
            '[CAPTEST]  FAIL  asked() of a partition is refused' '[CAPTEST]  FAIL  installed() of a partition is refused' \
            '[CAPTEST]  FAIL  ask() of a partition is refused' '[CAPTEST]  FAIL  erase() of a partition is refused')
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local at="$CI_LOG_DIR/blk-data${canary:+-canary}"
        local log="$at-disk.log" boot="$at-boot.img" data="$at.img" kcopy="$at-kernel"
        kbuild "qemu,pci,nvme,disk-data-row,captest-row${canary:+,$canary}" || { bad; echo "      kernel build failed"; return; }
        cp "$KERNEL" "$kcopy"
        # The boot disk has an MBR: its FAT32 volume is found, and none of its partitions has a name to grant.
        { row_disk $AZOS_OUT/build/disk-captest.img "$boot.volume" \
            && python3 "$REPO_ROOT/tools/image/make_parted_disk.py" --gpt --id gate-data "$boot.volume" "$data" \
            && python3 "$REPO_ROOT/tools/image/make_parted_disk.py" "$boot.volume" "$boot"; } >/dev/null \
            || { bad; echo "      no disk images"; return; }
        rm -f "${boot:?}.volume"
        par_ready
        "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -kernel "$kcopy" -smp 4 -m 256M -global virtio-mmio.force-legacy=false \
            -drive file="$boot",if=none,format=raw,id=nv -device nvme,serial=x,drive=nv \
            -drive file="$data",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
        local qpid=$! i=0
        while [ "$i" -lt 240 ]; do
            grep -aqE "CAPTEST\] (ALL PASSED|FAILED)|KERNEL PANIC|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        for want in '[NVME] controller' '[DISK] partitions: 2 (MBR)' '[DISK] data disk ' 'partition(s) known by GUID' 'minted kind=Endpoint target=block.gpt.40976651' \
                '[CAPTEST] data disk checks done' "${says[@]}"; do
            grep -aqF "$want" "$log" || { why="missing '$want'"; break; }
        done
        [ -n "$why" ] || why="$(python3 - "$boot" "$data" <<'PY'
import struct, sys
boot, data = (open(p, "rb").read() for p in sys.argv[1:])
first, last = struct.unpack_from("<QQ", data, 1024 + 32)
mark = b"AZOS-DATA-DISK"
if data[last * 512:last * 512 + len(mark)] != mark:
    print(f"no mark at LBA {last} of the data disk")
elif mark in boot:
    print("the mark is on the boot disk")
PY
)"
        rm -f "${boot:?}" "${data:?}" "${kcopy:?}"
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; else bad; echo "      $why; log kept: $log"; fi
    }
    par "block: a data disk's partition by its GUID" blk_data_disk_row "block: a data disk's partition by its GUID"
    # covers: Block.used red
    # covers: Block.blank red
    # covers: Block.asked red
    # covers: Block.installed red
    # covers: Block.ask red
    # covers: Block.erase red
    par "block: a partition answers an installer canary" blk_data_disk_row "block: a partition answers an installer canary" installer-any-partition-canary
    # An installer: captest may ask for a disk (`disk-install-row`). This one holds data: first it is erased, then written, each on a
    # code of its own. The kernel puts the disk and the code on the board's UART (no screen here), the row types it on a virtio
    # keyboard with Ctrl and Alt held, as a person would, and captest writes a table.
    # It checks itself that nothing is written before the answer and after the end; the host then finds the table on that disk.
    blk_install_row() {
        local label="$1" mode="$2" why="" want code check
        local features="qemu,pci,nvme,virtio-input,disk-install-row,captest-row"
        if [ "$mode" = canary ]; then features="$features,block-sectors-unopened-canary"; fi
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/blk-install-$mode.log" boot="$CI_LOG_DIR/blk-install-$mode-boot.img" new="$CI_LOG_DIR/blk-install-$mode-new.img" kcopy="$CI_LOG_DIR/kernel-blk-install-$mode" sock="$CI_LOG_DIR/blk-install-$mode.mon"
        kbuild "$features" || { bad; echo "      kernel build failed"; return; }
        cp "$KERNEL" "$kcopy"
        row_disk $AZOS_OUT/build/disk-captest.img "$boot" || { bad; echo "      the volume did not build"; return; }
        python3 -c 'import sys; f = open(sys.argv[1], "wb"); f.truncate(8 << 20); f.seek(700); f.write(b"OLD-DATA")' "$new"
        rm -f "${sock:?}"
        par_ready
        "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -kernel "$kcopy" -smp 4 -m 256M -global virtio-mmio.force-legacy=false \
            -drive file="$boot",if=none,format=raw,id=nv -device nvme,serial=x,drive=nv \
            -drive file="$new",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0,serial=AZINST0001 \
            -device virtio-rng-device -device virtio-keyboard-device \
            -chardev "socket,id=mon0,path=$sock,server=on,wait=off" -mon chardev=mon0,mode=readline </dev/null >"$log" 2>&1 &
        local qpid=$! i=0 typed=""
        while [ "$i" -lt 240 ]; do
            grep -aqE "CAPTEST\] (ALL PASSED|FAILED)|KERNEL PANIC|\[FATAL\]" "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            code="$(sed -n 's/.*\[TRUSTED\] .* the disk .*serial AZINST0001, 8 MB.* type \([0-9]\{6\}\) on .*/\1/p' "$log" 2>/dev/null | sed -n '$p')"
            if [ -n "$code" ] && [ "$typed" != "$code" ]; then
                typed="$code"
                # shellcheck disable=SC2046
                python3 tools/gate/qemu_sendkeys.py --raw "$sock" $(printf '%s' "$code" | sed 's/./ctrl-alt-& /g') || why="the code could not be typed"
            fi
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        for want in '[DISK] data with no name on mmio ' '[TRUSTED] ERASE ALL DATA on the disk mmio ' 'erased, a person said yes' '[TRUSTED] Install the system on the disk mmio ' 'minted kind=Endpoint target=block.install_target' 'opened for the installer, a person said yes' \
                '1 partition(s) known by GUID' '[CAPTEST] installer checks done'; do
            [ -n "$why" ] || grep -aqF "$want" "$log" || why="missing '$want'"
        done
        check='sectors refuses an unopened install disk'
        if [ "$mode" = canary ]; then
            for want in "[CAPTEST]  FAIL  $check" '[CAPTEST] FAILED: 1 check(s)'; do
                [ -n "$why" ] || grep -aqF "$want" "$log" || why="missing '$want'"
            done
        else
            for want in "[CAPTEST]   ok   $check" '[CAPTEST] ALL PASSED'; do
                [ -n "$why" ] || grep -aqF "$want" "$log" || why="missing '$want'"
            done
        fi
        [ -n "$why" ] || why="$(python3 - "$new" "$boot" <<'PY'
import sys
new, boot = (open(p, "rb").read() for p in sys.argv[1:])
if b"OLD-DATA" in new:
    print("the old data is still there")
elif new[512:520] != b"EFI PART" or new[1024 + 16:1024 + 32] != b"\xe5" * 16:
    print("no partition table on the installer's disk")
elif b"\xe5" * 16 in boot[:1 << 20]:
    print("the table is on the boot disk")
PY
)"
        rm -f "${boot:?}" "${new:?}" "${kcopy:?}" "${sock:?}"
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; else bad; echo "      $why; log kept: $log"; fi
    }
    par "block: an installer's blank disk" blk_install_row "block: an installer's blank disk" pass
    par "block: sectors refuses an unopened install disk canary" blk_install_row \
        "block: sectors refuses an unopened install disk canary" canary
    host_job host_canary_row "block: unopened install disk answers bad argument canary (host)" \
        syscall-tests block-sectors-unopened-canary sectors_requires_a_ready_partition
    host_job host_canary_row "block: a partition answers an installer canary (host)" \
        syscall-tests installer-any-partition-canary a_partition_answers_no_installer
    # The same with the program that does it (INSTALL.ELF, config/fragments/overlays/install.frag), and the disk it made booted alone.
    install_row() { # install_row <label> <riscv64|aarch64|x86_64> [lost]
        local out="$CI_LOG_DIR/install-$2${3:+-$3}.out"
        printf "  %-26s" "$1..."
        mkdir -p "$CI_LOG_DIR"
        par_ready
        if AZOS_OUT="$AZOS_OUT" CI_LOG_DIR="$CI_LOG_DIR" GATE_PGROUP_DIR="$GATE_PGROUP_DIR" \
            python3 "$REPO_ROOT/tools/gate/install_row.py" "${@:2}" >"$out" 2>&1; then
            ok; rm -f "${out:?}"
        else
            bad; sed 's/^/      /' "$out"
        fi
    }
    host_row_install_judge() {
        local out
        printf "  %-26s" "install: the row's judge..."
        if out="$(python3 "$REPO_ROOT/tools/gate/install_row.py" --self-test 2>&1)"; then ok; else bad; printf '%s\n' "$out" | sed 's/^/      /'; fi
    }
    par "install: the row's judge" host_row_install_judge
    # covers: cmd:install good bad
    par -s "install: the system on an empty disk (riscv64)" install_row "install: the system on an empty disk (riscv64)" riscv64
    # What `install` prints is lost (runtime canary `console-answer-lost`): neither its usage nor its list may be there.
    # covers: cmd:install red
    par -s "install: the installer's answers lost canary (riscv64)" install_row "install: the installer's answers lost canary (riscv64)" riscv64 lost
    # covers: cmd:install good bad
    par -s "install: the system on an empty disk (aarch64)" install_row "install: the system on an empty disk (aarch64)" aarch64
    # covers: cmd:install good bad
    par -s "install: the system on an empty disk (x86_64)" install_row "install: the system on an empty disk (x86_64)" x86_64
    # A disk of 4 KiB logical blocks on namespace 3, the controller's only one: its GPT
    # counts blocks, the FAT32 volume in it keeps 512-byte sectors, so nearly every
    # read and write of the boot is smaller than a block. The self-test reads single sectors.
    nvme_4kn_row() { # nvme_4kn_row <riscv64|aarch64>
        local isa="$1" label="nvme: 4Kn namespace ($1)" dsrc kimg why=""
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local log="$CI_LOG_DIR/nvme-4kn-$isa.log" disk="$CI_LOG_DIR/nvme-4kn-$isa.img" kcopy="$CI_LOG_DIR/kernel-nvme-4kn-$isa" seed="$CI_LOG_DIR/nvme-4kn-$isa.records"
        if [ "$isa" = riscv64 ]; then dsrc=$AZOS_OUT/build/disk.img; else dsrc=$AZOS_OUT/build/disk-aarch64.img; fi
        kimg="$(nvme_boot_prepare "$isa" qemu,pci,nvme)" || return
        cp "$kimg" "$kcopy"
        { row_disk "$dsrc" "$disk.volume" \
            && python3 "$REPO_ROOT/tools/image/make_parted_disk.py" --gpt --4kn "$disk.volume" "$disk"; } >/dev/null \
            || { bad; echo "      no 4Kn image"; return; }
        rm -f "${disk:?}.volume"
        python3 "$REPO_ROOT/tools/sign/seed_provision.py" "$disk" >/dev/null \
            && python3 - "$REPO_ROOT" "$disk" >"$seed" <<'PYEOF' || { bad; echo "      no seed in the 4Kn image's records"; return; }
import sys
sys.path.insert(0, sys.argv[1] + "/tools/image")
from azos_records import SECTOR, TAIL_SECTORS, records_start
with open(sys.argv[2], "rb") as f:
    f.seek(records_start(sys.argv[2]) * SECTOR)
    sys.stdout.buffer.write(f.read(TAIL_SECTORS * SECTOR))
PYEOF
        NVME_NS="nsid=3,logical_block_size=4096,physical_block_size=4096" nvme_boot_boot "$isa" "$kcopy" "$log" "$disk"
        local want
        for want in ' ns3 ' 'block=4096' '[DISK] partitions: 2 (GPT)' '[FS] FAT32 mounted' '[NVME] prp selftest PASS'; do
            grep -aqF "$want" "$log" || { why="missing '$want'"; break; }
        done
        grep -aqE "!!! KERNEL PANIC !!!|\[FATAL\]|\[NVME\] command failed" "$log" && why="the boot failed"
        # The seed the row put in the records partition is found, used and replaced, single sectors all.
        [ -n "$why" ] || grep -aqF "[ENTROPY] persisted seed: rewritten and flushed" "$log" || why="the persisted seed was not used and replaced"
        [ -n "$why" ] || python3 - "$REPO_ROOT" "$disk" "$seed" <<'PYEOF' || why="the seed on the disk was not replaced, or a record beside it changed"
import sys
sys.path.insert(0, sys.argv[1] + "/tools/image")
from azos_records import SECTOR, TAIL_SECTORS, records_start
with open(sys.argv[2], "rb") as f:
    f.seek(records_start(sys.argv[2]) * SECTOR)
    now = f.read(TAIL_SECTORS * SECTOR)
was = open(sys.argv[3], "rb").read()
same = [now[i * SECTOR:(i + 1) * SECTOR] == was[i * SECTOR:(i + 1) * SECTOR] for i in range(TAIL_SECTORS)]
sys.exit(not (now[SECTOR:SECTOR + 4] == b"SEED" and not same[1] and same[0]))
PYEOF
        rm -f "${disk:?}" "${kcopy:?}" "${seed:?}"
        if [ -z "$why" ]; then ok; rm -f "${log:?}"; else bad; echo "      $why; log kept: $log"; fi
    }
    par "nvme: 4Kn namespace (riscv64)" nvme_4kn_row riscv64
    par "nvme: 4Kn namespace (aarch64)" nvme_4kn_row aarch64
    par "nvme: timeout resets once (riscv64)" nvme_reset_row riscv64 once
    par "nvme: second timeout latches (riscv64)" nvme_reset_row riscv64 twice
    par "nvme: timeout resets once (aarch64)" nvme_reset_row aarch64 once
    par "nvme: second timeout latches (aarch64)" nvme_reset_row aarch64 twice
} # gate rows

