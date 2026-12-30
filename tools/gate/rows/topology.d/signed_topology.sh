# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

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
        # Hardened verifies its slot before anything else: a key to verify with, and a slot it signed.
        PROD_PUBKEY_PATH="$OTAE2E_KEY" topo_kernel arm "$extra" "$kimg" &&
            floor_volume arm "$disk" signed &&
            floor_set arm "$disk" TOPO_COUNTER=1 TOPO_FLOOR_NOW=0 &&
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
            if [ "$floor" != 0 ] || ! grep -aqF '[TOPO] topology early-floor mark ignored:' "$log"; then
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
                local want="Replay { counter: 1, floor: 2 }"
                topo_boot arm "$kimg" "$disk" "$ROW_DIR/boot2.log" '[TOPO] HALTED: no capability topology installed'
                if [ -n "$crashed" ] || [ "$floor" != 2 ] ||
                   ! grep -aqF "[TOPO] REFUSED: the signed topology on the volume: $want" "$log" ||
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
                || ! python3 -c "import sys; f = open(sys.argv[1], 'r+b'); t = [-(16 - s) * 512 for s in (int(sys.argv[2]), 11)]; assert [f.seek(o, 2) and f.read(4) for o in t] == [b'KTPF'] * 2, t; [f.seek(o, 2) and f.write(b'X') for o in t]" "$dir/vol.img" 3; then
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
