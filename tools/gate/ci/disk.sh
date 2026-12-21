# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh: function definitions only.

# Disk images are PREREQUISITES, not part of the scenario under test: a
# failed image build must abort the whole gate loudly, never hand QEMU 32 MB
# of zeros. `mkfs.fat` (dosfstools) lives in
# Homebrew's sbin, a PATH without it made every regenerated image
# silently unformattable, and the result was NINE scenario FAILs that read
# exactly like kernel regressions in the exec path. The `>/dev/null 2>&1`
# on these make calls is fine for noise — swallowing the EXIT CODE was the
# bug this helper exists to prevent.
make_disk() {
    par_shared "make_disk $*" || return 1
    if ! make "$@" >/dev/null 2>&1; then
        echo ""
        echo "  FATAL: disk image build failed: make $*"
        echo "         mkfs.fat missing from PATH? dosfstools may install it in"
        echo "         an sbin directory — every userspace/secure-boot/link"
        echo "         scenario would fail on a zeroed image, so aborting the"
        echo "         gate here instead."
        exit 1
    fi
    # Keep the image as built: `fresh_disk` restores it (see there).
    local a
    for a in "$@"; do
        case "$a" in *.img)
            cp -p "$a" "$a.pristine"; MADE_DISKS="$MADE_DISKS $a "
            if [ -n "$PAR_JOB" ]; then rm -f "$(job_disk_path "$a")"; fi ;;
        esac
    done
    # Not the status of the loop's last test: outside a job `[ -n "$PAR_JOB" ]`
    # is false, and `lx_busybox_ready` read that as a failed build and skipped
    # the BusyBox rows as "no zig or no fetched BusyBox tree".
    return 0
}

# job_disk <image>: sets JDISK to the path a row boots for <image>. Serially
# (and in a `par -w` job) the image itself; in a parallel job the job's own
# copy of it, taken the first time and reused by the job's later boots, as a
# serial row's later boots reuse the image. Taken before `par_ready`, so
# nothing that runs after it can rewrite the image under the running QEMU,
# and this job's writes reach no other row. `make_disk`/`fresh_disk` drop the
# copy, so the next boot takes the image as they left it.
job_disk_path() { echo "$PAR_DIR/$PAR_JOB.disk.$(printf '%s' "$1" | tr '/' '_')"; }

job_disk() {
    JDISK="$1"
    [ -n "$PAR_JOB" ] && [ "$PAR_HOLD" != 1 ] || return 0
    JDISK="$(job_disk_path "$1")"
    [ -f "$JDISK" ] && return 0
    par_shared "job_disk $1" || return 1
    cp -p "$1" "$JDISK"
}

# Put a disk image back to how `make_disk` built it.
#
# Every boot writes BOOTMETA: until the 30 s boot-good mark it counts as an
# unconfirmed boot, and a row that stops QEMU earlier leaves that count on the
# volume. The fourth unconfirmed boot of a one-image volume
# enters SAFE MODE (no autorun, actuators held) — so the fourth short row in a
# row of boots on one image silently tested safe mode instead of its subject
# (gate 194: `mm: canary (exit frees a live root)` printed `[AUTORUN] REFUSED:
# safe mode`). Rows that are not about what persists across boots start from
# the built volume; rows that ARE (boot count, latch, OTA, safe mode) do not
# call this.
# The snapshot of $1 must be this run's, never one an earlier gate run left on
# disk: its userspace may be another build's. Serially the row that made it
# always ran first; under CI_TIER=fast it may have been skipped, and a parallel
# job may have made it in another shell. Then it is made here, from scratch
# (together with the extra files named, the stale inputs): `make` alone would
# call an image a boot has written to up to date and snapshot that.
pristine_disk() {
    local d="$1"; shift
    case "$MADE_DISKS" in *" $d "*) ;; *) rm -f "$d" "$d.pristine" "$@"; make_disk "$d" ;; esac
}

fresh_disk() {
    par_shared "fresh_disk $1" || return 1
    pristine_disk "$1" || return 1
    # A missing snapshot must stop the gate: booting on whatever the last boot
    # left is exactly what this helper exists to prevent.
    if ! cp -p "$1.pristine" "$1"; then
        echo ""
        echo "  FATAL: fresh_disk $1: no $1.pristine (was make_disk run for it?)"
        exit 1
    fi
    [ -n "$PAR_JOB" ] && rm -f "$(job_disk_path "$1")"
    return 0
}

# ── A host port of the row's own, for a row with a host-side peer ───────────
#
# Every image `make` builds dials its companion at 10.0.2.2:9000, and QEMU's SLIRP
# turns that into a connect to 127.0.0.1:9000 on the HOST. So a peer bound to
# 9000 is reachable by EVERY disk+NIC guest on the machine — another job of
# this gate, another worktree's gate, a hand run — and all of them reach it
# from 127.0.0.1, so the peer cannot tell them apart. A stranger that dials
# first takes the peer's one `accept()`; on a standard image (no link key, so
# the kernel's link closes at once) the peer's next write dies on a broken pipe,
# its listener goes with it, and the guest under test is refused on every
# redial: `[COMPANION] handshake stalled (state=0)` (Closed: an RST, not a lost
# SYN, which would leave SynSent) over and over, never `connected`. That is the
# `the companion lies` red of gate 150, reproduced with a stand-in stranger. One
# arriving later waits in `link_peer.py`'s backlog and is accepted as session
# 2 at phase 5 (the camera row's phase-5 red of 24-09).
#
# So every row with a host peer starts it with `--port 0`, reads the port the
# OS gave it back from the peer's `listening on` line, and only then points
# the image at it and boots: no window in which another process can take it.
#
# peer_port_image <img> <port> [extra-line]: this image's companion link dials
# <port> instead of 9000 (and gets [extra-line] appended), CONFIG.SIG re-signed
# for it. REWRITTEN, not appended: `cfg_get` answers the FIRST line with a key.
peer_port_image() {
    local img="$1" port="$2" extra="${3:-}" ini="$1.peerport.ini" rc=0
    mcopy -n -i "$img" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && sed -e "s/^behavior_server_port=.*/behavior_server_port=$port/" "$ini.in" >"$ini" \
      && grep -q "^behavior_server_port=$port\$" "$ini" \
      && { [ -z "$extra" ] || printf '%s\n' "$extra" >>"$ini"; } \
      && mcopy -o -i "$img" "$ini" ::CONFIG.INI 2>/dev/null \
      && python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$img" \
             --out "$ini.sig" >/dev/null 2>&1 \
      && mcopy -o -i "$img" "$ini.sig" ::CONFIG.SIG 2>/dev/null || rc=1
    rm -f "$ini" "$ini.in" "$ini.sig"
    return $rc
}

# companion_pin_topology <img> [companion-pin]: the pin defaults to `fake_companion.py --print-pin`. The robot's companion link dials only the key
# its signed topology pins (`[peer.companion]`, link v3), and a signed topology on the volume
# replaces the built-in one. So <img> gets the topology of the robot kernel the last `kbuild`
# builds (`KB_FEATS`) plus that row, signed with the test key. A volume that two boots share
# is given it again before each, for that boot's kernel. A failure prints the end of the
# `make topo-volume` log on stderr.
companion_pin_topology() {
    local img="$1" cpk="${2:-$(python3 tools/gate/fake_companion.py --print-pin)}" rc=0 own=""
    [ -n "$cpk" ] && [ -n "${KB_FEATS:-}" ] && ci_robot_feats "$KB_FEATS" || return 1
    if [ -z "${ROW_DIR:-}" ]; then own=1; fi
    local ROW_DIR="${ROW_DIR:-$(mktemp -d "${CI_LOG_DIR:?}/topo.XXXXXX")}"
    par_shared "make topo-volume" || return 1
    make topo-volume TOPO_IMAGE="$img" TOPO_ISA=riscv64 TOPO_KCONFIG_RISCV64="$ROBOT_PRIMARY_CONFIG" \
            TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" TOPO_SELECT="$KB_FEATS" >"$ROW_DIR/topo.log" 2>&1 \
        && mcopy -n -i "$img" ::CAPS.TOM "$ROW_DIR/CAPS.TOM" 2>/dev/null \
        && printf '\n[peer.companion]\nnodes = [2]\nnoise_pk = ["%s"]\n' "$cpk" >>"$ROW_DIR/CAPS.TOM" \
        && python3 tools/sign/gen_config_sig.py "$ROW_DIR/CAPS.TOM" --priv "$REPO_ROOT/tools/keys/test_priv.bin" \
               --out "$ROW_DIR/CAPS.SIG" >/dev/null 2>&1 \
        && mcopy -o -i "$img" "$ROW_DIR/CAPS.TOM" ::CAPS.TOM 2>/dev/null \
        && mcopy -o -i "$img" "$ROW_DIR/CAPS.SIG" ::CAPS.SIG 2>/dev/null || rc=1
    [ "$rc" = 0 ] || sed -n '$p' "$ROW_DIR/topo.log" 2>/dev/null | cut -c1-300 >&2
    local mine="$ROW_DIR"
    if [ -n "$own" ] && [ "$rc" = 0 ]; then rm -rf "${mine:?}"; fi
    return $rc
}
