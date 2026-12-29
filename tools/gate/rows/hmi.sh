# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez


# gate-slot: noext_host_row 570
gate_rows_nvme_a_flush_with_a_declared_cache_is_not_nothing_canary_hmi() {
host_job host_canary_row "input: a code a program read is a yes canary" drivers-tests question-open-digits-canary \
    chorded_code_answers_yes
} # gate rows

# gate-slot: host_cfg_row 950
gate_rows_compose_damage_drop_canary() {
# The compositor's pixel engine (userspace/lib/compose): each canary plants one bug
# in the engine and the named test, alone, must go red.
host_job host_canary_row "compose: damage drop canary" compose-tests canary-damage-drop damage_always_covers_everything_added
host_job host_canary_row "compose: lost change canary" compose-tests canary-damage-drop more_changes_than_a_present_holds_are_merged_not_lost
host_job host_canary_row "compose: z-order canary" compose-tests canary-z-inverted layers_stack_in_z_order
host_job host_canary_row "compose: scale origin canary" compose-tests canary-scale-origin a_layer_cut_by_the_screen_edge_shows_the_right_pixels
# The compositor's server (tests/host/compositor-tests): a window the server cannot
# write is refused at the attach.
host_job host_canary_row "compositor: read-only window canary" compositor-tests canary-no-rw-check \
    a_window_the_server_cannot_write_is_refused_at_the_attach
host_job host_canary_row "compositor: lost window canary" compositor-tests canary-lost-window-stays \
    lost_buffer_closes_its_window
# The input server's rings (tests/host/inputd-tests): a ring lent to a holder is
# revoked with its grant, and the trusted surface's grant has a ring in reserve.
host_job host_canary_row "inputd: ring revoke canary" inputd-tests canary-ring-not-revoked \
    a_client_that_hoards_its_rings_cannot_exhaust_the_servers
host_job host_canary_row "inputd: gate reserve canary" inputd-tests canary-no-spare-ring \
    the_trusted_surface_can_open_the_gate_when_the_plain_callers_took_every_frame
# The focus hold (tests/host/inputd-tests, Kconfig INPUTD_FOCUS_HOLD_MS): a holder
# keeps the focus against a plain caller for its hold.
host_job host_canary_row "inputd: focus hold canary" inputd-tests canary-focus-hold-ignored \
    a_holder_keeps_the_focus_for_its_hold_against_a_plain_caller
host_job mutant_row "inputd: event count canary" inputd-status-for-all
host_job mutant_row "inputd: lost release canary" inputd-loss-untold
host_job mutant_row "inputd: busy stream canary" inputd-busy-stream-cut-early
host_job mutant_row "compositor: frame count canary" compositor-status-for-all
# A safety display's windows (tests/host/compositor-tests): the kernel badges only an
# EXEC call grant, the server keeps its slots and stacks its windows above a plain
# client's.
host_job host_canary_row "compositor: safety badge canary" compositor-tests canary-safety-badge-any \
    only_an_exec_call_grant_carries_the_safety_badge
host_job host_canary_row "compositor: safety slots canary" compositor-tests canary-no-safety-reserve \
    a_plain_client_cannot_take_the_slots_kept_for_a_safety_display
host_job host_canary_row "compositor: safety z-order canary" compositor-tests canary-no-class-raise \
    a_safety_window_stays_above_every_plain_window_that_attaches_later
# The input server's focus hold (Kconfig INPUTD_FOCUS_HOLD_MS) defaults above 0 wherever a
# compositor runs (tools/gate/rows/hmi.d/focus_hold_default.py), with its canary.
if ci_row_begin "inputd: focus hold default"; then
printf "  %-26s" "inputd: focus hold default..."
if fhd_out="$(python3 "${REPO_ROOT}/tools/gate/rows/hmi.d/focus_hold_default.py" --self-test 2>&1)"; then
    ok
else
    bad; printf '%s\n' "$fhd_out" | sed 's/^/      /'
fi
fi; ci_row_end
# The trusted plane (crates/drivers/fb/src/trusted.rs): nothing a program draws covers it, and it leaves nothing behind.
host_job mutant_row "fb: frame over the trusted plane canary" fb-plane-covered
# Buffers a device scans are kept cells, never a `static mut` (regression-tests src/static_buffers.rs).
host_job mutant_row "display: unguarded ramfb page canary" ramfb-static-mut
host_job mutant_row "boot: unguarded topology text canary" boot-text-static-mut
host_job mutant_row "fb: console over the trusted plane canary" fb-plane-under-console
host_job mutant_row "fb: late frame over the trusted plane canary" fb-plane-race-ignored
host_job mutant_row "fb: trusted plane left on screen canary" fb-plane-code-stays
host_job mutant_row "fb: trusted plane on a small screen canary" fb-plane-cut-on-small-screen
host_job mutant_row "fb: console not redrawn canary" fb-plane-console-not-redrawn
host_job mutant_row "fb: code left on a bare screen canary" fb-plane-stays-under-no-server
host_job mutant_row "fb: blank over a frame canary" fb-plane-blank-over-frame
host_job mutant_row "fb: trusted plane over a panic canary" fb-plane-over-panic
host_job mutant_row "fb: part of the trusted plane canary" fb-plane-part-not-clipped
host_job mutant_row "fb: hole one pixel short canary" fb-hole-one-pixel-short
# A screen region offered while another CPU prints (fb-tests tests/attach_screen.rs).
host_job mutant_row "fb: screen region lost to a busy grid canary" fb-screen-left-behind
host_job mutant_row "console: code spliced canary" console-code-deferred
host_job mutant_row "console: rt line on a slow wire canary" console-rt-line-written
host_job mutant_row "console: input byte lost unsaid canary" console-rx-drop-unsaid
host_job mutant_row "display: repaint under the trusted plane canary" display-repaint-nothing
host_job mutant_row "input: a mouse button confirms canary" input-vouch-button-digit
} # gate rows

# gate-slot: ush_safe_mode_row 20
gate_rows_compositor_virtio_gpu() {
    # The compositor on QEMU's virtio-gpu (gui-aarch64.frag, gui-x86_64.frag): the screen the kernel finds on the
    # virtio-mmio bus is the one the compositor claims, and the trusted path runs on it as on riscv64's ramfb.
    # arm boots the gate's aarch64 config (its volume carries COMPSRV.ELF); x86 boots the native desktop preset
    # on microvm. 640x480 so the generic cell's surface budget (COMPOSITOR_SURFACE_PAGES) holds the screen. The
    # canary boots the same kernel with no virtio-gpu: the screen lines must be missing.
    # `session after the login` boots the same machine with the console login on and nobody enrolled: the
    # compositor has the screen, a `window` typed at the shut console draws nothing, and the first window is the
    # one of the session the login starts: that `window` asks for seven frames, more than the session's, so its
    # last one drawn is the shut console's input replayed after the login. Its canary boots the kernel with the
    # login off: the shell is there first.
    local cvg_script="cd /fat
#wait \[compsrv\] display claimed
window show -n 3
window status
input watch -n 100 &
#wait input: focus granted, generation 1
#key ctrl-alt-delete
#wait input: focus lost
input watch -n 1
#wait \[compsrv\] trusted path handed on
input watch -n 100 &
#wait input: focus granted, generation 3"
    local cvg_forbid="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|input: focus granted, generation 2"
    local cvg_gpu="-device virtio-gpu-device,xres=640,yres=480"
    local -a cvg_want=("[FB] virtio-gpu 640x480 stride" "[compsrv] AzOS compositor" "[compsrv] display claimed: 640x480"
        "[compsrv] window 1 attached 96x64" "[compsrv] present 1: damage" "window: frame 3 drawn" "[compsrv] window 1 detached"
        "[compsrv] trusted path: banner up" "input: take_focus refused (outcome 1)" "[inputd] focus 0 -> 0 (refused: no grant)"
        "[compsrv] trusted path handed on" "input: focus granted, generation 3")
    local cvg_canary="cd /fat
window status"
    local cvg_in="cd /fat
window show -n 3"
    local cvg_shut='\[compsrv\] display claimed' cvg_try="window show -n 7" cvg_early='\[compsrv\] window [0-9]+ attached'
    local cvg_replay="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|window: frame 7 drawn"
    local -a cvg_session=("[compsrv] display claimed: 640x480" "[logind] no user yet" "passphrase again: "
        "[compsrv] trusted path: banner up" "gate@azos$ " "[compsrv] window 1 attached 96x64" "[compsrv] present 1: damage"
        "window: frame 3 drawn" "[compsrv] window 1 detached")
    # What the images of PKGD.ELF and COMPSRV.ELF hold in frames once both wait for work (kernel/src/smokes/image_rest.rs has
    # the limits), and that three services hold no more after 1,000 requests each (rest_round.rs). One canary takes every
    # zeroed page at launch, and both images are over; the other charges a service a page a request, and all three kept it.
    local rest_script="#wait \[IMAGE-REST\] done
echo rest-ok" rest_forbid="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task|IMAGE-REST\] .* is not running"
    local -a rest_ok=('re:\[IMAGE-REST\] PKGD\.ELF holds [0-9]+ KiB, limit [0-9]+: ok' 're:\[IMAGE-REST\] COMPSRV\.ELF holds [0-9]+ KiB, limit [0-9]+: ok'
        're:\[IMAGE-REST\] PKGD\.ELF answered 1000 of 1000 requests: .*: ok' 're:\[IMAGE-REST\] COMPSRV\.ELF answered 1000 of 1000 requests: .*: ok'
        're:\[IMAGE-REST\] INPUTD\.ELF answered 1000 of 1000 requests: .*: ok' "[IMAGE-REST] done, at rest: yes")
    local -a rest_over=('re:\[IMAGE-REST\] COMPSRV\.ELF holds [0-9]+ KiB, limit [0-9]+: OVER')
    local -a rest_kept=('re:\[IMAGE-REST\] PKGD\.ELF answered 1000 of 1000 requests: .*: KEPT' 're:\[IMAGE-REST\] COMPSRV\.ELF answered 1000 of 1000 requests: .*: KEPT'
        're:\[IMAGE-REST\] INPUTD\.ELF answered 1000 of 1000 requests: .*: KEPT')
    local cvg_ak="" cvg_xdef="$CI_LOG_DIR/ush-x86-desktop-native.defconfig"
    local cvg_alk="" cvg_xldef="$CI_LOG_DIR/ush-x86-desktop-login.defconfig"
    if ci_wants "compositor: session after the login (arm)"; then
        cvg_alk="$(con_kernel arm compsrv-login qemu CONFIG_COMPOSITOR=y CONFIG_FB_GENERIC=y \
            CONFIG_CONSOLE_LOGIN=y CONFIG_CONSOLE_FIRST_USER=y CONFIG_USERSPACE_LOGIND=y)"
        if [ -n "$cvg_alk" ]; then
            USH_VKBD=1 USH_QEMU_EXTRA="$cvg_gpu" USH_KERNEL="$cvg_alk" USH_FORBID="$cvg_replay" \
                USH_LOGIN="$cvg_shut" USH_LOGIN_TRY="$cvg_try" USH_LOGIN_FORBID="$cvg_early" \
                par_row ushell_row "compositor: session after the login (arm)" arm qemu PASS "$cvg_in" 240 "${cvg_session[@]}"
        else
            printf "  %-26s" "compositor: session after the login (arm)..."; bad; echo "      the aarch64 compositor kernel with the login did not build"
        fi
    else
        ci_skip_rows "compositor: session after the login (arm)"
    fi
    if ci_wants "compositor: virtio-gpu, trusted path (arm)" "compositor: virtio-gpu canary, no device (arm)" \
            "compositor: session with no login canary (arm)" "memory: programs at rest (arm)" "memory: programs at rest canary (arm)" \
            "memory: a page kept per request canary (arm)"; then
        cvg_ak="$(con_kernel arm compsrv qemu CONFIG_COMPOSITOR=y CONFIG_FB_GENERIC=y)"
    fi
    if [ -n "$cvg_ak" ]; then
        USH_VKBD=1 USH_QEMU_EXTRA="$cvg_gpu" USH_KERNEL="$cvg_ak" USH_FORBID="$cvg_forbid" \
            par_row ushell_row "compositor: virtio-gpu, trusted path (arm)" arm qemu PASS "$cvg_script" 240 "${cvg_want[@]}"
        USH_KERNEL="$cvg_ak" USH_FORBID="$RECOVERY_PROMPT_RE" \
            par_row ushell_row "compositor: virtio-gpu canary, no device (arm)" arm qemu FAIL "$cvg_canary" 120 \
            "[FB] virtio-gpu 640x480 stride" "[compsrv] display claimed: 640x480"
        USH_VKBD=1 USH_QEMU_EXTRA="$cvg_gpu" USH_KERNEL="$cvg_ak" \
            USH_LOGIN="$cvg_shut" USH_LOGIN_TRY="$cvg_try" USH_LOGIN_FORBID="$cvg_early" \
            par_row ushell_row "compositor: session with no login canary (arm)" arm qemu FAIL "$cvg_in" 120 "${cvg_session[@]}"
        USH_QEMU_EXTRA="$cvg_gpu -append canary=image-rest-run" USH_KERNEL="$cvg_ak" USH_FORBID="$rest_forbid" \
            par_row ushell_row "memory: programs at rest (arm)" arm qemu PASS "$rest_script" 300 "${rest_ok[@]}"
        USH_QEMU_EXTRA="$cvg_gpu -append canary=image-rest-run,image-zeros-eager" USH_KERNEL="$cvg_ak" USH_FORBID="$rest_forbid" \
            par_row ushell_row "memory: programs at rest canary (arm)" arm qemu PASS "$rest_script" 300 "${rest_over[@]}"
        USH_QEMU_EXTRA="$cvg_gpu -append canary=image-rest-run,image-keeps-page" USH_KERNEL="$cvg_ak" USH_FORBID="$rest_forbid" \
            par_row ushell_row "memory: a page kept per request canary (arm)" arm qemu PASS "$rest_script" 300 "${rest_kept[@]}"
    elif ci_wants "compositor: virtio-gpu, trusted path (arm)" "compositor: virtio-gpu canary, no device (arm)" \
            "compositor: session with no login canary (arm)" "memory: programs at rest (arm)" "memory: programs at rest canary (arm)" \
            "memory: a page kept per request canary (arm)"; then
        printf "  %-26s" "compositor: virtio-gpu, trusted path (arm)..."; bad; echo "      the aarch64 compositor kernel did not build"
    else
        ci_skip_rows "compositor: virtio-gpu, trusted path (arm)" "compositor: virtio-gpu canary, no device (arm)" \
            "compositor: session with no login canary (arm)" "memory: programs at rest (arm)" "memory: programs at rest canary (arm)" \
            "memory: a page kept per request canary (arm)"
    fi
    mkdir -p "$CI_LOG_DIR"
    { python3 "$REPO_ROOT/tools/build/gen_defconfigs.py" --print desktop-desktop-x86_64-dev+qemu+gui
      printf '%s\n' '# CONFIG_SECURE_BOOT_ENFORCED is not set'; } >"$cvg_xldef"
    { cat "$cvg_xldef"; printf '%s\n' '# CONFIG_CONSOLE_LOGIN is not set'; } >"$cvg_xdef"
    USH_VKBD=1 USH_X86_DEFCONFIG="$cvg_xdef" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu" \
        USH_FORBID="$cvg_forbid" \
        par_row ushell_row "compositor: virtio-gpu, trusted path (x86)" x86 "" PASS "$cvg_script" 300 "${cvg_want[@]}"
    USH_X86_DEFCONFIG="$cvg_xdef" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false" USH_FORBID="$RECOVERY_PROMPT_RE" \
        par_row ushell_row "compositor: virtio-gpu canary, no device (x86)" x86 "" FAIL "$cvg_canary" 180 \
        "[FB] virtio-gpu 640x480 stride" "[compsrv] display claimed: 640x480"
    USH_VKBD=1 USH_X86_DEFCONFIG="$cvg_xldef" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu" \
        USH_FORBID="$cvg_replay" \
        USH_LOGIN="$cvg_shut" USH_LOGIN_TRY="$cvg_try" USH_LOGIN_FORBID="$cvg_early" \
        par_row ushell_row "compositor: session after the login (x86)" x86 "" PASS "$cvg_in" 300 "${cvg_session[@]}"
    USH_VKBD=1 USH_X86_DEFCONFIG="$cvg_xdef" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu" \
        USH_LOGIN="$cvg_shut" USH_LOGIN_TRY="$cvg_try" USH_LOGIN_FORBID="$cvg_early" \
        par_row ushell_row "compositor: session with no login canary (x86)" x86 "" FAIL "$cvg_in" 180 "${cvg_session[@]}"
    # The laptop preset alone, no gui overlay: its kernel takes the screen, and boots to the shell without one. No text
    # console and no compositor comes with it.
    local lap_def="$CI_LOG_DIR/ush-x86-laptop-screen.defconfig" lap_forbid="$RECOVERY_PROMPT_RE|PAGE FAULT|\[FB\] console|\[FB\] screen region|\[compsrv\]"
    { python3 "$REPO_ROOT/tools/build/gen_defconfigs.py" --print laptop-desktop-x86_64-dev+qemu
      printf '%s\n' '# CONFIG_SECURE_BOOT_ENFORCED is not set' '# CONFIG_CONSOLE_LOGIN is not set'; } >"$lap_def"
    USH_X86_DEFCONFIG="$lap_def" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu" \
        USH_FORBID="$lap_forbid|\[FB\] no framebuffer" \
        par_row ushell_row "screen: the laptop preset takes it (x86)" x86 "" PASS "echo screen-ok" 240 \
        "[FB] virtio-gpu 640x480 stride" "re:^screen-ok"
    USH_X86_DEFCONFIG="$lap_def" USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false" \
        USH_FORBID="$lap_forbid|\[FB\] virtio-gpu" \
        par_row ushell_row "screen: the laptop preset without one (x86)" x86 "" PASS "echo screen-ok" 240 \
        "[FB] no framebuffer: this start has no screen" "re:^screen-ok"
    USH_X86_DEFCONFIG="$cvg_xdef" USH_FORBID="$rest_forbid" \
        USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu -append canary=image-rest-run" \
        par_row ushell_row "memory: programs at rest (x86)" x86 "" PASS "$rest_script" 300 "${rest_ok[@]}"
    USH_X86_DEFCONFIG="$cvg_xdef" USH_FORBID="$rest_forbid" \
        USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu -append canary=image-rest-run,image-zeros-eager" \
        par_row ushell_row "memory: programs at rest canary (x86)" x86 "" PASS "$rest_script" 300 "${rest_over[@]}"
    USH_X86_DEFCONFIG="$cvg_xdef" USH_FORBID="$rest_forbid" \
        USH_QEMU_EXTRA="-m 1024M -global virtio-mmio.force-legacy=false $cvg_gpu -append canary=image-rest-run,image-keeps-page" \
        par_row ushell_row "memory: a page kept per request canary (x86)" x86 "" PASS "$rest_script" 300 "${rest_kept[@]}"
} # gate rows
