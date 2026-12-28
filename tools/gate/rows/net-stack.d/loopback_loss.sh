# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 142
gate_rows_tcp_loopback_loss() {
# A segment lost inside the node or refused by the NIC is sent again (net-tests tcp_loopback_loss.rs): the next ACK resends
# what the sender knows did not leave, a refused ACK of data or a refused held ACK waits for the next pass, one hart leaves a slot of the hold,
# and the timer carries the rest.
host_job host_canary_row "tcp: refused resend kept canary" net-tests tcp-resend-refused-canary \
    refused_resend_goes_next_ack
host_job host_canary_row "tcp: refused ack forgotten canary" net-tests tcp-ack-refused-canary \
    refused_ack_waits_next_pass
host_job host_canary_row "net: loopback hold unfair canary" net-tests loopback-hold-fair-canary \
    busy_hart_leaves_one_slot
host_job mutant_row "tcp: lost segment no timer canary" tcp-rto-off
host_job mutant_row "tcp: two senders no timer canary" tcp-rto-off-two-senders
host_job mutant_row "net: full hold is dead canary" loopback-full-is-dead
host_job mutant_row "tcp: refused resend kept mutant" tcp-resend-refused-kept
host_job mutant_row "tcp: refused ack forgotten mutant" tcp-ack-refused-forgotten
host_job mutant_row "tcp: refused held ack lost mutant" tcp-held-ack-refused-lost
host_job opt_host_row "tcp: refused held ack held again (host)" net-tests CONFIG_TCP_DELACK_MS=40 held_ack_refused_is_kept
host_job host_canary_row "tcp: refused held ack canary" net-tests tcp-ack-refused-canary held_ack_refused_is_kept
host_job mutant_row "net: loopback hold unfair mutant" loopback-hold-unfair
} # gate rows

# gate-slot: network_dhcp_lease 15
gate_rows_netpoll_without_nic() {
    # A node with no NIC still runs the net-poll task, whose `tcp_tick` resends what a connection to its own address
    # lost; without it one lost segment stopped the stream for good. Booted with `-nic none`, the task's start line must
    # come. Canary `canary=netpoll-needs-nic`: no task without a NIC, and the line never comes while the scheduler runs.
    # Both boot the same kernel (Kconfig CANARY_RUNTIME on).
    netpoll_without_nic_row() { # netpoll_without_nic_row <rv|arm|x86> <pass|canary>
        local isa="$1" want="$2" feats="qemu,CONFIG_CANARY_RUNTIME=y" label="net: poller without a NIC ($1)"
        local -a armed=()
        [ "$want" = canary ] && { label="net: poller without a NIC canary ($isa)"; armed=(-append canary=netpoll-needs-nic); }
        printf "  %-26s" "${label}..."
        mkdir -p "$ROW_DIR"
        local log="$ROW_DIR/netpoll-nonic-$want-$isa.log" kimg="$ROW_DIR/netpoll-nonic-$want-$isa.kernel"
        local started='[NET-POLL] Phase U1: dedicated network polling task started' sched='[SCHED] Starting scheduler'
        rm -f "$log" "$kimg"
        case "$isa" in
            rv) kbuild "$feats" && cp "$KERNEL" "$kimg" ;;
            arm) a64_kbuild "$feats" && cp "$A64_IMG" "$kimg" ;;
            x86) local xf="${feats#qemu}"; x86_kbuild "${xf#,}" "$kimg" ;;
        esac || { bad; echo "      $isa kernel ($feats) did not build"; return; }
        par_ready
        if [ "$isa" = x86 ]; then
            X86_LINGER=10 x86_qemu "$kimg" "$log" 120 "Phase U1|KERNEL PANIC|\[X86-TRAP\]|Starting scheduler" -smp 2 -nic none \
                ${armed[@]+"${armed[@]}"} || return
        else
            qemu_wait
            if [ "$isa" = rv ]; then
                "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -m 256M -smp 2 -nic none \
                    ${armed[@]+"${armed[@]}"} </dev/null >"$log" 2>&1 &
            else
                "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -nographic -kernel "$kimg" -m 256M -smp 2 -nic none \
                    ${armed[@]+"${armed[@]}"} </dev/null >"$log" 2>&1 &
            fi
            local pid=$! i
            for ((i=0; i<240; i++)); do
                grep -aqF "$started" "$log" && break
                grep -aqE 'KERNEL PANIC|\[FATAL\]' "$log" && break
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.5
            done
            grep -aqF "$sched" "$log" && ! grep -aqF "$started" "$log" && sleep 10
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"
        fi
        rm -f "$kimg" "$kimg.features"
        local up=0 ran=0
        grep -aqF "$started" "$log" && up=1
        grep -aqF "$sched" "$log" && ran=1
        if [ "$want" = pass ] && [ "$up" = 1 ]; then ok; rm -f "$log"; return; fi
        if [ "$want" = canary ] && [ "$up" = 0 ] && [ "$ran" = 1 ]; then ok; rm -f "$log"; return; fi
        bad; echo "      task line $up, scheduler line $ran, want $want — log kept: $log"
    }
    for isa in rv arm x86; do
        par "net: poller without a NIC ($isa)" netpoll_without_nic_row "$isa" pass
        par "net: poller without a NIC canary ($isa)" netpoll_without_nic_row "$isa" canary
    done
} # gate rows
