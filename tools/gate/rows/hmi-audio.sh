# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: opt_s_canary_row 290
gate_rows_audiod_stream_table_canary() {
# The audio server's stream table (tests/host/audiod-tests): badges are the holder's
# choice, so the table is the bound.
host_job host_canary_row "audiod: stream table canary" audiod-tests canary-audiod-no-slot-limit \
    one_client_minting_badges_takes_the_table_and_no_more_than_the_table
host_job host_canary_row "audiod: refused open canary" audiod-tests canary-audiod-refused-open-kept \
    refused_open_spares_other_streams
host_job mutant_row "audiod: gain step canary" audiod-gain-jumps
host_job mutant_row "audiod: gain ramp canary" audiod-gain-restarts
host_job mutant_row "audiod: a logged-out client heard on canary" audiod-dead-client-plays
host_job mutant_row "audiod: a stream nobody watches canary" audiod-starts-unwatched
host_job mutant_row "audiod: a dead client's microphone canary" audiod-dead-client-records
# Who plays at a locked console: the desktop preset on each ISA, and with its option off.
host_job preset_host_row "sound: desktop plays after a login (riscv64)" topology-tests desktop-desktop-riscv64-dev+qemu+gui CONFIG_CONSOLE_LOGIN_SOUND=y desktop_sound_needs_a_login
host_job preset_host_row "sound: desktop plays after a login (aarch64)" topology-tests desktop-desktop-aarch64-dev+qemu+gui CONFIG_CONSOLE_LOGIN_SOUND=y desktop_sound_needs_a_login
host_job preset_host_row "sound: desktop plays after a login (x86_64)" topology-tests desktop-desktop-x86_64-dev+qemu+gui CONFIG_CONSOLE_LOGIN_SOUND=y desktop_sound_needs_a_login
host_job preset_host_row "sound: desktop with the option off" topology-tests desktop-desktop-riscv64-dev+qemu+gui "# CONFIG_CONSOLE_LOGIN_SOUND is not set" desktop_sound_needs_a_login CONFIG_CONSOLE_LOGIN_SOUND=n
host_job mutant_row "sound: a locked console asks nobody canary" session-sound-nobody-asked
host_job mutant_row "sound: every row waits for a login canary" session-sound-of-any-row
host_job mutant_row "sound: every grant waits for a login canary" session-sound-any-grant
host_job mutant_row "sound: the lockdown reaches the seed canary" session-sound-lock-unread
host_job mutant_row "sound: a session with no owner canary" session-sound-owner-unread
host_job mutant_row "sound: any login's session canary" session-sound-any-login
host_job mutant_row "sound: an SSH login taken for a console one canary" ssh-login-as-console
host_job mutant_row "sound: a console login kept from its tools canary" console-login-not-inherited
} # gate rows

# gate-slot: usb_mount_row 60
gate_rows_release_sound_played_desktop_x86_64() {
# The desktop preset plays a sound a person hears (tools/gate/preset_release.tsv), on the preset's own machine and
# behind its login: `beep` through the audio server and the virtio sound device, and QEMU's wav backend writes what the
# device played to a file the host reads. Two verdicts: the guest's count of periods played, then the tone in the file
# (at least 100 ms of samples, the loudest above 1/64 of full scale). Canary: the same boot with no sound device, so
# nothing is played and the file holds no tone. `off`: the device is there and CONSOLE_LOGIN_SOUND is not; the same person
# is refused the sound, and the file holds no tone.
release_sound_row() { # release_sound_row <label> <rv|arm|x86> <with|without|off>
    local label="$1" isa="$2" how="$3" wav="$CI_LOG_DIR/release-sound-$2-$3.wav" dev=" -device virtio-sound-device,audiodev=snd0"
    local heard tone=no want=no expect=PASS set="" said="re:^beep: 12 of 12 periods played" never=""
    case "$how" in
        with) want=yes ;;
        without) expect=FAIL dev="" ;;
        off) set=CONFIG_CONSOLE_LOGIN_SOUND=n said="re:^beep: no sound endpoint" never="|periods played" ;;
    esac
    rm -f "${wav:?}"
    USH_PRESET=desktop USH_PRESET_SET="$set" USH_QEMU_EXTRA="-global virtio-mmio.force-legacy=false -audiodev wav,id=snd0,path=$wav$dev" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task$never" ushell_row "$label, played" "$isa" - "$expect" \
        "beep
#sleep 2" 300 "[VIRTIO-SND] virtio-mmio" "$said"
    printf "  %-26s" "${label}..."
    heard="$(release_wav_tone "$wav")" && tone=yes
    if [ "$tone" != "$want" ]; then
        bad; echo "      the file the device played to: ${heard:-nothing read} (want a tone: $want)"; echo "      file kept: $wav"; return
    fi
    ok; rm -f "${wav:?}"
    [ "$want" = yes ] || echo "      no tone, as it must: ${heard:-no file}"
}
release_wav_tone() { # release_wav_tone <wav>: its frames and loudest sample; 0 when a tone is in it
    python3 - "$1" <<'PY'
import struct, sys
try:
    b = open(sys.argv[1], "rb").read()
except OSError:
    print("no sound file"); sys.exit(1)
at = b.find(b"data", 12)
if b[:4] != b"RIFF" or b[12:16] != b"fmt " or at < 0:
    print("not a wav file"); sys.exit(1)
ch, rate = struct.unpack("<HI", b[22:28])
bits = struct.unpack("<H", b[34:36])[0]
pcm = b[at + 8:]
pcm = pcm[:len(pcm) - len(pcm) % 2]
n = len(pcm) // 2
peak = max((abs(s) for s in struct.unpack(f"<{n}h", pcm)), default=0) if bits == 16 else 0
frames = n // max(ch, 1)
print(f"{frames} frames at {rate} Hz, {bits}-bit, peak {peak}")
sys.exit(0 if bits == 16 and frames >= rate // 10 and peak >= 512 else 1)
PY
}
par -s "release: sound played to the host (desktop x86_64)" release_sound_row \
    "release: sound played to the host (desktop x86_64)" x86 with
par -s "release: sound played to the host (desktop x86_64) canary" release_sound_row \
    "release: sound played to the host (desktop x86_64) canary" x86 without
par -s "release: sound played to the host (desktop aarch64)" release_sound_row \
    "release: sound played to the host (desktop aarch64)" arm with
par -s "release: sound played to the host (desktop aarch64) canary" release_sound_row \
    "release: sound played to the host (desktop aarch64) canary" arm without
par -s "release: sound played to the host (desktop riscv64)" release_sound_row \
    "release: sound played to the host (desktop riscv64)" rv with
par -s "release: sound played to the host (desktop riscv64) canary" release_sound_row \
    "release: sound played to the host (desktop riscv64) canary" rv without
# covers: CONFIG_CONSOLE_LOGIN_SOUND red
par -s "release: no sound with its option off (desktop x86_64) canary" release_sound_row \
    "release: no sound with its option off (desktop x86_64) canary" x86 off
} # gate rows
