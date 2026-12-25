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
} # gate rows

# gate-slot: usb_mount_row 60
gate_rows_release_sound_played_desktop_x86_64() {
# The desktop preset on x86_64 plays a sound a person hears (tools/gate/preset_release.tsv), on the
# preset's own machine: `beep` through the audio server and the virtio sound device, and QEMU's wav
# backend writes what the device played to a file the host reads. Two verdicts: the guest's count of
# periods played, then the tone in the file (at least 100 ms of samples, the loudest above 1/64 of full
# scale). Canary: the same boot with no sound device, so nothing is played and the file holds no tone.
release_sound_row() { # release_sound_row <label> <with|without> <PASS|FAIL>
    local label="$1" wav="$CI_LOG_DIR/release-sound-$2.wav" dev="" heard tone=no
    rm -f "$wav"
    [ "$2" = without ] || dev=" -device virtio-sound-device,audiodev=snd0"
    USH_PRESET=desktop USH_QEMU_EXTRA="-global virtio-mmio.force-legacy=false -audiodev wav,id=snd0,path=$wav$dev" \
        USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|Killing user task" ushell_row "$label, played" x86 - "$3" \
        "beep
#sleep 2" 300 "[VIRTIO-SND] virtio-mmio" "re:^beep: 12 of 12 periods played"
    printf "  %-26s" "${label}..."
    heard="$(release_wav_tone "$wav")" && tone=yes
    if [ "$tone/$3" = yes/PASS ]; then ok; rm -f "$wav"
    elif [ "$tone/$3" = no/FAIL ]; then ok; echo "      canary failed as it must: ${heard:-no file}"; rm -f "$wav"
    else bad; echo "      the file the device played to: ${heard:-nothing read} (want: $3)"; echo "      file kept: $wav"; fi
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
    "release: sound played to the host (desktop x86_64)" with PASS
par -s "release: sound played to the host (desktop x86_64) canary" release_sound_row \
    "release: sound played to the host (desktop x86_64) canary" without FAIL
} # gate rows

