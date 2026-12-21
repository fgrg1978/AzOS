# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# otabun_volume <isa> <disk> <work> <mode>: the volume and the bundle of a row,
# before the row lets the gate run on: the topology bound to the volume's
# device, the configuration without the companion link (host port 9000 belongs to
# the network rows) signed again for the volume, the source rows, and the
# bundle in the TFTP directory.
otabun_volume() {
    local isa="$1" disk="$2" work="$3" mode="$4" tisa=riscv64 ini="$2.cfg.ini" bun="$3/tftp/SYS.AZU"
    [ "$isa" = aarch64 ] && tisa=aarch64
    par_shared "make topo-volume" || return 1
    make topo-volume TOPO_IMAGE="$disk" TOPO_ISA="$tisa" TOPO_KCONFIG_RISCV64="$PRIMARY_CONFIG" \
        TOPO_KCONFIG_AARCH64="$AARCH64_CONFIG" TOPO_SELECT="secure-boot-enforced,CONFIG_OTA_SIG_MANDATORY=y" >"$work/topo.log" 2>&1 || return 1
    mcopy -n -i "$disk" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && sed -e 's/^behavior_server_port=.*/behavior_server_port=0/' "$ini.in" >"$ini" \
      && grep -q '^behavior_server_port=0' "$ini" \
      && mcopy -o -i "$disk" "$ini" ::CONFIG.INI 2>/dev/null \
      && python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$disk" --out "$ini.sig" >/dev/null 2>&1 \
      && mcopy -o -i "$disk" "$ini.sig" ::CONFIG.SIG 2>/dev/null || return 1
    printf 'tftp=10.0.2.2\nfile=SYS.AZU\n' >"$work/SOURCE.CFG"
    mcopy -o -i "$disk" "$work/SOURCE.CFG" ::PKG/SOURCE.CFG 2>/dev/null || return 1
    # The set: the topology and the configuration as the volume holds them; the
    # kernel part a stand-in payload (the kernel ELF is far over the 8 MiB the
    # kernel image slot takes), version 2, signed by the sidecar the tool makes.
    local f
    for f in CAPS.TOM CAPS.SIG SCHED.TOM CONFIG.SIG; do mcopy -n -i "$disk" "::$f" "$work/$f" 2>/dev/null || return 1; done
    cp "$ini" "$work/CONFIG.INI"
    python3 -c "import random; random.seed(0x4F544134); open('$work/kern_b.bin', 'wb').write(random.randbytes(65536))" \
      && python3 tools/sign/sign_ota.py bundle "$bun" --epoch 2 --fw-version 2 --platform qemu --kernel "$work/kern_b.bin" \
           --caps "$work/CAPS.TOM" --caps-sig "$work/CAPS.SIG" --sched "$work/SCHED.TOM" \
           --config "$work/CONFIG.INI" --config-sig "$work/CONFIG.SIG" --priv "$OTAE2E_PRIV" >/dev/null 2>&1 || return 1
    rm -f "$ini" "$ini.in" "$ini.sig"
    [ "$mode" = tampered ] || return 0
    # One byte of the kernel part, past the manifest (24 B, 52 B a part, the
    # 64 B signature): the manifest is genuine, the kernel is not.
    python3 - "$bun" <<'PY'
import struct, sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
mlen = 24 + 52 * struct.unpack_from('<H', b, 20)[0] + 64
b[mlen + 100] ^= 0x80
open(p, 'wb').write(b)
PY
}
