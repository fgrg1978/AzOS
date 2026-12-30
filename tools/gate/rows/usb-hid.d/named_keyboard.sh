# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_boots_to_the_shell 50
gate_rows_usb_named_keyboard() {
    # A keyboard whose ids and class a signed [usb.*] row names. No device counts as present at boot (USB_HID_BOOT_MS=0), so
    # only USB_HID_TRUST_NAMED can let it type without a code; the other kernel asks for one.
    usb_named_row() { # usb_named_row <label> <CONFIG_USB_HID_TRUST_NAMED=y|n> <said> <last line>
        local label="$1" cfg="$ROW_DIR/named.config" img="$ROW_DIR/volume.img" caps="$ROW_DIR/CAPS.TOM"
        no_row() { printf "  %-26s" "${label}..."; bad; echo "      $1"; }
        python3 tools/build/kconfig_to_cargo.py --select "qemu,pci,usb-xhci,CONFIG_USB_HID_CONFIRM=y,CONFIG_USB_HID_BOOT_MS=0,$2" \
            --out "$cfg" "$AARCH64_CONFIG" >/dev/null || { no_row "no aarch64 Kconfig with $2"; return; }
        row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$img" \
            && python3 tools/sign/companion_pin_provision.py "$img" random --user-code-out /dev/null >/dev/null \
            || { no_row "no volume with a label of its own"; return; }
        par_shared "make topo-volume" || return 1
        if ! make topo-volume TOPO_IMAGE="$img" TOPO_ISA=aarch64 TOPO_KCONFIG_AARCH64="$cfg" >"$ROW_DIR/topo.log" 2>&1 \
            || ! mcopy -n -i "$img" ::CAPS.TOM "$caps.old" || ! mcopy -n -i "$img" ::SCHED.TOM "$ROW_DIR/SCHED.TOM" \
            || ! awk '/^\[usb\./ && !n { printf "[usb.named-keyboard]\nvid = \"0627\"\npid = \"0001\"\nclass = 3\nauthorize = \"allow\"\n\n"; n = 1 }
                      { print } END { exit !n }' "$caps.old" >"$caps" \
            || ! python3 tools/sign/gen_config_sig.py "$caps" --kconfig "$cfg" --priv tools/keys/test_priv.bin --out "$ROW_DIR/CAPS.SIG" >/dev/null \
            || ! mcopy -o -i "$img" "$caps" ::CAPS.TOM || ! mcopy -o -i "$img" "$ROW_DIR/CAPS.SIG" ::CAPS.SIG; then
            no_row "the signed topology did not take a [usb.*] row before its first one; log: $ROW_DIR/topo.log"; return
        fi
        AARCH64_CONFIG="$cfg" option_boot_row "$label" arm "qemu,pci,usb-xhci" "$3" "$4" -smp 2 -m 256M \
            -global virtio-mmio.force-legacy=false -drive "file=$img,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 \
            -device virtio-rng-device -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0
    }
    local heard='[USB-HID] 1 interface(s) delivering reports' asked='[TRUSTED] A new input device was plugged in' let_in='[USB] an input device was let in'
    # covers: CONFIG_USB_HID_TRUST_NAMED boot
    OPTION_LINGER=10 par_row usb_named_row "usb-hid: a named keyboard needs no code (aarch64)" CONFIG_USB_HID_TRUST_NAMED=y \
        "$heard|!$asked|!$let_in" '\[USB-HID\] 1 interface\(s\) delivering reports'
    # covers: CONFIG_USB_HID_TRUST_NAMED red
    par_row usb_named_row "usb-hid: a named keyboard is asked canary (aarch64)" CONFIG_USB_HID_TRUST_NAMED=n \
        "$asked|!$let_in" '\[TRUSTED\] A new input device was plugged in'
} # gate rows
