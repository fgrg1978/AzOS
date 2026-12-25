# config/fragments/overlays/gui-x86_64.frag — The USB keyboard and the compositor of the x86_64 gate machine
# The HID class driver, and its admission of a keyboard to the input server.
CONFIG_USB_HID=y
CONFIG_USB_HID_ADMIT=y
# The compositor on a virtio-gpu device (microvm's virtio-mmio), which `make qemu`
# adds to the machine; headless where the machine has none (gui-aarch64.frag).
CONFIG_FB_GENERIC=y
CONFIG_COMPOSITOR=y
CONFIG_COMPOSITOR_BANNER_MS=6000
