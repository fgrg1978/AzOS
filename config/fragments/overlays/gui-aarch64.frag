# config/fragments/overlays/gui-aarch64.frag — The compositor on QEMU's virtio-gpu (aarch64)
# The compositor and the framebuffer it composes onto: a virtio-gpu device, which
# `make qemu` adds to the machine of an image with a framebuffer source. The rows
# that boot no such device run the compositor headless. 6000 ms of banner for the
# same reason as on riscv64 (gui-riscv64.frag).
CONFIG_FB_GENERIC=y
CONFIG_COMPOSITOR=y
CONFIG_COMPOSITOR_BANNER_MS=6000
