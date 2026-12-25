# Linux leaf-driver layer: limits

The Linux driver layer (`crates/drivers/lx`, served by `userspace/services/lxsrv`
and `userspace/services/lxrt`) exists to reach hardware whose native driver is not
worth writing. It stays small on purpose. These limits are enforced by
`tools/lint/lx_limits.py`, with the numbers in `tools/lint/lx_limits.tsv`.

## Scope

In scope: Linux leaf drivers whose upper side is thin, such as a V4L2 sub-device
over I2C, an I2C touch controller, a panel, or the long tail of USB-serial and HID
quirk drivers.

Out of scope, always: a Linux subsystem core (block layer, net core, DRM core,
V4L2 core, USB core, a filesystem), and any driver that is a DMA bus master.

## Release pin

One Linux stable release is pinned, as the `third_party/linux` gitlink. Bumping it is a
reviewed change that reruns every adapter; the `third_party: submodule == pin` gate
row keeps the checkout on the pin.

## Emulated surface

The symbols in `crates/drivers/lx/HOST_ABI` are the whole surface a module may
import from the server. Adding one is a reviewed change with a reason in the
commit message. The server's `host_abi` table in
`userspace/services/lxsrv/src/main.rs` must list exactly the same names, and no
emul source may name an `lxh_` symbol that HOST_ABI lacks.

What a module sees is the host ABI plus everything `lxbase.ko` exports: the Linux
symbols of the glue (`crates/drivers/lx/glue`, built by Kbuild). The lint counts the
`EXPORT_SYMBOL`, `EXPORT_SYMBOL_GPL` and `_NS` lines of the glue's C (comments
and the `bench/` modules apart) as `glue_exports`, so the emulated Linux surface
cannot grow behind the seven host-ABI names. A new export is a reviewed change
that names the driver that needs it.

A relative timeout (`schedule_timeout`, `wait_event_timeout`,
`wait_for_completion_timeout`, `queue_delayed_work`) counts from the next jiffy
boundary: it never ends before its jiffies have passed and may end up to one
jiffy late, where Linux may end it up to one jiffy early. The jiffies left that
a wait returns never exceed the timeout. `msleep` and `usleep_range` are exact
in nanoseconds.

## Ceilings

Measured on 2026-11-11, ceiling = measured plus about 15 %:

| What | Measured | Ceiling |
| --- | --- | --- |
| Lines of `crates/drivers/lx/emul/src` (all files) | 8573 | 9860 |
| Symbols in `crates/drivers/lx/HOST_ABI` | 7 | 8 |
| `EXPORT_SYMBOL*` lines of `crates/drivers/lx/glue` (what `lxbase.ko` exports) | 9 | 10 |
| Lines of `userspace/services/lxsrv/src` and `userspace/services/lxrt/src` | 1922 | 2210 |

Raising a ceiling is a reviewed change that says what the new lines buy and which
driver needs them. Lowering one after a cleanup is always welcome.

No export and no host-ABI symbol is part of the DMA API, PCI or virtio,
or gives a physical address (`DMA_SYMBOL` in `tools/lint/lx_limits.py`); the
lint refuses one.

## Placement

`tools/build/lx_placement.py` reads the built modules and proposes a place for
each: `env:lx` (a leaf of this layer: every symbol it imports is exported),
`guest` (its device goes to a guest with its own driver: the module, or one it
depends on, uses DMA or matches a PCI or virtio device), or `review` (a symbol
nobody exports, or a dependency missing from the set). It also lists the firmware
files a module names. It is run after every bump of the pin. It only proposes:
the loader refuses an unresolved import whatever the table says, and the signed
topology decides what a server is given.

## Drop rules

A driver goes back to a native driver, or to the guest VM, when any of these holds:

1. Its adapter needs a symbol from a subsystem core.
2. It needs DMA.
3. An LTS bump breaks it twice.
