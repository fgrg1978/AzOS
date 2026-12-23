<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Topology format reservations

S26 is a report surface. Its reservation is the vocabulary below; the
wire contract will be frozen when its last consumer lands. See
[static topology](design/static-topology.md) for the existing rows.

The canonical form has a version (`format = "1.12"`, a string, in the CAPS header).
The emitter writes keys and section kinds in schema order, rows of a kind
and lists in declaration order, decimal integers without leading zeroes, lowercase hexadecimal
for digests, double-quoted strings without escapes, and LF line endings.
A change to the canonical spelling, ordering, escaping or number encoding
requires a version change. Signatures cover the exact bytes. Unknown
sections and keys are refused in admission, including sections in the
wrong file. A key of a later minor is skipped only when it carries the `opt_`
mark and a plain value; the version written as a number is refused.

| Reserved name | Meaning |
| --- | --- |
| `format` | Canonical grammar version, major.minor. |
| `[storage]` | Root storage selection. |
| `root` | `gpt:<GUID>`, `nguid:<hex>`, `eui64:<hex>` or `wwn:<hex>`. |
| `nicq.<nic>.<q>` | Queue name; `<nic>` is `pci@<path>`, `usb@<port-path>`, `soc@<dt-node>` or `eth<N>`. `<q>` is a decimal queue index. |
| `ops` | Device, Queue and Net capability operations by the names of their classes: the ones every kind shares (`CLASS_*` in `azos_abi::invoke`, e.g. read, write, ctl, net, driver) and the kind's own (`azos_abi::cap::registry::op_class`, e.g. pm, reset, wake for a device). A class of a kind's own is held only by a row that names it; the name of another kind's class is refused. No new numeric namespace. |
| `irq.vectors` | Per-function MSI vector ceiling in `[device.NAME]`. |
| `[image.NAME]` | Image declarations. |
| `personality` | `native` or `linux`, using the ABI personality registry. |
| `abi` | Numeric version of the ABI; legacy task rows carrying the personality in `abi` remain readable until migration. |
| `lx_class` | Foreign driver class, independent of personality. |
| `dtb` | `image` or `firmware`. |
| `floor_now` | `true` in the signed binding: raise the counter floor when the file is admitted instead of at boot-good, where the build honours it (`TOPOLOGY_EARLY_FLOOR`). |
| `tpm_anchor` | Per-device TPM anchor public key in the device-bound signed configuration. |
| `sec_epoch` | Security epoch, unsigned 32-bit on every surface. |

## Device tree by security posture

Kconfig `TOPOLOGY_FIRMWARE_DTB` (off by default in Hardened and the stronger
postures) decides whether `dtb = firmware` is admitted; without it only
`dtb = image` is, when a source is declared. The signed image's DTB determines device presence, identity,
addresses, interrupts and other device resources. Firmware DTB facts have
this closed allowlist, subject to the image's resource ceilings and the
DTB parser's 4 MiB total-size limit:

- Memory ranges: checked non-wrapping physical base and length, within
  the machine's physical address space and the signed image's allowed RAM
  windows; the count must fit the kernel's range table.
- Reserved memory: checked ranges within RAM, limited by the reserved-range
  table; they may remove usable memory but never introduce a device or grant.
  Range counts exceeding either table are refused.
- CPUs: enabled CPU identifiers, unique and bounded by `NR_CPUS`; identifiers
  must correspond to the signed description.
- MAC addresses: at most one six-byte address per signed network device;
  only valid unicast addresses, with no device discovery from firmware.
- Seeds: `rng-seed` and `kaslr-seed` only, bounded by 64 bytes and eight bytes respectively; copied once, then erased.

With `TOPOLOGY_FIRMWARE_DTB`, `dtb = firmware` admits the firmware DTB source and the boot
record will carry the SHA-256 of the received DTB. Legacy files without a
source retain their current boot behavior pending the platform implementation.
The platform consumer will enforce these bounds, check the selected DTB and
record its digest. The existing Kconfig `FW_DEVICE_TREE` selects DTB firmware
on RISC-V and AArch64. x86-64 uses its PVH/Limine firmware tables; this
reservation does not introduce a DTB consumer on that ISA. `dtb_sha256` of an entire firmware DTB is retired.

Linux normally discovers devices from firmware's DTB and matches drivers to
its `compatible` strings. AzOS Hardened puts the device authority in the
signed image and admits only the bounded facts above from firmware.
