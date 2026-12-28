<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Topology format reservations

S26 is a report surface. Its reservation is the vocabulary below; the
wire contract will be frozen when its last consumer lands. See
[static topology](design/static-topology.md) for the existing rows.

The canonical form has a version (`format = "1.37"`, a string, in the CAPS header).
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
| `root` in `[storage]` | `nguid:<hex>`, `eui64:<hex>` or `wwn:<hex>` (`gpt:<GUID>` is read, see [static topology](design/static-topology.md)). |
| `nicq.<nic>.<q>` | Queue name; `<nic>` is `pci@<path>` or `eth<N>` (both read, see [static topology](design/static-topology.md)), `usb@<port-path>` or `soc@<dt-node>`. `<q>` is a decimal queue index. |
| `ops` | A `device` grant (`irq.`, `msi.`, `mmio.`, `ioport.`, `nicq.`): a list of op class names, `ops = ["PM", "PCI_CFG"]` (format minor 24). The names are the classes every kind shares (`READ`, `WRITE`, `WAIT`, `CTL`, `ADMIN`, `FS_OPEN`, `FS_MUTATE`, `MODULE`, `NET`, `DRIVER`) and the kind's own (`azos_abi::cap::registry::op_class`: `PM`, `RESET`, `WAKE`, `PCI_CFG`, `IOSPACE`, `FILTER_STEER`). The capability holds exactly the classes listed; the name of another kind's class, an escape class, a repeat and an integer are refused. On a kernel-hosted interface the key stays an integer mask of its ops. |
| `[image.NAME]` | Image declarations. |
| `personality` | `native` or `linux`, using the ABI personality registry. |
| `abi` | Numeric version of the ABI; legacy task rows carrying the personality in `abi` remain readable until migration. |
| `dtb` | `image` or `firmware`. |
| `floor_now` | `true` in the signed binding: raise the counter floor when the file is admitted instead of at boot-good, where the build honours it (`TOPOLOGY_EARLY_FLOOR`). |
| `tpm_anchor` | Per-device TPM anchor public key in the device-bound signed configuration. |
| `threads_apart` | Task key: `true` says that no thread of the row hands to another what it read, so the label of what one reads stays on it. Without it, every thread of the program has the label (see [effects](effects.md#provenance-labels-and-the-envelope-meet)). A package's row has the value of the slot it fills. |
| `closed`, `rehearse` | Task keys: the row is launched so that it can receive no new way out, or with its writes and effects held. Refused. |
| `stop_bound_ms` | Task key: the longest the row may take to stop. Refused. |
| `has_exit` | Task key: what the row sends can leave the machine. Refused. |
| `is_counter` | Task key: the row checks what leaves by another. Refused. |
| `domain` | Key of `[guest.NAME]`: the Domain the guest is charged to. Refused. |
| `label` | Key of `[guest.NAME]` and of a grant: the label of the guest, or of what the grant reaches. Refused. |
| `place` | Grant key: `kernel`, `ring3`, `remote` (another machine) or `guest` (a virtual machine of this one), where the server of the endpoint must live. Refused. |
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
- Boot disk: `azos,boot-disk` of `/chosen`, 28 bytes read by one decoder; it names a partition and grants nothing.
- A TPM of the ACPI tables: the name `tpm` in `azos,missing` of `/chosen`, and no other name there. The TPM is not used, and
  the kernel takes it for one that does not work; a TPM node of the image's tree goes before it.
- Seeds: `rng-seed` and `kaslr-seed` only, bounded by 64 bytes and eight bytes respectively; copied once, then erased.

Kconfig `DTB_SOURCE` is what the kernel does. With `DTB_FROM_IMAGE` it runs on the tree of `DTB_IMAGE_FILE`, which is part of
the kernel image, joined at the start of the boot with the facts above (`azos_dtb::dt_image::merge`): RAM outside the image's
`/memory`, a CPU listed twice or no CPU in common stops the boot; a CPU only one of the trees has is not used; a MAC is taken
only where the image's node has a `local-mac-address`. The firmware's `/chosen/bootargs` is not read, so the command line is
the image's. `kaslr-seed` is taken and erased earlier, by the slide. It is the default above the General posture once a file is
given; without one a board boots on the firmware's tree and warns under Hardened, and refuses to boot from Separation on
(`DTB_IMAGE_REQUIRED`; QEMU, which writes its tree from the command line, only warns). With `DTB_FROM_FIRMWARE` the tree is the one handed over.

Either way the boot records (`MeasuredBoot`, marker `0x102`) the source and a SHA-256 of what the tree says of the hardware
(`dt_image::identity`): every node and property but `/chosen`, `/memory`, `/reserved-memory`, the MAC addresses and the serial
number, which differ by boot or by unit. A topology whose `dtb` names the other source is refused (`SignedRefusal::DeviceTree`), and `dtb = firmware` at all
without Kconfig `TOPOLOGY_FIRMWARE_DTB` (off above the General posture).
x86-64 has no tree: `dtb` says nothing about its PVH and Limine tables. `dtb_sha256` of an entire firmware DTB is retired.

Linux normally discovers devices from firmware's DTB and matches drivers to
its `compatible` strings. AzOS Hardened puts the device authority in the
signed image and admits only the bounded facts above from firmware.
