<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Package format reservations

This page is the format. Installing a package on a device is not available in this
release ([update.md](update.md#application-packages)).

S27 is a report surface. Package metadata reserves a canonical version
`format = "1.5"` (a string: a TOML reader reads an unquoted 1.10 as 1.1), with the bare integer
`format = 1` readable; the unquoted `1.0` is refused (`MetaError::FormatWriteAsString`). Canonical
writers use schema order, image and object declaration order, LF lines,
plain unsigned decimal integers, lowercase hexadecimal digests and quoted
strings without escapes. Changing those rules changes the format version.
Unknown keys and sections are refused; the existing signed byte sequences
remain the signature inputs.

| Reserved name | Meaning |
| --- | --- |
| `format` | Canonical metadata grammar version, major.minor. |
| `[image.NAME]` | User ELF image. The name is 8.3 (`NAME.ELF`, upper case); from metadata minor 4 its stem may be as long as a row name allows (`LONG_IMAGE_STEM_MAX`, from Kconfig `TOPOLOGY_NAME_MAX`), and a writer uses minor 4 or later for a package that uses one (`pkg-tests` `long_name_needs_its_minor`, `long_name_is_bounded`). |
| `row` | Of an image, from minor 1: the image of the package whose row it runs under ([update.md](update.md)). |
| `syscalls`, `ops` | Of an image, from minor 5: the syscalls and the invoke ops it makes, as numbers in order, none twice. |
| `personality` | Image personality (`native` or `linux`). |
| `abi` | Numeric ABI version the package requires. |
| `[object.NAME]` | A package object; name is a nonempty identifier, never a path. |
| `kind` | Required object kind, `driver`, `firmware` or `module`. |
| `[driver]` | Driver manifest. |
| `place` | `kernel`, `ring3`, `lx` or `lxvm`. |
| `match` | Driver match declaration. |
| `sec_epoch` | Unsigned 32-bit security epoch. |
| `update_set` | Update-set type for TPM approval. |

## Placement names

`kernel` and `ring3` are the `place` values of a topology driver row; any other name, `lx` and `lxvm` included, is refused as an unknown value (`ParseError::UnknownEnumValue`; `topology-tests` `place_names_are_closed`). In package metadata a `[driver]` section is refused as reserved whatever it names, so no place name passes there either (`pkg-tests` `driver_manifest_is_reserved`).

| `place` | Meaning once the manifest has a consumer |
|---|---|
| `kernel`, `ring3` | The host the driver starts in. |
| `lx` | A Linux driver module in an lx server (`FOREIGN_DRIVERS_LX`). |
| `lxvm` | The driver runs in the driver VM `lxvm-drv`, which holds one assigned device ([virtualization.md](virtualization.md#the-two-linux-guests)). |

The guest distribution `lxvm-user` is a guest row of the topology, not a package placement. The native ABI names none of these.

The object section replaces separate `[firmware.NAME]` and `[module.NAME]`
sections. The metadata parser validates object names and kinds, and refuses
reserved object and driver manifests until their consumers are implemented.

A package only gives calls up. Every program of a package runs under one ceiling
(`azos_abi::package`: the calls of an ordinary native service). `syscalls` and
`ops` lower it for the program whose digest stands beside them, so they are
signed with that digest; without a key the program keeps the ceiling, and
`exit` and `thread_exit` are never lost. A list that names a call past the
ceiling refuses the package (step 29, `profile`), at the installer and at the boot-time
apply. Capabilities come from the row alone: no key of the metadata adds one.
A program with no signed row does not run.

Package authority comes from its topology row, selected by package digest,
or from a scoped signer delegation under its explicit ceilings. Signature
verification authenticates package bytes and their signer; it grants no
authority by itself. A driver match describes applicability, not permission
to drive the matched device. Linux's modalias and module signing mechanisms
serve discovery and authenticity; AzOS admission additionally requires the
capability authority for that package.

User ELF producers reserve 64 KiB `p_align` for loadable segments. The loader
must refuse a loadable segment whose `p_align` is below the target's page
granule, including on AArch64 kernels using 64 KiB pages.

TPM approvals reserve the update-set type and TPOL v2. The signer signs the
loader's Authenticode digest; the device derives and checks the corresponding
TPM policy. A PCR 4 value is not the signed image identity. Epochs are `u32`.

A package refusal at step 16 comes from admission of the merged topology. Its
low byte identifies the `AdmissionError`. For example, `0x10000020` prints
`admission neverallow`. Older records with a zero detail print `admission`.
