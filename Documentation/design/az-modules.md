# Native driver modules (`.az`)

> **Status:** draft
> **Supersedes:** none
> **Superseded by:** none

## Summary

A driver of this tree is one source written against the driver kit
(`azos_drvkit`). Kconfig places each driver: `y` links it into the kernel
(monomorphised, the code it has today), `m` builds it on its own as a signed
module (`NAME.AZ`) that a ring-3 host loads, unloads and replaces while the
system runs, and `d` (designed below) loads the same file into the kernel. A module
is admitted by its signature, never by a table compiled into the kernel, so a
changed driver is rebuilt and shipped alone. The module declares what it is
and where it may run; Kconfig decides within that.

Source: `crates/core/azmod`, `crates/drivers/kit/src/az.rs`,
`crates/drivers/kit/src/module.rs`, `crates/drivers/ina219/az`,
`userspace/drivers/ina_drv/src/az.rs`, `tools/build/az_module.py`.

## Motivation

A driver linked into the kernel is rebuilt with every kernel cell that
contains it, and its ring-3 host program is bound by digest in the kernel's
image table (`IMAGE_SHA256`), so a one-line change to a chip's logic relinks
the kernel and every image built with it. Linux modules solve the shipping
half by running module code in ring 0 with the whole kernel symbol table in
reach. A module here runs in ring 3 by default, imports a small versioned
table and nothing else, and cannot make a byte executable without the
kernel's signature check.

Source: `crates/core/caps/src/seccomp.rs` (`IMAGE_SHA256`),
`crates/core/syscall/src/module_ops.rs`.

## Detailed design

### The file

`NAME.AZ` is an `RSIG` (`azos_crypto::sig`, kind `RsigKind::Module`, domain
tag `azos-rsig-amod-1`, its `fw_version` the module's rollback epoch)
followed by its payload: the binding record (below), then one ELF64
`ET_REL` object for one ISA, built once for both rings (the kernel's target
of the ISA, below; fat LTO into one codegen unit). The signature covers the domain, the algorithm, the epoch,
the payload size and the payload's SHA-256. Nothing of the payload is parsed
before the kernel has checked it (`azos_azmod::kernel_verdict`).

The object carries one non-allocated note, `.note.azos.module` (owner
`AzOS`, type `0x415a0001`, `azos_drvkit::az::Note`), written by
`azos_drvkit::az_note!`:

| Field | Meaning |
|---|---|
| `kit_major`, `kit_minor` | The kit ABI the module was built against |
| `caps` | The grants it asks for (`az::grant`: `I2C`, `MMIO`, `IRQ`, `DMA`) |
| `class` | `NORMAL`, `RT`, `BEFORE_DEVHOST`, `SAFETY_READ` (`az::class`) |
| `placements` | The placements it allows: `STATIC` (`y`), `KERNEL` (`d`), `RING3` (`m`) |
| `hardening` | The build defences the object was compiled with (`az::hardening`: `LANDING_PADS`, `RETURN_SIGNED`, `INDIRECT_THUNK`), written by `make az`; an unknown bit refuses the note |
| `latency_budget_us`, `irq_rate_hz`, `ops_per_period` | What the automatic choice weighs |
| `name` | Up to 16 printable bytes |

`make az MOD=<driver>` builds `crates/drivers/<driver>/az` for each ISA (or
`AZ_ISA=`), takes the one object of its staticlib that is not
`compiler_builtins`, and signs it with the test key into
`$AZOS_OUT/az/<isa>/<NAME>.AZ`, with the test module key
(test_module_priv.bin, which `tools/sign/gen_test_key.py` makes). The fleet's
module key signs only through the release flow: the tool refuses it and every
key of another role (update, topology, root), by name and by public half.

Source: `tools/build/az_module.py`, `tools/sign/sigalg.py`,
`crates/drivers/kit/src/az.rs`.

### The kit contract

The kit is a layer contract like those of `Documentation/contracts/`: one
set of traits a driver is written over, two implementations, and a table of
what crosses the boundary. It takes its rows in the layer and hook tables of
the layer contracts and one owner in the maintainers table, as each contract
does, and the contract lints check both backends.

- **Traits** (`azos_drvkit`): `Mmio`, `PortIo`, `I2cDev`, `Ticks`.
- **In-kernel backend** (`y`): the kernel's types implement the traits and
  the driver is monomorphised over them. No call crosses a table; with the
  INA219's `Bus` moved onto `I2cDev` the kernel's code for the driver is the
  same as before.
- **Module backend** (`m` and `d`, feature `az-module`,
  `azos_drvkit::module`): the same traits over the imported kit functions,
  which a ring-3 host or the kernel (`kernel/src/az_ring0.rs`) serves.
- **Import table** (`azos_drvkit::az::SYMBOLS`), versioned `ABI_MAJOR`.
  `ABI_MINOR` (`0.2`), a surface of its own outside the ABI v1 freeze. A
  symbol is only added, with the minor that added it; changing one is a new
  major. A module has stubs for the symbols of its own minor only
  (`azos_azmod::admit`), so a symbol a later minor adds changes neither its
  relocated text nor its signed binding.

| Symbol | Signature | Grant |
|---|---|---|
| `azk_i2c_write` | `(dev: u32, data: *const u8, len: usize) -> bool` | `I2C` |
| `azk_i2c_read` | `(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool` | `I2C` |
| `azk_i2c_row` (0.2) | `(dev: u32, out: *mut u32) -> bool`: the device's `[sensor.NAME]` row, the three words of `azos_devif::i2c::Row` | `I2C` |
| `azk_now_us` | `() -> u64` | none |
| `azk_log` | `(msg: *const u8, len: usize)` | none |
| `azk_abort` | `(code: u32) -> !` | none |
| `memcpy`, `memmove`, `memset`, `memcmp` | the C library's | none |

A module exports `azmod_entry(grants: *const Grant, n: usize) -> i32` and the
exports of its device class; the power monitor's are
`azos_devif::powermon::module::EXPORTS` (`azmod_init`, `azmod_poll`,
`azmod_read`, `azmod_stats`).

What a driver needs in ring 3 that the kit does not give yet: an interrupt
notification (`IRQ`: a port bound to the line, `DEVICE_IRQ_ACK`), a register
window mapped into the host (`MMIO`: the grant carries the base the host
mapped with `DEVICE_MMIO_MAP`, and the module's `Mmio` is a `Window` over it,
so register access is an inline load or store, never a call), DMA buffers
(`DMA`: a memory object bound with `DEVICE_DMA_MAP`, with its device address),
and bus handles other than I2C (SPI, UART, CAN). Each is a new minor with its
grant bit; the bits are reserved and a host refuses a module that asks for
one it does not serve (`az::grant::SERVED`).

Source: `crates/drivers/kit/src/lib.rs`, `crates/drivers/kit/src/az.rs`,
`crates/drivers/kit/src/module.rs`, `crates/drivers/ina219/src/chip.rs`,
`crates/core/devif/src/powermon.rs`.

### Who decides the placement

The module declares, Kconfig decides. The note's `class` and `placements`
bound the choice; each driver's Kconfig placement choice
(`DRV_<NAME>_PLACEMENT_{KERNEL,RING3,MODULE}`) picks inside it, a preset's
default first and a hand choice in `make config` over it; every loader refuses
a placement the note does not allow (`Note::allows`,
`Refusal::Placement`).

- `SAFETY_READ` (the drivers of `azos_safety_list`) and `BEFORE_DEVHOST`
  (what must run before the ring-3 host exists: the boot console, the root
  volume, the interrupt controller) are linked only (`y`); no loader admits
  them. The three existing ring-3 checks still apply to a module's host
  (`kconfig_to_cargo.py`, the neverallow `safety-read-device-not-ring3`,
  `azos_topology::placement::Elastic`).
- `RT` drivers on a control path default to `y`.
- `auto`: `azos_azmod::auto` puts a module in ring 0 when the
  ring-3 cost of one budget period, `(irq_rate_hz x latency_budget_us +
  ops_per_period) x` the p99.9 of one ring-3 event (an interrupt woken to
  user space, or one ring round trip) on that board, exceeds a Kconfig
  threshold percentage of `latency_budget_us`; it never falls back to ring 3
  when ring 0 is needed. The choice, its inputs and the threshold go into the
  placement table so that `why` explains it. Extending
  `azos_topology::placement::Elastic` with it is the next step.

The INA219 declares `NORMAL`, every placement, a budget of one sample period
and two ops a period; its Kconfig default stays `RING3` (linked into
`INADRV.ELF`), and `MODULE` (with `AZ_MODULES`) is the `.az`.

Source: `crates/core/azmod/src/placement.rs`, `config/subsys/Kconfig.drivers`.

### The vsbench lane the automatic choice reads

`drv-event-ring3`: per ISA and board, the p50, p99 and p99.9 of (a) a device
interrupt to the first instruction of the ring-3 host's handler (a port wait
woken by `PORT_BIND`), and (b) one call from a ring-3 client through the
host's endpoint and back, both under `-icount` in QEMU and on the board's
counter. Its Linux twin: a UIO device's `read()` on `/dev/uioN` woken by its
interrupt, and a `ioctl` round trip on a misc device. The lane writes the
p99.9 of (a) and (b) into the board's placement inputs.

### Load, unload, replace

`azos_azmod::Host` is the host's half; the host process supplies the kernel
calls, its memory, its kit functions and its row's grants
(`azos_azmod::Platform`). The module window (`AZ_MODULE_WINDOW_*`) is split
into two slots: the running module's and its replacement's.

- **Load**: `DOMAIN_MODULE_VERIFY` first (the kernel's verdict on the file
  bytes; a refusal is recorded), then the framing, the note, the kit major
  (equal) and minor (not later), the placement, the grants (the note's must be
  held and served), every import (in the table, of the declared minor, its
  grant declared), the layout in the slot, the regions mapped read-write at
  exact addresses, the relocation against the host's kit addresses only
  (`azos_relobj::Module::load`: the plain loader, no ring-0 rewrite), every class export
  found, `DOMAIN_MODULE_MAP_X` on the text, the grants bound, the entry
  called. Any refusal before the entry leaves nothing mapped and nothing
  bound; an entry that refuses is unloaded the same way.
- **Unload**: the grants are taken back first (the device is quiesced and
  no handle reaches it), then the text and data are unmapped and freed.
- **Replace**: the new module is verified, admitted, relocated and made
  executable in the other slot while the old one runs; only then is the old
  one unloaded and the new one entered. A refusal up to that point (a bad
  signature, another kit major) leaves the old module running untouched.

The triggers: the host loads a module when its device is
admitted (a hot-plug, a topology bind) or on an administrator's request
through an endpoint the host serves, unloads it when the device goes or on
request, and replaces it on request; the ring-3 INA219 host loads it once at
start. A host that ends takes its module with it: its tokens are dropped at
its exit and its memory is the process's.

Source: `crates/core/azmod/src/host.rs`, `crates/core/azmod/src/admit.rs`.

### The kernel's part

With Kconfig `AZ_MODULES` (kernel feature `az-modules`, no Linux code
needed) `DOMAIN_MODULE_VERIFY` takes a name ending in `.AZ` as a native
module: it reads the `RSIG`, hashes the payload from the caller's memory and
grants the one-shot token when the signature verifies under a **module key**
(`azos_azmod::kernel_verdict`, installed by the boot); a refusal is recorded
like a digest mismatch.

The module key is a key of its own. Its anchor is embedded beside the update
key (`azos_ota::secure_boot::MODULE_PUBKEY`: `MODULE_PUBKEY_PATH`, else the
fleet's module_pub.bin in the keys directory, else in a QEMU kernel the test module
key); none embedded, no module verifies. With Kconfig `KEY_ROTATION` it is the
genesis entry of the key set's **module role**
(`Documentation/design/key-rotation.md`): records add, rotate, revoke and
raise the module keys with their own floor (BOOTMETA `min_mod_key_epoch`)
exactly as they do the update keys, and a record of one role retires no key of
the other. A module signed with the topology or the update key is refused
(`Refusal::KeyRole`), even when the module keys hold its bytes, and the build
refuses a module anchor with the bytes of either; a module key verifies no
kernel, manifest or livepatch. Compromise of one key gives nothing of the
other. `DOMAIN_MODULE_MAP_X` then works as for a Linux module:
the range inside the module window, the caller's own private memory, frozen
read-only before it is made read-execute, never writable and executable at
once. No syscall number, capability kind or verdict is new. `INADRV.ELF`'s
image profile lists the module calls, the file read and the window mapping
only with `AZ_MODULES`.

The signature is a second root of trust beside the digest table: a key, not
a kernel rebuild, admits a module. That is the point of the format, and it
is the kernel's decision, not the host's: a host alone cannot make anything
executable.

**The relocated text is bound.** As `LX_MODULE_POSTRELOC_DIGEST` binds a
Linux module, a `.az` binds what becomes executable, always: the signed
payload starts with a binding record (`azos_azmod::binding`, 144 bytes: the
module's name, the page size, and for each of the two slots of the module
window its text address, page-rounded text length, data address and the
SHA-256 of the text once relocated there). The kernel cannot parse the ELF
note without parsing the object, so the record is a fixed layout in front of
it rather than in the note. VERIFY copies the record from the very bytes it
hashes (never re-read) into the token; the file name's stem must be the
record's name. MAP_X then refuses a range that is not one slot's text, and
otherwise freezes it read-only, hashes it through the kernel's alias and
compares with that slot's digest: a mismatch unmaps it and ends the host
(`module_postreloc::outcome`), as for a Linux module. A module relocated
anywhere else, or written after its relocation, never runs.

The text depends on its slot alone: an import resolves to a kit stub at the
end of the module's text (`azos_azmod::stubs`, one 16-byte indirect jump per
kit symbol of the module's minor: `jmp [rip+d]`, `adrp/ldr/br x16`, `auipc/ld/jr t3`) through a
word of a table at the end of its data, which the host fills with its kit
functions' addresses. A host rebuild does not invalidate a module. The
signing tool computes the digests with the code a host loads with
(`az_bind`, `azos_azmod::bind_slot`) for the window and page size of the
configuration (`AZ_MODULE_WINDOW_BASE`, `AZ_MODULE_WINDOW_SIZE`,
`PAGE_SHIFT`); a host with another layout refuses the module before it asks
the kernel (`Refusal::Binding`), and so does one whose relocated text is not
the bound one.

Source: `crates/core/syscall/src/module_ops.rs` (`verify_az`),
`crates/core/caps/src/seccomp.rs`.

**Rollback.** The `RSIG`'s `fw_version` is the module's epoch, and each
module name has a rollback floor in BOOTMETA, the store of the update's
floors (`azfloor.<NAME>=<epoch>`, one line per name, at most
`MOD_FLOORS_MAX` names, `ota_mod_floor` / `ota_raise_mod_floor`). VERIFY
refuses a module whose epoch is below the floor of its signed name
(`Refusal::Rollback(epoch, floor)`), and a module above epoch 0 under a new
name when every entry is taken (`FloorsFull`). With no boot record to read
(no boot volume, or a lost BOOTMETA) every module is refused, epoch 0 too
(`FloorUnknown`): a module needs a floor to be judged. The floor rises
only after the module's entry has returned success: MAP_X records the
epoch for the task and the text, and the host confirms the start with
`DOMAIN_MODULE_STARTED` (ring 0 raises it from the host itself). A
failed entry, or a host that exits first, leaves the floor as it was; the
exit leaves one refusal record per start it never confirmed. The
floor so admitted is held until the boot-good mark and rises in one
BOOTMETA write with the other floors; a module admitted after the
confirmed boot raises it at once. A
store that could not keep the floor stops the module under Kconfig
`AZ_MODULE_FLOOR_STRICT` (`Refusal::Floor`); otherwise the module runs, the
failure is a refusal record and a sticky mark. A crash between the entry's
success and the store leaves the floor one start behind. The OTA floor waits
for a confirmed boot; a module's floor waits for its start.
Without Kconfig `BOOT_SLOTS` there is no BOOTMETA and no floor is kept: the
boot says so (`[AZ] no BOOT_SLOTS`). BOOTMETA is advisory against whoever
can write the volume, as it is for the update's floors.

### Why ring 3

A module is code that changes without a kernel rebuild, signed by a key the
fleet holds. In ring 3 a fault in it is a fault of its host, which the
supervisor restarts; the kernel never parses its object, and its imports are
the kit's table, not the kernel's symbols. What it may reach is its row's
grants. Its cost is one ring crossing per event, which is what the automatic
placement weighs.

### `d`: the same file in ring 0

With Kconfig `AZ_MODULES_KERNEL` (kernel feature `az-kernel`) the kernel
loads a `.az` into ring 0 itself, for a driver whose placement is `kmodule`
(the INA219: `DRV_INA219_PLACEMENT_KMODULE`). It is the same file a ring-3
host loads, built once for both rings, and the same lifecycle
(`azos_azmod::Host`) over another platform (`azos_azmod::ring0::Ring0`).

- **The object.** `make az` builds a module with the kernel's target of the
  ISA (`riscv64imac-unknown-none-elf`, `aarch64-unknown-none-softfloat`,
  `x86_64-unknown-none`): no FP or SIMD state and no red zone, which ring 0
  needs and ring 3 runs as it is, since the kit and the class exports pass
  integers only. Its text is relative to itself and its data (aarch64 and
  riscv64 static, x86_64 PIE with PLT calls), and every function starts with
  a landing pad (`bti c`, `endbr64`). It is built with the strictest
  defences any kernel of the ISA has, so one object serves every placement:
  aarch64 `bti,pac-ret`, x86_64 IBT and retpolines of its own (the kernel's
  thunk is out of a ring-3 module's reach). The tool writes them into the
  note's `hardening` byte, and refuses an object that names an FP or SIMD
  register or that claims retpolines and still branches indirectly.
- **Verification.** The same checks as `DOMAIN_MODULE_VERIFY`, on the file in
  kernel memory and before any byte of the payload is parsed
  (`module_ops::verify_az_kernel`): a module key and no other role's key, a
  binding record that names the file, the rollback floor of the signed name.
  A refusal is recorded. A driver on the safety-read list is refused by its
  signed name, whatever its note says, and the admission at `KERNEL` refuses
  a note that does not allow the kernel or a class that must be linked in.
  A module whose `hardening` lacks a defence the kernel was built with
  (`A64_BTI`, `A64_PAUTH`, `X86_CET_IBT` not `n`; `X86_MIT_SPECTRE_V2` =
  probe, the thunk build) is refused before anything is written
  (`Refusal::Hardening`, the missing bits); a ring-3 host requires the
  defences its own build has (`azos_azmod::defences`; riscv64 needs
  `RV_ZICFILP_NEVER`).
  The byte is the signer's attestation of its build: the host checks
  landing pads only at the entry and the class exports and `RETURN_SIGNED`
  not at all, so it is as trustworthy as the module key. A new bit is a new
  kit minor (an older host refuses the note).
- **Where it runs.** RAM reserved at boot (`AZ_KMOD_POOL_KIB`, two slots: the
  running module's and its replacement's), reached only through the RAM map,
  whose megapages over it are split then, while one CPU runs; afterwards only
  the permissions of its 4 KiB leaves change, which needs no
  break-before-make on any ISA (`azos_mm::vmm::kmod_pool_init`). A module's
  text and data go into a slot as far apart as its record binds them, so the
  relocated text is the bound one byte for byte and the kernel compares it
  with the record's digest as MAP_X does. The record needs no kernel slots,
  and a kernel rebuild does not invalidate a module.
- **W^X.** The slot is read-write and not executable while the text is
  relocated; then the kit stubs are rewritten into direct branches to the
  kernel's kit functions (`stubs::direct`: a relative branch in reach, else
  the address as a literal of the text, `movabs r11` then a direct jump to
  the module's own retpoline (`__llvm_retpoline_r11`) on x86_64, and
  `ldr x16` on aarch64; riscv64 out of `auipc` reach keeps the table stub; a
  kernel that requires `INDIRECT_THUNK` refuses a far x86_64 stub with no
  retpoline to go through), and only
  then is the text flipped to read-execute (`kmod_set_exec`: each leaf read
  back, every CPU's TLB entry shot down, the data cache cleaned and every
  CPU's instruction fetch synchronised). The RAM map is the frames' only
  mapping, so the sealed text has no writable alias. The floor rises when the
  host reports the entry's success, not at the seal.
- **Calls.** The kernel calls the entry and the class exports indirectly,
  each checked to be a landing pad before the seal; a kit call is a direct
  branch to the kit's kernel backend (`kernel/src/az_ring0.rs`: the I2C
  device of the grant through `azos_drv_bus::i2c`, the clock, the log),
  monomorphised over the kernel's drivers, with no table or trait object on
  the path. `azk_abort` revokes the grant at once and ends the host task;
  its supervisor's restart finds the pool reset.
- **Unload and replace.** Unload takes the grants back first, then makes
  the text not executable and zeroes both regions. Replace verifies and
  prepares the new file in the other slot while the old module runs, and
  leaves the old one untouched on any refusal. The host task takes a request
  between two samples (`az_ring0::request`); its caller today is the gate's
  drivers smoke (`ring3-drv-smoke`).

A fault in a ring-0 module is a kernel fault: `d` is for a module whose
budget ring 3 misses, signed by a key the fleet trusts with ring 0.

## Alternatives considered

- **A digest row per module in the kernel's table**: every driver change
  relinks the kernel, which is what the format removes.
- **The host checks the signature and the kernel trusts it**: a compromised
  host could then make anything executable.
- **The module imports the host's or the kernel's symbols**: the import
  surface would be every symbol, unversioned.

## Testing

Key roles: `azmod-tests` `topology_signed_module_refused`
(canary `key-role-canary`), `crypto-tests` `each_role_verifies_its_own`,
`rotation_keeps_the_other_role`, `roles_do_not_share_keys` (canary
`keyset-canary-role-ignored`), `ota-tests` `a_module_rotation_spares_recovery`;
QEMU `drivers: topology-signed .az refused`. Text binding:
`azmod-tests` `text_is_the_bound_one`, `kit_calls_reach_the_kit` (the
stubs decoded on every ISA), `unbound_text_is_refused` (canary
`text-unbound-canary`); QEMU `drivers: .az text changed refused` (runtime
canary `lx-postreloc-tamper` flips a bit after relocation). Rollback:
`azmod-tests` `rolled_back_module_is_refused` (canary
`floor-ignored-canary`), `floor_rises_after_the_entry` (canary
`floor-before-entry-canary`), `strict_posture_stops_unkept` (canary
`unkept-floor-ignored-canary`), `ota-tests` `a_module_floor_only_rises` (canary
`update-canary-mod-floor`), `a_full_floor_store_refuses`; QEMU `drivers: .az
below its floor refused` (two boots of one disk with BOOT_SLOTS).


Ring 0: `azmod-tests` `ring0_runs_in_its_pool` (the text is ring 3's
byte for byte, canary `ring0-bound-base-canary`), `ring0_kit_calls_are_direct`,
`ring0_text_never_wx` (canary `ring0-exec-early-canary`),
`ring0_unload_revokes_all` (canary `ring0-unload-keeps-grant-canary`),
`ring0_replace_swaps_slots`, `ring0_refuses_linked_only` (canary
`placement-ignored-canary`), `ring0_needs_landing_pads`,
`ring0_refuses_weaker_module`, `ring3_refuses_weaker_module`,
`riscv64_ring3_needs_the_option` (canary `hardening-ignored-canary`),
`ring0_far_stub_needs_retpoline` (the far x86_64 stub, canary
`far-stub-bare-canary` on `ring0_kit_calls_are_direct`); QEMU (`drvkaz_row`)
`drivers: INA219.AZ in ring 0` (load, readings, then replace, unload and
load again), `drivers: tampered .az refused in ring 0`.

`tests/host/azmod-tests`: the signed `INA219.AZ` of each ISA through a fake
host that keeps every mapping and grant. Load; refusals (unsigned, tampered,
a livepatch signature, an import outside the table, a newer kit major and
minor, a forbidden placement, a grant not held, a missing export); unload
frees every region; a second load is busy; a bad replace keeps the old
module; a good replace swaps slots; the automatic choice; and the module's
code run on the host against a fake chip next to the linked chip logic (the
same records and the same register writes). Canaries:
`unload-keeps-data-canary`, `replace-unloads-first-canary`,
`import-any-canary`, `kit-major-ignored-canary`. The kit minor:
`older_minor_keeps_its_text` (the suite's host table has one
symbol of the next minor, `azos_azmod/kit-grown-fixture`; canary
`kit-stubs-all-canary`). The hardening byte: `module_declares_its_build`,
`hardening_byte_round_trips`, `unknown_hardening_bit_is_refused` (canary
`hardening-bits-unchecked-canary`). The kit table: `kit_table_is_frozen`
(the published order), `minor_zero_imports_refused` (canary
`import-since-ignored-canary`). `tests/host/seccomp-tests`
with and without `az-modules`. QEMU (`tools/gate/ci_check.sh`, `drvaz_row`):
the INA219 served from the module, and a tampered module refused.

## Open questions

- A hardware home for the module floors (the TPM NV floor backend carries
  the update's epoch only).
- Whether the RING3 placement of a driver with a module glue becomes the
  module placement, once the QEMU rows hold.
- `auto` as a Kconfig placement: the choice is made from the signed note at
  load time, so both hosts must be present and agree (the kernel and the
  ring-3 host compute `azos_azmod::auto` from the same note and Kconfig
  numbers); and the per-board p99.9 it reads needs the `drv-event-ring3` lane.
- The administrator's surface for a ring-0 replace or unload: an IDL op of an
  endpoint the kernel serves (no new syscall number under the freeze).
- Kit stubs out of reach of the image: on x86_64 (the image in the top 2 GiB,
  the pool in the RAM map) a stub goes through the module's own retpoline,
  never patched to a plain jump the way the kernel's thunk is under eIBRS
  (20-30 cycles a kit call); on riscv64 with a
  slid image it stays indirect through the table word, a writable pointer on
  the ring-0 path. A pool within ±2 GiB of the image would make both direct.
