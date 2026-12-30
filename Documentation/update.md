# Update

Four mechanisms change a running system, from the largest unit to the smallest:

| Mechanism | Unit replaced | Takes effect |
|-----------|---------------|--------------|
| Whole-system update (A/B slots) | Kernel, userspace images, topology and configuration, together | Next boot, on trial |
| Delta update | The same, sent as a patch against the running bundle | As above |
| Signed livepatch | Individual non-sleeping kernel functions | At once, until reboot |
| Service swap by endpoint handover | One ring-3 server | At once |

A fifth piece, the rollback floor, makes the first three monotonic. Signed
application packages, which add programs and topology rows without replacing
the slot, are described under "Application packages" below. Signature
formats and keys are in [security.md](security.md); the decision records and
console lines each step writes are in [observability.md](observability.md).

The code is the `azos_ota` crate (`crates/core/ota`), the installer service
(`userspace/services/pkgd`), the livepatch (`kernel/src/boot/livepatch.rs`,
`crates/core/mm/src/livepatch_fmt.rs`) and the endpoint handover
(`crates/core/ipc/src/endpoint.rs`, `kernel/src/drv_supervisor.rs`).

## Slots, boot record and rollback

Source: `crates/core/ota/src/lib.rs`, `crates/core/ota/src/pure.rs`,
`kernel/src/boot/ota.rs`, `crates/core/recovery/src/lib.rs`.

The boot volume has room for two kernel slots and one recovery slot, under these names:

| File | Meaning |
|------|---------|
| `/fat/KERN_A.BIN`, `/fat/KERN_B.BIN` | Raw kernel binaries of slots A and B; no header |
| `KERN_A.SIG`, `KERN_B.SIG` | Their `RSIG` signature sidecars ([security.md](security.md)) |
| `KERN_R.BIN`, `KERN_R.SIG` | The recovery slot R. OTA never writes it; `ota_inactive_slot_pure` never returns it. In a `SECURE_BOOT_ENFORCED` build, boot steering selects it when the running slot fails secure-boot verification and R's own signature verifies: one made for that role (`make sign-recovery KERNEL=<file> VERSION=<n>`). |
| `KERN_A.TPL`, `KERN_B.TPL`, `KERN_R.TPL` | With `KEYSTORE_TPM_NV_AUTHORIZE`, the release key's approval of that slot's kernel and of its loaders ("The release's TPM approval" below) |
| `BOOTMETA.A`, `BOOTMETA.B` | The boot record, two files |
| `FLOORS.A`, `FLOORS.B` | With `OTA_FLOOR_TPM_NV`, the floors a TPM index vouches for, the same in both |
| `BOOTMETA` | The same record as plain INI with no sequence number or CRC, rewritten after every record write for U-Boot (`tools/image/boot.cmd`, `env import -t`), which picks the slot it loads from this file |

A new volume does not hold all of them. It starts with the plain `BOOTMETA`, and an x86_64 EFI volume
built with `BOOT_SLOTS` also with `KERN_A.BIN` (and `KERN_A.SIG` where the build signs it).
`BOOTMETA.A` and `BOOTMETA.B` appear as the record is written, an update writes the files of the slot
it installs, and the recovery slot comes from the build; the kernel and updates never write it.

**The recovery slot of an image.** An update key is retired only while the volume holds a recovery kernel
signed by a key that stays. So every image target (`make build` on the three ISAs, `vf2`, `k1`, `build-fleet`,
`rpi5`) of a configuration with `SECURE_BOOT_ENFORCED` and `BOOT_SLOTS` writes `KERN_R.BIN` and `KERN_R.SIG`
on the medium the machine boots from, or stops and says that update keys could not be retired on that machine:

- a development image for QEMU signs the slot with the test key and says so. Where QEMU loads the kernel
  itself (`-kernel`), the slot holds a stand-in, as `KERN_A.BIN` does; an x86_64 EFI volume holds the kernel;
- any other image stops, with its kernel left at `$AZOS_OUT/build/recovery-to-sign.bin`. Where the update key is
  kept, `make sign-recovery KERNEL=<file> VERSION=<n> UPDATE_KEY=<file>` writes `<file>.sig`, and the same build
  with `RECOVERY_KERNEL=<file>` checks that signature against the update key the kernel embeds and writes both
  files. Any kernel signed for that role will do, such as one kept from an earlier release.

**The signed set of an image.** A kernel that enforces signatures starts a slot of unknown epoch only over an epoch floor
of 0 ("Rollback floor and its backends" below), and the TPM of a machine keeps the floor when its disk is installed again. So
`make build` with `SECURE_BOOT_ENFORCED` and `BOOT_SLOTS` puts the volume's own system in `PKG/SYS_A` as a signed set (wire form
below), the marker after its parts and the epoch as `sec_epoch_a` in the new `BOOTMETA` last. The start verifies it as it does an
update's, so an image at the floor or above it starts, and an older one is refused. The screen and the log then say to install the
newest version, or to start the recovery USB where there is one:

- a development image for QEMU whose loader reads its slot signs it with the test key, at `SYSTEM_EPOCH` (default 1), and says so;
- any other image leaves the files to sign in `$AZOS_OUT/build/system-to-sign` and says that it carries no set. Where the update
  key is kept, `make sign-update FROM=<directory> VERSION=<n> EPOCH=<n> UPDATE_KEY=<file>` makes the bundle, and the same build
  with `SYSTEM_SET=<bundle>` checks its signature against the update key the kernel embeds, that it is for this platform and that
  its parts are this build's files, and stops if one is not so;
- a build that enforces no signatures, one without a signed topology, and one whose kernel QEMU starts itself (`-kernel`) carry
  none, and say why. Such an image starts as one without an epoch does.

The set's `CONFIG.INI`, topology and programs are the ones the slot runs with, from the first start: a file changed in the root of
the volume changes nothing until the slot has no set. A volume that was started keeps what it has. The images of `vf2`, `k1`,
`build-fleet` and `rpi5` carry no set. An epoch above the TPM's floor starts the image and moves nothing else: where
`OTA_FLOOR_TPM_NV` anchors the floors and a set was switched to or a kernel floor rose, the new disk's floors are still not the
ones the TPM vouches for, and it is refused as an old copy. The recovery medium below is the way in.

**A recovery medium.** After `make build` of an x86_64 configuration with `X86_BOOT_EFI`, `SECURE_BOOT_ENFORCED` and
`BOOT_SLOTS`, `make recovery-medium` writes `$AZOS_OUT/build/recovery-medium.img`, an image for a USB stick: the EFI
application, the recovery slot and no other, and a new `BOOTMETA` that names R. The slot has to hold the kernel the
application carries, signed for recovery, because the kernel finds its slot by content; the slot the record names is
asked first, so a kernel that is also a slot A still runs as recovery here. Its `/fat` is the stick's own volume:
`ota status` shows the stick's record, and `ota install` and `ota recv` are refused, as wherever the application carries
the kernel.

With `KEY_ROTATION` the medium follows the records of key changes it carries itself. `KEY_RECORDS=<file>` puts them in its
`KEYSET.A/.B`: the newest `/fat/KEYSET.A` of a machine, or the files of `keyset_record.py` one after the other. The tool follows
them as the device does and stops at one the device would refuse, or when they retired the key that signed the recovery kernel.
On a machine whose TPM counts more records than its medium has, the medium trusts no key: the start ends, and the screen asks for
one made with the newest copy. So does the machine's own disk once its records are lost. Make a new medium after every key change.
A start of a medium never raises the TPM's count, so the machine's disk starts as before when nothing was repaired.

**Repairing the machine's own disk (Kconfig `BLK_REPAIR_TARGET`, on where a medium can be made).** The medium
also carries `SYSTEM.AZU`, a signed system set (wire form below) of the kernel that runs, with one part more: the EFI
application that carries it (kind 6). A development image for QEMU signs it with the test key; any other build takes
`REPAIR_SET=<file>`, a bundle of `sign_ota.py bundle --loader` signed where the update key is kept, and checks that it is of
this kernel and this application. Without one the medium starts recovery and says that it repairs no disk.

In a start of that medium no row of the topology reaches another disk: its volumes, its swap and its partitions stay
closed. The kernel first looks at every disk. One that nobody can be asked about is on the trusted screen for 20 seconds, and in the
log, with its place, its size and the reason: it does not say its serial number, its partitions have no names (no GPT), its table is
damaged, it cannot be read, it did not answer within `BLK_INSTALL_ASK_S`, or it has no FAT32 partition. A disk with nothing written
on it is not named. Then the kernel asks once about each of the others, as for an installer's disk
([storage.md](storage.md)): on the trusted screen or the board's UART, with a code typed on an accepted keyboard with Ctrl and
Alt held. No program and no session over the network can ask or answer. Any machine with a slot signed by a key the medium
trusts can be repaired by whoever is in front of it. When this image keeps a floor in the TPM and the TPM does not say it in
this start, the question says so, in the place of the disk's name on the screen, and the record of the repair keeps it. After a
yes the kernel mounts that one partition at `/repair`, where no program can change anything, whatever tree it holds, and:

1. judges the disk. It is refused when its `KEYSET.A/.B`, its boot record or the TPM know of a key record the medium does not
   have, or one of another chain: a repair never goes back. Its floors are the highest of its boot record, of the TPM (the epoch floor, and the
   floors its anchor vouches for in the disk's `FLOORS.A/.B`) and of the medium's own record. With a lost record and no TPM that
   vouches for its floors it is refused. A whole record whose floors the TPM's anchor does not vouch for is an older image
   installed over the disk, or a disk that lost its `FLOORS` files. It starts nothing as it is, so its floors begin again: the
   highest of its record, the TPM's epoch, the medium and the version of the set. The TPM vouches for one disk: nothing is
   written while that is another disk of the machine, which is only read, or when the TPM is sure to take no other floors;
2. stages the set in the slot the disk does not start from, and copies its kernel to that slot, as an update does;
3. writes the application as `EFI/BOOT/BOOTX64.NEW` and reads it back;
4. writes the boot record, the file that is not in force first: the new slot on trial, every floor kept;
5. renames the application over `BOOTX64.EFI`;
6. gives the disk the medium's key records, when it lacks some: whole in `KEYSET.A` and in `KEYSET.B`, the file with fewer of them
   first, each read back, then counted in the boot record. Not before step 5, because they may retire the key of the older system;
7. only for floors that begin again: writes them to `FLOORS.A/.B` and has the TPM's anchor vouch for them, last. The end on the
   screen and the record say so. Such a disk may then run an older version of the same epoch than it did: raise the epoch in a
   release that no older one may follow.

The application carries the kernel, so step 5 is what changes the system that starts. Cut before it, the
disk starts what it started: an application whose kernel is in another slot than the record names runs with the set of
its own slot. Cut after step 5, a new system signed by a key of records that are not there yet, or whose floors begin again, is
refused, and the same repair is made again; the end on the screen never says that such a disk was repaired. At no moment does the TPM vouch for floors of the older system. The floors of any other disk rise when the repaired system confirms its
start, not before. The person's files, `CONFIG.INI` and the packages of the disk are not written.

| Code | Refused because |
|------|-----------------|
| 4 | A write or its read-back failed, there is no room, or the TPM did not take the new floors: the log and the record name the update's own refusal, if there is one |
| 5 | No slot of the disk is signed by a key the medium trusts, or trusted before a record retired it |
| 6 | The boot record is lost and no TPM vouches for the floors, or the disk has key records and no TPM counts them |
| 7 | The boot record is of another version |
| 8 | The floors are not the ones the TPM vouches for, and it takes no others: it vouches for another disk of this machine, which would start no more, or its owner has a password. The log names the other disk: take it out and start the medium again. With a password, whoever holds it removes it first, or clears the TPM |
| 9 | The TPM does not say its floors in this start |
| 10 | The disk or the TPM knows changes of the update keys that the medium does not: make the medium again with the newest `KEY_RECORDS` |
| 11 | The set is older than a floor |
| 12 | The set cannot be used: the log and the record name the update's own refusal |
| 13 | The set is not of the kernel that runs, or has no application |
| 14 | The partition cannot be mounted, or takes no writes: its check found damage |
| 15 | The yes was too old, or it is another disk now |

The end stays on the trusted screen for a minute and is a `boot-meta-repair` record. A repair that goes on without the TPM's
floors is one of a build whose `TPM_ABSENT` and `OTA_FLOOR_UNREADABLE` take updates then ("Rollback floor and its backends" below).

A medium's volume is a new one, so a start of it defines the floors a TPM has not. The machine's own disk may know that it had
some and was cleared, so the question then says that the floor is not known, and the record keeps it. It says the same in every
later start of a medium while the TPM's epoch is zero, which a confirmed start of the machine raises.

The medium never has the TPM vouch for its own floors. A start of it leaves an anchor at zeros as it is, a floor raised in it
stays in the medium's record, and `ota bootmeta repair` is refused there (`Medium`): the anchor would vouch for the medium's
`FLOORS.A/.B`, and the machine's own disk would count as an old copy. A start is a medium's when the application carries
recovery's kernel and the volume has no slot A or B.

Source: `tools/sign/recovery_slot.py`, `tools/sign/repair_set.py`, `mk/kernel.mk` (`recovery-slot`, `recovery-medium`),
`tools/sign/delivered_set.py`, `crates/core/ota/src/repair.rs`, `kernel/src/boot/repair_disk.rs`.

**The boot record** (`BootMeta`) is INI text: `active_slot` (`a`, `b` or `r`),
`boot_count`, the confirmed-boot counter `good`, `last_good`, per-slot firmware version, image size and CRC-32,
`packages` (how many packages the last confirmed boot that had them all ran with), with `pkg_log`
(records in the installer's journal then) and `pkg_out` (the last confirmed boot ran with none of them),
`undone` (an update went back by itself and nobody was told yet: 1 for want of the TPM's floor, 2 of a seed to read it),
`min_fw_version`, the authenticated firmware version of each slot, `sec_epoch_a`,
`sec_epoch_b`, `min_sec_epoch`, `min_issued` (once a set has been switched to), and a `bad_slots` mask. Each write goes to the
older of the two files with an incremented sequence number and a CRC; a read
selects the newer valid record using wrapping 32-bit sequence numbers. A power loss during a write
leaves the other file intact, so a record is replaced atomically. A write that raises a floor goes
into both files, so losing either one lowers nothing.

**A record of another version.** The two slots can run different versions, and either may rewrite the
record. A key a version does not know, or a module floor past its table, is skipped when read and
copied whole into every record and plain file that version writes, so an older slot erases no floor a
newer one added. The contract for a new key: it keeps `format=1`, its meaning must not matter to a
version that does not know it, and all the keys an older version does not know take at most 256 bytes (`META_KEPT_MAX`) as
`key=value` lines. A record with more, a longer file or another `format` is refused, never cut.
`format`, `seq`, `crc` and `factory` are never copied; comments are not kept.

**Who can change it.** The kernel's own update code, and no program: opening one of the three files,
or of the two that hold the floors a TPM index vouches for, for write or create, cutting, renaming (either name), removing it or making a directory of that
name is refused in the file layer (`FsErr::Denied`), whatever right the task holds on the volume
(`boot_record_name_admitted`). The gate is asked with the name the volume resolves and covers the boot
volume; reading stays open. It does not cover a grant on the raw partition, the volume exported
over USB, or the medium in another machine: there only the TPM floor stands.

**A lost record.** A file that cannot be read is not a missing file, and a damaged one is not an
old one. While one file holds a valid record it is used. With none, the record is lost
(`MetaLoss`: another format, unreadable, gone, or floors the TPM's anchor does not vouch for): every floor reads as its maximum, nothing is
written, no boot is confirmed, no update, key record or module below a floor is accepted, and
the boot records `hardening-fallback` subject 15. An A/B slot then clears no floor. In every
build whose loader named slot A or B, the kernel checks the recovery slot's signature, names
that slot in the plain file and resets; `ota bootmeta repair` there writes a new record at the
floors it can still read. It does so once: when the plain file already named the recovery slot
and the loader ran another, or that slot does not verify, the boot stays in safe mode (an
enforced build refuses it). Only a volume no boot has written is new: its recipe's plain
`BOOTMETA` says `factory=1`, which the first record write replaces with a projection that never
says it. Damage and deletion therefore do not look like a new volume. The mark is not a secret:
whoever can write the volume can write it, as they can write an older record with a valid CRC,
and only a TPM floor stands against that. A development build also takes a volume with no
`BOOTMETA` at all.

**Trial and confirmation.** A newly selected slot boots on trial:

- Each boot increments `boot_count`. A boot is confirmed good
  (`ota_mark_boot_good`) once `OTA_BOOT_GOOD_DELAY_S` seconds of uptime have passed
  and every required component is up. The watchdog asks again once a second until
  the answer is final, so a component that starts late still confirms the boot.
  Required are the component manager, where the build ships its image, and the rows
  that say `required = true` in the topology ([static topology](design/static-topology.md)).
  No other row is asked about: a program that ends, dies or never starts cannot hold
  the confirmation back, so it can neither freeze updates nor force a rollback. The
  manager, a row that serves an endpoint and a row with `restart = "always"` must be
  running; any other required row may also have ended with success (exit 0), as a
  one-shot program does. A running one counts once it has run `OTA_BOOT_GOOD_STEADY_S`
  seconds since its last start, so a crash loop never confirms. A required row that cannot
  be started, that died or that was just restarted leaves the trial
  outstanding. An installed component can also register `BootHook::Unhealthy` in
  its manifest. Once the other holds clear, the watchdog polls these checks in
  registration order. The first reason holds the trial under the component's name.
  The console reports each change (`[OTA] Boot not confirmed yet:
  required <component> <reason>`), `boot_count` keeps climbing, and the rollback below does
  its work. Nothing requests a reset. Confirmation resets `boot_count`, moves
  `last_good` to the active slot and raises the anti-rollback floors to the confirmed
  slot's values. The counter floors of the signed topology and of `CONFIG.SIG` rise at the
  same moment, to the counters the boot admitted, and never on a refused mark.
- A confirmed boot can still fail. When the component manager dies more often than the
  kernel restarts it (`SUP_RESTART_BURST` within `SUP_RESTART_INTERVAL_S`), every
  service is gone with it. The same holds when its first start is refused, or its
  image is not on the volume (a development build goes on without an image). The
  kernel latches the e-stop, makes the boot count as a failed one again
  (`ota_fail_boot`: the `boot_count` this boot had written comes back, `last_good` and
  the floors stay) and then resets (`MANAGER_LOST_RESET`) or enters safe mode and
  stays up (`MANAGER_LOST_SAFE_MODE`, the default for robots, industrial controllers
  and vehicles; also taken when no boot record counts the failure, since nothing would
  bound the resets). Boots that keep losing the manager therefore reach `max_attempts`
  although each was confirmed. In safe mode the loss of the manager changes nothing.
- When `boot_count` exceeds `max_attempts`, `ota_boot_validate_pure` rolls the
  active slot back to `last_good`. Where a loader boots slot files (it names the slot,
  or `OTA_LOADER_ATTESTS_SLOT`), that slot's file must exist, else the boot stays
  put in safe mode: rolling back would boot nothing. With nothing to roll back to, the kernel enters
  safe mode. If `last_good` is recorded in `bad_slots` the rollback is refused and
  the boot enters safe mode as well. A slot is recorded there only by a
  `SECURE_BOOT_ENFORCED` build, which verifies the slots it is not running at
  boot, and only when its signature is present and fails (`Failed`); a slot with
  no sidecar, or any slot on a build without the feature, is never recorded.
  In that safe mode an install is accepted even though the active slot is not
  `last_good`: with no image to return to, the trial protects nothing.
- An orderly reboot or power-off before confirmation does not count toward the
  limit (`ota_void_boot_pure`), and does not confirm the boot either.
- What tells a crash from a switch-off is the line in the panic record's RAM
  ([observability.md](observability.md#panic-record-and-crash-log)): a panic and a fatal kernel halt leave one, and
  the next boot copies it to `/fat/CRASH.LOG`. Not seen, so read as a switch-off: a crash before that RAM is
  mapped, early in the boot; a hang a watchdog ends; and any halt after which the RAM loses its power (a fatal
  halt asks the firmware to switch the machine off) or its firmware clears it. With `PSTORE_SIZE_KB=0` only a panic
  that could write the file is seen.
- The console's `ota rollback`, and `OTA.ELF rollback` through the `ota`
  endpoint's `OTA_OP_ROLLBACK` (needs `WRITE`), return to `last_good` at the next
  boot; they answer `Denied` if that slot failed
  verification, the rollback floor forbids it or the caller's `ota` envelope
  does ([effects.md](effects.md#configuration-update-and-real-time-envelopes)).
  A recovery system that was confirmed is its own `last_good`. From there they return to
  the installed system confirmed last: a slot whose signature holds, that is not marked
  and that clears the floors (`ota_way_back_pure`).

**Install from a stick.** `ota install <image> <signature>` (recovery console) reads a kernel and its `RSIG` file from a
mounted volume, a USB stick's under `/usb` (`USB_STORAGE_VOLUME`), and puts it in the slot that does not run. The guards
are those of the kernel-only install below, and an image without a valid signature is refused in every build. So is one
whose header names another processor. The signature does not name the board: take the kernel that was built for this one. The
running slot is never written. A power cut on the way leaves it selected, and the other slot without a system until the
install is repeated.

**A signed set at the console.** `ota install <set>` reads a signed system set (a bundle of `sign_ota.py bundle`) from a mounted
volume, and `ota recv` takes one from `ota_send.py --set`, whose header has the flag `SET` (0x08) and no other. It is for a machine
whose installer does not run, such as one in safe mode, and it is what a machine that enforces signatures takes once its epoch
floor is not 0. The console asks what it asks for a kernel alone, except the epoch, and then stages and switches as an update does
(`ota_install_set`: `update::stage`, `update::switch`): the signature, the platform, the floors and the expiry are judged on the
manifest, before a byte is written, and each part on its digest. A set received over the network goes straight to its directory,
never to memory whole. Cut or refused on the way, it leaves the record and the running slot as they were.

**Kernel-only install.** `ota recv <port>` (recovery console) listens on the
given TCP port (`tools/dev/ota_send.py` sends to `OTA_DEFAULT_PORT`, 8080, by default)
and receives a 24-byte `ROTA` header (magic, header version, size, CRC-32,
firmware version, platform id, flags) followed by the raw kernel, at most
`OTA_MAX_IMAGE_SIZE_MB`. The header is never stored and is not signed: its
version is checked against `min_fw_version` as an early refusal; the signed version decides at install.
`tools/dev/ota_send.py` is the sender (to one robot, or with
`--inventory` to a fleet in health-checked stages) and `tools/sign/sign_ota.py` makes the signature
sidecar.

The signature travels with the image: header flag `SIGNED` (0x02) means the
`RSIG` file (112 bytes on Ed25519) follows the image (`ota_send.py --sig`; the
header's size and CRC stay the image's). A build that requires a signature
(`SECURE_BOOT_ENFORCED`, `OTA_SIG_MANDATORY`) refuses a stream without it before
taking a byte. The staged image is verified against the file that came with it
(`secure_boot_verify_staged_with_sidecar`), not against the slot's live sidecar,
which still describes the rollback target; the file is written as
`KERN_<slot>.SIG` only after the image is promoted. A power cut between the two
leaves the slot's image and sidecar apart, and the next boot's check brands it
failed until the push is repeated. Without the flag (a build that does not
require a signature) the staged image is checked against the live sidecar.
The image is written to `KERN_<slot>.TMP` and verified
(`secure_boot_verify_staged_detailed`) before it replaces the slot: a present
signature that fails is refused on every build, an image with no usable
signature with `SECURE_BOOT_ENFORCED` or Kconfig `OTA_SIG_MANDATORY`; otherwise
it is installed with a warning. The build also refuses
`SECURE_BOOT_ENFORCED=y` with `OTA_SIG_MANDATORY` off, so the install is never
looser than the boot. A build with no trusted key (an all-zero `SECURE_BOOT_PUBKEY`, the
development default) reads no sidecar, so every image is `Unverified` there. The
floor check against the signed version runs only for a verified image. A
kernel-only install zeroes the slot's epoch and withdraws any signed set of that
slot, so the slot boots the volume's root files.

**Key rotation.** With Kconfig `KEY_ROTATION` the update key (the firmware key of
[security.md](security.md), which signs images and updates) is a key set
(`azos_crypto::keyset`, design in [design/key-rotation.md](design/key-rotation.md)):
the embedded key plus keys added by signed records (`tools/sign/keyset_record.py`),
kept in the mirrors `/KEYSET.A` and `/KEYSET.B` and replayed at boot, with a key epoch floor (also held,
raise-only, in BOOTMETA as `min_key_epoch`, and in the TPM with `OTA_FLOOR_TPM_NV`) and revocation by key id. Each record signs the hash of the one before it, so a chain cannot be spliced or reordered. A signature
names its key id; a key verifies while it is not revoked and at or above the floor.
`ota keys` on the recovery console shows the set and `ota keys apply <path>` applies a
record file; every record accepted or refused is a `key-rotation` decision record. Where the record retires the only key that the
recovery system is signed with, nothing changes until recovery is signed again, or until the command is repeated with
`without-recovery` after the path: the key is then retired and recovery is to be written again from a stick.
A record is written to one mirror and, once that one is durable and reads back whole, to the
other, so losing either loses no record; a power cut between the two leaves one behind, and the
next boot writes it again from the other. When one mirror cannot be written, a record that takes trust
away (revoke, raise) is appended to the healthy one and applied; one that adds a key is refused. The device then
says `DEGRADED` on the console and in `ota keys`, and the `key-rotation` record carries 0x200 in `op`. It does not when the chain counts as cut, when the
mirror could not be read (it may hold a later record) or when BOOTMETA is lost.
A mirror that cannot be read is not an empty one, and what was read before the error is not used:
the other mirror stands if it reaches the floors, else the chain counts as cut, an enforced build
trusts no key of the set and no record is applied.
It covers kernel images, update manifests and livepatches (microcode is
applied before the volume is mounted, so it keeps the embedded key). The recovery slot
is signed by the key it was flashed with: re-sign it before raising the floor above
that key's epoch, or it does not start any more. The ring-3 package stager (`pkgd`, `azpkg update`) verifies bundles against its own embedded
key, outside the set, so a rotation neither revokes a retired key there nor accepts the new one;
microcode likewise keeps the embedded key, so a retired key still signs microcode.
Off, the embedded key is the only trust. A release build with A/B slots starts it on in every
preset (a development build and a build without slots leave it off); such a build needs the
rotation root: `ROOT_PUBKEY_PATH` or a `root_pub.bin` in the keys directory, a non-zero key that is
neither the update key, the module key nor a test key, or the build is refused. The floors of the set are as durable as their backend: a release build with `KEY_ROTATION`
and a TPM starts on `OTA_FLOOR_TPM_NV`; where only BOOTMETA holds them (no TPM in the
configuration or none found at boot) whoever can write the volume can write an older BOOTMETA
back and bring a revoked key back, and the boot says so (`key floor: bootmeta-only`, a
`hardening-fallback` record). No replay-protected eMMC partition (RPMB) backend exists yet, so
revocation on those units is not irreversible.

**Boot-time verification.** The signature of the active slot's file on the
volume is checked before SMP bring-up and printed on every build; only
`SECURE_BOOT_ENFORCED` refuses to go on without `Verified`. The kernel checks the
file, not the image U-Boot already loaded from the slot the plain `BOOTMETA`
named. See "Secure boot and signed artefacts" in [security.md](security.md).

A slot that verifies must also clear both floors (`ota_boot_floor_pure`): its
signed `fw_version` against `min_fw_version`, and its signed set's epoch
against `min_sec_epoch` as the backend lifts it. A slot with no set, such as one an image
delivers or a kernel-only install writes, has epoch 0 and clears no floor but 0. Below either, it
is refused as a bad signature is (`BelowFloor`); the recovery slot is exempt.

**The recovery role.** Because of that exemption the signature says which of the two a kernel is. The recovery slot
takes an image signed as recovery and no ordinary kernel, of whatever version. A, B, an update and `ota recv` take no
image signed as recovery: outside its slot nothing would know that the floors were not asked. The rules a recovery
system has when a floor is lost (below) need that verdict as well as the slot's name (`ota_runs_recovery`). A development build that does
not enforce signatures still starts an unsigned recovery slot. The same source builds both; only the signing step differs.

**The slot that ran.** `boot.cmd` appends `azos.slot=a|b|r` to the kernel command line
for the slot it loads. The boot compares it with the record's `active_slot`: a
disagreement is judged as the slot the loader ran, and that boot confirms nothing. A
boot with no `azos.slot=` (a direct kernel boot) says so and takes the record in a
`BUILD_TYPE_DEV` build; in any other build its slot is unknown. An x86_64 entry that
carries its own kernel (`X86_BOOT_EFI`, the AzOS EFI application) or always starts the
same file (`X86_BOOT_LIMINE`) reads no slot. The EFI application hands the kernel the
SHA-256 of the image it carries, and the slot whose file has that digest is the slot
that ran (`make build` puts the image on the system volume as `KERN_A.BIN`, and fails
when it does not fit). If no slot has it, and always under Limine, the slot is unknown.
A boot whose slot is unknown is never confirmed and `last_good` and the floors stay, the
crash count is cleared once the boot is up, no update is accepted, a slot that records a
signed set is refused, and a `SECURE_BOOT_ENFORCED` build refuses the boot. Neither
entry boots an installed slot, so both the whole-system switch (`LoaderSlot`) and the
kernel-only receive (`OwnKernel`) refuse there: replace the file the entry starts
instead. A firmware that always loads the same file (Raspberry Pi) can say `azos.slot=a`
in its own command line when that file is the image installed as slot A, and
`azos.part=` there names the partition ([storage.md](storage.md), "The boot partition"); an update
switched to there is then seen as a disagreement and never confirmed. The boot-good mark
is a compare-and-confirm against the mark this boot wrote: if an install moved the
record in between, nothing is confirmed. A BOOTMETA write counts only once the record
and its plain projection read back as written; a failed write confirms nothing, and the
writer reports the failure to its caller.

An install and a switch write only the slot that does not run (`ota_free_slot_pure`):
the inactive one, while the record names the running one. The receiver asks for the slot
at each push, and the guard and the commit refuse an image made ready for another
(`NotInactive`): an install or a rollback before the restart may have moved the record.
One update writes at a time: a kernel-only install holds the slot from its guard to its commit
(`SlotClaim`) and a switch for its whole length, and whichever comes second is refused (`Busy`).

The kernel-only receive keeps the switch's guards (`ota_recv_allowed_pure`): it
refuses while the record does not name the slot that is running, while the
active slot is on trial (it is not `last_good`), and while this boot is
unconfirmed unless its attempts are exhausted. In the safe mode of an exhausted
slot that is its own `last_good`, the install is the way out; a safe mode
entered because `last_good` is in `bad_slots` leaves the active slot on trial,
and the receive refuses there. With `SECURE_BOOT_ENFORCED` it is also refused while the epoch
floor is not 0 (`NoEpoch`), since a kernel alone has no epoch and its slot would not start: such a
machine takes a signed set (`azpkg update`, `ota install <set>`, `ota_send.py --set`), or is repaired from a recovery medium.

## Safe mode

Safe mode is entered when the boot attempts are exhausted with nothing to roll
back to, or when the boot set was refused. In every domain the actuators stay
held (the e-stop path does not read the set below), the boot is not confirmed, and the
kernel's OTA receiver stays alive.

What else runs is Kconfig `SAFE_MODE_SET` (`crates/core/topology/src/signed.rs`
`safe_set_admits`, `kernel/src/boot/safe_set.rs`), one predicate for the boot
launcher, the driver supervisor, the console choice and the launch rights a row is
seeded with. The loader starts no autorun program in safe mode:

| Choice | Default in | In safe mode |
|---|---|---|
| `SAFE_MODE_SET_NONE` | robot, industrial, automotive, firmware, wearable, generic, microvm | no ring-3 program runs |
| `SAFE_MODE_SET_SIGNED_MINIMAL` | server, gateway, desktop, iot-hmi | the component manager holds launch rights for and starts only the rows of the signature-verified topology marked `safe` (`NAMESD.ELF`, `LOGD.ELF`); the supervisor restarts only those; no driver, no shell, no listener |

When the boot took the built-in topology (also after a missing or refused signed
set), no row is marked `safe` for the boot and safe mode runs nothing, as under
`SAFE_MODE_SET_NONE`. A `safe` row other than `NAMESD.ELF` and `LOGD.ELF`, or one
that holds a grant beyond the ones its row needs, is refused at admission
(neverallow rule `safe-row-minimal-authority`); the break-glass row below is the
one addition, with the grants its verbs need and no other.

The set is fixed when the kernel installs the topology (`signed::set_launch_set`),
after recovery decided safe mode. Seeding a row then withholds every launch right
(`Node` with `EXEC`, `signed::launch_grant_withheld`) whose target the set does not
admit: a row outside it, a package, an image no row names. The manager's plan is
filtered by the same predicate, but its authority is the rights it holds: it cannot
start a row outside the set whatever it asks.

A robot, an industrial controller and a vehicle keep their safe state free of
services: the way out is the kernel's recovery console on the serial line and its
OTA receiver. Firmware and wearable images assume no repair network; there the
serial line is the path.

### Remote repair (break-glass)

With Kconfig `SAFE_MODE_BREAKGLASS` on and a break-glass public key embedded in
the image, safe mode runs one more service: a row of the signed topology marked
`safe`, started and restarted by the same predicate as the others, so the
`safe` set stays the only place it is named. It is the only service that listens in safe
mode. It answers only a peer that presents a valid break-glass certificate over
the authenticated channel; the certificate, the channel and what a session
leaves in the sealed log are in "Break-glass repair" in
[security.md](security.md). After that it offers a closed list of verbs:

| Verb | Effect |
|---|---|
| log tail | reads the tail of the sealed security log |
| boot record | reads BOOTMETA |
| install | receives a kernel image through the kernel-only install above, with its guards: the image is verified against the firmware key, which signs updates (the key set under `KEY_ROTATION`), and must clear the floors, as from `ota recv`. In a safe mode entered because `last_good` is in `bad_slots`, where `ota recv` refuses, this verb is the one that installs, and only a signed image. With `SECURE_BOOT_ENFORCED` and an epoch floor other than 0 a kernel alone is refused, as from `ota recv`, and a signed set is taken as there |
| rollback | `OTA_OP_ROLLBACK`, with its answers: 1 when the active slot already is `last_good`, `Denied` when that slot is in `bad_slots` or below a floor |
| reboot | an orderly reboot: the boot's mark is voided, so it spends no attempt, and the next boot enters safe mode again unless an install or a rollback moved the record |

The certificate authorises talking to the service, never an image: an install
still needs the image's own signature. `SAFE_MODE_BREAKGLASS` depends on
`OTA_SIG_MANDATORY`, so a build that would install an unsigned image with a
warning does not offer the service. No verb changes the rollback floor.

It does not cover microcode images or pkgd packages: the install verb takes a
kernel image or a signed system set, and those keep their own keys outside the update key set
(see `KEY_ROTATION`). There is no shell, no file write and no verb beyond the
list. The service does not run under `SAFE_MODE_SET_NONE`, nor when the boot
took the built-in topology, since then no row is `safe`.

Defaults: on in server, gateway and iot-hmi; off in desktop. Robot, industrial,
automotive, firmware, wearable, generic and microvm default to
`SAFE_MODE_SET_NONE`, where the option is not available.

## Whole-system update

Source: `crates/core/ota/src/update.rs`, `crates/core/ota/src/pure.rs`,
`crates/core/ota/src/lib.rs` (`ota_update_switch`, `ota_install_boot_set`),
`userspace/services/pkgd`, `userspace/lib/packages`, `tools/sign/sign_ota.py`,
`kernel/src/boot/ota.rs`.

A kernel does not run alone. The unit of installation is the slot: one signed
manifest covers the kernel, its signature, the topology (`CAPS.TOM`,
`CAPS.SIG`, `SCHED.TOM`), the configuration (`CONFIG.INI`, optionally
`CONFIG.SIG`) and the userspace ELF images. The pieces confirm and roll back
together because they share one slot.

```text
 stage          verify the signed manifest, copy each part into the inactive
                slot's set directory (/fat/PKG/SYS_A or SYS_B), hashing as it
                copies; write the manifest LAST as the completion marker; read
                everything back and verify again
 switch         verify the set again, promote the kernel to the slot's boot
                path, write ONE BOOTMETA record naming the slot active
 boot           the slot's set directory resolves images, topology, config
 confirm/       existing trial machinery (above)
 roll back
```

1. **Stage** (`update::stage`, driven by `pkgd` for `azpkg update FILE`, or for
   `azpkg fetch-update`, where the installer gets the bundle itself from the
   source `SOURCE.CFG` names (on the package volume, `/pkg`, where there is one, and
   otherwise in `/fat/PKG`): HTTPS, or TFTP in a development build;
   it arrives in the installer's package buffer, so it is at most
   `PKG_MAX_KB`). The running system is never touched. A crash, a full volume or a forged part
   leaves no marker, and "no marker" is what the switch reads as "not staged".
   The installer holds no authority over the boot record: its part in an update
   is a write tree on `/fat/PKG` and `READ` on the `ota` endpoint (to learn the
   slots). It stages opposite the slot that runs, and only while the record names that slot as the active
   one: after a rollback asked for before the restart it refuses (`update slot`), as it does when nothing says which slot runs
   (`update boot slot not reported`; `ota status` shows it as `running ?`).
2. **Switch** (`ota_update_switch`, reached through `OTA_OP_SWITCH` on the
   kernel-hosted `ota` endpoint, needs `WRITE`; `OTA.ELF switch` is the tool). The stager's verdict is not a
   trust anchor, so `update::verify_set` runs again, with the key and floors only
   the kernel holds. The set must be in the inactive slot, the active slot must
   be the last confirmed one (`TrialPending` otherwise: switching would destroy
   the way back), and `sec_epoch` and the kernel version must not be below the
   floors (`ota_update_allowed_pure`, `SwitchRefusal`). With no update key
   installed (an all-zero `SECURE_BOOT_PUBKEY`) the switch answers `NoKey`. The
   switch refuses while this boot is unconfirmed (`BootUnconfirmed`) or another
   switch or a kernel-only install writes the slot (`Busy`). A stage from ring 3 cannot hold that claim, so the two look for
   each other: the installer writes `STAGE.NOW` in the directory and then asks for the slots again, an answer that waits for
   whoever is writing the record; the switch, while it owns the record and before it writes it, looks for that file and then for
   the marker of the set it verified (`update::still_staged`). Whichever comes second refuses, and the chosen set stays whole.
3. **Boot** (`ota_install_boot_set`, first thing after the volume mounts). A slot
   with a signed set makes the set's files the ones the root of the volume names,
   but only when BOOTMETA records a non-zero `sec_epoch` for the slot and the
   signed marker in the directory carries that epoch, the slot the loader ran is the
   recorded one, and the manifest's kernel digest and size match the slot's image.
   A slot that BOOTMETA says has
   a set the volume does not hold runs, but its boot is never confirmed, so it
   counts toward rollback to a slot whose set is intact.

**What the signature covers.** The configured algorithm (Ed25519) over a domain tag
(`AZOS-SYSUPDATE-V1`) and the manifest body: the algorithm id, the signature
length, the epoch, the kernel version, the
platform, the window `issued`/`expires` and, for each part, its kind, its 8.3 name, its size and its SHA-256.
Nothing but the head is interpreted before the signature verifies, and the part
names are inside the signature, so a part cannot be staged under another name.
The directory must hold the manifest and its parts and nothing else.

**Wire form** (little endian; the bundle is the manifest followed by each part's
bytes in table order, built by `tools/sign/sign_ota.py bundle`):

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Magic `AZUM` |
| 4 | 2 | Format (1) |
| 6 | 2 | Signature algorithm id (`azos_crypto::sig::SigAlg`; only the device's is read) |
| 8 | 4 | `sec_epoch` |
| 12 | 4 | Kernel `fw_version` |
| 16 | 1 | Platform id |
| 20 | 2 | Number of parts (at most `MAX_PARTS`) |
| 22 | 2 | Signature length (the algorithm's) |
| 24 | 4 | `issued`, UTC seconds |
| 28 | 4 | `expires`, UTC seconds, after `issued` |
| 32 | 52 each | Part: kind (1 kernel, 2 kernel signature, 3 topology, 4 config, 5 image, 6 the EFI application of a recovery medium's set), size, 8.3 name, SHA-256 |
| end | signature length | Signature (64 bytes for Ed25519) |

**The signature requirement is a constant.** `boot_trust::REQUIRE_SIG` is `cfg!(feature = "secure-boot-enforced")`:
boot (`BootTrust::is_bootable`), install and the key-set rules read the same compile-time value, and no
runtime store can turn the check off.

**Freshness.** A set is refused (`Refusal::Expired`, step 67, journalled as a refusal) when
the time the device trusts has reached `expires`, at stage and again at switch. That time is the later of the
wall clock (0 on a device with no clock) and `min_issued`, the BOOTMETA field raised at every switch to the
`issued` of the set switched to, so a clock set back cannot revive a replayed or frozen set; a device with
no clock and no earlier switch cannot judge it. Only installing judges expiry: a set already staged
or booted is not unseated by the clock, and the delta base is read without it. `tools/sign/sign_ota.py bundle`
takes `--issued` (default now) and `--valid-days` (default 30). The package index carries the same
`issued`/`expires` pair (`crates/core/pkg/src/index.rs`), judged when the installer refreshes it against
the clock and the `issued` of the index it stored last (`IndexWhy::Expired`).
At boot the kernel also raises the floor of the wall clock to `min_issued` (`azos_syscall::clock::raise_floor`): no
reference may step the clock to a time before the newest set switched to was issued (`Documentation/time.md`).

`update.rs` is dependency-free apart from `azos_crypto` and `pure.rs`, so the
ring-3 installer and the host test suite include it by path.

## Delta updates

Source: `crates/core/ota/src/pure.rs` (section "Delta updates"),
`tools/image/ota_delta.py`, `tools/dev/ota_send.py`.

A whole-system bundle can be sent as a patch against the bundle the running slot
was staged from: the slot's set directory holds exactly that bundle's bytes (the
marker is the manifest, the part files are the parts in order).

The patch is applied by reading, not writing. `DeltaSource` presents the new
bundle as a `Source`, reading the base through `SetBase`, and the stager copies it
into the inactive slot exactly as it copies a bundle that came whole. Nothing
about the atomic update changes: the signed manifest is verified before any byte
is written, every part is hashed as it is copied and read back, the marker is
written last, and the switch is one BOOTMETA record. A delta can only produce a
bundle the manifest's signature covers, or one the stager refuses, so the delta
itself is not signed.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Magic `AZDL` |
| 4 | 2 | Format (1) |
| 6 | 2 | Flags (0) |
| 8 | 4 | Base length |
| 12 | 32 | SHA-256 of the base |
| 44 | 4 | Result length |
| 48 | 32 | SHA-256 of the result |
| 80 | | Ops, to the end: `COPY` (`01`, source offset u32, length u32) or `INSERT` (`02`, length u32, bytes). No op is empty. |

`DeltaSource::open` refuses before the stager has written a byte (`DeltaError`):
a base of the wrong length or hash, ops that do not run exactly to the result's
length or reach outside the base, or a result whose SHA-256 differs from the
head's. That last check reads the whole patch and the base once, writing nothing,
so a damaged patch is found while the inactive slot is untouched.

`tools/image/ota_delta.py` has `make`, `apply` and `info`; `make` checks its own output
by applying it. Its matcher prefers sources at or after the previous copy, since
the device reads the base as a sequential stream. `tools/dev/ota_send.py
--delta-from` produces the patch from two bundles.

## Signed livepatch

Source: `kernel/src/boot/livepatch.rs`, `crates/core/mm/src/livepatch_fmt.rs`,
`crates/core/mm/src/text_poke.rs`, `crates/core/topology/src/types.rs`
(`LivepatchSpec`), `tools/lint/check_livepatch_layout.py`, Kconfig `LIVEPATCH`.

A livepatch replaces the body of individual kernel functions in a running
kernel. It is compiled in only with Kconfig `LIVEPATCH` (which needs
`RCU_QSBR`, a patch pool and entry slots). A topology that declares
`[livepatch.NAME]` rows in a build without it has each refused at boot with a
decision record.

**Admission.** A `[livepatch.NAME]` row of the signed topology names the blob:
`isa`, `build_id` (the kernel build it is bound to), `sec_epoch` (at least 1) and
`sha256` of the blob (never all zero; two rows never name one blob for one ISA).
A blob is applied only when every check passes, in this order, and each failure is
one `Reason`:

1. The blob parses (`Format`).
2. A topology row names the SHA-256 of the whole blob for this ISA
   (`NotAdmitted`).
3. The `RSIG` signature verifies against the firmware key (the header names it by
   key id) and the payload size matches (`Signature`). For a patch, the signed `fw_version` is the payload's
   `sec_epoch`, so the epoch cannot be changed without the signature.
4. The payload's ISA matches (`Isa`).
5. The build-id equals the row's and the running kernel's (`BuildId`). With
   `LIVEPATCH` on the build-id is the SHA-256 of the linked kernel text, taken at
   boot.
6. The epoch equals the signed one and the row's and is not below the floor
   (`Epoch`).
7. For each function: it is marked non-sleeping (`NotNosleep`), it lies in the
   kernel text and is in the image's allowlist (`NotAllowed`), and it has an entry
   slot in `.azos_patch` (`NoSite`).

**The blob** (`APCH`): an `RSIG` (48 bytes and the signature: 112 for Ed25519)
followed by the signed payload: magic, version, ISA, function count, `sec_epoch`, build-id, a table of
functions (old entry address, body offset and length, flags) and relocations,
then the bodies. A body is a complete replacement function, entered with the ABI
of the one it replaces, position-independent except at its relocations. A
relocation binds a call to a kernel function whose absolute address is checked
to lie in the kernel text; references to data are not supported. Relocation
kinds are per ISA: aarch64 `CALL26`, riscv64 `auipc`+`jalr`, x86_64 PC-relative
32-bit. The function count is bounded by `LIVEPATCH_MAX_FUNCS`.

**The allowlist** (`is_patchable`) is baked into the image and holds one entry,
the demonstration function `livepatch_probe_target`. A function belongs on it
once it is `#[inline(never)]`, non-generic and never sleeps, and is not boot,
trap entry, context switch, the text writer, the QSBR hooks or the livepatch
code itself.

**Applying.**

1. The bodies are written into `.text.patch_pool` through the one text writer
   (`text_poke`), so kernel text stays read-execute. A word is written through a
   short-lived read-write alias of the frame, mapped for one write and then
   unmapped, after the text page's own entry is checked to be execute and not
   write. Every CPU's TLB is shot down for the alias afterwards. The pool only
   grows.
2. The entry of each function is redirected to its body: one `B` on aarch64; one
   `JAL` at the 4-aligned part of the entry slot on riscv64 (the body must be
   within 1 MiB); on x86_64 the five bytes at the entry go from a `nopl` to a
   `jmp rel32` in three writes (first byte `int3`, then the other four, then the
   first byte), each followed by a serialising IPI, and a CPU that fetches the
   site in between takes the breakpoint, where `bp_resume` hands it the address to
   continue at. A failure unwinds the entries already redirected, and the entries
   of an apply are claimed in the patch table before any byte is written. An
   entry the unwind cannot put back still jumps to its body: the apply is
   refused as `UndoStuck`, its bodies stay in the pool and its entries stay
   claimed.
3. One bounded QSBR grace (`LIVEPATCH_GRACE_MS`): when it ends no CPU is inside an
   old body. A miss is recorded as `GraceMissed` and is not undone. No CPU is
   stopped.

**There is no revert.** Nothing persists across a reboot; the signed rows are
applied again at boot from `/fat/PATCH/`, so a cold boot with the volume removed
runs the image as built. A blob larger than `LIVEPATCH_MAX_BLOB_KIB` is refused.

Every apply and refusal is a `Rule::Livepatch` decision record: the subject is
the row (or `u32::MAX` when no row named the blob) and the numbers are the first
eight bytes of the blob's SHA-256, the entry of the first function and the
`Reason` code.

## Service update by endpoint handover

Source: `kernel/src/drv_supervisor.rs` (`swap`),
`crates/core/ipc/src/endpoint.rs` (section "Live update"),
`crates/core/sched/src/supervisor.rs`, `crates/core/recovery/src/lib.rs`
(`cmd_swap`).

A supervised ring-3 server can be replaced by a new instance of its image
without draining its endpoints. Every capability, queued call and handle stays
valid, because the endpoints change server rather than being recreated: no new
generation is issued.

The request is the recovery console's `swap <image path>`
(`sup_request_swap`), served by the kernel's supervisor task. It is built only
with Kconfig `DRIVER_SWAP` (off by default); without it the console answers that
the image was built without it. The sequence:

1. **Open.** `endpoint_swap_open(old)` lets every *named* endpoint the old server
   serves accept a `READ` grant for a successor from the signed topology without
   making it the server.
2. **Create the successor** from the same signed row (`spawn_path_hooked`). It runs
   beside the instance it replaces, one past the row's `instances`
   (`row_gate::Seat::Successor`): the boot admission of a `DRIVER_SWAP` kernel keeps
   its memory apart (`live_update_pages`), and until the old server is gone another
   swap, spawn or fork of the row is refused. Its endpoint grants are seeded
   without claiming anything. Before its first instruction it **joins the old server's Domain** (`join_domain`), so both
   have one capability table from then on, and the handle of whatever it makes on
   its way in stays good. Then **begin the handover**
   (`endpoint_handover_begin_all`): new calls queue and wait, nothing is
   delivered. A named endpoint must have been granted to the successor
   (`HandoverError::NotGranted` otherwise); the operation is all-or-none.
3. **Quiesce.** The old server finishes the calls it has in service
   (`endpoint_handover_in_service`). Halfway through `SWAP_LIMIT_MS` the calls
   still in service are handed back to the queue for the successor
   (`endpoint_handover_represent_all`). A reclaim storm of the successor's own
   Domain is waited for before the join. Both waits end by the same limit, counted from the
   start of the swap; past it the swap is given up. Restarts that are due go
   before the next swap, so one waits for one swap at most.
4. **Flip.** `endpoint_rebind_all(old, new)` makes the successor the server of
   every endpoint, refusing while any call is in service. The kernel-memory
   charge of the endpoints moves to the successor's domain first; the identity
   word changes, so resolve-cache entries miss on their own and a task that
   resolved the old server and calls after the flip is refused like any call to an
   endpoint that changed server, not lost. Driver-server slots are handed over
   (`endpoint_handover_begin_all`, `endpoint_handover_represent_all`), and the queued calls' wake goes to the successor.
   The successor is then the supervised task (`sup_swap_flip`).
5. **Stop** the old server, which is no longer supervised. Its exit closes what
   is its own in the shared table: every capability whose handle it was told and
   its successor was not (`crates/core/caps/src/told.rs`). What stays is what
   both name by the same handle, as the seed of their row and whatever one looked
   up that the other had been told; the capabilities of calls that wait; and the
   capability to serve an endpoint, which goes on with the endpoint. An endpoint
   without a name that no other capability names ends with the old server, so one
   made once per life does not add up; one that still has clients, or a call
   queued or in service, is asked about again at the next swap. A successor
   that joined and is stopped takes only its own.

The join (`task_adopt_domain`) wipes the successor's own seeded table: the same
row gave the old server the same handles. The successor must be the sole member of
its original Domain, which ends with the join as an exit ends it: its port
bindings are told (exit code 0) and its path reserve is retired, once the object
rows have moved. Its resident pages are charged once at adoption. MemObj metadata
is separately reserved and checked under the object-table lock, with at most two
attempts to extend the reserve before adoption. A refused reserve or adoption
returns the reserved bytes and leaves object rows where they were; the swap is
given up, with the reason on the console. The budgets of the Domain hold both
servers until the old one ends, and a pledge the old server made holds for its
successor from the first instruction.

Any step before the flip cancels: the old server serves on, its queued calls are
delivered to it, the successor is stopped (`endpoint_swap_cancel`). From the
start of the rebind the death of either task is a death of the driver: both are
stopped, the calls that wait end `PEER_DIED`, later ones answer `Unserved`
(`endpoint_swap_lost`), and the driver is restarted under the same limits as
after any other death, or stays down once they are spent. When both end by
themselves, only the first is charged and the second's names are kept for the
same restart. The successor runs from its release but takes no calls before the
flip, since the queue delivers to no one during a handover.

Refused up front (`sup_swap_refused`): an image that is not a serving spawned
image, a missing actuation gate, and safe mode. The state
between servers is not transferred: the successor starts from its image.

## Application packages

Source: `crates/core/pkg/src`, `userspace/services/pkgd`, `userspace/services/azpkg`,
`crates/core/ota/src/pkg_apply.rs`, `crates/core/pkg/Kconfig.packages`.

Packages live on a volume of their own, the package volume: an azvol volume mounted at `/pkg`
([storage.md](storage.md)). It holds the staged packages, the installer's journal, the stored
indexes, the source rows (`SOURCE.CFG`), the applied programs (`APPS/`) and the restore points.
Kconfig `PKG_VOLUME` turns it on: by default in the desktop and server presets, and off in every
other one, where it has to be turned on to install packages. With it, installing, fetching and
upgrading a package needs three things of a device:

| What | Where it comes from |
|------|---------------------|
| The partition with the GUID `PKG_VOLUME_PARTITION`, holding an azvol volume | The disk `make build` makes, `PKG_VOLUME_MIB` large (`tools/image/mkazvol.py`, `tools/image/make_parted_disk.py --packages`). A disk that a board flashes does not have it: whoever lays that disk out adds it. Neither has the one that the system installer (`INSTALL.ELF`) writes, and it says so at the end: a partition of zeros does not mount, only `mkazvol.py` on the build host makes an empty volume, and the medium carries none for the installer to copy |
| The `[volume.pkg]` row and the installer's write tree on `/pkg` | The built-in topology. A signed topology replaces it and carries both itself; `make build` and `make topo-volume` write them |
| A signer | A `[signer.NAME]` section of the signed topology ([static-topology.md](design/static-topology.md)). The kernel and the installer admit packages against a signed topology only, so a device with none installs no package. A development build (`BUILD_TYPE_DEV`, TEST topology key) names the TEST key (`test_pub.bin` of the build host's key directory, never in the repository) as `[signer.test]` in its built-in topology, with no warrant. For QEMU, `make build` signs that topology with the TEST key and puts it on the system volume, so its disk installs packages the TEST key signed; `make topo-volume` does it to another image; every other build, a development one with a fleet's topology key included, refuses a topology that names that key, under any name. A build made without that file cannot tell the key: a release build then fails, and any other admits no signer |

Ten machines made from one disk have the same GUID and each opens its own: with a copy of the boot
disk beside it, the boot disk's partition is the one ([storage.md](storage.md)). A machine that boots
from another disk and finds two opens neither.

Without the volume, because the option is off or the disk has no such partition, the machine boots
as it does without packages, says on the console that the volume is not mounted when its topology
declares it, and the installer answers `refused: no package volume mounted at /pkg`. A device whose signed topology names
no signer answers `refused: no signer (..)`, and one that names others `refused: signer`. A volume that
fails is named by the part that failed (`refused: volume: the journal could not be written`), and a signed
topology that is not taken by its reason (`refused: no signed topology: its signature does not verify`). The
whole-system update (above) does not need it. With the volume declared, the boot says whose packages
it admits: none (`the built-in topology admits no package`, or `the signed topology names no package
signer`), or how many signers, and whether the TEST key is one of them.

A package (`.azpkg`, built by `tools/image/azpkg.py`) is images plus the topology rows
they ask for, signed by a signer the signed topology names. `azpkg install FILE`
(or `azpkg fetch`) has `PKGD.ELF` verify and admit it and stage it as
`XXXXXXXX.AZP` on its native volume with a journal record; nothing it decides is
trusted by the kernel. At the next boot, before the topology is published,
`pkg_apply` verifies and admits every staged package again, merges its rows into
the candidate topology and writes its programs to `APPS/` after a snapshot of the
volume. That boot is a trial judged by the same attempt count as an A/B slot:
confirmed, or rolled back to the snapshot with the packages removed and a
`package-install` refusal on record. The rollback comes at the slot's last attempt and not after it: that boot
runs without the packages and can be confirmed, where the next one would be in safe mode. The trial is confirmed only by a boot that
BOOTMETA's confirmed-boot counter `good` records as good; an orderly reboot before
the boot-good mark leaves it pending. A trial begins only at a boot with no unconfirmed one before it: after a power cut or
a crash, and in the safe mode that follows failed boots, a new package waits, the console says so, and it is applied at the first start after a confirmed boot.
A system on trial (the slot that runs is not `last_good`) takes no package away, so the one it may be rolled back to finds
them all: it merges the packages it admits, records its refusals, and leaves the programs, the staged files, the upgrades in
flight and a package trial as they are. It applies no new package either. The first boot of a confirmed system does. A rollback
the volume fails leaves a refusal on record (step 21, detail 7) and is tried again at the next boot. A boot whose
topology declares the package volume and that gets nothing from it (it does not open, or its state
does not read), while the boot record says a confirmed boot had packages, says how many it
lacks on the console and leaves a `package-install` refusal on record (step 21, detail 5). A slot on
trial is not confirmed then if the last confirmed boot ran with them, and the rollback returns to it;
if that boot already went without them (`pkg_out`), the new slot is judged like any other, so a disk
lost for good does not stop the updates. A slot confirmed before is confirmed again without
them: no other slot has the missing disk, and held it would end in safe mode. A volume that opens
with fewer packages than the record, blank or with a file gone, and whose journal holds no removal since,
is said and recorded too (detail 6) and holds nothing. The number stays in the record until as many are
there again, the journal has the removal of those that are not, or the topology stops declaring the volume. A package with an image named like a deferred
topology row (`install = "deferred"`) is refused (`deferred filler`, step 28) when its
signer or that image's SHA-256 is not what the row's `filled_by` names. An image that runs
under the row of such an image (`row`, below) is asked the same: a pin on a SHA-256 admits those
bytes alone, a pin on a signer the signer's whole set. A package that
passes brings a row of that name, which takes the deferred row's place (same index, so the
manager's table and its launch grant stay), provided the row restates what the deferred
row declares (its `restart`, `timer_slack`, wake sources and `wake_closure` included: an
equal source is restated, a new one refused) and asks for no more grants, imports, names,
instances or frames per instance than it; a refusal or
a rollback puts the deferred row back, and a boot without the package finds it deferred
again. The signer's ceiling and the topology's whole admission apply to the filled row as
to any other. A package that only fills adds no row: the apply and its console line count the
rows it filled with the rows it appended, and `pkg admit` and `pkg install` name the first
row filled. The limits are Kconfig `PKG_MAX_KB`,
`PKG_META_MAX_KB`, `PKG_MAX_IMAGES`, `PKG_MAX_STAGED`, `PKG_MAX_API` and
`PKG_SNAPSHOTS_KEPT`; `PKG_INDEX_MAX_ENTRIES` and `PKG_SEC_FLOOR_ENFORCE` (what is out of
date and what may no longer launch: `azpkg outdated`, `azpkg upgrade`, `Documentation/services.md`);
`PKG_FETCH_TFTP` (development builds only) lets `azpkg fetch`
use a TFTP source. The signature and admission rules are "Packages" in
[security.md](security.md); the commands are under `pkgd` in
[services.md](services.md).

One row may cover several images of the package. From metadata minor 1 an
`[image.NAME]` section may carry `row = "LEADER.ELF"`: the image runs under the row of
that other image, which has no `row` itself. The package then carries one row per
leading image, and every image has a row in the same package: a name that no leading
image of the package carries is refused (`metadata` or `rows and images`, steps 5 and 12). The
signer's ceilings, the neverallow rules and the other row checks judge that one row, so a set
never holds more than its row. One SHA-256 may not stand under two rows, nor twice under one
with other `syscalls` or `ops`. A program with no row of its own still has a file in `APPS/`:
the installer and the boot refuse a package that would write one over another package's
(`binding`), also while that package waits for its upgrade. The installer refuses the same way a
package whose digests could not be bound beside those already staged; it cannot tell a shipped
program by its digest, so it takes only one package that carries it. A manifest
whose version is below the security floor the device remembers for its name under the
signer is refused (`upgrade`, `BelowFloor`, step 23); a version with no order cannot show
it meets one. The key `revokes` is reserved in the metadata and refused until it has a
meaning.

At each boot the kernel binds the SHA-256 of every program of a set to the set's row, and an exec
finds the row by the bytes it loaded, never by the path it was given or a manifest read again.
The three ways into a row agree: `SYS_SPAWN_EX`, the Linux `execve` and the autorun loader give any
program of the set the row's frame budget, scheduling, CPU share and `nodump`, the
calls its own metadata left it, and its own SHA-256 as the measurement of its Domain. Its
capabilities are the row's too, but for autorun, which seeds the `autorun` row's (of those, only the
interfaces the set's row lists). A launch
grant on the row or on the package starts any program of the set; one on the file name of a
program with no row of its own starts nothing. A process that replaces itself with another
program of its own row needs no grant and keeps only the calls both have
(`seccomp::narrow_to_image`). Bytes no applied package carries have no row to start under. The
autorun loader starts neither a program of a package below its security floor nor one whose row
serves an endpoint, whatever the file is called.

## Device firmware update

Reserved: no code implements this contract, and no driver passes a firmware command to its device today. NVMe firmware download and commit and UEFI capsules are its two first users, so both go through the same rules.

| Rule | Held by |
|---|---|
| The blob is an `RSIG` of its own kind, with its own domain tag and a key role of its own. `fw_version` is the device firmware's rollback epoch. `RsigKind` has no such kind, and the package object kind `firmware` is refused as reserved. | reserved; `pkg-tests` `object_section_needs_known_kind` holds the refusal |
| Authority is a capability for the target device with a firmware right. The signature authenticates the blob and grants nothing; a package row or a driver match grants nothing either. | reserved |
| An update has two steps. The stage writes the image to the device or to the platform's capsule store and activates nothing. The commit is a separate request that names the staged image and ends in an activation at the next controller reset or boot. | reserved |
| Rollback state is a floor per device, raised only after the device reports the new revision following its activation. A blob below the floor is refused whatever its signature. | reserved; the floor store is BOOTMETA's, as for module floors below |
| Every stage, commit, refusal and floor change leaves a decision record. | reserved |
| Default closed: the NVMe driver builds no Firmware Image Download (`0x11`) or Firmware Commit (`0x10`) command, its admin queue is private to bring-up, and no interface gives a caller a raw admin command. | `nvme-tests` `admin_set_has_no_firmware`, `bring_up_uses_listed_admin` |

A UEFI capsule additionally carries the platform's own signature, which the platform firmware checks; the contract does not replace it. The NVMe controller likewise applies its own image checks. The kernel's check runs first and a refusal there never reaches the device.

## The release's TPM approval

Source: `tools/sign/tpm_approval.py`, `crates/drivers/tpm/src/approval.rs`,
`kernel/src/boot/tpm.rs`, Kconfig `KEYSTORE_TPM_NV_AUTHORIZE`,
`KEYSTORE_TPM_POLICY_KEY`, `KEYSTORE_TPM_BOOT_CODE`.

With `KEYSTORE_TPM_NV_AUTHORIZE` the TPM opens the keystore root only for a
kernel the release key approved. The approval is the file `KERN_<slot>.TPL`
beside the kernel, with two signatures of one P-256 key: one over the TPM policy
"the kernel stage PCR holds this image", one over the list of loaders the
release may start from, bound to the same image. This key is not the update key
of `KERN_<slot>.SIG`: a TPM has no Ed25519.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `TPOL` |
| 4 | 2 | Version, 2. A kernel takes no other |
| 6 | 2 | Number of loaders, 1 to 8 |
| 8 | 4 | Epoch, `0xFFFFFFFF`: none. The kernel and the tool take no other |
| 12 | 32 | Image id of the kernel (`tools/sign/image_id.py`) |
| 44 | 64 | Signature of the policy, r then s |
| 108 | 64 | Signature of the loaders, r then s |
| 172 | 32 each | Authenticode SHA-256 of a loader |

The tool takes the image id from the kernel ELF and each digest from the EFI
application itself. It has no option for a digest and none for a private key: it
writes what has to be signed, and refuses a signature that is not the release
key's. The only private key it opens is this tree's TEST key.

**Once, on the machine that keeps the key.** Make the key and print its public
half. The private file never leaves that machine.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out release-tpm.priv
openssl pkey -in release-tpm.priv -pubout -out release-tpm.pub
```

On the build machine, `python3 tools/sign/tpm_approval.py pubkey release-tpm.pub`
prints the 128 digits of `KEYSTORE_TPM_POLICY_KEY`.

**For each release.**

1. `make build`. With no approval for this kernel it stops, prints the kernel's
   id and the digest of each loader, and leaves two files in
   `$AZOS_OUT/build/tpm-approval/`: `policy.msg` and `loaders.msg`. A machine that
   starts through a shim or another boot manager names it with
   `TPM_LOADERS=shimx64.efi`.
2. Take the two files to the machine with the key and sign each:

   ```sh
   openssl dgst -sha256 -sign release-tpm.priv -out policy.sig policy.msg
   openssl dgst -sha256 -sign release-tpm.priv -out loaders.sig loaders.msg
   ```

   A key in a token or an HSM signs the same way: ECDSA P-256 with SHA-256 over
   the file, DER output.
3. Back on the build machine, put them together. A signature by another key, or
   the two swapped, is refused.

   ```sh
   python3 tools/sign/tpm_approval.py assemble $AZOS_OUT/build/tpm-approval \
       --policy-sig policy.sig --loaders-sig loaders.sig -o release.tpl
   ```
4. `make build TPM_APPROVAL=release.tpl`. The build checks the approval against
   the kernel and the loaders it has just made and copies it to the volume as
   `KERN_A.TPL`. A loader missing from the list, one more than the build has, an
   approval of another kernel or of an earlier version stops it.

`TPM_APPROVAL=none` makes an image without one, and says that its kernel refuses
the TPM root. `tpm_approval.py check` verifies a finished file against a kernel
and its loaders at any time.

A development build whose `KEYSTORE_TPM_POLICY_KEY` is the TEST key
(`tpm_approval.py pubkey --test`) is signed by the build itself. A release build
with that key is refused.

The build writes slot A's approval. An update set carries none: the kernel an
update puts in slot B has the TPM root once its own approval is on the volume as
`KERN_B.TPL`.

## Rollback floor and its backends

Source: `crates/core/ota/src/floor.rs`, `crates/core/ota/src/pure.rs`,
`kernel/src/boot/tpm.rs`, `crates/drivers/tpm/src/tpm.rs`, Kconfig
`OTA_FLOOR_BOOTMETA`, `OTA_FLOOR_TPM_NV`.

Two floors keep updates from going backwards: `min_fw_version` (the kernel's
authenticated version) and `min_sec_epoch` (the whole system's epoch). A
manifest or blob below the floor is refused whatever its signature. A
kernel-only image is held to `min_fw_version` by its signed version (a build without
`SECURE_BOOT_ENFORCED` also installs unsigned images, which the header version gates). The floors only advance when a
boot is confirmed, and they advance to the confirmed slot's own signed values:
the authenticated version (0 for a slot installed unverified) and the slot's
epoch (`ota_confirmed_epoch`), which BOOTMETA records and the boot accepts only
when the signed marker in the slot's set directory carries it (otherwise the
boot is never confirmed). Because the version in the kernel signature is the one signed
into the manifest, a sender cannot claim a higher version for an old image to
pin the floor.

The epoch floor is held in BOOTMETA on the FAT volume; a **backend** holds the
same number where the volume cannot reach it. The choice is Kconfig
`OTA_FLOOR_BOOTMETA` (the volume only) or `OTA_FLOOR_TPM_NV`:

| Backend | Where the floor is held | Behaviour |
|---------|------------------------|-----------|
| `OTA_FLOOR_BOOTMETA` | The `min_sec_epoch` field of the BOOTMETA records | The floor in force is BOOTMETA's |
| `OTA_FLOOR_TPM_NV` | BOOTMETA and an 8-byte TPM NV bit field | The floor in force is the higher of the two |

`OTA_FLOOR_BOOTMETA` is the default. The record has a CRC and a sequence number
and no secret, and the volume can be exported over USB mass storage, so whoever
can write the volume can write an older record back and lower the floor; only
the signature check is left then. `OTA_FLOOR_TPM_NV` needs a TPM and closes
that, for this floor as a number and for the others through the anchor below.

The policy is in `floor.rs`, all of it pure:

- **Read side.** `lift(stored)` returns the higher of BOOTMETA's value and the
  backend's. The backend's value is read once, when the backend is installed, so
  reads cost nothing at run time and never wait on the hardware. The floor in
  force is never below the backend's.
- **Write side.** The floor is raised at one point only, the boot confirmation
  (`floor::commit`). The backend is asked only for a value above the one it
  holds; a failed raise is counted (`raise_failures`) and retried at the next
  confirmation, and BOOTMETA's floor holds meanwhile.
- **Only upward**, twice: `commit` never asks for a value at or below the known
  one, and the TPM driver reads before it writes and reads the floor back
  after (`Sealed::floor_raise`).
- **The value is the one the boot verified.** `commit` is given the epoch the
  running slot passed the boot signature and floor check with
  (`ota_retain_verified_epoch`), not BOOTMETA read again at confirmation and not
  its `min_sec_epoch`. A boot whose check did not pass hands the hardware no raise.
- With no TPM found, no loader measurement in the bound PCRs, or a TPM that
  fails to provision or read, the backend is not installed and BOOTMETA's floor
  holds alone; the boot says so. What else happens is an option for each case, and
  its default follows the `SECURITY` posture:

| Case | Kconfig | General | Hardened | Separation static | Confidential |
|------|---------|---------|----------|-------------------|--------------|
| No TPM answers, in a build that uses one | `TPM_ABSENT` | go on | go on | recorded (`hardening-fallback` subject 24) | recorded, no update taken |
| A TPM answers and a floor index cannot be read, or is gone | `OTA_FLOOR_UNREADABLE` | recorded (subject 25) and said on the screen | the same, no update taken before a person says yes | recorded, only the recovery system starts | recorded, only the recovery system starts |

  The lost floor is told for a minute on the trusted screen, or on the board's serial line where there is none
  (`kernel/src/boot/floor_loss.rs`).

  **A person's yes.** Once the signature of an update is verified, and before it is installed, a question on the trusted
  screen names it and its version (for a key record, its number in the chain). The yes is a code, typed with Ctrl and Alt
  held on an accepted keyboard, which no program sees. It is for that update alone, which is then sent again and judged by
  BOOTMETA's floor, and it ends when the update is installed, at the next question answered with a yes, or with the start. The
  record of it (subject 25, admitted) says what was allowed (1 a kernel, 2 a system, 3 a key record) and its version. An
  image without a valid signature is refused and asks nobody. After a no the next such question waits a minute, and longer
  after each further no; an installer's question for a disk has a wait of its own. A machine without such a
  screen or keyboard, or whose entropy pool is not seeded, takes no update until a boot reads the floor.

  **A floor that is gone.** An index the TPM does not have is defined without a word only on a new volume, one whose
  boot record counts no confirmed boot (`good`, `tpm::settle_floors`) and holds no floor above zero: a machine whose slot
  nobody names never confirms one. A first start whose TPM did not answer leaves it a new one until it is confirmed, and the
  record that recovery repairs never is. An image shipped with a key chain writes the chain's floors at its first start, so
  if the TPM did not answer in that one the next start that reads the TPM asks as below, once; a start that ends for its floor
  writes none and leaves nothing to ask. On any other the TPM was cleared or exchanged, or
  somebody undefined the index, and so it is when a part of a floor is undefined: it counts as a floor that cannot be read,
  and is recorded (subject 4, second number 3 or 1). A General build says so, defines the index and goes on. Where the
  build asks a person, the index stays undefined at every start until one says yes to a question of the kernel's own (subject 25,
  admitted, number 4), which says that older signed versions may pass until the floor rises. The floor then begins at what is
  left of it and rises at once to what the running system was verified with; the volume's floor holds beside it. A build that does not start is repaired from the recovery system in the
  same way, and `ota rollback` goes back from there. A system that first turns `OTA_FLOOR_TPM_NV` on over an
  older one meets the same question. A Hardened machine that has no trusted screen, no keyboard or no seed has nobody to
  ask: if its TPM did not answer in the first start and that start was confirmed, it takes no update until it is reinstalled.

  What stays undetected: a TPM that was cleared together with a disk that was wiped or written back as it left the
  factory. Nothing is left that remembers a floor, and the machine is a new one. An index somebody undefined and defined
  again with the same policy, at zero, is not told from one that never rose either.

  **No start.** A read that fails for a cause that may pass is made three times. If the floor is still not known the
  kernel ends the start before the network and the first program (`ota_leave_without_floor`). Where the loader names the
  slot it loaded:

  1. the machine restarts once, and the floor is read again;
  2. a slot on trial then goes back to the last confirmed one, under the checks of `ota rollback`. That system says once, on
     the trusted screen or the serial line, that the update was undone and why, and records it (subject 25, second number 1);
  3. a confirmed slot leaves for the recovery slot, if that verifies.

  `boot_count` counts the restart, so there is one, and a loader that could not start the slot it was given is
  not asked again. A start that then stops is no crash, and its count is taken back: however many there were, the machine
  starts and is confirmed once the TPM answers. A volume that did not take the correction is named in the log. Elsewhere, an EFI application that carries its kernel among them, the machine stops and the screen says
  what to do: start it again, and if that does not help, reinstall, or start the recovery system where there is one and
  update from there. The build makes none for an EFI application that carries its kernel: there it is a reinstall. Recovery
  takes an update after a person's yes, or none where `TPM_ABSENT_REFUSE` is set and the TPM is gone.

  A floor that needs a session, and a boot with no seed for one, is not a lost floor: the first start after an update of
  the loader or the kernel is such a boot when its sources are slow. It waits for the seed before the floor is read,
  `ENTROPY_UNSEEDED_WAIT_MS` and then a minute more (`seed_policy::wait_in_steps`). The CPU, credited jitter and a TPM whose
  bytes count (on the chip, or with `TPM_BUS_TRUSTED`) are asked again meanwhile. The bytes of a TPM on a board bus do not
  end the wait: who listens there would know the key of the session. With no seed after that the steps above apply except
  the third, since recovery would read it no better. Where they leave nothing to start, the machine says that it waits,
  keeps asking, and starts again once it has a seed that the disk keeps for the next start. Without that the next start would
  wait as long: it stops there and says so. With `ENTROPY_UNSEEDED_HOLD` a person at the machine may open safe mode meanwhile ([security.md](security.md)), which takes no update
  where the floor could not be read. It never goes on without the floor.

  "No update taken" lasts for that boot (`floor::OnLoss`): the system switch answers
  `Denied`, the kernel-only receive refuses before it writes (or, where a person may allow it, before it touches the
  slot), and a record of the key set is refused. What is installed keeps running, confirming a boot and
  `ota rollback` work as before, and packages and live patches are judged by
  BOOTMETA's floor. The second case includes an image that declares a measured
  chain (`KEYSTORE_TPM_CHAIN`) and finds PCR 4 without a measurement; a build that
  declares none has no TPM floor and nothing to lose. A machine whose TPM is gone
  (unplugged, held in reset) gets the stronger answer of the two rows when its image keeps
  a floor in the TPM and declares the chain: such an image knows it had one.

The NV index (`0x01500001`) is a `TPM_NT_BITS` one, defined once per TPM: floor
`n` is bit `n - 1`, set with `NV_SetBits`, so the TPM refuses to lower the
index's value and a raise is one command whatever the jump. The index is in the
owner hierarchy with an empty auth value and the attributes `POLICYWRITE`,
`AUTHREAD` and `NO_DA`. Its only write path is a policy: `PolicyCommandCode`
(`NV_SetBits`), then `PolicyPCR` over the board PCRs of the TPM root (Kconfig
`KEYSTORE_TPM_NV_PCRS`). The kernel defines it only when PCR 4 is among those
PCRs, the loader extended it and the image declares a measured boot chain
(Kconfig `KEYSTORE_TPM_CHAIN`, as for the TPM root); otherwise no index exists,
the boot records `hardening-fallback` subject 11, and BOOTMETA's floor holds
alone. An index with
any other definition, such as a password index of an earlier build, is not
ours: the boot reports it, never uses or undefines it, and BOOTMETA's floor
holds alone. An index of ours bound to other PCR values is taken over (below). An index that platform provisioning
defined before the OS runs, with exactly this definition, is adopted and
reported "(undeletable)" (the board integration material has the procedure; the
property is in "Sealed security log" in [security.md](security.md)). One
index holds floors up to 64. A higher one continues in further indexes with the
same definition, `0x01500011` to `0x01500013` for this floor (and `0x01500051`,
`0x01500061`, `0x01500071` onward for the key set's): each is defined and marked
as opened before the one below it fills up. A full index with none after it, one
that lacks the mark, or one that is not full below another that holds levels, means that
somebody undefined an index: the boot records it (`hardening-fallback` subject 4, second
number 1). The highest level the remaining indexes prove is then the TPM's floor, a
lower bound of what it was, and the boot says so and does what `OTA_FLOOR_UNREADABLE` says. The way back is a person's
yes where the build asks for one, and the first raise in a General build: a
confirmed boot of an image with a higher epoch, or a longer key chain, defines and marks
what is missing, fills what is below and raises the floor (`Sealed::floor_reopen`). A
floor that reached 64 in a build with one index continues the same way. A floor of 64
or less is in one index, and undefining that one leaves nothing that contradicts it: it
reads as zero, which is why the boot calls an owner-hierarchy floor advisory. The kernel defines the further indexes in the owner hierarchy: with only
the first one provisioned undeletable, the part of the floor above 64 is no
stronger than an owner index. The floor tops out at 253 (`FLOOR_MAX`; a higher
epoch is refused, not wrapped), and
`sign_ota.py bundle` refuses to sign an `--epoch` above it when the `.config`
has `OTA_FLOOR_TPM_NV` (`--kconfig`, default `$KCONFIG_CONFIG`, then `.config`).

What the TPM floor does not cover:

- Who can still write while the bound PCRs hold their values: the running
  kernel, a device on the TPM's bus (it sends its own `PolicyCommandCode` and
  `PolicyPCR` and can set the floor to `FLOOR_MAX`, which refuses every image
  below it), and, with the default mask `0x80` (firmware PCR only), any OS
  signed under the same Secure Boot authority. That denies updates but is
  recoverable (undefine the floor's indexes with the owner auth, reboot, and say yes where the build asks) and it cannot lower the
  floor.
- The kernel reads the bound PCRs with an unauthenticated `PCR_Read` when it
  defines the indexes, so a device on the bus at that moment chooses the values
  the policy binds to.
- The index is in the owner hierarchy and the owner auth is empty: whoever sends
  owner commands can undefine it and define it again at zero. The TPM floor is
  a second home beside BOOTMETA's, never the only one: the boot says "ADVISORY"
  and records `hardening-fallback` subject 4 unless it adopted a
  platform-provisioned index.
- Any change to a bound PCR leaves the index with a policy for the old values.
  With `KEYSTORE_TPM_CHAIN` a kernel update changes PCR 4 on every board whose
  loader measures the kernel image, so this is every update. The floor indexes are
  carried over, every index of a floor, the highest first (`Sealed::floor_carry_banks`): the
  boot reads the old index under the salted session, writes its bits into a spare one bound to
  the current values (the index's number plus `0x100`), reads it back, and only then undefines
  the old index, defines it again, sets the same bits and drops the spare one. A power cut at any
  step leaves an index that holds the level, and the next boot, of whichever kernel,
  goes by the higher of the two and ends the move. A boot with no seeded entropy pool cannot
  end it: a spare index it finds makes the floor one that was not read. An index the kernel cannot undefine,
  made undeletable by platform provisioning or behind an owner password, is still
  readable: its level holds for good and nothing raises it further, and the boot records
  that (`hardening-fallback` subject 4, second number 2). Later raises
  are then in BOOTMETA alone, so integration material should not provision these
  indexes undeletable on a board whose loader or kernel PCRs move. The floors' anchor holds a hash, which
  no command sets, so it is not carried over: it is bound again over the same floors
  ("Floors in files, and their anchor" below). The security log's anchor and counter stay behind: the log records
  `binding-changed` at every boot until somebody undefines `0x01500003` and `0x01500004`
  with the owner auth (`tpm2_nvundefine -C o <index>`) and reboots.
- With no loader measurement in the bound PCRs, or no declared measured chain
  (QEMU, boards whose firmware does not measure the loader) no TPM floor exists.
- The TPM's answer to `NV_SetBits` under a policy session is not authenticated,
  so the kernel reads the floor back and counts a raise that did not end
  exactly at the requested epoch as failed. The read goes under the salted
  session; while the entropy pool is unseeded (`hardening-fallback` subject 8)
  commands use password authorization and the read-back is not authenticated
  either. A second session that only authenticates needs the audit attribute;
  swtpm accepts it, and the kernel does not rely on it.
- A later option binds the floor to the release signing key (`PolicyAuthorize`)
  instead of the loader's PCRs, and then no index is carried over.

With `KEY_ROTATION` the backend also holds the key set's floors (`min_key_epoch`,
`min_mod_key_epoch`, `min_key_seq`), each in its own bit field index (`0x01500005` to
`0x01500007`, `key_floor.rs`). The replay takes the higher of each and BOOTMETA's
(`trust::replay_held`): a BOOTMETA written back with lower floors brings no retired key
back, and a chain shorter than the TPM's sequence is cut. The TPM is raised only to floors
the chain proves (the replay before BOOTMETA's values are applied, or the record just
applied), never to a value BOOTMETA alone claims. A record that would leave a floor above 64
is refused (`Epoch`), and `keyset_record.py` refuses such an `--epoch` or `--seq` when the
`.config` has `OTA_FLOOR_TPM_NV`.

### Floors in files, and their anchor

`min_fw_version`, `min_issued` and the module floors do not fit a 64-bit field. With
`OTA_FLOOR_TPM_NV` they are also kept in `/fat/FLOORS.A` and `/fat/FLOORS.B`
(`floor_anchor.rs`), and an NV extend index (`0x01500008`), the **anchor**, vouches for the two
files. Each holds `AZF1`, the value the anchor had before the file was made (32 bytes) and
`name=value` lines, at most 564 bytes in all. A file counts only while the anchor is
`SHA-256(that value || SHA-256(lines))`. The floors in force are the higher of BOOTMETA's and the
file's.

- **A raise** writes the file that is not in force, reads it back, extends the anchor, then writes
  the other file. A cut before the extend leaves the old floors in force, one after it the new
  ones; the boot writes a file left behind again. An extend the TPM refuses puts the first file back. There is one extend for each floor that rises,
  one for all the module floors of a boot-good mark, and none for a boot that raises nothing.
- **What is anchored** is what this boot verified: the version the running slot's signature binds,
  at its confirmation; the issue date of a set, at its switch; the epochs of the modules it started, at the boot-good mark, or at once
  for a module started after it. One BOOTMETA already held is anchored too.
  A floor BOOTMETA alone claims is not anchored, so a forged volume pins nothing in the TPM.
- **Who waits for the TPM.** The boot-good mark runs in `log-flush` and only notes what the TPM
  owes: the epoch floor, `min_fw_version` and the module floors. The `ota-floor` task writes them
  once the mark has let BOOTMETA go (`ota_floor_pass`), so records are never held up by a slow TPM.
  A kernel with no room for that task writes them inside the mark.
  Operator-key confirmation writes the paired disk record and queues any stop-state anchor update
  for `stop-vouch`, which owns the TPM calls for that anchor.
- **Lost floors.** An anchor that was extended with neither file being the one it vouches for (an
  older volume written back, the files deleted, a reflashed card) makes the boot record lost, as above. Only
  `ota bootmeta repair` on the signed recovery slot starts the files again, at the floors the
  recovery image and the BOOTMETA record still show, or the repair of the disk from a recovery medium.
- **After an update of the loader or the kernel** the index is still bound to the old PCR values: it can be
  read, not extended. The boot reads it under the salted session, checks the two files against
  the old value once `/fat` is mounted, and only for files it vouches for binds the anchor to the current
  values: it writes the file that is not in force for an anchor that starts again at zeros, extends a spare index
  (`0x01500108`) by those floors, undefines the old index, defines it again with the same extend, and drops
  the spare one (`Sealed::chain_rebind`). A cut at any step leaves the old value or the new one, and a file for it. Files
  the old value does not vouch for are lost floors, as above, and the repair binds the index. An anchor still at zeros
  vouches for no file: the first raise binds it, not the start.
  When the TPM does not let the index be bound again (an owner password, or an index the platform made
  undeletable), it goes on vouching for the floors it held: they hold, an older volume is refused, updates are
  taken, and the boot records `hardening-fallback` subject 4, second number 2. The TPM is asked first
  (`Sealed::chain_rebindable`), so both files stay as they are and no boot writes one. The next raise or
  boot tries again, and floors raised meanwhile are BOOTMETA's only. If the two files are lost in that state,
  `ota bootmeta repair` cannot start them again: the way back is a copy of either file, a boot of the
  loader and kernel the index is bound to, or whoever holds the password or the platform's authority deleting the index.
- **An anchor that cannot be read** (an index that is not ours, an error of the TPM, no entropy for the salted
  session after an update, though the floors are read after the persisted seed) is a floor index that cannot be read: it is recorded (`hardening-fallback` subject 25)
  and `OTA_FLOOR_UNREADABLE` decides whether that boot goes on and takes updates.
- **No anchor.** With no TPM or no measured loader, BOOTMETA's floors hold alone and no floor file is written.
  Floors raised meanwhile are BOOTMETA's only; when the anchor can be read again the higher of the two holds.
- A name a version does not know is kept in the files by every raise that version makes. An index
  undefined by whoever holds the owner auth is a floor that is gone, as above; once defined again it is at zeros, which
  vouches for no floor. The limits listed for the epoch index hold for this one too.

### Module floors

A native `.az` module has a floor per signed name in BOOTMETA (`azfloor.<NAME>=<epoch>`, `ota_mod_floor`, `ota_raise_mod_floor`), kept only with `BOOT_SLOTS`. The module's `RSIG` `fw_version` is its epoch. Verify refuses an epoch below the floor (`Refusal::Rollback`) and a new name when the store is full (`Refusal::FloorsFull`). With no boot record to read (no boot volume mounted, or a lost BOOTMETA) it refuses every module (`Refusal::FloorUnknown`): a module needs a floor to be judged; `azmod-tests` `rolled_back_module_is_refused` and `ota-tests` `a_module_floor_only_rises`, `a_full_floor_store_refuses` hold this.

The floor is admitted only after the module's entry has returned success: ring 3 confirms the start with `DOMAIN_MODULE_STARTED`, ring 0 from the host. A failed entry leaves the floor as it was, and so does a host that exits before it confirms. An admitted floor is held until the boot-good mark and rises in one BOOTMETA write with the topology and `CONFIG.SIG` floors (`ota_admit_mod_floor`, `ota_commit_mod_floors`, written from `kernel/src/boot/floors.rs`); a boot that never confirms leaves it where it was, and a module admitted after the confirmed boot raises it at once. `ota-tests` `module_floor_waits_boot_good`, `refused_mark_holds_module_floors`, `late_module_raises_at_once` and `held_floors_are_bounded` hold this. A store that could not keep the floor stops the module under `AZ_MODULE_FLOOR_STRICT` (`Refusal::Floor`); otherwise the module runs with a record and a sticky mark. `azmod-tests` `floor_rises_after_the_entry`, `failed_entry_keeps_floor`, `strict_posture_stops_unkept` hold this. The TPM's bit fields hold the update epoch and the key set's floors; the module floors are in `FLOORS.A`/`.B`, which its anchor vouches for ("Floors in files, and their anchor" above), so an older BOOTMETA put back brings none down (`ota-tests` `held_module_floors_reach_the_anchor`). With no anchor BOOTMETA holds them alone.
