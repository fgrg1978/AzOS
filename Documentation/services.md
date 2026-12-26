<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Ring-3 services

The programs under `userspace/services/`: what each one is for, the interface it
serves or calls, and the authority its topology row gives it. For writing a new
program see [sdk.md](sdk.md); for the options that include or start a service see
[config.md](config.md); for the hypervisor monitor in depth see
[virtualization.md](virtualization.md).

## How a service gets its authority

Source: `crates/core/topology/src/builder.rs`, `crates/core/caps/src/seccomp.rs`,
`tools/build/gen_userspace_kconfig.py`.

- **A row, named after the image.** The kernel seeds a spawned image's capabilities from
  the topology row named after it (an upper-case 8.3 name such as `NAMESD.ELF`).
  The built-in topology (`default_minimal` in `crates/core/topology/src/builder.rs`)
  holds the rows below; a signed `CAPS.TOM` writes its own. A row is the program's
  whole authority: spawning another program lends it only the descriptors the spawner
  moves to it.
- **A system-call filter.** Each image has a profile bound to the SHA-256 of its image
  (`IMAGE_PROFILES` in `crates/core/caps/src/seccomp.rs`). Every system call a program
  makes is a `sys::name(..)` call, so `tests/host/seccomp-tests` derives the profile
  from the sources.
- **Endpoints, with split rights.** A service endpoint has a serving half and a calling
  half. `READ` on `endpoint.<name>` claims the endpoint for the server; `WRITE` is the
  right to call it and claims nothing. A grant with `transfer = true` lets the holder
  derive an attenuated copy for another task.
- **Names are not authority.** A task obtains the endpoint of a service through the
  name server (`namesd`): its row lists the names it may import, and the answer is a
  derived call-only capability or a recorded refusal.
- **Started by.** A row with `start = true` is started at boot by `compmgr`, which the
  kernel starts and restarts itself (the one ring-3 image the kernel supervises: a
  supervisor does not supervise itself; without its row, Kconfig `USERSPACE_COMPMGR`, no
  ring-3 row is started). That includes the ring-3 host of a driver that
  moves between hosts at run time (`stateless`, the buzzer): it stays up, and the
  kernel's placement controller only routes calls between that host and the kernel one.
  Which rows exist and which start depends on Kconfig (the third column below).
- **Started on a call.** With Kconfig `LAZY_START`, a best-effort row that serves an
  endpoint may say `start = "lazy"` (CAPS.TOML 1.1): `compmgr` keeps it dormant and
  starts it when something reaches its unserved endpoint, then again after each clean
  exit. The first call, or the name server's lend of a capability to the endpoint (an
  importer's lookup), posts one `PORT_EVENT_LAZY` to the port `compmgr` waits on
  (`PORT_SRC_LAZY`, bound by the manager alone); nothing polls. A call that finds the
  server ending starts it again once its end is seen. A call must be the
  descriptor form with a deadline (`MsgDesc::deadline`): it sleeps until the server claims
  the endpoint and answers `Deadline` (`DeadlineExpired` to a typed client) if the
  deadline passes first; without a deadline it is refused and wakes nothing. The topology
  refuses a lazy row with a scheduling profile or a real-time class, one that serves an
  interface with a `#[once_only]` op, one that serves no endpoint, the manager itself and
  a kernel-hosted or Linux-class row; without the option the word is refused at parse.
- **Image options.** A crate declares the images it builds in `[package.metadata.azos]` of
  its `Cargo.toml`; `tools/build/gen_userspace_kconfig.py` turns them into `make config`
  options.

Rights in the table: `R` read, `W` write, `X` exec, `RW`, and `+transfer` for a grant
that may be lent; on a directory, the letters of its classes ([storage.md](storage.md#directory-capabilities-and-capdir-namespaces)). `ROOT_RO` is a directory capability on `/` with `lr`, the root beneath
which a program opens its files; it names files and changes none. Only the rows the
rule `root-directory-named-rows` lists hold it, each with its reason
([static-topology.md](design/static-topology.md)): `SH.ELF`, `COREUTIL.ELF`,
`TOOLBOX.ELF`, `RG.ELF`, `FD.ELF` and `KIBI.ELF`, which open
the paths a person types, and `autorun`. A topology that grants `/` to another row is
refused. A program can get one file instead: the shell opens the file a command names
and lends it under its place in the command line (`Role::Grant`), as it does with the
package of `azpkg install FILE`. Every other row holds the one directory its program reads, its own
directory (`libsys::fs::own_dir`: the only tree it holds, or the only one that
changes nothing, with the trees it changes beneath it), and opens its files beneath that;
nothing above it is reachable. A row's scratch, `/tmp/<IMAGE>`, is
its own directory on the tmpfs, granted to it alone (Kconfig `SHARED_TMP`
off, the default but on `HWCLASS_EMBEDDED` and without `USERSPACE_COMPMGR`); the
component manager makes it at start and empties it before it starts the row. A volume
that names an autorun program may carry no component manager, so the kernel's loader
makes that program's scratch, and those of the programs it may start, before it runs.
With `SHARED_TMP` the same rows hold `/tmp`, one shared tree. No row opens
another row's scratch: the kernel refuses a path beneath `/tmp/<IMAGE>` reached through
a wider directory (`ROOT_RO` included) unless the caller holds a tree at or beneath
`/tmp` that covers it (its own scratch, or the manager's `/tmp`;
`azos_caps::file_cap::scratch_guarded`).

## Summary

Source: `crates/core/topology/src/builder.rs` (the `*_CAPS` constants and the `push_task` calls of `default_minimal`).

| Image | Directory | Starts | Serves | Calls | Row capabilities |
|---|---|---|---|---|---|
| `COMPMGR.ELF` | `userspace/services/compmgr` | by the kernel, with Kconfig `USERSPACE_COMPMGR` (default y) | nothing | | R+M `MemObj inspect.components`, X on every row it starts, `/tmp` `lcd` (without `SHARED_TMP`: it makes and empties each row's scratch) |
| `NAMESD.ELF` | `userspace/services/namesd` | with the native shell session | `endpoint.names` (`Names`) | | R `endpoint.names`, W+transfer `endpoint.term`, W+transfer `endpoint.vmctl` (with Kconfig `HV`), R+M `MemObj inspect.names` |
| `TERMD.ELF` | `userspace/services/termd` | console program | `endpoint.term` (`Terminal`) | `Login` (behind a console login) | R `endpoint.term`, W `endpoint.login` (with `LOGIND.ELF`'s row), RWM `MemObj input.events` (with a keyboard/mouse driver), RWM `MemObj console.screen` (with `FB_CONSOLE`), RM `MemObj inspect.usb` (with `LOGIND.ELF`'s row and `USB_APPROVE`) |
| `SH.ELF` | `userspace/services/sh` | with `TERMD.ELF`; behind a console login with users enrolled, by `LOGIND.ELF` | nothing | `Terminal`, `Names` | X on the tool images, `/fat` and `/tmp/SH` (its scratch) `lracwdt`, `tasks` view, `/` `lrt` (it resolves every path the user types); imports `term` |
| `TOOLBOX.ELF` | `userspace/services/toolbox` | by the shell | nothing | `sound.0` or `endpoint.audio` (`beep`), `endpoint.input` (`input`), `endpoint.compositor` (`window`), `endpoint.vmctl` (`vm`) | `tasks` view, R `net`, R `clock`, R `sensor.9` and `sensor.11` to `sensor.15` (`sensors`), RW `sound.0` (with Kconfig `DRV_VIRTIO_SND`; or W `endpoint.audio`, lent, with Kconfig `AUDIOD`; under `CONSOLE_LOCKDOWN` only that one, with `CONSOLE_LOGIN_SOUND`, for a person who logged in), W `endpoint.input` (with Kconfig `INPUTD`), W `endpoint.compositor` (with Kconfig `COMPOSITOR`), inspect regions (Kconfig `INSPECT`), `ROOT_RO` (its applets read the files the user names); imports `vmctl` (with Kconfig `HV`) |
| `COREUTIL.ELF` | `userspace/services/coreutil` | by the shell and the SSH server | nothing | nothing | `/fat` and `/tmp/COREUTIL` `lracwd` (its scratch; the scratch alone under `CONSOLE_LOCKDOWN`), `ROOT_RO` (the tools open the paths the user types; `jail` narrows a run); no endpoint, region or task view |
| `EXT4D.ELF` | `userspace/services/ext4d` | by its row (`start`), with Kconfig `FS_EXT4_RING3` | `Dir` and `Node` on `endpoint.ext4` | | `READ` on its partition (`block.gpt.<GUID>`), `READ` and `WRITE` with transfer on `endpoint.ext4`, RW `MemObj fs.share`; see [storage.md](storage.md#ext4-served-from-ring-3) |
| `POWER.ELF` | `userspace/services/power` | by the shell; as `power serve` with Kconfig `POWER_SERVICE_START` | nothing | `power`, `energypolicy` | RW `power`, RW `energypolicy`, R `sensor.9`, X `endpoint.pm-io-gpio`, and `endpoint.pm-monitor-ina` and `endpoint.pm-io-rng` where the INA219 and the virtio-rng drivers have a ring-3 row (the drivers' `DevicePower`) |
| `TRACECTL.ELF` | `userspace/services/tracectl` | by the shell | nothing | `trace` | RW `trace` log, `/fat` `racw` (its own directory: a path it is given must be beneath it) |
| `FLIGHT.ELF`, `BEHAVIOR.ELF`, `CONFIG.ELF`, `OTA.ELF` | `userspace/services/famtools` | by the shell | nothing | `flight`, `behavior`, `config`, `ota` | see [famtools](#famtools); `FLIGHT.ELF` and `BEHAVIOR.ELF` exist only in the robot domain (Kconfig `USE_ROBOT`) |
| `DECISD.ELF` | `userspace/services/decisd` | with Kconfig `DECISION_REFUSALS_DURABLE` or `DECISION_RECORDS_DEV` | `endpoint.decisions` (`Decisions`) | | R `endpoint.decisions`; with Kconfig `INSPECT` and an admin region: `tasks` view, R+M `MemObj inspect.public`, R+M `MemObj inspect.admin`; with `DECISD_SEAL_MARK`: R+M `MemObj klog.sec` |
| `ACPID.ELF` | `userspace/services/acpid` | with Kconfig `X86_ACPI_SERVICE` | `endpoint.acpi` (`Acpi`) | | R `endpoint.acpi`, R+M `MemObj acpi.tables`, RW+M `MemObj acpi.answers`, RW `mmio.acpi:nvs`, RW `ioport.acpi:gpe0`, R `irq.acpi:gpe0`, R `mmio.acpi:pci1f0`, R `mmio.acpi:pci143` |
| `LOGD.ELF` | `userspace/services/logd` | with Kconfig `KLOG` | nothing | | R+M `MemObj klog.ring`, RW+M `MemObj klog.ack` (with `SEC_LOG`), `/fat/LOG` `racw` (its own directory, which the volume carries) |
| `AUDREF.ELF` | `userspace/services/audref` | with Kconfig `USERSPACE_AUDREF` | nothing | | the auditor role; R+M `MemObj klog.sec`, `/fat/AUDIT` `racw` (its own directory) |
| `INPUTD.ELF` | `userspace/services/inputd` | with Kconfig `INPUTD` | `endpoint.input` (`Input`) | | RW+transfer `endpoint.input` (R serves it; W+transfer is the source of its warrants), RWM `MemObj input.focus` |
| `COMPSRV.ELF` | `userspace/services/compositor` | with Kconfig `COMPOSITOR` | `endpoint.compositor` (`Compositor`) | `display.0`, `endpoint.input` (trusted), `endpoint.decisions` | R+W+transfer `endpoint.compositor` (R serves it; W+transfer is the source of its windows' rights), RWX `display.0`, WX `endpoint.input` (the kernel badges it as the trusted surface's), W `endpoint.decisions` (where `DECISD.ELF` runs) |
| `WHY.ELF` | `userspace/services/why` | by the shell | nothing | `endpoint.decisions`, `endpoint.rpc-decisions` | W both, R `entropy`, `/fat` `r` (its own directory: the crash dumps on the volume), R+M `MemObj inspect.public` (Kconfig `INSPECT`, not under `CONSOLE_LOCKDOWN`) |
| `PKGD.ELF` | `userspace/services/pkgd` | every hardware class but embedded, with Kconfig `BOOT_SLOTS` | `endpoint.packages` (`Packages`) | `ota`, a pinned HTTPS source (a TCP socket, by its seccomp profile) | R `endpoint.packages`, `/fat/PKG` `racwd`, R `ota`, R `entropy`, `/fat` `lr` (its own directory: the signed topology it judges a package against; `/fat/PKG` beneath it is the one it changes there), and with Kconfig `PKG_VOLUME` `/pkg` `lracwd`, the package volume |
| `AZPKG.ELF` | `userspace/services/azpkg` | by the shell | nothing | `endpoint.packages` | W `endpoint.packages`, `/fat` `r` (its own directory); the shell lends it the package file the user names, from any folder or volume, and over SSH, where nobody lends it one, the file has to be in `/fat` |
| `RPCSRV.ELF` | `userspace/services/rpcsrv` | with Kconfig `RPC_PEER_NODE` set | `endpoint.rpc-*` proxies | the real endpoints it exports | R `endpoint.rpc-decisions`, W+transfer `endpoint.decisions` (export-only: the kernel's sticky badge), R `entropy`, R `linkkey` (`node_dh` only), R+M `MemObj inspect.rpc` |
| `RPCQUIC.ELF` | `userspace/services/rpcquic` | with Kconfig `RPC_QUIC` | nothing | UDP to `rpcsrv`, QUIC to the peer | R `entropy` |
| `ZENOHD.ELF` | `userspace/services/zenohd` | Kconfig `ZENOH_GW` | Zenoh queryables | `endpoint.decisions` | W+transfer `endpoint.decisions` (export-only), R `entropy` and `linkkey` (`node_dh`, `peer_pk`); `export_decisions = true` |
| `MCPD.ELF` | `userspace/services/mcpd` | Kconfig `MCP_BRIDGE` | MCP tools | `endpoint.decisions` and the endpoints it fronts | W+transfer `endpoint.decisions` (export-only), R `entropy`, R `linkkey` (`node_dh`, `peer_pk`), R+M `MemObj inspect.mcp`; `export_decisions = true` |
| `PTPD.ELF` | `userspace/services/ptpd` | Kconfig `PTPD` | nothing | `clock` | W `clock.ptp`, W `clock.ptp.pinned`, R+M `MemObj inspect.clock`; with `PTPD_NIC_QUEUE`: RW `nicq.eth<N>.0` |
| `SSHD.ELF` | `userspace/services/sshd` | Kconfig `SSHD` (default y in the server preset, n elsewhere); without `CONSOLE_FIRST_USER`, admitted only in a topology with a `[login.NAME]` row | nothing; listens on TCP `SSHD_PORT` | `keys` (the host key's signatures) | R `entropy`, RW `keys` masked to `generate`, `public`, `sign`, `login_report`, `login_grant`, `login_drop` (its decisions, as the kernel's `login` records, and the grant to start a command as the user it let in) and `login_confirm` (an administrator's passphrase for one order), with Kconfig `SSHD_USB_APPROVE` also X and `device_answer` (an administrator's answer about a USB device) and R+M `MemObj inspect.usb`, `/fat` `racw` (its own directory), X `TOOLBOX.ELF`, with Kconfig `SSHD_ADMIN_TOOLS` also X `POWER.ELF`, `OTA.ELF` and `AZPKG.ELF` (started for an administrator alone), R+M `MemObj inspect.logins`; principal `user` |
| `LOGIND.ELF` | `userspace/services/logind` | Kconfig `CONSOLE_LOGIN` (default y outside the development profile, where the native shell is the console program) | `Login` on `endpoint.login` | `TERMD.ELF` calls it | `READ` `endpoint.login`, `EXEC` `keys` masked to `login`, `first_user`, `device_answer` and `login_drop`, launch `SH.ELF`, R+M `MemObj inspect.logins` |
| `AUDIOD.ELF` | `userspace/services/audiod` | Kconfig `AUDIOD` | `endpoint.audio` (`Sound`) | `sound.0` | R `endpoint.audio`, RW `sound.0`, W `time` (the mixer thread's own deadline reservation, Kconfig `AUDIOD_PUMP_*`); the row itself is best effort, its calls served on `azos_srv` |
| `VMMD.ELF` | `userspace/services/vmmd` | wherever the hypervisor core is built (Kconfig `HV`) | `endpoint.vmctl` (`VmCtl`) | `Vm`, `Vcpu` | RX `vm.0`, RWX `vcpu.0.k`, R `endpoint.vmctl`, `/fat/VM` `rw` (its own directory: the disk, the guest kernels, the command line) |
| `MLSRV.ELF` | `userspace/services/infsrv` | by its row (`start`), where Kconfig `USERSPACE_MLSRV` is on; its client is `COMPCLI.ELF` | `Infer`, `Decisions` (its receipts) and the verdict-log lease on `endpoint.infer` | | READ `endpoint.infer`, `WRITE` `memctl`, `/fat` `lr` (its own directory: the policy and the bundles) |
| lxrt | `userspace/services/lxrt` | mapped into each Linux process | the Linux system-call surface | | no row |
| `COMPCLI.ELF`, `REFLEX.ELF` (robot domain only) | `userspace/services/companion_client`, `userspace/services/reflex` | the `autorun` choice | | | `COMPCLI.ELF` `/fat` `r` only (`CONFIG.INI`); `REFLEX.ELF` none; the grant a running one gets is the `autorun` row's, which holds `ROOT_RO` for the conformance and benchmark programs it also hosts |

The interfaces the services share, from `userspace/lib/`:

| Interface | Id | Crate | Ops |
|---|---|---|---|
| `Names` | `0x4E41_4D45` | `userspace/lib/names` | `lookup`, `who_serves` |
| `Terminal` | `0x5445_524D` | `userspace/lib/term` | `size`, `set_size`, `set_mode`, `set_echo`, `set_foreground`, `set_prompt`, `begin_line`, `redraw`, `read_event`, `line_chunk`, `history`, `hangup` |
| `Decisions` | `0x4445_4349` | `userspace/lib/decisions` | `query`, `get`, `sealed`, `resolve` |
| `Login` | `0x4C4F_474E` | `userspace/lib/login` | `state`, `login`, `end`, `first` |
| `Packages` | `0x504B_4753` | `userspace/lib/packages` | `admit`, `install`, `remove`, `installed`, `update`, `fetch`, `fetch_update`, `refresh`, `outdated`, `upgrade` |
| `Input` | `0x494E_5054` | `crates/core/devif/src/input.rs` | `take_focus`, `release`, `trusted`, `status` |
| `Acpi` | `0x4143_5049` | `crates/core/devif/src/acpi.rs` | `next`, `read`, `eval`, `piece`, `notice` |
| `Compositor` | `0x434D_5053` | `userspace/lib/compositor` | `attach`, `detach`, `status` |

## compmgr

Source: `userspace/services/compmgr/src/main.rs`, `userspace/services/compmgr/src/tree.rs`,
`userspace/services/compmgr/src/contracts.rs`.

The component manager is the one row the kernel starts (and restarts, on failure), on every
build whose volume carries it (Kconfig `USERSPACE_COMPMGR`, default y; without its row the
kernel starts no ring-3 row). It reads the signed topology's startable rows from its view region
(`MemObj inspect.components`, granted only to its row; a row whose image is not on the
volume is listed with `start` 0), starts each with `SYS_SPAWN_EX` in dependency order, supervises them, and
writes one console line for every start, restart, clean end, give-up and refusal. A start the
kernel answers with `Again` (the row's reservation waits for what its last life ran ahead of its
rate, [scheduler.md](scheduler.md)) is asked for again after 5 ms, then after as long as it has
waited, and spends no restart; after one cooldown it is a refusal like another. Its row
holds `EXEC` on each image it starts and names that grant by handle (`domain::launch_for` on the
row's image), because `SYS_SPAWN_EX` takes a launch grant on the image whoever the caller is (for a row an applied package brought, the boot adds that grant
to the manager's row once the package is admitted, and records it as a decision); a child holds what its own row grants: the manager lends it
no handle or environment, only the console on descriptors 1 and 2 (`request.rs`), and a
child dies with the manager. The kernel gives
the console program the console when the manager starts it (arguments, descriptors 0-2,
console input for a Linux program), so the manager knows nothing of it.

There is no `depends_on` key in the topology: a dependency is a consequence of authority.
A component depends on every listed component that serves an endpoint it needs, and the
start order is the view's order moved only as far as the dependencies require. Components
on a cycle are reported as blocked and not started. The restart strategy follows the IDL
failure contract of the interface a component serves (the strongest `#[on_failure(..)]`
among its ops, `contracts.rs`), with a restart intensity limit. The decisions are the
pure `tree.rs`; `main.rs` is the loop around them.

## namesd and termd

Source: `userspace/services/namesd/src/main.rs`, `userspace/services/namesd/src/service.rs`,
`userspace/lib/names/src/lib.rs`, `userspace/services/termd/src/main.rs`,
`userspace/services/termd/src/disc.rs`, `userspace/services/termd/src/edit.rs`,
`userspace/lib/term/src/lib.rs`.

`namesd` is the name server. Its row is the whole name space: it serves `endpoint.names`
and holds the lendable calling capability on the endpoints it may lend (`endpoint.term`,
and `endpoint.vmctl` where the monitor's row exists). `Names::lookup` returns, for a name the caller's row imports, a derived
capability with the call right only (not `DUP`, so the borrower cannot pass it on),
expiring after `NAMES_LEND_TTL_MS` (a lapsed handle is refused and the borrower asks
again; 0, the embedded default, sets no deadline: the loan lives as long as the server's
own capability). For any other name nothing is lent and the server records the refusal.
`Names::who_serves` returns the name of the task serving an endpoint, or zero. The caller
is identified by the badge the kernel stamped from its row. It reads the rows' imports and
the pool index of each endpoint it holds from its view region (`MemObj inspect.names`).

`termd` is the terminal server and the console program of the native shell session. It
owns the console's input (claimed with `LOG_CONSOLE_WAIT`), runs the line discipline
(cooked editing, echo, history, Ctrl-C as a typed event) and serves the `Terminal` object
to one client, the shell, on `endpoint.term`. Both servers are request-driven: accept,
dispatch, reply.

`termd` is also the console's input consumer, as gpm is on a Linux console
(`keys.rs`, `mouse.rs`, `input.rs`). The kernel's input drivers (PS/2 on x86_64,
virtio-input on all three ISAs, and USB HID keyboards and mice, `kernel/src/boot/usb_hid.rs`,
into the ring the first two make) publish every event the console has no byte for into one
ring, in one word format (`crates/drivers/input/wire`): arrows, F-keys, Home/End,
PgUp/PgDn, Ins/Del, the modifier keys, mouse buttons, axes and wheel. The ring is a
kernel-owned memory object that the row grants as `MemObj input.events` (`READ|WRITE|MAP`,
no `DUP`); `termd` maps it and drains it with loads and stores, no call per event. One
task cannot wait on the UART and on a ring at once, so the console wait is also the wait
for the ring: `termd` announces on the ring's consumer flag before it sleeps in
`LOG_CONSOLE_WAIT`, and the driver whose event finds the flag set nudges that wait
(`uart::rx_nudge`) and wakes the parked reader as it does for a byte; the wait returns 0
bytes early and `termd` drains the ring. No timer: an idle prompt sleeps until a byte, an
event or the caller's deadline. The producer also counts the events it drops on a full
ring in the region (`DROPS_OFFSET`); when the count moves and the ring is drained, `termd`
lets go of the modifiers and buttons it was tracking, since a dropped release would leave
them stuck. While the console's input is lent to a Linux job the wait is timer-only, so
events are acted on at the caller's next call.

* **Keys** become the xterm sequences the line editor and a raw client read: `ESC [ A`,
  `ESC [ 1 ; 5 C` with modifiers, `ESC [ 3 ~`, `ESC O P`.
* **The mouse** needs the screen. With `FB_CONSOLE` the framebuffer console publishes the
  text on the screen, `FB_CONSOLE_SCROLLBACK` lines of scrollback and the mouse modes
  programs set (`ESC [ ? 1000/1002/1003/1006 h|l`, seen in the console's output) into a
  second region, `MemObj console.screen`, and draws the overlay `termd` writes into it: a
  pointer cell and the selection in inverse video, and the view scrolled back. `termd`
  asks for a redraw by writing one NUL byte to the console (a byte the grid and a serial
  line take for nothing). Left drag selects (rows the terminal wrapped itself are
  joined, the others end in a newline), double click selects a word, triple click a row,
  the right button extends, the middle button pastes the copy into the terminal input,
  the wheel scrolls the scrollback, and a typed byte hides the pointer and returns to the
  live screen. When a program has set a reporting mode, buttons, motion and the wheel go
  to it as X10 or SGR reports instead (Shift gives the selection back).
* Without the grants, or without a framebuffer, `termd` serves as before: the keys still
  work, there is no screen to point at.

## sh and toolbox

Source: `userspace/services/sh/src/main.rs`, `userspace/services/sh/src/parse.rs`,
`userspace/services/toolbox/src/main.rs`.

`SH.ELF` is the user shell: pipelines, redirection and jobs. It reads no console input; it
asks `termd` for a line and for typed events. It runs each command as a child with
`SYS_SPAWN_EX` under the child's own system-call profile and topology row. The shell can
start only images its row holds an `X` (launch) grant for, and lends a child only the
descriptors and pipe ends it moves to it (a pipe is a byte ring in a shared region,
`azos_libsys::pipe`). Ctrl-C reaches it as a typed `Interrupt` event naming the foreground
job; the shell asks the job to stop (`SYS_STOP`) and forces it after a delay or on a
second Ctrl-C. It has no heap. Under Kconfig `CONSOLE_LOCKDOWN` its row shrinks to launch
rights on `TOOLBOX.ELF`, `COREUTIL.ELF` and the images from uutils, its scratch and `/` to look and read.

`TOOLBOX.ELF` is the multicall tool image, dispatched on `argv[0]`:

| Applet | What |
|---|---|
| `args` | prints argv, the environment and the working directory |
| `echo`, `ls`, `wc`, `yes`, `sleep` | the usual |
| `spin` | computes forever without a system call |
| `ps` | the task list from the introspection tree |
| `inspect` | the kernel's introspection tree, a subtree such as `metrics`, or `-j` for a Perfetto counter trace |
| `log [-n N] [-l LEVEL] [-m MODULE]` | the kernel log `logd` keeps in `/fat/LOG/KLOGn.TXT`: the last N lines (20; 0 for all) at or below LEVEL (`e`, `w`, `i`, `d`) from modules starting with MODULE, oldest first |
| `host NAME` | the A and AAAA records of a name, from the stack's resolver (`Net::resolve`) |
| `ntp` | the SNTP client's server and last exchange (`Net::ntp_status`) and, from `Clock::status`, the clock discipline's state |
| `sensors` | the power monitor and the temperature sensors that have a reading, each value in its base unit, as the sensor describes it (`Sensor::describe`) |
| `beep [MS]` | a short tone, through `audiod` or straight on `sound.0` (see [audiod](#audiod)) |
| `input`, `window` | the input server's and the compositor's clients (see [inputd](#inputd), [compositor](#compositor)) |
| `vm list`, `vm start ROW [--cpus N] [--mem MIB]` (ROW a row number or a kernel image name; `--image NAME` in its place names an image on row 0), `vm stop ID`, `pause`, `resume`, `console` | a guest, through the monitor's `VmCtl` (Kconfig `HV`; the name server lends `endpoint.vmctl`) |

`COREUTIL.ELF` is the multicall image of the basic utilities (`userspace/lib/coreutils`; see
[the shell design](design/user-shell.md#basic-utilities)), dispatched on `argv[0]`:

| Applet | What |
|---|---|
| `cp`, `mv`, `rm`, `mkdir`, `rmdir`, `touch`, `stat`, `du`, `df`, `find`, `head`, `tail`, `grep`, `sort`, `uniq`, `tr`, `cut`, `tee`, `date`, `seq`, `printf` | the common flags only. They change the tree only under the row's write trees (`/fat`, its scratch `/tmp/COREUTIL`) |
| `chmod`, `chown`, `chgrp`, `umask`, `ln`, `kill`, `mkfifo` | refused with what the system has instead (status 126): no mode bits, owners, links or signals |

`basename`, `cat`, `dirname`, `false`, `pwd` and `true` come from uutils
([third_party/ports](../third_party/ports/README.md)): `CAT.ELF`, `TRUE.ELF` and so on with
Kconfig `UUTILS_EACH`, or `UUTILS.ELF` for all with `UUTILS_ONE`. `cat` is lent the folder the shell
works in, to look and read; the others hold the allocator's key and nothing else.

`COREUTIL.ELF` reads and writes the descriptors the shell moved to it and opens files beneath
`ROOT_RO`. Its row holds the write trees `/fat` and its scratch `/tmp/COREUTIL`
(the tools that change files are `COREUTIL.ELF`'s) and no endpoint, region or task view;
under `CONSOLE_LOCKDOWN` it holds its scratch and `ROOT_RO` alone. A stop request ends
its waits and it exits 130.

## logind

Source: `userspace/services/logind/src/main.rs`, `userspace/services/logind/src/daemon.rs`,
`userspace/lib/login/src/lib.rs`, `userspace/services/termd/src/secure.rs`; the check is
`Keys::login` in `crates/core/syscall/src/keys.rs`. Host tests `tests/host/logind-tests`.

The console's way in (Kconfig `CONSOLE_LOGIN`, default y outside the development profile; the row needs the image too,
`USERSPACE_LOGIND`). The accounts are the signed topology's `[login.NAME]` rows; with none and
Kconfig `CONSOLE_FIRST_USER` on, the service answers `state::FIRST_USER` and takes `Login::first` alone
(`Documentation/security.md`, "The first user"); with none and the option off the console is the system's, the service asks the kernel once with no name (an `Admit`
record) and the component manager starts the shell as before. With users enrolled the
manager does not start `SH.ELF`: the shell is the login service's to start.

* **The prompt is the terminal server's.** On the secure-attention key (Ctrl+Alt+Delete on a
  keyboard, the byte `LOGIN_SAK_SERIAL_BYTE`, 29 by default, on a serial line) `termd` stops
  serving the shell, ends a live session (`Login::end`; it draws the prompt only when that
  succeeded) and reads the user name (echoed) and the passphrase (not echoed) itself. It turns
  them into the credential, PBKDF2-HMAC-SHA256, wipes the passphrase,
  and calls `Login::login` on `endpoint.login`. The kernel mints `termd`'s call right only on
  a gated console (`login_call_withheld`), so a login service that is down cannot lock a
  console nobody can log in to; on a gated one an unreachable service keeps it locked.
* **The kernel decides.** `logind` holds `EXEC` on `keys` masked to `login`, `first_user`, `ssh_key`, `device_answer` and `login_drop`, and passes
  the words through. The kernel derives a verifier from the credential with the board's
  boot root and compares it in constant time with every key of the named row (a name no row
  lists is checked against no key). `LOGIN_MAX_FAILURES` (5) wrong credentials in a row lock
  the account for `LOGIN_LOCKOUT_S` (30 s); each verdict is a `login` decision record. An
  admitted credential arms a one-shot grant for the service's task, good for
  `LOGIN_GRANT_TTL_S` (20 s).
* **What an administrator does at the prompt.** With a USB device waiting (`USB_APPROVE`) the prompt first asks about it, and
  `?` in place of a name sets, shows or removes the SSH key of the device's own user (`CONSOLE_FIRST_USER`). The answer goes
  with a name and a passphrase to `Login::allow_usb`, `Login::refuse_usb` or `Login::ssh_key`; the service has the kernel
  verify them, calls `keys.device_answer` or `keys.ssh_key`, which spends that grant, and starts no session. It takes them
  only while nobody is logged in (`Documentation/security.md`, "The first user's SSH key", and `USB_APPROVE`).
* **The session.** The service spends the grant at once, starting `/fat/SH.ELF` with
  `SPAWN_F_USER`: the shell's Domain and every Domain beneath it are the user's. One session at
  a time; the service keeps the shell's TID and nothing of the credential, and `Login::end`
  stops the shell and its subtree. A logins view it cannot read counts as users enrolled, so
  the gate stays shut.

## power, tracectl and famtools

Source: `userspace/services/power/src/main.rs`, `userspace/services/power/src/policy.rs`,
`userspace/services/tracectl/src/main.rs`, `userspace/services/famtools/src/bin/flight.rs`,
`userspace/services/famtools/src/bin/behavior.rs`,
`userspace/services/famtools/src/bin/config.rs`, `userspace/services/famtools/src/bin/ota.rs`.

**power.** The power policy server and the shell's power tool. Policy is decided here and
the kernel enforces limits: the server applies a profile (a table per preset) through the
kernel's `EnergyPolicy` interface on the `energypolicy` endpoint, and the kernel answers each call with a
verdict, refusing what would break a floor (the deadline floor of an admitted
reservation, the WCET floor of the safety path, the last CPU of a domain) and recording the
refusal. It also keeps the devices' runtime power (the idle timeout of each ring-3 driver
that serves `DevicePower`) and reads the battery from `sensor.9`, turning it into a charge
that selects a degrade level from the topology's `[degrade.NAME]` rows. The preset comes
from the signed topology's `[energy] mode` (`performance`, `balanced`, `endurance`)
unless one is named.

| Command | What |
|---|---|
| `power serve [PRESET]` | apply the profile, stay resident, re-apply it when another client moved the policy |
| `power apply [PRESET]` | apply once |
| `power state` | the watchdog in force, policy state, battery and statistics |
| `power devices` | runtime power of each tracked device |
| `power suspend`, `reboot`, `shutdown`, `sched_hz [HZ]` | the recovery console's commands as a client of the same capability |

**tracectl.** The reader of the kernel tracer. It maps the per-CPU trace rings under the
`Cap<Trace>` its row grants, is their single consumer, sets the class mask, and streams
decoded events to the console or a file. Run one reader at a time.

| Command | What |
|---|---|
| `tracectl info` | geometry, classes, mask, per-CPU drops |
| `tracectl start [CLASSES]`, `tracectl stop` | start or stop recording |
| `tracectl stream [-n N] [-t MS] [-c CLASSES] [-p MS] [-m N] [-q] [-o FILE]` | record and stream decoded records |
| `tracectl profile [-t MS] [-p MS] [-k KERNEL_ELF] [-u USER_ELF] [-o FOLDED] [-j PERFETTO]` | the sampling profiler (Kconfig `PROFILER`): folded stacks and a Perfetto trace |

Classes: `sched`, `irq`, `syscall`, `ipc`, `fault`, `proc`, `lat`, `prof`. Without the
capability it still asks, with handle 0, so the refusal is the kernel's and is recorded.

<a id="famtools"></a>**famtools.** Four one-binary tools, each the ring-3 form of a recovery
console command through its family's typed call, under the capability its own row grants.
`FAMILY_PERMS` is `RW` unless the build sets `family-cap-canary`.

| Image | Usage | Row capability |
|---|---|---|
| `FLIGHT.ELF` | `flight arm` (a drone only), `flight disarm` (in the air it lands, and says so) | none in the default topology; the `flight-tool-drivetrain` feature gives it the drivetrain motor capabilities and RW `flight` |
| `BEHAVIOR.ELF` | `behavior status`, `behavior enable LAYER`, `behavior disable LAYER` | `FAMILY_PERMS` on `behavior` |
| `CONFIG.ELF` | `config get KEY`, `config set KEY VALUE` | `FAMILY_PERMS` on `config` |
| `OTA.ELF` | `ota status`, `ota rollback`, `ota switch` | `FAMILY_PERMS` on `ota` |

`ota switch` makes the whole-system set that `azpkg update` staged the one that boots next;
the kernel verifies it again and flips one boot record.

## acpid

Source: `userspace/services/acpid/src/{main,firmware,events,service}.rs`, `userspace/lib/aml`,
`crates/core/devif/src/{acpi,acpi_answers,acpi_tables}.rs`, `kernel/src/entry/x86_64/ext/{acpi_service,power_key}.rs`.

The ACPI service (Kconfig `X86_ACPI_SERVICE`) runs the AML of the firmware, which the kernel never
does. AML is code nobody checked: an evaluation has a budget of steps, nesting, memory and waiting,
and reaches the machine only through what the service's row grants.

| AML asks for | It gets |
|---|---|
| `SystemMemory` | an address inside a window of `mmio.acpi:nvs`: whole pages the firmware map calls ACPI NVS, without any page of RAM, of the tables, of the records they name (the TPM's event log, the error store), or of a FACS |
| `SystemIO` | a region whose exact range is in the row, `ioport.<first>.<count>`; the built-in row has none |
| the event registers | nothing: the service drives them itself |
| `PCI_Config` | reads of a function whose configuration page the row grants (`mmio.acpi:pci1f0`, device 0x1f function 0 of bus 0); never a write |
| the embedded controller, any other space | nothing |

The firmware's own variables are in that memory, and its system management code may read them: the service can mislead it as the same AML can on any system, and not call it, since the SMI port is nobody's.

A refused access is an error of the method. The kernel keeps from every row the interrupt
controllers, the IOMMUs, the HPET, and the SMI, reset and power ports. Of the configuration space of
PCI it offers one page for each host or ISA bridge of bus 0 that interrupts with no message, to be
read (Kconfig `X86_ACPI_PCI_CONFIG`). The tables are a copy (`MemObj acpi.tables`), so AML cannot change code already read; `Load`
and `LoadTable` are refused.

The kernel asks one thing back: whose the errors of PCI Express are (Kconfig `PCIE_ERRORS`). The
service evaluates `_OSC` of every root bridge of segment 0, first as a question, and takes control of
error reporting only where the firmware offers all that it needs. It asks for nothing else: not
hot-plug, power events or latency control. It answers in the page `MemObj acpi.answers`. A method that
fails, or none, is a no.

The kernel keeps the system control interrupt, for the power button. When a general-purpose event
fires it turns off that register of events, so the line falls, and raises the line `irq.acpi:gpe0`;
the service runs the event's `_Lxx` or `_Exx` method and turns the events on again. A method that
fails is not run again. A service that ended leaves the events off and the button working.

Any holder of the call right lists devices and reads the objects that only report (`_STA`, `_BST`,
`_PRT` and the rest of `READ_ONLY`). `EXEC` beside it is the right to evaluate any object, which may
act on the machine: the kernel stamps it on the grant as a badge. A `Notify` of the firmware becomes
a notice a client reads in order.

## inputd

Source: `userspace/services/inputd/src/main.rs`, `userspace/services/inputd/src/focus.rs`,
`crates/core/devif/src/input.rs`, `crates/drivers/input/src/events.rs`,
`userspace/services/toolbox/src/input.rs`.

The input server (Kconfig `INPUTD`, off unless set; the QEMU defconfigs set it): it delivers the keyboard and the pointer
to the one task that holds the focus, and to the console while nobody does. It serves the
`Input` object on `endpoint.input`. **`termd` has the console while nobody holds the focus**:
typed bytes reach it through the console, it drains the first ring of the drivers' region
(arrows, F-keys, the mouse on the framebuffer console), and a build with no graphical client
sees no change on the shell. With `INPUTD` on, the drivers also write a second ring, the *stream*
(`STREAM_CAP` slots, `azos_input_wire::event`): every event of every input device, keys that made
console bytes included. It sits on the focus page (`MemObj input.focus`, `READ|WRITE|MAP`), which
only the drivers and `INPUTD.ELF` map, so `termd`, which maps `MemObj input.events`, cannot forge a
key or the Secure Attention chord into it. The server does not trust the indices: a fill above
`STREAM_CAP` is skipped to the head and counted as a drop.

**Focus is a warrant.** `take_focus` derives a capability on the server's own endpoint with a
badge only the server names (`WARRANT_BADGE | generation`) and lends it with the call right
alone, together with a ring (`SpscRing`, one page) that is the holder's alone. The server
makes both before it takes anything from the old holder, so a grant that fails (`BUSY`)
leaves the focus where it was. A later grant, from anyone, revokes the old warrant
(`SYS_CAP_REVOKE`: the old holder's next call fails in the kernel), writes the close word
into the old ring and gives the region back; nothing is written to a closed ring. `release`
is accepted only through the live warrant. Events move through the ring with loads and
stores; the holder's wait is a timer (`input watch` looks every 20 ms) because the
drivers' wake protocol belongs to the terminal server's console wait. A holder that does not
read loses the newest events, counted in the ring. A new holder is told what is held down
(modifiers, mouse buttons) as presses at the start of its ring, and a dropped stream event
makes the server let go of everything it thinks is held and tell the holder with releases.

**The Secure Attention Key** is Ctrl+Alt+Delete (either Ctrl, either Alt). The Delete that
completes the chord, its repeats and its release are never delivered; the server counts the
chord on a page that tasks map read-only (`trusted`) and takes the focus from whoever has
it. Applications cannot fake the count, and a compositor that shows a trusted surface would
read it. **The chord also chooses who may hold the focus next.** `take_focus` needs only
the call right on `endpoint.input`, which every program started through `TOOLBOX.ELF` holds,
so on its own the chord would only revoke: a hostile former holder could ask again at once.
With a compositor in the build (Kconfig `COMPOSITOR`) the chord also sets *attention
pending*, and while it is set `take_focus` from any caller but the trusted surface is
refused (`DENIED`, recorded `NO_GRANT`, counted in `refused`; no ring is made and no warrant
derived). The trusted surface is the one caller whose call right carries `TRUSTED_BADGE`: the
compositor's row holds `endpoint.input` with `EXEC` beside `WRITE`, and the seeder
(`azos_ipc::cap_seed`) stamps that grant, as `power`'s calling grants are stamped. Its
`take_focus` clears the flag. Without a compositor row the gate is off (a gate with nobody to
open it would leave the focus unobtainable). The host suite pins both halves
(`tests/host/inputd-tests`, `tests/host/topology-tests`).

**Decision record.** Every focus move and refusal is a record (`from`, `to`, `reason`: the
shape of the kernel's `Rule::Focus`) and a console line. A ring-3 server cannot write the
kernel's journal; the warrant being minted and revoked is already there as `CapDerive` and
`CapRevoke` records of the server's task.

**The one arbiter of the keyboard.** While nobody holds the focus the keyboard and the pointer
are the console's: the drivers type keys into the console input and publish the rest into the
terminal server's ring, as without the server. While a task holds it the drivers give the
console nothing of it but the modifier keys (no text) and the chord: the server writes its
decision into the focus word (`azos_input_wire::event::FOCUS_OFFSET`: 0 the console, else the
holder's generation), a kernel-owned page of its own (`MemObj input.focus`, granted read-write to
`INPUTD.ELF`'s row alone, so the terminal server, which maps the event region read-write, cannot
set it), and the drivers read it for every event
(`azos_drv_input::keymap::route`). The stream carries every event and marks the ones the console
was given, which the server delivers to nobody, so no key reaches two parties: a passphrase
typed into a window never reaches the shell. The chord sets the word back to the console in the
driver itself, so the console's login prompt gets the keyboard whatever the server does; the
compositor's grant that opens the gate afterwards leaves the keyboard with the console (it is
given straight back). A serial line is not arbitrated: its bytes are the console's.

Two threads: the main thread accepts and dispatches (the row's `READ` grant stamps the endpoint
with the TID the program started as, and the kernel hands a call only to the thread with that
TID); the thread it creates drains the stream and, when it is empty, sleeps on the stream's head
word, which the drivers' interrupt arms wake (a futex keyed by the region) when they push into
it; one spin lock between them. No timer: a key reaches the holder's ring as soon as the reader
runs. (The holder reads its own ring on a timer of its own: `input watch`, the compositor.)

`input` (an applet of `TOOLBOX.ELF`, whose row holds the call right on `endpoint.input` with
`INPUTD`): `input watch [-n COUNT]` takes the focus and prints each event of its ring,
`input status` prints the count of chords and whether the gate is closed, `input sak` the chord count and its time. The
other fields of `status` (the holder, the grants, the refusals, the events) are 0 for a plain caller, this applet included:
they would time the focus moves and the keys of another program. The server's console lines carry every move.

## compositor

Source: `userspace/services/compositor/src/main.rs`, `windows.rs`, `trust.rs`, `bands.rs`,
`panel.rs`, `userspace/lib/compositor/src/lib.rs`, `userspace/lib/compose` (the pixel
engine), `userspace/services/toolbox/src/window.rs`.

The compositor (Kconfig `COMPOSITOR`, needs `INPUTD` and a framebuffer): in the built-in
topology the one row that holds `WRITE` or `EXEC` on the kernel's `Display` interface
(`display.0`), and the trusted surface of the Secure Attention Key. Its row
is its whole authority (see the table). It serves the `Compositor` object on
`endpoint.compositor`.

**A window is a memory object the client made**: a control page (the damage ring) and the
pixels (XRGB8888), at most 64 pages in all (the object model's ceiling, so about 250x250
pixels). `attach` moves the object to the compositor with the window's shape and answers the
window's id and *a call right bound to that window*: derived from the compositor's own
endpoint with a badge only it names (`WINDOW_BADGE | id`), `WRITE` and not `DUP`. `detach`
is accepted only through that right: the plain call right every client holds (it attaches)
cannot take another client's window down. Drawing posts no call: the client pushes the
rectangle it changed into the ring in the control page and the compositor reads it on its
frame timer (`COMPOSITOR_FRAME_MS`); a full ring means the whole window changed. Tearing is
tolerated: a present may copy while the client draws.

**The surface.** The painter thread claims connector 0 (the kernel's text console stops
drawing; the UART still has its output), makes one full-screen surface and attaches it in
*bands*: physically contiguous memory objects of 64 pages, each holding whole rows (a 640x480
screen is 5, 1280x800 is 16, and a task may own half of `MAX_MEMOBJS`). Each frame it
composes the damage with `azos_compose` and calls `Display::present` with the damage
rectangles; every present is a console line (`[compsrv] present N: damage K rects`) for the
first sixteen and every 64th after. All Display calls come from this one thread, because the
claim belongs to the thread that made it. With no display the server still runs the trusted
path and `attach` answers `NOT_READY`.

**The trusted path.** The painter reads the chord count on the trusted page each frame. A
new chord puts the *trusted-path banner* on the screen at once, above every window (a window
that attaches later cannot cover it); `COMPOSITOR_BANNER_MS` later the compositor takes the
focus through its badged call right and gives it straight back, which opens the input
server's gate (see inputd) for the plain callers. In between no application can ask for the
keyboard, so none can put a look-alike prompt up and receive what is typed into it before the
user has seen the real banner. A second chord inside the interval extends it. Only the
compositor draws the banner and the panel below it, **"why was this refused"**: the newest
refusals and denials of the decision server (rule, verdict, subject, and the alternative the
rule rejected), fetched by a third thread, because a call on a server that does not answer
waits for ever and the banner and the hand-on must not wait for it.

`window` (an applet of `TOOLBOX.ELF`, whose row holds the call right on `endpoint.compositor`
with `COMPOSITOR`): `window show [-n FRAMES] [-s WxH] [-p X,Y]` makes a window, draws frames of
colour bars, posts their damage, holds the last and takes the window down through its own right;
`window status` prints the windows and the chords (the count of frames is 0 for a plain caller, as above). The tool finds the compositor's endpoint among its call
rights by asking each one `status`; `input` does the same for the input server.

## logd

Source: `userspace/services/logd/src/main.rs`, `userspace/lib/logstore/src/store.rs`,
`crates/drivers/console/src/klog.rs`, `crates/drivers/console/src/klog/wire.rs`,
`kernel/src/boot/klog_region.rs`, `crates/core/records/src/lib.rs`,
`crates/core/rings/src/region/record.rs`, `userspace/services/toolbox/src/log_view.rs`.

The sink of the kernel's records (Kconfig `KLOG`): the structured kernel log, the
decision records and the actuation telemetry, rings of one region behind one envelope (the substrate and its protocol
are in [observability](observability.md#kernel-log)). Its row is its whole authority: `MemObj
klog.ring` (`READ|MAP`, so it can neither write the region nor hand it on), with Kconfig
`SEC_LOG` its page `MemObj klog.ack` (`READ|WRITE|MAP`, a page of its own: where it says which
security records it lost, which the kernel's sealer reads and declares), the `/fat` tree
its files are written in, and the read-only root directory they are opened beneath. It
serves and calls no endpoint.

Every `LOGD_POLL_MS` it reads the records that arrived in every ring with one reader that
hands them out oldest first, drops kernel log lines above `LOGD_MAX_LEVEL`, and appends the
rest as text lines (`seq ts_us cpu L module message`, the message escaped so a record is one
line; a decision record is module `@decision`, `id=I rule=R verdict=V subject=S n=A,B,C`,
`I` the id `why` takes; only refusals and denials unless `LOGD_DECISIONS_ALL`, and at most
`LOGD_DECISIONS_PER_SEC` a second, the rest counted on one `records held back` line; an
actuation telemetry event is module `@telemetry`, `kind=K flags=F payload=<hex>`, at most
`LOGD_TELEMETRY_PER_SEC` a second of each kind and source (a motor, an error's subsystem),
the newest record a budget held back written at the period's end with the count, none when it is
0) to the
open file of a ring of
`LOG/KLOGn.TXT`: a period's lines go out in batches of up to 4 KiB, each an append and
an `fsync`, never one per line. A file that would
pass `LOGD_FILE_KB` is followed by the next of `LOGD_FILES_KEEP`, which is truncated, so
the log takes at most `LOGD_FILES_KEEP x LOGD_FILE_KB` of the volume. Each file opens
with a line `file N`, N one more than the file before it: the sequence numbers start
again at every boot, so the serial is what orders the files. After a restart it resumes
every ring after its own last line (in the newest file, or the last older one that has a line
of the source, never past a `start: from the oldest record` line: that is another boot) when the kernel log's ring still holds the newest file's last kernel log
record byte for byte, and from each ring's oldest record otherwise (a new
boot). A write the volume refuses leaves the reader where it was, so the next period offers
the same records again. The volume may have kept the refused bytes, all or a part: the next write closes a cut line with `~`,
which no `@` record's line holds, and its batch opens with a seam line, so the verifier takes the repeated records for the same
ones. What the refused batch had lost of the security ring is claimed with the batch the volume takes, once. The same `~` closes a line that a power cut left open. A burst that laps a ring between two polls is written as a
`records lost: N` line, and a record whose envelope names a stale sequence is dropped and
written as `records dropped (stale sequence): N`. It runs at
the tools' priority: a real-time task never does block I/O.

`log` (an applet of `TOOLBOX.ELF`) reads the files back, ordered by serial, with no
capability beyond the root directory.

## audref

Source: `userspace/services/audref/src/main.rs`, `userspace/services/audref/src/sink.rs`,
`userspace/lib/audit/src/lib.rs`, `userspace/lib/logstore/src/store.rs`.

The reference auditor (Kconfig `USERSPACE_AUDREF`, on with the server, desktop, industrial and
automotive presets): the auditor contract's first client, built against what a certified vendor's auditor
gets, the SDK (`userspace/lib/audit`) and libsys. Its row has the auditor role
(`auditor = true`) and the grant a vendor's row asks for: `MemObj klog.sec` (`READ|MAP`), its
tree `/fat/AUDIT` and the read-only root. Every `AUDREF_PERIOD_MS` it reads the security ring
with a cursor of its own and appends every record, unfiltered and in order, to a ring of
`SECn.TXT` files, in batches of up to 4 KiB with an `fsync` each, in the line `logd` writes; the files
rotate by `AUDREF_FILE_KB` and `AUDREF_FILES_KEEP`, apart from the kernel log's, so the security
history outlives the kernel log's rotation. `make seclog-verify SECLOG_EXPORT="<dir>/SEC*.TXT"`
reads them unchanged (name the files: the verifier takes `KLOG*.TXT` alone from a directory).

A restart resumes after the files' last security record when the ring still holds it; anything
else (a new boot, a ring that lapped it) reads the ring from its oldest record behind a seam.
When the producers lap it, or it gives up on a record a producer never finished, it writes a
line under its module `audref` naming the records (`lapped from N count M`). That is its own
loss and its own word: `logd` stays the one sink whose losses the kernel declares, so the
verifier reports those records as missing with nobody declaring them.

It detects nothing and acts on nothing: no endpoint, no network, no real-time grant, and it
cannot write the ring. At the tools' priority, started at boot and restarted on failure.

## decisd, why, pkgd and pkg

Source: `userspace/services/decisd/src/main.rs`, `userspace/services/decisd/src/bin.rs`,
`userspace/services/why/src/main.rs`, `userspace/services/why/src/cli.rs`,
`userspace/services/why/src/crash.rs`, `userspace/services/pkgd/src/main.rs`,
`userspace/services/pkgd/src/stage.rs`, `userspace/services/azpkg/src/main.rs`.

**decisd** answers the `Decisions` object for whoever holds a call capability on
`endpoint.decisions`, from the binary records the kernel publishes in the admin
introspection region (`decisions/records/<n>`: the ring when Kconfig
`DECISION_RECORDS_DEV` is on, the journal of durable decisions with
`DECISION_REFUSALS_DURABLE`); its row holds the task view the admin region is granted
against. For each request it waits for the refresh that began after it and reads the
records again, so a request sees the decisions of the moment it is made. `query` returns the ids that pass
a filter, `get` returns one part of one record, `sealed` whether the record is in the sealed security
log and which seal of the boot covers it (Kconfig `DECISD_SEAL_MARK`: its row also maps `MemObj
klog.sec` read-only, the security ring alone, and none of the kernel's other records),
and `resolve` the record a task's receipt names (`decisions/owned/<n>`, Kconfig
`DECISION_OWN_IDS`), for the task it was handed to only. A caller reads every Domain's
records, so the neverallow rule `decision-records-readers` names who may hold the call right. A
call through a gateway's export-only right (the sticky badge `DECISIONS_EXPORT_BADGE` the kernel
stamps on the lend right of `endpoint.decisions`, kept by every copy) is answered from
`decisions/export/<n>` alone: the records of the Domains whose rows say `export_decisions = true`.
RPCSRV, ZENOHD and MCPD therefore forward no other Domain's record; ZENOHD's and MCPD's own rows
export, since their receipts are their own decisions.

**why** is the client: a std program. It holds the call right
on `endpoint.decisions` and prints the chain a record holds: rule, verdict, subject, the
numbers the rule compared, the capability slot, the topology row, the image hash prefix and
the clock, then `sealed`: the seal of this boot that holds it, not yet, never or unknown. `why --remote` asks the decision server of the peer node through the proxy
`endpoint.rpc-decisions`. `why own TID RECEIPT` prints the chain behind the receipt a
refused task was handed (`VTP_LAST_DECISION` of its vDSO task page). `why crash [TID]` reads the minidump of a task a fault killed
from the dump files on the volume, beneath `/fat` read-only, its own directory; a dump in a
row's private scratch is not its to read.

| Command | What |
|---|---|
| `why [--remote]` | the latest decisions, one line each |
| `why ID` | the chain behind decision `ID` |
| `why list [-r RULE] [-v VERDICT] [-s SUBJECT] [-a AFTER_ID]` | the decisions that pass the filter |
| `why crash [TID]` | the minidump of a task a fault killed |
| `why woke [N]` | the last N logged wakes (source, Domain woken, age; task IDs with the admin region) from the introspection tree, no call to the server |

Exit status: 0, 1 when the decision or dump is not held, 2 on a usage error or no endpoint,
3 when the server failed.

**pkgd** is the package installer and serves `Packages` on `endpoint.packages`. Packages are
installed on the package volume, mounted at `/pkg` (Kconfig `PKG_VOLUME`: on by default in the
desktop and server presets, off in the others until it is turned on; what else a device needs is in
[update.md](update.md#application-packages)). `install`, `fetch`, `refresh`, `outdated` and
`upgrade` need it, and are refused by name without it; `admit` and the whole-system `update` and
`fetch_update` do not. The operations are:

| Op | What |
|---|---|
| `admit` | would the device take the package in the memory object? Changes nothing. |
| `install` | admit and stage the package and journal the decision; `#[once_only]`, `on_failure(degrade)` |
| `remove` | unstage a package by id, or delete a staged file that cannot be read by its name (`azpkg remove XXXXXXXX.AZP`): while one is there nothing else is installed or removed; `#[once_only]`, `on_failure(degrade)` |
| `installed` | the id of the `index`-th staged package file; `#[idempotent]` |
| `update` | stage a signed whole-system update (kernel, userspace images, topology, configuration) into the inactive boot slot's directory under `/fat/PKG`, and read it back; nothing switches; `#[once_only]`, `on_failure(degrade)` |
| `fetch` | get the package from the source the rows in `SOURCE.CFG` describe (a pinned HTTPS server; in a development build also a TFTP server, below) and install it as `install` does; `#[once_only]`, `on_failure(degrade)` |
| `fetch_update` | `update` for a bundle (or a delta against the running slot's set) the installer gets from the same source, at most `PKG_MAX_KB`; `#[once_only]`, `on_failure(degrade)` |
| `refresh` | get the repository's signed index from the same source, verify it, keep it on the volume and work out where every staged package stands against it (reply: status, serial, packages in the report, entries); `#[once_only]`, `on_failure(degrade)` |
| `outdated` | row `index` of that report: `part` 0 the package's name, `part` 1 `[status(ROW, standing), installed, offered, floor]`, versions as `Version::packed`; all zero past the last row; `#[idempotent]` |
| `upgrade` | install the newer version the index lists for the named staged package, in place of the staged one, through the same verification, admission, staging and journal as `install`; `#[once_only]`, `on_failure(degrade)` |

Each request works in memory of its own, taken when it arrives and given back with the reply: an
`install` takes the size of its package and what judging it reads, up to `PKG_MAX_KB` for a fetch.
Without that memory the reply is `step::NO_MEMORY`: no file was read or written, nothing is
journalled, and the same request can be made again.

It verifies a package against the signers of the device's signed topology, admits its rows
as a topology delta (with the `neverallow` rules), stages the package, and journals the
decision on the native volume the topology mounts for it (`/pkg`, a `[volume.NAME]` row),
the two together durable or not at all. The kernel applies packages from that volume only,
so without it an install is refused rather than staged on the boot volume (`stage.rs`). The verdict is not a trust anchor:
a consumer verifies the package again. It holds no authority over the boot record; `ota switch` and the
kernel own the switch. `AZPKG.ELF` is its client (`azpkg admit FILE`, `azpkg install FILE`,
`azpkg fetch`, `azpkg update FILE`, `azpkg fetch-update`, `azpkg list`, `azpkg remove ID`, `azpkg remove FILE.AZP`,
`azpkg outdated`, `azpkg upgrade [NAME | --all]`): it reads the file, which the shell lends it, into a memory object, hands the installer
that capability and the length, and prints the answer; `azpkg fetch`, `azpkg fetch-update`,
`azpkg outdated` and `azpkg upgrade` hand it nothing, the installer dials the source itself.
`azpkg list` prints each staged package's name and version as its signed metadata says
(`Packages::listed`: the installer verifies the head first, never reads the file name) and its id;
a head no signer of the topology signed is listed as one that does not verify, with no name.

### Updates and advisories: `azpkg outdated`, `azpkg upgrade`

The source is described by the rows of `SOURCE.CFG`: `/pkg/SOURCE.CFG` where the package volume is
mounted, and `/fat/PKG/SOURCE.CFG`, for `azpkg fetch-update`, where it is not. The first is put there
when the disk is made (`make build PKG_SOURCE=FILE`): on the running system only the installer may
write that volume, and it does not change the file. The source (HTTPS or, in a development build,
TFTP) names one file, the
package `azpkg fetch` gets. The repository is the directory that file is in: the installer
asks the same server for `INDEX.AZX` beside it (the index) and, on an upgrade, for the file
the index names beside it. No transport was added; `HttpsRemote` and `TftpRemote` gained
`get_sibling`.

```
$ azpkg outdated
PACKAGE                           INSTALLED  AVAILABLE  STATE
acme-vision                       1.0.0      1.3.0      behind; below security floor 1.2.0
zeta                              2.0.0      2.0.0      up to date
1 behind, 1 below their security floor
$ azpkg upgrade acme-vision          # or: azpkg upgrade --all
upgraded acme-vision 1.0.0 -> 1.3.0 (package 3f9c...)
```

Both commands begin with `refresh`. A reply is a typed status (`step_name`); a refused
index is `refused: index signature (status 0x16000007)` and so on, never a default.

**The index (`INDEX.AZX`, `azos_pkg::index`).** One file, signed by one of the device's
signers and verified by the steps a package is (`azos_pkg::verify::authenticate`: algorithm,
signer in the signed topology, signature; the body is not read before that). Container
format 1:

```
 0   4  "AZIX"
 4   2  format (1)          6  2  signature algorithm      8  2  key_len
10   2  sig_len             12 4  body_len                 16  key | signature | body
```

The signed message is `"azos-idx-v1\0"`, the algorithm id (2 bytes LE) and the SHA-256 of
the body: a package signature is not an index signature. The body (body format 1) is a
strict subset of TOML, `format = 1`, `serial = N`, then `[pkg.NAME]` sections in strictly
increasing name order, each `version`, optionally `sec_floor`, `id` (the 64-hex package id
of that build) and `file` (a file name beside the index). At most `PKG_INDEX_MAX_ENTRIES`
entries. A malformed body is refused even when signed.

* **Versions** have an order when they are one to four dot-separated decimals (each at most
  65535, no leading zero); `1.2` equals `1.2.0`. Any other text (`1.0-rc1`) is valid package
  metadata but unordered: it is reported as such, `upgrade` refuses it, and a floor check
  treats it as below the floor.
* **One slot and one serial per signer.** The installer keeps the index it accepted from a
  signer in that signer's slot on the package volume (`I` and seven hex digits of the key id,
  `.AZX`, `azos_pkg::index::slot_name`). A signer's serial never goes backwards and its body
  never changes at the same serial (`index older than the stored one`, `index differs from
  the stored one at the same serial`); another signer's index goes to its own slot, so it can
  neither replace this one's floors nor use up its serial. `azpkg outdated` judges the packages
  of the signer that signed the index the source served; packages of other signers show as
  `index is signed by another signer`.
* **Whose say it has.** An index speaks only about packages installed under its own signer;
  an entry for a name installed from another signer is ignored, so one signer cannot raise
  another author's floor or push a build onto it.
* **What an upgrade needs.** The report says the package is behind. The installer fetches
  `file`, and the file must be the build the entry pins (`id`), carry the entry's name and
  version, be signed by the signer of the package it replaces, be newer than it and not below
  its own `sec_floor`; then it goes through `verify`, `admit`, staging and the journal
  exactly as `install`.
* **The old version stays until the new one is confirmed.** The new file, the pair `old id ->
  new id` in `SUPERSEDE.REQ` and the journal record are one transaction; nothing is removed.
  At the next boot the kernel's apply snapshots the volume, applies the new version as a trial
  and leaves the old one out of the topology (its staged file is kept). When the trial is
  confirmed it removes the old file, with a `Deny` record that counts the old package's images
  and drops the pair. When the trial rolls back it drops the new version (a refusal on record)
  and applies the old one again from its staged file, whose programs the snapshot restored. A
  new version that has to wait for another trial leaves the old one running. While an upgrade
  is on trial, `azpkg upgrade` of that package is refused (`the previous upgrade is not confirmed
  yet`), and so is removing the old version (`azpkg remove`) while the pair stands. A refusal is
  journalled and leaves the staged package alone. If the new version cannot be applied at all
  (a refusal at admission or verification, the snapshot, the volume) the old version is applied
  in that same boot, and a new version refused because of the package itself, not the
  volume's state, is taken out of the staging directory with its refusal on record. The installer and the boot use one rule for "the old
  version is out" (`azos_pkg::apply::is_parked`). An upgrade whose programs are byte-identical to
  the old version's needs no snapshot and so no trial: it is applied and confirmed at once. If the kernel's own check refuses the merged topology (the packages did not fit this device), the boot runs the signed topology with no package at all, the old version included, and the next boot applies the old one: the same one boot without packages every refused package set costs.

**Security floors.** `sec_floor` is the lowest version of the package still considered
secure; an index whose floor is above its own offered version is refused. `azpkg outdated`
always marks a package below its floor. With Kconfig `PKG_SEC_FLOOR_ENFORCE` (default `y` in
release and certifiable builds, `n` in development builds; the option is the cargo feature
`pkg-sec-floor`, so a build with it off does not contain the check) the kernel's boot-time
apply reads each signer's slot, verifies it against the signed topology, and marks the
programs of a package below its signer's floor; the exec check (`azos_syscall::exec_grant`,
the one `SYS_SPAWN_EX` and `execve` share, also for an `execve` into the caller's own image)
then refuses to start them, whatever launch grant (`pkg.<hex>` or the image's) the caller
holds, with a `Rule::ExecGrant` record whose basis is `BelowSecFloor` (8) and a log line that
names the floor. The package is still applied, so `azpkg upgrade` can replace it and the next
boot starts the fixed version.

**What the device remembers (`PKG_INDEX_MARK_SECTORS`).** The apply records, per signer, the
serial and digest of the newest index it judged by, and the floors that index names for the
packages staged under that signer or remembered already: a floor stays while the signer's mark
stands, whether or not its package is staged in a boot, and leaves only when an index stops
flooring the package. A signer keeps at most `PKG_INDEX_FLOORS_PER_SIGNER` floors (default 5), the
remembered ones first; past that its mark is still raised and the excess is used from the volume
with a `package-index` refusal record (event 3) that counts it, so no signer fills the table at
another's expense. With `PKG_SEC_FLOOR_ENFORCE` the build refuses a table that does not hold
`TOPOLOGY_MAX_SIGNERS` x (1 + the quota) entries; entries of signers the topology no longer names
keep their room, and a signer the table has no room for then is refused (event 1), never evicted
for. `pkgd` refuses to stage a package (`floor quota`, step 24) that its signer's stored index
floors when that index already floors the quota of the signer's staged packages; it cannot see
the floors the device keeps for packages no longer staged. A package name the device never staged
has no remembered floor: once the slot is deleted, a writer of the volume can stage an old build of
a package the device never ran. The floors live in the last tail sectors of the medium that no writer of the volume reaches (as the
topology counter floor is kept). The table is two banks of `PKG_INDEX_MARK_SECTORS` sectors, 13
entries a sector, each signer keyed by the first 16 bytes of its key id, a floor by the hash of the
signer and the package name. A write fills the bank that does NOT hold the newest copy and wins by
generation when every sector of it verifies against the digest of the whole bank; a bank that fails
its digest, has a sector that cannot be read, or mixes generations is ignored, never read as zeros,
and the other bank stands (a refusal record, event 5, names the bank). So no cut and no torn sector
of a write loses a mark or a floor (host tests cut at every sector boundary and tear every sector,
with the newest copy in either bank). A sector that cannot be READ is not damage: that boot records it (event 4, and event 1 with reason 3 for each
index it could not remember) and writes nothing, so a newer copy that failed to read is never
overwritten. A bank with a sector that did not read could be a whole newer table, unless a sector of it that
reads is not one of a bank's (a bank is written whole) or has a lower generation than the bank that
reads: then the table the boot holds is untrusted, and so is the table of a memory no bank of which
reads whole (lost). An untrusted table judges nothing: a signer's packages are held below their
floors unless a signed index newer than its mark is accepted in that boot, which rewrites the memory
over the bank that reads whole (event 7, `recovered`; event 6 for a lost memory), after which the
unread bank is shown older. A plant of one low-generation sector in the unread bank shows it older
without a key: the bank's digest is not keyed. A write or flush that fails is recorded the same way (reason 2). The topology refuses two signers whose
key ids agree on the first 28 bits (the name of the index slot on the volume), so a signer cannot be
ground to take another's slot or mark. An index put back that is older, one that differs at the same
serial, and a deleted slot are not used: the floors the device remembered stand, and they stop only
the packages below them (a `package-index` refusal record and a console line say so); a newer signed
index takes over and replaces them. A signer the device has never seen an index from has no floors.
If neither bank can be read whole although something was written (media damage), the marks are lost:
each signer's stored index on the volume is used if it verifies, a refusal record "index marks lost"
(event 2) is written, and the indexes accepted in that boot rebuild the memory, at a generation above
every sector on the medium that still verifies and in the bank with fewer of them, so a stale bank
that reads again later does not undo it. This happens once, in that boot: each index it accepts is
recorded as a rebuild (event 6, with the serial it rebuilt from), not as an ordinary acceptance,
because the device had nothing to hold it against and it is whichever signed index the volume held
then, possibly an older one a writer of the volume chose.
A medium with no usable records store remembers nothing and the slot on the volume alone holds the
floors; its signature is still verified. `pkg refresh` cannot read the tail, so it can report success
for an index the next boot judges older than its mark. Provisioning
(`tools/sign/device_provision.py`) writes an empty, valid bank beside the device record, so a
provisioned medium whose marks read all zero (an erase, a card cloned without its tail, a
recreated records partition) is lost, on record (event 2, first number 1), and only a medium with
no device record starts afresh. `tools/sign/device_provision.py --clear-index-marks` forgets the
marks and floors of a device by writing that same empty bank, the way back from an index the source
can no longer serve.

Floors are read at the boot-time apply: a `pkg refresh` that raises a floor does not stop a
program that is already running, it takes effect at the next boot. A floor can therefore make
a package the device runs unlaunchable at the next boot, on a signed statement from the
repository; that is the policy, and `azpkg outdated` shows a floor above what is installed
before it takes effect. The launch check is keyed by the digest of the program, so two
packages that carry identical bytes share one entry.

`pkgd` is a `std` program (the SDK, like `rpcquic`) because the fetch is TLS: `azos_tls`
(rustls with the rustls-rustcrypto provider, `third_party/vendor`) dials the address in
`SOURCE.CFG` and trusts only the SHA-256 pins listed there (no system CA store). The
connection decides nothing about the package: what arrives is verified, admitted and
staged exactly as a package a client handed over, and its own signature is what admits it.
A fetch that fails is a `step::FETCH` status (no source rows, rows, connect, TLS,
HTTP status, transfer) and records nothing. TLS needs the real-time clock to have been
set (NTP or PTP): until then there is no handshake. The row adds `READ` on `entropy`
(the handshake's keys) and the seccomp profile the TCP socket ops. The image is about 1 MiB;
the boot loader stages an autorun image in frames of exactly its size, refused with a
receipt past the budget of the row that bounds it, so no fixed buffer grows with it.

**Development source: TFTP.** With Kconfig `PKG_FETCH_TFTP` (it depends on
`BUILD_TYPE_DEV`; `pkgd` does not compile with it set in any other build) the same
`SOURCE.CFG` may instead hold two rows, `tftp=ADDR[:PORT]` (IPv4, port 69 by default)
and `file=NAME`, and `azpkg fetch` reads the file from that TFTP server with the
`azos_tftp` client (`crates/net/tftp`) over a UDP socket of its own: on the development
host, `python3 tools/dev/tftp_serve.py --dir DIR --port 6969`, or QEMU's
`-netdev user,tftp=DIR` (the server is 10.0.2.2). A package built and signed on the host
reaches the device without a disk cycle or a TLS server. TFTP authenticates nothing and
the installer asks it for nothing: it only delivers bytes, and a package is admitted
because its own signature verifies against the device's signers, so a fetched package
has no more authority than one on the disk and a forged one is refused and journalled
(`tests/host/pkg-tests`, `tftp_source`; the gate rows `network: TFTP package install`
and `network: TFTP forged package canary`). A lost datagram is asked for again after a
second of silence (RFC 1350 §4) and a fetch is cut off after two minutes. The row and the
seccomp profile are unchanged: the UDP ops of the socket layer were already granted.

## rpcsrv and rpcquic

Source: `userspace/services/rpcsrv/src/main.rs`, `userspace/lib/rpc/src/lib.rs`,
`userspace/services/rpcquic/src/main.rs`, `userspace/lib/quic/src/lib.rs`.

`RPCSRV.ELF` is transparent RPC between nodes. It serves the proxy endpoints
(`endpoint.rpc-<service>`, the local face of a service on another node) and lends the
endpoints its `export` key offers to the topology's peer classes, one UDP datagram per
frame, with per-peer expiring warrants. When the endpoint behind an export is closed or
revoked, the engine tells the peers that hold authority over it, and a peer that does not
answer within `RPC_REVOKE_BOUND_MS` has its session broken. Two threads share the engine
behind one lock: the local thread accepts calls on the proxy endpoints (`ipc::accept_msg`)
and the link thread reads datagrams and keeps time. The link is UDP to the one peer
`RPC_PEER_ADDR`:`RPC_UDP_PORT`; datagrams from any other source are dropped.

Every session is authenticated: a Noise IK handshake with the static keys the topology pins
in its `peer` rows (its view region, `MemObj inspect.rpc`), and every later frame is sealed. The node's static key is
derived from the board seed and the name of this service, issued by the kernel on its
`linkkey` endpoint (an image no row is bound to gets none); the ephemeral keys come from
`entropy`. A row without both grants runs nothing, and a service other than the one a key was
pinned for gets another key and no session; a new version of this service keeps its key.

With Kconfig `RPC_QUIC` the one peer is the `rpcquic` relay on the same host: a std program
that carries the sealed frames between the two nodes on QUIC streams, so the QUIC stack and
its TLS are in a process whose only authority is the network and the entropy pool, not in
the one that holds the lend rights. It takes no arguments; the node with the lower id dials
`RPC_PEER_ADDR`:`RPC_QUIC_PORT`, the other listens, and the relay binds `RPC_QUIC_RELAY_PORT`
and answers `rpcsrv` on the host's own address only.

## zenohd and mcpd

Source: `userspace/services/zenohd/src/main.rs`, `userspace/services/zenohd/src/gw.rs`,
`userspace/services/zenohd/src/route.rs`, `userspace/services/mcpd/src/main.rs`,
`userspace/services/mcpd/src/bridge.rs`, `userspace/services/mcpd/src/catalog.rs`,
`userspace/services/mcpd/src/warrant.rs`, `userspace/services/mcpd/src/turns.rs`,
`userspace/services/mcpd/src/receipt.rs`.

Both turn an external request into one warrant-guarded IDL call that the kernel admits or
refuses, and answer with the decision record that is the receipt. `zenohd` adds no
authority check of its own and `mcpd`'s warrants only narrow what its row may call, so
neither can grant a right. Both are single-threaded and
redial a lost link with a growing wait.

Both dial internal peers with Noise_IK_25519_ChaChaPoly_SHA256. Set `MCP_PEER_NODE`
or `ZENOH_ROUTER_NODE` to a node with a `noise_pk` in the signed topology. Zero
or a missing pin disables the link. Grant the daemon READ on `linkkey` with ops
192 (Zenoh) or 224 (MCP also derives warrants). The responder must verify the
initiator static public key provisioned for this board. Use the ASCII prologue
`azos-mcp/1` or `azos-zenoh/1` and empty handshake payloads (96-byte hello,
48-byte response). Each ordered record carries 1–1024 payload bytes followed
by the 16-byte tag. Its two-byte big-endian body length is the associated data.
An external-facing relay terminates TLS 1.3.

**zenohd** is a Zenoh client of one router (TCP to `ZENOH_ROUTER_ADDR`:`ZENOH_ROUTER_PORT`).
It declares the `Decisions` ops as queryables under the key expression of Kconfig
`ZENOH_DECISIONS_KEY` (empty, the default: none); a query
whose last key chunk names an op (`azos/dec/get` is `Decisions::get`) is turned into a
warrant (an attenuated, badged, call-only copy of the export's endpoint that lapses with the
query), one call through it, and a reply whose payload is little-endian `u64` words: a code
(`SERVED`, `REFUSED`, `BAD_REQUEST`, `FAILED`, `BUSY`), the receipt id, the receipt's rule
and verdict, the IDL status, then the op's reply words. With a topic prefix configured
(Kconfig `ZENOH_DECISION_TOPIC`, `azos/decisions` by default) it
also publishes every decision record under `<prefix>/<rule>/<verdict>`, rate limited, and
counts the records overwritten before they could be read. It is not the warrant transport
between nodes (that is `rpcsrv`). It opens no file; its configuration is Kconfig.

**mcpd** serves the Model Context Protocol over a TCP stream. It dials out
(`MCP_PEER_ADDR`:`MCP_PORT`: a relay or the agent's host listens) and plays the MCP
server role over the stream. Its tools come from the IDL op tables: an op of an exported
interface becomes the tool `<interface>.<op>` when it declares its delivery
(`#[idempotent]`, `#[at_most_once]` or `#[once_only]`), takes no capability, and has a number
the warrant's op mask can name. Every `call` request to a tool needs a warrant (a macaroon,
`azos_rpc::wire::Token`) that names the op and expires. An op that cannot be undone
(`#[once_only]`) is only proposed by its tool; a human confirms it with a one-shot warrant
and the agent commits it once. The root of the warrants uses the service's key derived from
the board seed (`LinkKey::node_dh`, whose result seeds the warrant keys; the key itself stays in the kernel); without a board seed the
bridge refuses to run.

| Tool | Who may call it |
|---|---|
| `<interface>.<op>` | an agent holding a warrant naming the op |
| `azos.confirm` | a human, with the one-shot confirmation warrant |
| `azos.commit` | the agent, to run a confirmed proposal |
| `azos.grant_agent`, `azos.grant_confirm` | the operator, whose warrant is printed on the console at boot only in the development profile (`MCP_OPERATOR_WARRANT_CONSOLE`); no other build prints or mints one |

The bridge keeps two tables, each with a share for one principal. A warrant with a use
count holds a place from its first use until it expires: agents share
`MCP_USES_AGENTS_MAX` places, `MCP_USES_PER_AGENT` each, and the humans' confirmations and
the operator's warrants have `MCP_USES_PERSONS_MAX` places of their own, so no agent can
keep a person from confirming. A proposal holds one of `MCP_PROPOSALS_MAX` places until it
lapses, `MCP_PROPOSALS_PER_AGENT` for one agent. Over a share the bridge refuses
(`ledger-full`) or answers `busy` (`too-many-proposals`), before any call. A metered
operator's warrant is charged for the grant it makes, not for a refused one.

The turns of a second are counted apart, by the signature of the warrant: the agents have
`MCP_CALL_RATE` together and `MCP_CALL_RATE_PER_AGENT` each, the humans' confirmations
`MCP_CALL_RATE_HUMANS`, the operator's grants `MCP_CALL_RATE_OPERATOR`, and the calls whose
warrant proves nobody `MCP_CALL_RATE_UNPROVEN`. A call over its turns is answered `busy`,
and a busy agent takes no turn of a person.

Its view region (`MemObj inspect.mcp`) lists the endpoints its row holds with the call
and the lend right; the bridge keeps those its own table holds so.

## sshd

Source: `userspace/services/sshd/src/main.rs`, `server.rs`, `auth.rs`, `policy.rs`,
`session.rs`; host tests `tests/host/sshd-tests`. The protocol is the crate `sunset` with
our patch (`third_party/patches/sunset`). The server is a `std` program (the SDK).

The SSH-2 server (Kconfig `SSHD`, on in the server preset only), listening on TCP `SSHD_PORT` (22) only
while somebody has a key: a `[login.NAME]` row of the signed topology, or the key the device's own
user set at the console (`CONSOLE_FIRST_USER`). It looks once a second for a key that came or went: when the last one is
removed the port closes, the sessions opened with it end (`the key was removed`), and nothing answers until there is a key again.
Without `CONSOLE_FIRST_USER` a signed topology that starts its row with no login is refused at
admission (`ssh-row-needs-login`), and the server exits without binding when it finds none. Its row is its whole authority (see the table);
its network is one listening port (`net`, `listen`). The row's principal is `user`, inherited by the images
it starts, so a login is held to a human session's envelope.

* **Algorithms.** `curve25519-sha256` (and its `@libssh.org` name) with OpenSSH's strict key
  exchange, host key `ssh-ed25519`, cipher `chacha20-poly1305@openssh.com`, compression
  `none`; a client that offers none of them is refused.
* **Login** is `publickey` only, `ssh-ed25519`: a signature over the session id and the
  request by a key a `[login.NAME]` row of the signed topology lists for that user name, or
  the one the device's own user set at the console (read from `MemObj inspect.logins` at every connection). There is no password or
  keyboard-interactive method and no key file on the volume. While nobody has a key
  the port is not opened. Six failed attempts or 24 requests end the connection, and so does
  a request that changes the user name or sends one over 31 bytes.
* **The host key** is the keystore's `sshd.host`, derived by the kernel from the board seed
  for this image, so it is stable across boots of the same image; the task gets its public
  part and has the kernel sign each exchange hash (`keys` masked to `generate`, `public`,
  `sign`; no `linkkey` grant). On a board with no key sector, or for an image the loader did
  not measure, it is a random key of this boot. The fingerprint is printed at every start.
* **Connections.** Three may be on their way to a login, and one session is open after it, each in
  a thread of its own: the kernel keeps one key exchange and one login for each task. When the
  three places are taken, a new connection takes the oldest one of the network that has the most
  (an IPv4 address, or the first 64 bits of an IPv6 one; the server gets a tag of it from the
  kernel, not the address; without one it gets no place). If its own network has as many as any, it
  can only replace one of its own, and only after that one had 3 s; if the three are of three
  networks, the oldest goes, after 3 s too. So one machine that keeps dialling does not keep another
  out; many machines at once can. The login that opens the session closes the others, and until the
  session is over every new connection is closed. One that has not logged in within 10 s, asks for
  nothing within 10 s of its login, or stays 10 s after its session is over, is closed. A session
  ends with its client: the stack ends a silent connection after 2 min of unanswered probes, and
  the server ends one whose sends fail for 5 s. While a command leaves so much unread that the
  server reads nothing from the client, it sends an SSH_MSG_IGNORE every 30 s to find out.
* **Sessions.** A command that does not read its input stops the client, and no byte is lost;
  on a pty the client is still read, for its `^C`, and lines past 32 KiB that the command has not
  read are dropped. The prompt and its commands read one input, as with any shell: in
  `ssh host < script` a command may read the lines after its own, and those it leaves run next.
  They come from the server's own copy, not from the pipe, which the command can write. A `^C`
  drops what was typed ahead, and so does a command on a pty that does not end by itself. What a
  client typed may be a password, so every copy the server makes on its heap (the data, the line, its echo,
  the arguments, the history) is wiped once used, and with the session. The
  channel is `session` only (no forwarding); `exec` or `shell`, with or without `pty-req`, runs one image per command, an applet of
  `TOOLBOX.ELF` or another image the row may launch (the built-in row: `TOOLBOX.ELF`, the read-only commands and the administrator's tools below),
  with the channel as its stdio through two pipes. The line editing is `termd`'s discipline;
  pipelines, redirections and jobs are the shell's and are refused here.
* **The administrator's tools** (Kconfig `SSHD_ADMIN_TOOLS`, on in the server preset, off at the Separation, static and Confidential levels). `power shutdown`,
  `power reboot`, `ota status`, `ota rollback`, `ota switch` and `azpkg install`, `fetch`, `update`, `fetch-update`, `upgrade`, `list`
  and `outdated`, and `azpkg remove` with `SSHD_ADMIN_PKG_REMOVE` (on with the tools) and `azpkg admit` with
  `SSHD_ADMIN_PKG_ADMIT` (off unless chosen), run for a user who is an administrator and came in with their key.
  With `SSHD_ADMIN_PASSPHRASE` (on above the General level) `rollback`, `switch`, `install`, `remove`, `admit`, `fetch`, `update`,
  `fetch-update` and `upgrade` also ask for that user's passphrase, for each order and at the prompt of a session with a terminal.
  The kernel decides (`exec_grant::administrator_check`), and the server's word is not asked: see
  `Documentation/security.md`. Any other order of the three (`power suspend`) and any word more is refused, and is for
  the console, as users and permissions are.
* **Records.** Every login is a console line and a line of `/fat/SSHLOGIN.LOG`; every refusal
  goes to the console and `/fat/SSHAUTH.LOG`, so no refusal can push a login out. A login the
  kernel does not record is refused and written as a refusal. The log of refusals opens with a
  line that says where the logins are. Each file is
  rotated to its `.OLD` at 32 KiB. Refused key exchanges, logins, session requests and connections
  without a place have one line of each kind per window: the first at once, the rest as a count
  (`count=`) on the line of the last one. The window is 10 s, doubles with each line up to an
  hour, and is 10 s again after an hour without a refusal. Queries for unlisted keys are counted
  the same way, from `SSHD_PROBE_WINDOW_MS`. The kernel's `login` records of refusals go with
  those lines. Ring 3 cannot write the kernel's journal.
* **Write tree.** The row holds `/fat` read-write, the whole volume, because the file layer
  opens no file inside a directory, so there is no narrower tree to give for its logs. The
  logins and the host key are not on the volume; an image it rewrites still has to match the
  digest table the kernel spawns by.

## ptpd

Source: `userspace/services/ptpd/src/main.rs`, `userspace/services/ptpd/src/port.rs`,
`userspace/services/ptpd/src/wire.rs`, `userspace/services/ptpd/src/bmc.rs`.

An IEEE 1588 slave. On the NIC queue its row grants (Kconfig `PTPD_NIC_QUEUE`) it runs over
Ethernet, with the timestamps the queue takes at the driver; without one it runs over UDP
(multicast group 224.0.1.129, ports 319 and 320) with software timestamps. It follows the best master it hears, measures the wall clock against it, and
offers each measurement to the kernel's `Clock` interface (`Clock::sample`, source PTP);
the kernel's discipline decides whether to filter, slew or step. The row grants `W` on
`clock.ptp` and `clock.ptp.pinned` and its view of the `[clock]` row (`MemObj inspect.clock`). The domain is the `ptp_domain` of the
topology's `[clock]` row, whose `masters` list names the grandmasters it may follow and `trusted` the ones whose
samples go out under `clock.ptp.pinned`; a node whose row declares none takes no part and the program
says so and ends. The 802.1AS profile is not served: the daemon measures the delay end to end
and has no peer-delay messages.

## audiod

Source: `userspace/services/audiod/src/main.rs`, `userspace/services/audiod/src/server.rs`,
`userspace/services/audiod/src/mixer.rs`, `userspace/services/audiod/src/budget.rs`; host tests `tests/host/audiod-tests`.

The audio server serves the `Sound` interface (`azos_devif::sound`) on `endpoint.audio`, in
front of the kernel's `sound.0`. A client opens a stream with the memory objects it made
(a `ready` queue, a `done` queue and an arena of periods, lent to the server: a copy of
each capability, so the client keeps its own and its mappings, which a move would take
with it) and the periods never cross a call; the server mixes the running streams into
the **one** playback stream it holds on the device and returns each period on `done`.

* **The device's format.** A stream names the device's rate and channel count and signed
  16-bit samples, or `open` answers `UNSUPPORTED`; nothing is resampled. A client period
  is cut to the device period (1024 frames), whatever length the client chose.
* **The mix.** A saturating 32-bit sum, each live stream at the gain `2 / (n + 1)` for `n`
  live streams (1.0 alone). When another stream starts or ends the gain moves over one period, without a step. A stream that runs dry underruns alone: silence from it for
  the rest of the pass, `PERIOD_XRUN` on the next period it gets back, the device and the
  other streams untouched.
* **The device stream** is opened when a stream first runs, kept two periods ahead, and
  drained and closed when none does.
* **Who a stream belongs to.** The server sees only the badge of the capability a call went
  through, so a client derives a badged copy of its endpoint capability (the row grants
  `W` with `transfer = true`, which gives `DUP`) and calls through it: one badge, one
  stream. A call with badge 0 is refused.
  The badge is the holder's choice, which is enough to tell cooperating clients apart and
  not hostile ones. A running stream that gives the mixer nothing for 3 s is closed, and
  one nobody called for 60 s.
* **A stream ends with its client.** `open` lends the client the only send right to an endpoint
  the server made for that stream (`Opened::life`: `W`, so it can be neither copied nor given
  away). `start` and `drain` bind the endpoint to the server's event port, and a stream whose bind
  is refused does not run. When the client's Domain ends, at a logout as in a crash, the kernel
  reports that the endpoint has no sender and the server drops the stream with everything still
  posted; the device plays the two periods it already has (43 ms at 48 kHz). A capture stream ends
  the same way. One endpoint a stream is why `AUDIO_MAX_STREAMS + 2` may not pass
  `IPC_ENDPOINTS_PER_TASK`.
* **Capture is lent, never mixed, and the client's to ask.** The client's three objects are
  handed to the kernel's `sound.0` as they are; the kernel's gate (the `mic` effect of **the
  client's** scheduler class, Kconfig `AUDIO_CAPTURE`, the microphone indicator) decides, and
  writes the `audio-capture` decision record for every attempt that reaches it, which ring 3
  cannot. The server asks for nobody but its clients, and uses none of its own for them. The client's authority travels
  with the open as the **warrant of the call the server is serving** (the handle
  `SYS_IPC_ACCEPT` returned), which `Sound::open` carries as `on_behalf`: the kernel gave it to
  the server's main thread alone, it names the task that made the call, and it ends with the
  reply, so it cannot be kept or replayed. The kernel resolves it to that task, decides the
  effect on its class, records it as the subject and names it in the indicator
  (`[AUDIO] microphone LIVE: ... tid N`); the server's class is never consulted. A client without
  the effect is refused (`REFUSED`, reaching it unchanged; the record names it, with reason
  `no grant`) and takes nothing from the server. Every client passes `on_behalf` 0; the server
  refuses a nonzero one (`BAD_ARGUMENT`) and never forwards it. The server prints one console
  line per attempt, naming the badge. A badge has one stream of either kind: a second `open` of
  the other kind is `BUSY`. Limits: the server pairs a warrant with that call's objects, which
  the kernel does not check; and the client's class is that of the topology row its calling
  thread was seeded from, so only the image's main thread has one; and the kernel does not stop a
  server that went wrong from calling `sound.0` with `on_behalf` 0, which is decided on the
  server's own class (default-deny: the effect only through a `mic` row that does not contain it): a deployment that
  must rule that out gives the audio server's row a class with no `mic` row or a contained one.
* **Two threads.** The main thread sleeps on one event port, accepts calls (the endpoint's `READ` grant is stamped
  with it), makes and closes the streams' endpoints, which only their maker can free, and
  makes every capture call, because the kernel binds a stream to the thread that opened it, and the warrant of the call is held by the thread that accepted it; the pump
  thread mixes.
* **Who holds what time.** The row is a best-effort service with no profile: the main
  thread, which accepts calls, has no budget and needs none. The pump thread asks for its
  own deadline reservation when it starts (`SYS_SCHEDCTL`, class DL, on the row's `time`
  warrant: Kconfig `AUDIOD_PUMP_RUNTIME_US` every `AUDIOD_PUMP_PERIOD_US` at band level
  `AUDIOD_PUMP_LEVEL`, placed by admission on the hart the pump runs on), and the main
  thread serves nothing until it has the first answer. `Busy` is asked again, with a
  longer sleep each time, until one second has passed; calls are served meanwhile. Admitted, the server prints
  `[audiod] mixer: deadline reservation of ...`; refused, it prints
  `[audiod] mixer: no deadline reservation (refused: -N): no playback` and answers every
  playback `open` `UNSUPPORTED` rather than mix at a real-time level with no budget (capture
  is unaffected). Neither thread ever spins: the lock they share is a futex word the one
  that finds it held sleeps on, the pump sleeps on the clock or a futex word between bounded
  passes, and the main thread sleeps on its port.

`toolbox beep` goes through the server when its row holds `endpoint.audio` and straight to
`sound.0` otherwise; with the server the toolbox row holds no `sound.0`, since the device
has one holder.

## vmmd

Source: `userspace/services/vmmd/src/main.rs`, `userspace/services/vmmd/src/life.rs`,
`userspace/services/vmmd/src/model.rs`; see [virtualization.md](virtualization.md) for the
interfaces and the device models.

The ring-3 virtual-machine monitor. The kernel's hypervisor core owns what only the kernel
can (stage-2 tables and the vCPU threads); `vmmd` serves everything a guest does with a
device. The guest holds no warrant, but `vmmd`'s backends do: the disk is a file opened
through the directory capability of its row, the console is the console this task writes,
the NIC is a ring pair. It serves `VmCtl` on `endpoint.vmctl`, through which the
`vm` applet starts, pauses and ends guests. Its row holds `READ|EXEC` on `vm.0`, `READ|WRITE|EXEC` on each
`vcpu.0.k`, `READ` on `endpoint.vmctl` and `RW` on `/fat/VM`, its own directory, where the
disk image, the guest kernels and the command line are: no motor, pin or network authority.

## lxrt

Source: `userspace/services/lxrt/src/main.rs`, `userspace/lib/linux_rt/src/lib.rs`.

The Linux runtime image (`lxrt`, Kconfig `PERSONALITY_LINUX_RUNTIME`) has no row: it is
`userspace/lib/linux_rt` over the native ABI, linked at the runtime window
(`azos_abi::foreign`) and embedded in the kernel image. The kernel maps it into every Linux
process at spawn and starts the process there; each Linux system call the program makes
traps into the runtime's entry (registered with `SYS_FOREIGN_ENTRY`), which answers it or
maps it onto native calls. It runs on the program's stack and is built without floating
point (on x86_64, on rustc's soft-float `x86_64-unknown-none`, with no SSE). On x86_64 the
trapped call is Linux's x86-64 one: `azos_linux_abi::x86_64` translates its number and
argument registers to the call the runtime answers, and the runtime writes the x86-64
`struct stat`, `uname` and `sigaction` layouts.

## infsrv

Source: `userspace/services/infsrv/src/` (`lib.rs` is the broker, `main.rs` the program),
`crates/core/devif/src/infer.rs`, `userspace/lib/ml/src/bundle.rs`; its client is the robot's behaviour engine (`COMPCLI.ELF`). Tests: `tests/host/infsrv-tests`. The image is
`MLSRV.ELF`: the topology row, the seccomp profile and the disk-image recipes name it.

The ring-3 inference service.

It serves the `Infer` interface (`azos_devif::infer`) on an endpoint, with two
more interfaces beside it that the header of each request tells apart: `Decisions`, which reads
back the receipts, and `InferLog`, which lends the verdict log. A client reads the receipts of its
own badge only, and the log it is lent is an object of its own context: neither shows another
context's refusals or energy use. Models are the signed `.MBL`
bundles (`tools/image/make_mbl.py`) on the FAT volume: every `/fat/*.MBL`, up to `INFSRV_MODELS`. A
bundle's manifest is verified with the topology key before any field of it is read (a bundle
carries the cost table the admission believes, so there is no switch to turn that off); a
variant's blob is kept only if the machine has its backend, it fits the blob arena
(`INFSRV_BLOB_KIB`), its SHA-256 is the manifest's and it is a two-layer MLP of the manifest's
tensor sizes. The backends run in process: `cpu-ggml` (the sequential dot product of
`azos_ml::ggml_nano`) on every ISA, and `rvv` (the same layers over the vector unit) on riscv64
when the vDSO hardware-capability word says the hart has V and the vector dot product agrees
with the sequential one at start-up. Both are `BACKEND_GGUF` of the bundle; which kernel runs a
variant is the machine's business and a vector kernel only shortens a run.

For each call the broker walks the model's fallback list and takes the first variant whose blob
is loaded, whose working memory fits (`INFSRV_WORK_KIB`), whose signed worst-case time fits the
time left to the caller's deadline and whose signed energy fits what is left of the context's
quota (`INFSRV_ENERGY_QUOTA_UJ` per `INFSRV_ENERGY_WINDOW_MS`; the context is the badge of the
endpoint capability, at most `INFSRV_CONTEXTS` of them); with the `low-energy` hint, the one of
lowest signed energy among those. When none fits the call is refused now (`UNSUPPORTED`, `BUSY`
or `REFUSED`, by the check the best candidate failed) and the refusal is a decision record of
Rule `accel-admission` whose id, the receipt, goes back in the verdict. An admission is recorded
when it changes the variant a model runs on, not on every call. The records are the service's
own journal (a ring-3 server cannot write the kernel's), served as a `Decisions` object so a
receipt is read back with `azos_decisions::fetch`. The energy of the chosen variant is reserved
when it is admitted; a run that took longer than its signed worst case is charged the excess at
the variant's own rate, and the energy the caller is told is what it was charged. The queue form
of the interface is not served: `attach` drops the three capabilities and answers
`UNSUPPORTED`; `detach` has no queue to stop and gives the caller's context back.

The badge is the client's own: the kernel stamps each topology row's call right with the row's number
(`azos_ipc::cap_seed::seed_row_cap_ops`), the client cannot choose or change it, a restart of the row
keeps it, and a call right that names no row is not minted. Two rows that call a model never share a
quota, a verdict log or receipts; the instances of one row do.
Topology admission refuses a plan with more calling rows than `INFSRV_CONTEXTS`,
counting each row once and excluding the serving grant.

A context is given out at a badge's first call and kept while its client calls. When every
context is held, a new badge is told `BUSY` until one is free: a context whose client has made no
call for `INFSRV_CONTEXT_IDLE_MS`, and whose energy window is over when there is a quota, goes to
the new badge, the longest unused first, so clients that ended do not fill the table and a flood of
badges resets no account that still counts. What a client spent stays charged to its badge until the
window ends, also after `detach`. The verdict log does not pass on: the old object gets a last
verdict with code `NO_RESOURCE` (`infsrv::verdict::ENDED`) and the new client a new, empty one. A
client that was only quiet keeps the old mapping, sees that verdict, and asks for its log again.

The blob arena is a volatile memory object (`SHM_ATTR_VOLATILE`, `Documentation/memory.md`), not
`.bss`: the weights are files on the volume, so the service can make them again. Between calls
it is marked droppable (`MemCtl::set_volatile` on the `memctl` endpoint, `WRITE`) and while a call
runs it is held (`set_nonvolatile`); when the system took it back under pressure, the call that
finds out forgets the models, takes a new object and loads the bundles again (every signature and
digest is checked again), then runs. The reload is out of the caller's deadline: it happens
before the admission reads the clock. The contexts' energy accounts and the receipts are not
touched. With no reclaim in the build (`MM_RECLAIM_OFF`) the object is never taken. The system
purges a droppable object only when it as a whole is short of frames; a Domain that is over its own
mark is told on its memory-pressure port instead (`PORT_SRC_PRESSURE`), which the service makes at
start and reads where a call ends: a rise of the level (warning, or warning to critical) gives the
arena back at once, and the next call loads it again. A rise is reported once, so a level that
stays up does not make every call reload. An idle service hears it at its next call.

The latest verdict of each context (`azos_rings::Log<Verdict, 2>`) is published in a memory
object the service makes; `InferLog::log` lends it read-only and names the caller's cell, and a
real-time reader polls it with no call (`infsrv::verdict::LogReader`).

**Started by its own row** (`start`, Kconfig `USERSPACE_MLSRV`), by the component manager. Its client is the behaviour engine (`COMPCLI.ELF`): the autorun row's `WRITE` grant on `endpoint.infer` carries a badge the kernel stamps, is withheld from every image whose seccomp profile does not list `azos_devif::key::INFER`, and only the engine's does.
The start-up self-test classifies the policy file
`/fat/POLICY.GGF` only once its signature `/fat/POLICY.SIG` (a `DSIG`) verifies; there is no
switch to skip it. Its row is `soft_rt` at priority 16, one above the `autorun` row, holds no reservation (the engine takes a late verdict as a missing one), and grants `READ` on
`endpoint.infer`, `WRITE` on `memctl` and `READ` on `/fat`, its own directory; it serves on its main thread. It runs
hard-float on aarch64.

## companion_client and reflex

Source: `userspace/services/companion_client/src/main.rs`,
`userspace/services/companion_client/src/link.rs`, `userspace/services/companion_client/src/ml.rs`,
`userspace/services/companion_client/src/mlcall.rs`, `userspace/services/companion_client/src/camera.rs`,
`userspace/services/reflex/src/main.rs`.

Two programs of the robot domain. `COMPCLI.ELF` is the robot's behaviour engine and its
one companion link, the autorun program of the robot disk image (`disk.img`). Every period
(`SENSOR_PERIOD_MS`) it reads the sensors through io_ring `Sensor::read` calls, exchanges
with the companion while a session is up (sealed sensor packets out, frames in; every connection
begins with a Noise handshake in `link.rs`: the client is the initiator and speaks first,
`Noise_IK` toward the companion key the topology pins in `[peer.companion]`; with no pin there
is no link, there is no plaintext fallback, and with no key or no entropy the engine runs
without a companion), chooses a layer (`behave.rs`, host-tested in
`tests/host/behavior-tests`: L2 follows the companion's command for 2 s, L3 explores while a
session is up, and L1 bounds whichever asked, with the rangefinders as the floor and the
inference service's verdict on top (below); the kernel's switches,
`behavior enable|disable`, read through the `Behavior` interface, say which may drive) and
publishes its command with `Motor::command`, so the kernel's drivetrain loop applies it
through the safety layer's cap, the envelope, the PID and the motor-command watchdog. L1 only
brakes or limits: it never starts motion from standstill and never raises a wheel above what
the companion (or L3) asked, so a robot with no companion command and no session publishes
nothing, whatever the rangefinders see, and the watchdog holds the wheels. A cycle with
nothing asked publishes nothing, and the watchdog stops the wheels. The companion's frames
that ask for authority (e-stop, degraded mode, the semantic level, a mode change with the
operator's signed release, payload and configuration effects, an actuator command's
confidence, any unknown type) go to the kernel through `endpoint.authority`; an emergency
flag is a `Motor::estop`. A stop the companion asks for lands a drone in the air instead of
cutting its motors, and the engine answers with a status frame that says stopped or landing
([effects.md](effects.md)). An e-stop replaces the companion's standing command with a stop, so
clearing the latch does not resume it. The operator's RC override is the kernel's and
outranks the engine.

**ML in L1, fail closed.** Each cycle with L1 on and both rangefinder readings, the engine
calls `Infer` on `endpoint.infer` (`ml.rs`, `mlcall.rs`) for the class of the behaviour model
(`/fat/BEHAVIOR.MBL`, named by `BEHAVIOR_MODEL_REF`, which the build checks against the
bundle): go forward leaves what was asked as it is, turn limits it to the turn, stop stops, and the
rangefinders' stop and turn distances hold whatever the model says. The call is made by a
helper thread, because a blocked `SYS_IPC_CALL` has no timeout, and the engine waits on a
futex for at most Kconfig `ML_REPLY_TIMEOUT_US` (also the deadline the call carries). No reply
in time, a refusal (`REFUSED`: the signed worst case does not fit), no such model (a bundle
whose signature failed is never loaded), a reply of another model, logits that are not
numbers: every one is a missing verdict, and L1 publishes a stop; the engine never drives on
a verdict it did not get. The verdict may only brake or limit: the command is bounded wheel
by wheel by what was asked, so the model cannot start motion or raise a wheel. A topology that grants no inference endpoint runs on the
rangefinders alone. With L1 on, a cycle in which either rangefinder gave no reading (the read failed, or the
distance is 0) is a missing verdict too, and the robot stops: a dead rangefinder never lets the model switch
itself off.

**The camera.** With the camera granted (`frame.0`, `READ`) the engine reads the newest frame
through `Frame::next` while a companion session is up and sends it on that session as a
`PKT_CAMERA` message, at most once per Kconfig `COMPANION_CAMERA_PERIOD_MS` (also the kernel's
capture period while the engine is attached). A frame is sealed into the link's transmit
buffer and sent a piece per cycle without waiting; the sensor frames wait behind it, and a
socket that takes nothing for two seconds ends the session. A frame that is not a JPEG that
fits one message (16 KiB) is skipped. The first `next` of a task finds a pool without buffers
and lends it kernel memory before it answers.

**The companion's prediction.** A `PKT_PREDICT` frame (a predicted next command and a confidence
byte) is a hint to L1 for 500 ms: a predicted stop or reverse widens the distance at which
L1 limits to the turn by 300 mm, a predicted turn by 150 mm. The hint only narrows what was
asked, wheel by wheel (the same direction, no faster, a wheel that would reverse stops the command,
and a cycle that would not drive does not); only a differential-drive prediction is read, and sits under the kernel's cap and the envelope like every command.
**A lost session.** The engine reports the link to the kernel through `endpoint.authority`
(`PKT_LINK_STATE`: up as a beat every 250 ms while a session stands, lost when an established
session ends or its companion sends no frame for 3 s, verdict lost when a verdict that had been
coming is missing for 2 s; the engine drops a 0x8C frame that arrives on the wire). The kernel
arms the robot type's containment on a loss report, on a report it cannot read, and when a
session goes 1 s without a sign (a report, or a companion command handed to the authority
endpoint: the engine stopped); a robot that never had a
session is not contained. The containment is per profile (`containment.rs`, compiled by both
sides): a wheeled or Ackermann robot stops (the engine publishes `(0, 0)` and the kernel's
degraded mode refuses every motor write); a drone never has its motors cut in the air: the
engine starts no manoeuvre and the kernel hands a server-driven flight (Auto, PosHold) to the
flight failsafe, which holds position and, after `HANDOFF_HOLD_US`, lands; a humanoid holds
its posture, which with no posture code stops its joints through the same degraded mode. A
reconnect lifts none of it, and containment does not close the link: the engine's socket to the configured companion is exempt from the untyped socket refusal (the grant is the `authority` endpoint, so no other task and no other socket of the engine), so the operator's clear can arrive and a lost session can be dialled again. The operator's signed degrade clear lifts the ground profiles'
stop, and a drone's handoff lapses on a new session after one that ended or went silent, or on
the operator's clear, and when the drone is disarmed (a landing begun continues; a missing
verdict coming back lifts nothing). A person's e-stop still cuts under every profile.

`REFLEX.ELF` reads the rangefinder and the IMU and overrides motor commands when danger is
detected (a lean past 45 degrees, then a sensor that went silent, then an obstacle too close, then a
warning distance), whether or not the companion link is up. It drives only on fresh readings: a reply
that is missing, short or past its age limit ends a manoeuvre at once, and more than five in a row stop
a robot that was only being watched. The wheels are held at zero until both streams answer again. The
topology holds a row for each (with `GPIODRV.ELF`, the GPIO driver of `userspace/drivers/gpio_drv`).
The rows carry no capabilities of their own beyond
`/fat` `r` on `COMPCLI.ELF` and, on `GPIODRV.ELF`, `READ` on `endpoint.pm-io-gpio` (it serves
`DevicePower` for `power`): the `autorun` key of `CONFIG.INI` picks one of the three to
run, and the grant a running one gets comes from the generic `autorun` row
(`find_task(b"autorun")`). One autorun program runs at a time, so REFLEX and the engine are
never on one machine: the robot disk image's autorun is COMPCLI, and REFLEX (which writes
each wheel with `speed` and `drive`, outside the drivetrain loop the engine publishes to)
runs only from `disk-reflex.img`, a test image without an engine. It does not coexist with
the engine and is not meant to.
