<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Building and testing

How to build the kernel and the ring-3 programs for the three ISAs, where the outputs
go, how to run them in QEMU, and which checks to run when. `make help` prints the target
list. Configuration is in [config.md](config.md); writing programs is in [sdk.md](sdk.md).

## Toolchains

Source: `rust-toolchain.toml`, `.cargo/config.toml`, `Makefile`, `mk/vars.mk`,
`deny.toml`.

| Tool | Used for |
|---|---|
| Rust nightly with `rust-src` and `llvm-tools-preview` | Everything. `rust-toolchain.toml` pins a dated nightly, so every build uses one compiler. Kernel and ring-3 builds use `-Zbuild-std` (`.cargo/config.toml`), so no prebuilt target is needed. |
| Python 3.11 or later with `cryptography` (the Ed25519 signing of every disk image; the gate refuses to start without it when a row builds one; version and wheel hashes in `tools/build/requirements-build.txt`, which `make fetch` installs into `$AZOS_OUT/venv/build`) | `make config` and every `olddefconfig` step; the build tools under `tools/`. The `PYTHON` make variable names the interpreter (default: the newest on `PATH` that `tools/build/python_ok.py` accepts: it has `tomllib`; `tools/build/pick_python.sh` picks it, for `mk/kernel.mk` and for `tools/gate/gate_tier.sh`). Every make recipe runs with `KCONFIG_WARN_UNDEF=y`: a Kconfig reference to an undefined symbol is a warning of `olddefconfig` and an error of `make check-presets` and the Kconfig lint. `kconfiglib` and its menu are in the tree (`third_party/kconfiglib`, digests in `third_party/MANIFEST.json`): every tool reads that copy, never an installed one. |
| QEMU: `qemu-system-riscv64`, `qemu-system-aarch64`, `qemu-system-x86_64` | `make qemu*` targets and the QEMU scenarios of the gate. |
| riscv64 binutils: `riscv64-unknown-elf-as`, `riscv64-unknown-elf-objcopy` | On every host: the hand-assembled riscv64 test programs whose digests `build/image_hashes.rs` holds, which every kernel build and host suite reads; `objcopy` makes the VF2 and U-Boot kernel binaries. |
| `mkfs.fat` (dosfstools) and mtools (`mcopy`) | Every FAT volume and disk image. Homebrew installs `mkfs.fat` in an `sbin` directory, which must be on `PATH`. |
| `zig` | `make lxthreads`, the pthreads test of the Linux personality: `zig` is its C compiler and linker. |
| A Linux-targeting `clang` (`LX_CC`) | The static Linux test program. |
| A container runtime | The Linux kernels of vsbench's Linux column, built with Linux's own Kbuild in a pinned container (`make lx-kbuild-image`, `tools/build/lx_kbuild/run.sh vsbench`). Without one the script prints `SKIP: <reason>`. |
| `cargo-deny` | The supply-chain check of the N0 tier, offline. |

`tools/gate/ci_check.sh` looks for the tools its selected rows need before its first build and
refuses to start (exit 2) when one is missing, naming it, the `tools/build/fetch.py` inventory
item that provides it and the install command.

The ISA targets are `riscv64imac-unknown-none-elf`, `aarch64-unknown-none-softfloat` (the
kernel) and `x86_64-unknown-none`. Every ring-3 image, `std` or not, is built for the one
target spec of its ISA, `sdk/targets/<isa>-unknown-azos.json` (see [sdk.md](sdk.md)), which
carries the image layout as well: no image has a linker script or a cargo configuration of
its own (`userspace/.cargo/config.toml` is the one; `tools/lint/user_entry_lint.py`). The one
exception is the Linux runtime (`userspace/services/lxrt`) on aarch64 and x86_64, built for
rustc's soft-float targets because it shares the Linux program's FP registers. The target and the codegen flags of every
build come from the expanded Kconfig through `tools/build/kconfig_to_cargo.py`.

## Fetching what the build needs

Source: `mk/fetch.mk`, `tools/build/fetch.py`, `tools/build/third_party_fetch.sh`,
`third_party/MANIFEST.json`, `third_party/known_cves.tsv`.

`make build` never downloads. `make fetch` is the one target that does, and it fetches
everything the build takes from outside the checkout: the four pinned source trees
(`limine`, `linux`, `lvgl` (sparse; no build consumes it yet), `u-boot`, through `third_party_fetch.sh`), the dated
Rust toolchain with `rust-src` and `llvm-tools-preview`, the host tools the recipes call
(Homebrew on macOS: the exact `brew install` line is printed and run; on Linux the apt or dnf
line is printed and not run), the Python packages
(in a venv under `$AZOS_OUT/venv` when the host interpreter lacks them), the `make lx-kbuild-image`
container image and, from the pinned Linux tree, the kernels of vsbench's Linux column
(`$AZOS_OUT/build/vsbench-linux`, `tools/bench/vsbench_linux_in.sh`). Every explicit
`cargo +<channel>` uses the dated channel of `rust-toolchain.toml` (`RUST_CHANNEL`). Anything
already present at the right version is skipped; the end is a table of what was fetched,
installed or already OK. The vendored crates are in the tree and need no network.

| Command | Effect |
|---|---|
| `make fetch` | Everything above. A tree is skipped when its `HEAD` is the pinned gitlink. |
| `make fetch ADVISORIES=1` | Also rewrites the tracked RustSec snapshot (`third_party/advisory-db`) when it is older than its 45-day limit. Without it `make fetch` changes no tracked file; `fetch-check` shows the snapshot's age. |
| `make fetch CONFIG=1` | Only the trees the `.config` consumes: `X86_BOOT_LIMINE` gives `limine`. `u-boot` (only the riscv64 netboot gate row builds it) and `linux` (vsbench's Linux column) have no symbol and come with plain `make fetch`. |
| `make fetch COMPANION=1` | Also the optional companion peer's venv from its hashed lock files; `COMPANION_OPTIONAL=1` adds matplotlib, Pillow, scipy, opencv-python and astropy. |
| `make fetch-check` | Read-only. For each tree: the pin, the checkout state, the newest stable upstream tag (`git ls-remote --tags`; `OFFLINE=1` skips it), the CVEs of `known_cves.tsv` and whether an update exists; the RustSec result for the lockfiles; every inventory item with its state, where it is used, its pinned version, source and checksum. |
| `make fetch-update NAME=<tree> [VERSION=<tag>]` | Moves one pin: the `tag` in `.gitmodules`, the gitlink, `third_party/MANIFEST.json`; fetches the tree (which verifies the tag peels to the gitlink); prints what changed and what to rebuild and test. It does not commit. |

A vendored crate is not moved by `fetch-update`. `python3 tools/build/vendor.py bump CRATE VERSION
FILE.crate [--from OLD]` replaces one package under `third_party/vendor` offline. It records
the new version and the archive's SHA-256 in `VENDOR_PIN` and in each tracked consumer
`Cargo.lock` outside the vendor directory that pins the old version. It refuses an unknown or pruned
crate, a malformed or older version, a `.crate` of another name or version or with a member outside
its directory, and a lockfile with another checksum. `vendor.py add CRATE VERSION FILE.crate` puts in a
package the tree does not hold, with the same checks. A second version of a crate goes to
`CRATE-VERSION`, beside the first. It writes no lockfile. Both verbs leave out a crate's `.pem` and `.key`
test files, and its `.gitignore` and `.gitattributes`. `userspace/lib/tls-probe/vendor.py check` then
judges the tree; `regen` moves all of it. `fetch-check` reports advisories offline through
`tools/lint/advisories.sh`.

The inventory is data in `tools/build/fetch.py`. `python3 tools/build/fetch.py self-test`
(part of the N0 lint tier) checks the config-to-trees mapping, the pin rewrite on a temporary copy,
and that every download verb (`curl`, `git clone`, `pip install`, `cargo install`, `rustup`,
`brew install`) and every tool command found under `mk/` and `tools/` belongs to an inventory item,
each with a canary that turns it red. Two things are on the inventory but not fetchable: the
x86 microcode files (`make ucode`) and the Linux reference kernels of vsbench.

## Where outputs go

Source: `tools/lib/out_dir.py`, `mk/vars.mk`, `tools/lint/out_dir_lint.py`.

Every output (kernels, images, ELFs, cargo target directories) lives under `AZOS_OUT`,
never in the checkout. The default is `$HOME/azos-out/<checkout name>-<8 hex digits of its
real path>`: one root per checkout, so two worktrees never share outputs. `python3
tools/lib/out_dir.py` prints it; the `AZOS_OUT` environment variable overrides it.

| Path | Holds |
|---|---|
| `$AZOS_OUT/build/` | Generated configs, hash tables, ELFs, disk images, kernel images |
| `$AZOS_OUT/target/` | The cargo target directory of the root workspace (`CARGO_TARGET_DIR`); `make check` uses `target/check-<preset>/`, one per preset, so the cells do not rebuild each other |
| `$AZOS_OUT/tgt/user-<isa>/` | The one cargo target directory of every ring-3 image of that ISA (`user-aarch64` carries the granule suffix, `-16k`, `-64k`): `core`, `alloc` and the shared crates are built once per ISA and profile, and each ELF is at `<triple>/release/<bin>` |
| `$AZOS_OUT/tgt/<dir>/` | The cargo target directory of the standalone crate at `<dir>` (every suite under `tests/host/`) |
| `$AZOS_OUT/sel-<name>/` | The output roots of the size-budget kernels (`sel-size`, `sel-size-microvm`, `sel-native`, `sel-control`): their ring-3 images, SDK and image tables come from another configuration than the gate's, and kept apart they never rewrite the shared ones |

Rust sources `include!` generated tables from `$AZOS_OUT/build`, so `AZOS_OUT` is exported
to every command. To run a bare `cargo` command, export `AZOS_OUT` and point
`CARGO_TARGET_DIR` under it. `python3 tools/lint/out_dir_lint.py` fails when a tool writes into
the checkout. `make clean` removes `$AZOS_OUT`; `make prune` deletes stale build variants.
`AZOS_SCCACHE=1` puts `sccache` (when it is on PATH) in front of rustc for `make` and the gate scripts (`tools/lib/rustc_cache.sh`, cache under `$HOME/azos-out/sccache`); it only reuses a unit built at the same source and target paths.

The validation type-checks (`make check CHECK_PROFILE=validate`, `make check-compile`,
`make check0 COMPILE_ONLY=1`) use one cargo target directory that every checkout shares,
`$HOME/azos-out/shared-target/check-<isa>-<preset>` (`python3 tools/lib/out_dir.py
--shared-target` prints its root), so build-std and the crates.io dependencies are built once.
The units of each checkout's own crates carry `--cfg azos_wt=<id>`, so no two checkouts share
one, and freshness there is judged by the checksums of the sources (`-Zchecksum-freshness`), not
by their mtimes: a run stopped half-way or a tree moved to another commit can leave a unit newer
than sources it never read. `AZOS_SHARED_TARGET=<dir>` moves it;
`AZOS_SHARED_TARGET=0` turns it off. The tag changes the code, so only the validate profile
uses it: release builds, images, ring-3 ELFs and the release-profile `make check` keep their
target directories under `$AZOS_OUT`. Two cargo runs on the same cell wait for its file lock.
A type-check builds no userspace image. `make check` makes a missing image table from the ELFs that exist, and a missing
program takes a one-page stand-in for its memory budget (`AZOS_TYPECHECK=1`, set only on the cargo command of the
type-checks). A present image that does not fit still fails the check. A bare-metal or emitter crate type-checked
with stand-ins names a static library that does not exist, so no build links it, and every `make` target refuses
`AZOS_TYPECHECK` in the environment. A table written before image layouts existed is treated the same way. A host test
build never becomes an image and stands in for a program the host table lacks; a real budget test reads `built_layout`.

The ring-3 programs are type-checked apart from any configuration: `tools/build/userspace_check.sh <isa>...`
(after the image table in `make host-image-table`, and the gate row "userspace: every program compiles") takes the
cargo line of every program rule on each ISA under a configuration that turns every program on, so a program only an
option builds is checked too. A Cargo feature that is off by default and is not a canary is a build of its own: the
crate names it in `[package.metadata.azos]`, `check_variants = ["az"]` (checked alone, `--no-default-features`) or
`check_addons = ["fork-bomb"]` (added to the rule's features). The C test programs are compiled by their own rules;
a C directory that no rule compiles gives its reason in `azos.toml` (`check_skip = "..."`). A program directory no
rule builds, or a feature named nowhere, is red (`tools/build/optional_programs.py`).
`make prune` (`tools/build/prune_build.py`) also trims the shared directory: it drops old
variants and never another checkout's crates.

Keys: a development build embeds the test signing key (the pair is generated in
the `keys` directory beside `tools/sign/gen_test_key.py` and is not committed; the `dev-key` feature). A release build refuses
that key and needs `TOPOLOGY_PUBKEY_PATH` to name the fleet public key.

## The configured system

Source: `Makefile`, `mk/vars.mk` ("The configured system"), `mk/kernel.mk`, `mk/qemu.mk`,
`tools/build/make_help.txt`.

`make defconfig`, `make config` (or `make defconfig-<name>`) selects; `make build` builds exactly that;
`make qemu` boots exactly that. The ISA is the configuration's (`CONFIG_ARCH_*`, the
ARCH choice in `config/arch/Kconfig.isa`). `make defconfig` defaults to native generic on the host ISA,
with `make defconfig PRESET=desktop ARCH=aarch64` selecting a preset without questions and
`make defconfig-generic-sbc-aarch64-dev+qemu+linux-dev` explicitly requesting Linux compatibility.
`make build` builds the native Rust
standard library for the selected ISA's SDK, the kernel, the ring-3 images
the `.config` enables and the system volume that
carries exactly those, then prints where they are. For a board that is not
`BOARD_QEMU` the volume is signed with the machine's own key: set `TOPOLOGY_PRIVKEY_PATH` and
`TOPOLOGY_PUBKEY_PATH`, or the volume is refused; the test key signs for QEMU alone. An image is enabled by its Kconfig
symbol `USERSPACE_<NAME>` (generated from the program metadata under `userspace/` by
`tools/build/gen_userspace_kconfig.py`): the console program, the images the topology starts and what
`make config` adds. One that is off is left out of the build, is not on the volume and is not in the
table of image hashes the kernel binds (`mk/system.mk`, `mk/vars.mk` "The images the .config
builds"); the kernel boots without it. The gate asks for all of them
(`tools/build/gen_userspace_kconfig.py --all-on`), as its scenario volumes boot test programs:

| | riscv64 | aarch64 | x86_64 |
|---|---|---|---|
| Kernel | `$AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel` | `$AZOS_OUT/build/kernel-aarch64.img`, the arm64 Image (`-16k`/`-64k` with another granule) | `$AZOS_OUT/build/kernel-x86_64.elf` |
| System volume | `$AZOS_OUT/build/disk-system.img` | `$AZOS_OUT/build/disk-aarch64-system.img` | `$AZOS_OUT/build/disk-x86_64-system.img` |
| SDK target, built SDK | `sdk/targets/riscv64imac-unknown-azos.json` (`riscv64gc-unknown-azos.json` with `RV_USER_LP64D`), `$AZOS_OUT/sdk/riscv64` | `sdk/targets/aarch64-unknown-azos.json`, `$AZOS_OUT/sdk/aarch64` | `sdk/targets/x86_64-unknown-azos.json`, `$AZOS_OUT/sdk/x86_64` |
| `make qemu` (a copy of the system volume on virtio-blk, or of the whole GPT disk on NVMe (EFI x86_64), `-m` from Kconfig `RAM_SIZE`, `-smp` from `QEMU_SMP`; a desktop or server image also gets a virtio NIC with its ssh port forwarded to `QEMU_SSH_PORT` on the host (2222), and an image with a framebuffer source a display window with virtio keyboard and mouse; x86_64 defaults to a headless microvm) | QEMU `virt` | QEMU `virt`, GICv3, entered at EL1 (`qemu-aarch64-el2`: at EL2) | QEMU `microvm`, PVH entry (or q35 + OVMF with `X86_BOOT_EFI`) |
| Variants | `build-rvv`, `build-pci`, `qemu-smp`, `qemu-full-smp`, `qemu-rvv`, `qemu-full-smp-rvv`, `qemu-pci` | | `qemu-pci-x86_64`, `run-x86-pc` (each from its own defconfig; q35 with OVMF, booted by Limine; needs `LIMINE_DIR`, `OVMF_CODE`, `OVMF_VARS`) |
| Type-check only | `make ARCH=riscv64 check` | `make ARCH=aarch64 check` | `make ARCH=x86_64 check` |

With Kconfig `PKG_VOLUME` (on by default in the desktop and server presets) the build also makes the
disk the system boots from, `$AZOS_OUT/build/system-disk-<isa>.img`: a GPT of the system volume, the
records partition and the package volume, `PKG_VOLUME_MIB` large. `make qemu` boots a copy of it. The
UEFI disk below carries the same partition. `make build PKG_SOURCE=FILE` puts FILE on that volume as
the installer's `SOURCE.CFG` ([services.md](services.md)).

For the native EFI path, select `X86_BOOT_EFI` in `make config` and build
with `make build`. The x64 PE/COFF application contains the kernel's measured
load segments, including its embedded image ID. The build stages it as
`x86-efi-esp/EFI/BOOT/BOOTX64.EFI` under the build output directory. `make qemu`
uses q35, `OVMF_CODE` and a private copy of `OVMF_VARS`, and boots one NVMe disk,
`x86-efi-disk.img`: a GPT whose EFI system partition is the system volume with
the application on it. The kernel mounts the partition it was loaded from
([storage.md](storage.md), "The boot partition"), so on a machine the system's
files go on the partition that holds `BOOTX64.EFI`, not on another one. The EFI choice turns the PCI and NVMe drivers on for QEMU unless the
configuration says otherwise; without NVMe `make qemu` refuses to start. The stub reserves
the kernel at its linked physical address, validates the memory map and RSDP,
obtains optional GOP, SMBIOS and RNG data (mixed with zero entropy credit),
and retries ExitBootServices with a fresh map if the key changes. Firmware
must be able to allocate the linked extent at 16 MiB. The EFI interface is
64-bit only. Initrd and firmware command-line loading are unsupported.
This QEMU firmware setup has no enrolled Secure Boot keys.

On aarch64, `A64_EFI_ENTRY` also builds the Image as `kernel-aarch64.efi` and
stages it as `a64-efi-esp/EFI/BOOT/BOOTAA64.EFI`. The application
(`arch/uefi/boot/aarch64.rs`) takes the device tree from the firmware's
configuration table, puts the Image in the first gigabyte of RAM, adds every
range the UEFI memory map keeps to the tree's reservation block, leaves boot
services and enters the Image at the firmware's exception level with the MMU and
the data cache off. With `KASLR_PHYSICAL` it draws the Image's place from the
firmware's random numbers. It reads no load options and uses no runtime
service.

`/chosen` gets what only the application knows. `kaslr-seed` comes from
`EFI_RNG_PROTOCOL` mixed with the one the firmware's tree has, if any, and
`rng-seed`, where the tree has none, from other bytes of the same generator. The
Image's SHA-256 is in `azos,image-sha256`, by which the kernel finds the slot
that holds the same image, and the disk the application was loaded from is in
`azos,boot-disk` ([storage.md](storage.md), "The boot partition"). The firmware's framebuffer (GOP) is a
`simple-framebuffer` node. The server and desktop hardware classes build the
application by default. The riscv64 application does the same.

Firmware that publishes no device tree (QEMU without `acpi=off`) gets one made
from its static ACPI tables: CPUs, GIC and ITS from the MADT, the timer from the
GTDT, the PSCI conduit from the FADT, the console from the SPCR and PCIe from
the MCFG, with the memory windows the firmware's PCI root bridges report. The
IORT gives the SMMUv3 nodes and each host bridge's `iommu-map` and `msi-map`. The
kernel keeps one parser. AML is never run: `/chosen/azos,missing` names what
only AML describes, and `/chosen/azos,described-by` marks such a tree. Each
table's length and checksum are checked, a device window over RAM is refused,
and a table that is damaged or unclear refuses the boot by name. A `TPM2` table
does not: sound or damaged, `azos,missing` has `tpm`, and the kernel takes the
TPM for one that does not work ([security.md](security.md), "TPM").

On riscv64, `RV_EFI_ENTRY` stages `rv-efi-esp/EFI/BOOT/BOOTRISCV64.EFI`
(`arch/uefi/boot/riscv64.rs`). It differs from the aarch64 one where the ISA
does: the boot hart comes from `RISCV_EFI_BOOT_PROTOCOL`, and the kernel runs
only at the address it is linked at (`RISCV_DRAM_BASE` plus 2 MiB), so it is
copied there after boot services are left, and the application refuses to start
it when the firmware keeps memory there. The application is linked as a
static-pie ELF and `arch/uefi/boot/elf_to_pe.py` turns it into PE32+, one
section per permission. Firmware with ACPI tables only is translated as on
aarch64: harts and PLIC, or IMSIC and APLIC, from the MADT, the ISA string and
the timebase from the RHCT. What the applications of the three ISAs share is
`arch/uefi`.

The development-only `X86_EFI_CORRUPT_MAP_CANARY` truncates a descriptor and
must print `[EFI] refusing to boot: invalid memory map` before the kernel starts.
The Limine PC target remains available with its own configuration.

An aarch64 `make qemu` runs under HVF on an Apple silicon host whose QEMU can use
it, and under TCG otherwise; every other ISA runs under TCG. An image that enters
at EL2 stays on TCG, since HVF has no guest EL2. `QEMU_ACCEL=tcg` or `hvf` overrides
it.
`make debug` is `make qemu` for the ISA the configuration
selects, with QEMU's gdbstub on 127.0.0.1:`DEBUG_PORT` (1234) and the CPUs stopped at reset. It writes the
debugger script of the kernel ELF (`$AZOS_OUT/build/debug_<isa>.gdb`, or `.py` for lldb) and prints the command that
starts the debugger: `riscv64-elf-gdb` on riscv64, lldb on aarch64 and x86_64 (a gdb built for them is used when
installed; nothing is downloaded). The script loads the ELF's symbols and connects. The kernel is slid by KASLR, so
the ELF's addresses match the running image only after `azos-slide 0x<base>`, the base in the console's
`[KASLR] image slid to 0x<base>` line. A panic's backtrace (Kconfig `PROFILER`) becomes function, file and line with
`python3 tools/dev/symbolize_bt.py <kernel ELF> <console log>`. `make qemu-gdb` is the same target;
the `az-*` commands the script loads (task table, capabilities, kernel log) are in [debugging.md](debugging.md).
Use `make build` for all three ISAs. The gate's kernel-only `x86_64` alias
is available for one release.

The build expands its configuration with `olddefconfig` into a file under
`$AZOS_OUT/build/`, builds with the target and `--features` that `tools/build/kconfig_to_cargo.py`
prints, and embeds the table of image hashes the seccomp profiles are bound to. Variables:

| Variable | Meaning |
|---|---|
| `ARCH=riscv64\|aarch64\|x86_64` | The ISA of `make check`, `make doc` and `make azos-guest`; the default is the one `.config` selects |
| `AARCH64_PAGE_SIZE=4096\|16384\|65536` | The aarch64 translation granule of the kernel; one program image runs on all three |
| `QEMU_LOG_LEVEL=err\|warn\|info\|debug` | Log level of the QEMU kernels (default `debug`) |
| `CHECK_SELECT=...` | A selection on the cell `make check` type-checks (`tools/build/kconfig_to_cargo.py --select`), for example `ktest` |
| `CHECK_DEFCONFIG_<isa>=...` | A different defconfig for `make check` |
| `TOPOLOGY_PUBKEY_PATH=<file>` | The topology public key a release build embeds; `vf2`, `k1`, `rpi5` and `build-fleet` refuse to build without it |
| `BUILD_TYPE=DEV` | `vf2` only: a development image (the test key allowed, `KTEST` possible); unset is the product build |
| `NETBOOT_CASE=<case>` | The case `make netboot-row` runs (default `x86-pxe`) |
| `PRUNE_ARGS=--dry-run` | `make prune` only reports |

Other targets:

| Target | What |
|---|---|
| `make sdk`, `make sdk-check` | The SDK of the `.config` ISA; the port layer's checks ([sdk.md](sdk.md)) |
| `make ports` | ripgrep (`rg`), fd (`fd`), kibi (`kibi`) and six commands of uutils for the three ISAs from `third_party/ports` and the vendored crates; all are system-volume images (Kconfig `USERSPACE_RG`, `USERSPACE_FD`, `USERSPACE_KIBI`, and `UUTILS_EACH` or `UUTILS_ONE`) |
| `make lxthreads` | The pthreads test of the Linux personality, linked with musl by `zig` |
| `make micro-config`, `micro-topology`, `micro-check`, `micro`, `micro-test`, `micro-qemu` | The MCU kernel (`micro/`): riscv32imac, M-mode, PMP |
| `make vf2`, `flash-vf2`, `vf2-console`, `vf2-ktest`, `vf2-pstore` | The VisionFive 2 image, writing it to an SD card (`VF2_SD`), its serial console (`VF2_SERIAL`), and the board-farm rows (`tools/dev/farm/README.md`) |
| `make k1`, `flash-k1`, `k1-console` | The same for the SpacemiT K1 (`K1_SD`, `K1_SERIAL`) |
| `make build-fleet` | The Fleet-profile kernel and its board volume |
| `make azos-guest ARCH=riscv64\|aarch64` | The hypervisor kernel, a guest kernel and the host volume that carries it; `tools/dev/run_guest.sh <isa>` boots it |
| `make topology-files` | The signed capability topology files for both ISAs |
| `make sim SIM_DEFCONFIG=<defconfig> SIM_CPUS=<n>` | The host dry boot of a topology: the records its boot admission would write, without a QEMU ([static-topology.md](design/static-topology.md)) |
| `make make-gguf` | The policy file |
| `make qemu-systest` | The system-call test program in ring 3 |
| `make qemu-dhcp-smoke`, `qemu-net-pair` | Network smoke runs |
| `make lx-kbuild-image` | The pinned container that builds vsbench's Linux kernels |
| `make ota-send`, `tftp-serve`, `boot-scr` | Send firmware over TCP; serve it over TFTP; the U-Boot A/B slot-selection script |
| `make worktree-seed FROM=<worktree>` | Seed a fresh worktree's cargo caches from another |
| `make wt-prepare WT=<worktree>` | Put a fresh worktree's untracked inputs in place: `.config` from the gate's riscv64 defconfig (or `WT_DEFCONFIG=<name>`), the userspace Kconfig (`tools/build/gen_userspace_kconfig.py`) and the test key pair (`tools/sign/gen_test_key.py`); what is already there is kept |
| `make lint-touched` | Only the lints of `make lint` that the changed paths reach (working tree against `git merge-base main HEAD`, or `GATE_BASE`; map in `tools/lint/areas/*/lint_paths.tsv`): one line per lint and a total, non-zero exit on a red; `GATE_DRY=1` lists the selected lints and runs none; `GATE_LINT_JOBS=N` runs N lints at a time (default 1) and the total line gives the wall seconds and the sum of the lints' seconds. A changed file under `tools/`, or a `.tsv` or `.baseline`, that no lint names selects every lint; exit 2 (run the whole `make lint`) when a lint's row in `tools/lint/areas/*/lint_paths.tsv` leaves out a file its scripts read, import or run |

The hypervisor kernels use the `*-hv` defconfigs and QEMU CPU options that expose the
extension (`-cpu rv64,h=true` on riscv64, `virtualization=on` on aarch64, `-cpu max,svm=on`
on x86_64); `tools/dev/qemu.sh` lists the modes. See [virtualization.md](virtualization.md).

## Network boot

Source: `tools/gate/netboot/`, `mk/qemu.mk` (`netboot-row`, `netboot-uboot`), the `netboot ...` rows of
`tools/gate/ci_check.sh`.

A machine with nothing on a disk fetches AzOS over the network. The rows boot QEMU with no drive
(only the firmware's flash banks and a NIC) and judge the console; each path has canaries that
sabotage the fetch and pass only on the loader's named refusal.

| | Firmware | Path | Rows |
|---|---|---|---|
| x86_64 | OVMF (QEMU's edk2) on q35 | UEFI PXE: DHCP names `BOOTX64.EFI` (Limine), TFTP serves it; Limine reads its configuration and the kernel from the same server | `x86-pxe` |
| x86_64 | OVMF | UEFI HTTP Boot: the DHCP bootfile is an `http://` URL of an ESP image, served by a host HTTP server on a port of the row's own; the firmware registers it as a RAM disk and runs the Limine in it | `x86-http` |
| riscv64 | OpenSBI, then U-Boot 2026.10 (`qemu-riscv64_smode`) | a boot script runs `dhcp` + `tftpboot` of a signed FIT image, then `bootm` | `riscv64-tftp` |
| aarch64 | | none: the kernel is an arm64 `Image` without a PE/COFF header, which edk2's PXE and HTTP Boot cannot run | none |

```sh
make netboot-row NETBOOT_CASE=x86-pxe        # builds the kernel image, boots the case; exit status = verdict
make netboot-uboot                           # the riscv64 U-Boot, built under $AZOS_OUT/netboot
```

`tools/gate/netboot/row.sh` lists the cases. Each path has a canary for a bootfile the server does not
have; the Limine paths one for a changed kernel byte (`-badkernel`) and one for a changed configuration
(`x86-pxe-badconfig`); the U-Boot path one for a changed kernel (`-badkernel`) and one for an image signed
by a key the device tree does not hold (`-badkey`).

Nothing names a disk to a kernel that came over TFTP, so a machine with none starts released, unless its TPM keeps a stop state. UEFI HTTP Boot with
Limine is different: the loader does not tell the firmware's RAM disk from a disk, so on a machine with no disk the
start counts as one whose disk is missing, and its actuators stay stopped ([effects.md](effects.md)). Such a machine
boots over PXE, or with the own EFI application, which knows the RAM disk of an image with no partition table.

What verifies the fetched image is the loader, because the kernel's own secure-boot gate
(`[SECURE-BOOT]`, `crates/core/ota`) judges `KERN_A.BIN` on the FAT volume and a machine with no disk
has none (the diskless console reads `[SECURE-BOOT] Slot A signature: unverified (no trusted signing key
embedded (dev build))`, which the rows do not judge). So:

- riscv64: U-Boot (`CONFIG_FIT_SIGNATURE`) refuses a FIT whose configuration is not signed
  (`sha256,rsa2048`) by a key of its control device tree marked `required`, or whose kernel hash differs.
  The rows print its lines (`Verifying Hash Integrity ... sha256,rsa2048:azos-netboot+ OK`, then
  `sha256+ OK`). Under QEMU the control device tree is QEMU's own with the key added (`-dtb`), and the
  script U-Boot runs sits where its `boot.scr` is read to (`-device loader`).
- x86_64: Limine checks the BLAKE2B-512 the configuration names for the kernel
  (`path: boot():/boot/kernel.elf#<hash>`), and the BLAKE2B of the configuration enrolled in
  `BOOTX64.EFI` (`limine enroll-config`). It is silent when the hash matches; the canaries show it
  panics (`Blake2b hash for URI ... does not match`, `CHECKSUM MISMATCH FOR CONFIG FILE`) when it does
  not. What authenticates `BOOTX64.EFI` itself is the firmware's Secure Boot, which these rows do not
  turn on.

The keys are throwaway test keys made per run; no release key is read.

Needs: QEMU's edk2 images (`OVMF_CODE`), Limine 10.x binaries (`LIMINE_DIR`, default
`third_party/limine`, fetched by `tools/build/third_party_fetch.sh limine`), `mkfs.fat` and mtools, `mkimage` and `dtc`, `openssl`, and for U-Boot a riscv64 GCC
(`riscv64-unknown-elf-gcc`), GNU make and an `ld.lld` (rustc's own is used): the bare-metal GNU linker
cannot make U-Boot's `-pie` image. U-Boot is built from the pinned tree (`third_party/u-boot`,
`tools/build/third_party_fetch.sh u-boot`) out of tree in `$AZOS_OUT/netboot`; the checkout is never
written. A row exits "skipped" when one of these is absent.

The riscv64 row boots a FIT with `bootm` rather than `booti` on the flat `kernel.bin`: a signature cannot
ride on a flat binary. (`booti` would take it: `_start` opens with the Linux RISC-V Image header,
checked by `tools/gate/image_header.py`, and `tools/image/boot.cmd` and `tools/dev/farm/boot.cmd` boot it that way.)

## Boards: VisionFive 2 and K1

Source: `mk/kernel.mk` (`vf2`, `flash-vf2`, `vf2-console`, `k1`, `flash-k1`, `k1-console`), `mk/vars.mk`,
`mk/host.mk` (`boot-scr`), `mk/images.mk` (the board volumes), `tools/image/boot.cmd`, `tools/dev/farm/`,
`tools/dev/dev_uart.py`, `tools/dev/tftp_serve.py`.

Both boards run the riscv64 kernel under U-Boot, as the flat image `booti` starts.

| Command | Writes |
|---|---|
| `make vf2` | `$AZOS_OUT/build/kernel-vf2.bin` and its board volume `$AZOS_OUT/build/disk-board.img`, from `config/defconfigs/robot-sbc-riscv64+vf2.config`. A release build: it needs `TOPOLOGY_PUBKEY_PATH` (the fleet's public key; the test key is refused), the fleet update key (`PROD_PUBKEY_PATH`, by default `prod_pub.bin` beside the test keys) and, to sign the volume, `TOPOLOGY_PRIVKEY_PATH`, the private half of that public key |
| `make vf2 BUILD_TYPE=DEV` | `kernel-vf2-dev.bin` and `disk-board-dev.img`: a development image, signed with the test key pair unless the two variables name others |
| `make k1` | `$AZOS_OUT/build/kernel-k1.bin` and `disk-board-k1.img`, from `config/defconfigs/robot-sbc-riscv64+k1.config`, with the keys of `make vf2` |

The release images, `rpi5` and `build-fleet` among them, also need a signed recovery kernel and stop without
one: `RECOVERY_KERNEL=<file>`, with its signature in `<file>.sig`
([update.md](update.md#slots-boot-record-and-rollback), "The recovery slot of an image").

The board volume is FAT32. Its signed `CONFIG.INI` and topology are bound to the device id kept in the
sectors past the file system (`tools/sign/device_provision.py`), and `tools/image/check_board_disk.py`
checks that the images on it are exactly those the topology declares.

**Console.** `make vf2-console` (or `k1-console`) opens `VF2_SERIAL` (`K1_SERIAL`) at 115200 baud with
`picocom`, else `minicom`. `tools/dev/dev_uart.py` reads the same line with a timestamp on every line,
reconnects after a board reset and keeps each session in `$AZOS_OUT/build/dev_log/`; it needs `pyserial` and
finds the first `/dev/cu.usbserial-*` unless given `--device`.

**SD card.** U-Boot runs `boot.scr` from the root of the card's first FAT partition. `make boot-scr` compiles
`tools/image/boot.cmd` into `$AZOS_OUT/build/boot.scr` (with `mkimage`). That script reads only
`active_slot` from `BOOTMETA` (slot A when the file is missing), loads `KERN_A.BIN`, `KERN_B.BIN` or the
recovery slot `KERN_R.BIN` from `mmc 0:1`, tries the others in turn when one does not load, and appends
`azos.slot=a|b|r` to the kernel command line. The slots, their signature files and the boot record are in
[update.md](update.md#slots-boot-record-and-rollback). `make flash-vf2 VF2_SD=<device>` (`make flash-k1
K1_SD=<device>`) builds the image and, on a Linux host, mounts `<device>1`, copies the image there as
`kernel.bin`, with the recovery slot of the board volume, and unmounts it; the slot script loads the image under its slot's name, `KERN_A.BIN` first.

**TFTP, for development images.** `tools/dev/farm/boot.cmd` replaces the slot script on a development board:
it takes a DHCP lease, fetches `kernel.bin` from the server the lease names and boots it, unverified, with no
SD fallback (compile it with the `mkimage` line in its header). `python3 tools/dev/farm/farm.py net-config`
writes a `dnsmasq` configuration that serves one board (DHCP and TFTP) from the `tftp_root` of the
board's entry (`tools/dev/farm/boards.ini.example` lists the fields); copying a new `kernel-vf2-dev.bin`
there as `kernel.bin` and resetting the board boots it without touching the card. `tools/dev/tftp_serve.py --dir <dir>` is a read-only TFTP server (octet
mode, 512-byte blocks, port 69 unless `--port`) for a host without `dnsmasq`. `make vf2-ktest` and
`make vf2-pstore` run that loop end to end with a relay in the board's supply: wiring, setup and exit codes
are in `tools/dev/farm/README.md`.

## Host tests

Source: `tests/host/`, `tools/gate/rows_for_diff.py`.

Logic that does not need a kernel runs on the host. The Rust suites under `tests/host/` are
standalone crates that pull the shipped source in by path (for example `libsys-tests`
includes `crates/core/libsys/src/pure.rs` with `#[path]`), so the code under test is the
shipped code and not a copy. Run one suite with its own target directory:

```sh
make host-test SUITE=<suite> [TEST_ARGS='<test runner arguments>']
```

`<suite>` is the name of an immediate subdirectory of `tests/host/` or its path (`tests/host/<suite>`).
`gate-tools-tests` runs every Python test file of the tools in parallel (`tools/gate/tool_tests.py`);
`TEST_ARGS` names single files, and `TEST_ARGS=--builds` adds the one that builds images.

For Rust suites, the target runs `cargo test --release` through `tools/test/host_env.sh`, which expands the gate's
configuration for the suites (the robot cell) into `$AZOS_OUT/build/host-tests.config` and sets
`KCONFIG_CONFIG` and the test `TOPOLOGY_PUBKEY_PATH`; a suite run with plain `cargo test` in a fresh
checkout does not compile. Any other command runs the same way: `tools/test/host_env.sh <command>`.

`tools/gate/rows_for_diff.py --host` prints the suites that a diff reaches: a suite is selected
when a changed path is in it, in a crate it reaches through `path =` or `workspace = true`
dependencies, or in the directory of a file it (or such a crate) pulls in with `#[path]` or
`include!` (`tools/gate/gate_rows.py`'s crate graph, which the row deps below also use).
`tests/fuzz/` holds the `cargo-fuzz` targets, run by `tools/gate/fuzz.sh`.

## ktest

Source: `crates/core/ktest/src/lib.rs`, `kernel/src/ktest.rs`, `config/axes/Kconfig.build`.

`ktest!` defines an in-kernel test, `fn() -> Result<(), &'static str>`, and places its entry
in the `azos_ktest` link section, which every kernel linker script brackets with
`__start_azos_ktest` and `__stop_azos_ktest`. The tests are compiled only with Kconfig
`KTEST` (the kernel feature `ktest`, development builds only); with the feature off the crate
is not in the dependency graph and the section is empty. A ktest kernel runs the registry
at boot, prints TAP on the console, and powers off. On aarch64 it leaves QEMU through
semihosting `SYS_EXIT` (`KTEST_SEMIHOSTING_EXIT`), because PSCI `SYSTEM_OFF` carries no status.

| Phase | Macro | Runs |
|---|---|---|
| `EARLY` | `ktest!` | on the boot hart, after boot init, before the scheduler starts |
| `LATE` | `ktest_late!` | in a kernel task once the scheduler started and every hart is online, so a test may create tasks and block |

Tests run in order of phase and then name, not link order. The kernel does not unwind: a
panic ends the run, and the panic handler reports the test that was running as failed. The
same registry serves ring 3 through `#[azos::test]` ([sdk.md](sdk.md)).

## Build slots

Source: `tools/build/build_slot.sh`, `tools/build/build_slot.py`, `tools/dev/buildq`.

A heavy build runs only while it holds one of the host's build slots, so several checkouts, agents and the landing
pipeline never compile at the same time beyond what the cores carry:

```sh
tools/build/build_slot.sh agent <command...>    # anyone's build or test
tools/build/build_slot.sh land <command...>     # the landing pipeline validating
tools/build/build_slot.sh --status              # who holds the slots
```

A slot is an `flock` on `$BUILD_SLOT_DIR/slot.<n>` (default `$HOME/azos-out/build-slots`, `BUILD_SLOT_SLOTS` slots,
2 by default): the kernel drops it when the holder dies, whatever the signal. A `land` job that finds every slot taken
waits holding a lock on `wait-land.<pid>`; an `agent` job that sees such a lock held takes no slot until the landing
job has run. A running job is never preempted. Inside a slot `CARGO_BUILD_JOBS` is the core count divided by the slots
(`BUILD_SLOT_JOBS` overrides), `BUILD_SLOT_HELD` is set so that a nested call runs directly, and an agent job runs at
`nice` 10 (`BUILD_SLOT_NICE`). A directory that cannot be written (a sandbox) runs the command with no slot, and a wait
longer than `BUILD_SLOT_WAIT_S` (3 h) exits 75. Every grant is appended to `waits.tsv` there.

`make` and the gate tiers go through the slots by themselves (`tools/dev/buildq` is the older name of the same
scheduler; `BUILDQ=0` skips it). A bare `cargo` outside a slot is not counted. `tools/build/build_slot.sh --self-test`
runs the scheduler's canaries.

## Check tiers

Source: `mk/lints.mk`, `tools/gate/gate_tier.sh`, `tools/gate/ci_check.sh`, `tools/gate/ci/ci_check.sh.in`, `tools/gate/ci/area/*.sh`, `tools/gate/ci/gate_tier.sh.in`, `tools/gate/gen_driver.py`, `tools/gate/check_fast.sh`,
`tools/gate/rows/*.tsv`, `tools/gate/rows_for_diff.py`, `tools/test/main_baseline.sh`.

| Tier | Command | What it runs |
|---|---|---|
| N0, the edit loop | `make check0` | `make ARCH=<isa> check` for the three ISAs, the lints below, `cargo deny`, and the host suites the diff reaches |
| N0 without the companion | `make check0-nocompanion` | N0 with the optional companion repo hidden (`AZOS_COMPANION_DIR` names a missing path), after `tools/gate/nocompanion_check.sh` shows that nothing else asks for it; `tools/lint/companion_dep_lint.py` (in N0) keeps the repo's path out of the tools |
| N1, the change check | `make check1` | N0's suites, then the per-ISA smoke boots and the QEMU gate rows that the diff maps to |
| Fronts' check | `make check-fast` | Per ISA: one ktest boot, one boot of the same kernel with every composable runtime canary armed, and one userspace boot (the ABI conformance checks) |
| Full | `make ci` | `tools/gate/ci_check.sh`: every feature combination built with zero warnings, every host suite, every lint, and every QEMU scenario |
| Full, with the companion | `make ci-full` | The kernel builds, then the optional companion peer's tests and the protocol sync check (`tools/gate/ci_full.sh`). The companion repo is an optional client: those two steps run when it is found (`AZOS_COMPANION_DIR`, else the sibling of the checkout) and print one skip line otherwise; `COMPANION=1` makes its absence a failure, `COMPANION=0` leaves it out. `make ci` skips the rows that boot against a companion peer the same way |
| Host baseline | `make host-baseline [REV=<rev>] [OTHER=<rev>] [CELL=tier]` (`tools/test/main_baseline.sh`) | Every host suite, with default features and with each feature set the full gate runs whole, in a scratch worktree of `REV` (default `main`): the status of each test in `results.tsv` and the tests that failed or did not build, by owning area, in `reds.txt`; an existing `results.tsv` is reused. `OTHER` lists those that are new or gone against `REV` and fails on a new one; `CELL=tier` builds with the configuration of `tools/gate/gate_tier.sh` |
| Presets | `make check-presets` | Every preset expands on every ISA ([config.md](config.md)) |
| Installed systems | `make product-images [PRODUCT_ISAS=aarch64\|x86_64]` | The desktop and the server (with the installer) as installed, on PCI, built for real on aarch64 and x86_64: kernel, ring-3 images and the image table from them, no stand-ins, so a renamed or missing image fails; a configuration with the boot self-tests or ktest on is refused. Each system builds in `$AZOS_OUT/product/<preset>-<isa>`, kept between runs; `PRODUCT_CONFIG_ONLY=1` stops after the configurations |
| Topology rules | `make check-neverallow` | No preset's, defconfig's or the MCU kernel's topology breaks a `neverallow` rule |
| Kconfig cost lines | `make check-kconfig-cost` | A help `Cost` figure is a computed one (`tools/lint/kconfig_cost.tsv`), or its symbol is listed in `tools/lint/kconfig_cost_known.tsv`; every measured symbol has exactly one computed paragraph |

Regenerate the Kconfig cost table with `python3 tools/lint/kconfig_cost.py table RESULT.json ...`,
passing the large-step sweep results (`tools/bench/limits_cost.py sweep --arch <isa> --steps large`)
of the architectures to measure. The tables also record each sweep's base configuration (`#base`
lines: its name and a content hash); an architecture with no sweep carries an `#excluded` line, and
the lint requires one of the two for every target `limits_cost.py` can build.
`python3 tools/lint/kconfig_cost.py helps` rewrites the computed help paragraphs from the table. The
lint checks the per-unit figures against the recorded RAM symbol deltas. Run
`python3 tools/lint/kconfig_cost.py unmeasured` for the reason each remaining symbol and architecture
pair lacks a figure.

Each `tools/gate/rows/<area>.tsv` lists its keyed rows with its tier (`n1` rows may run in the change
check; `n2` rows run only in the full gate) and the path globs that select it. A row's globs
must cover what it demonstrably reads (`tools/gate/gate_rows.py` `required_deps`): its host suite
and that suite's crate closure, the scripts and fixtures its call and functions name, the
programs of the disk image it boots, the optional crates and test-hook files of its features,
and the files that print the markers it waits for. `python3 tools/gate/gate_rows.py --check-deps`
names each row and source a manifest line misses, `--check` runs it with the other manifest
checks, and `--write` adds the missing globs and keeps every existing one; a source edit that
moves a marker or a hook turns the check red until `--write` runs.

`tools/gate/ci_check.sh` is generated by `python3 tools/gate/gen_driver.py --write` from the
engine template `tools/gate/ci/ci_check.sh.in`, the sections of `tools/gate/rows/<area>.sh` and the helper
functions of `tools/gate/ci/area/<piece>.sh` (an area's helpers sit in its piece, the gate's in `gate-*.sh`;
`tools/gate/ci_split.py --check` holds the layout of `tools/gate/ci/SPLIT.md`);
`gen_driver.py --check` (a lint of N0) refuses a hand edit. Add a row to the section in
`tools/gate/rows/<area>.sh` that runs with the required kernel image and shell variables, and put
`# gate-slot: <slot> [<seq>]` directly above the section: the slot is a `#@slot <slot>` line of the
template, where the engine has the kernel and the environment the row needs; the calls of a slot run
by `<seq>`, then area, then name. The generated file sources the area files in name order and calls
each section at its slot, so two areas never edit the same file. A row that needs a different engine
state gets a new `#@slot` in the template. `tools/gate/gate_tier.sh` is generated the same way from
`tools/gate/ci/gate_tier.sh.in` and the lint blocks of `tools/lint/areas/<area>/gate_lints.sh`: a block is the
`lint "<label>"` step with the comment above it, opened by `# gate-slot: <slot> [<seq>]`, and the label needs its
row in `tools/lint/areas/<area>/lint_paths.tsv`. Run `make regen` (the generator and the generated documents), then
`python3 tools/gate/gate_rows.py --write` to update the area manifests and
`--check-areas` to verify placement against `MAINTAINERS.d/`. For a cross-area
row the host suite takes priority, followed by its row script and then the first
owned manifest path shared by all iterations of the call.

A new row goes to its own drop-in files, so that it never edits a file other changes also append to:
`tools/gate/rows/<area>.d/<name>.sh` holds the section (same form, `# gate-slot:` line included) and
`tools/gate/rows/<area>.d/<name>.tsv` holds its manifest lines; `<name>` is lower case letters, digits,
`_` or `-`, and the pair is created together. The generator sources the drop-ins beside the
area file and calls their sections at their slots; the manifest reads both. The area is the one
the row's host suite or scripts belong to (the same rule as for `<area>.sh`, checked by `--check`), and
`MAINTAINERS.d/` gives `rows/<area>.d/` to that area. A section name or a manifest key that appears
twice, and a row key defined in two files (area files and drop-ins alike), are refused by
`gen_driver.py --check` and `gate_rows.py --check`. `gate_rows.py --write` keeps a drop-in's rows in
its own table.

`tools/gate/rows_for_diff.py --rows` maps a diff to rows: the per-ISA smoke boots first, then the
rows whose globs name a changed file itself or whose gate code changed (the row with the
fewest globs first), then the representative rows of a core change (build graph, config,
boot, trap, `kernel/src/smokes/`), then the other glob hits; at most `GATE_N1_MAX_ROWS`
(default 16) run, and the rest are named for `make ci`. The diff is the working tree against
`GATE_BASE` (default `HEAD`); `GATE_DRY=1` prints what would run.
Knobs of the full gate: `CI_TIER=fast` (every build, host and lint row, one QEMU row per
subsystem per ISA), `CI_TIER=rows` with `CI_ROWS` (the rows named) or `CI_TIER=core` (below); `CI_JOBS` or
`GATE_JOBS` (jobs at once, default 4); `GATE_QEMU_MAX` (QEMUs at once on the host, default 4); `CI_SKIP_QEMU=1`; `CI_SKIP_FUZZ=1`; `CI_INJECT_FAIL=<row>` (a
canary: that row must fail). Per-row timing goes to `$AZOS_OUT/build/ci-logs/timing.tsv`. The
gate is run by hand; there is no hosted CI.

One gate uses an output directory at a time: a second one on the same `$AZOS_OUT` is refused before it writes
there, with the pid of the first (`CI_GATE_WAIT=<seconds>` waits for it, another `AZOS_OUT` runs beside it).
The short tiers (`make check0`, `check1`, `check-compile`, `check-contracts`, `check-fast`) take the directory in the
same way. A `make` that builds or boots, and the lints, share it with each other but not with a gate: each refuses the
other while it runs, and `make qemu` runs until its QEMU ends.

A bigger host is told by its settings; nothing is guessed from the cores. `GATE_JOBS` and `GATE_QEMU_MAX` widen the
boots, `GATE_DISK_MIN_GB` (default 20) is the free disk below which the gate does not start, and the build queue has
`BUILD_SLOT_SLOTS`, `BUILD_SLOT_JOBS` and the load caps `BUILD_SLOT_LOAD_MAX_AGENT` and `BUILD_SLOT_LOAD_MAX_L1`. In
one output directory the rows build one at a time and only their boots overlap. `GATE_BUILD_JOBS=<n>` (default 1) shares
out the rows of a `CI_TIER=rows` run over n lanes. A lane is a gate of its own with a directory of its own: `$AZOS_OUT`,
then `$AZOS_OUT-lane2` and so on, each with the free disk of `GATE_DISK_MIN_GB`. The lanes share out `GATE_JOBS` and the
build threads. Rows of one kernel configuration stay in one lane, which builds it once; a `par -s` row runs alone, after
the lanes. One result line and one ledger in `$AZOS_OUT/build/ci-logs` cover them all (`lanes.tsv` says which lane had
which row), and a lane that dies is a failure.

A rows run makes only what its rows read: the image table and the volumes of their ISA, and the kernels
they boot. Of the lints it runs one, that aarch64 rows boot the Image; `make check0` runs the others.

`CI_FAST=1` with `CI_TIER=rows` boots named rows again after a repair (`tools/gate/ci/fast.sh`). It runs no lint
and no host suite, and it keeps the image table a kernel was built with: a changed test program costs its own
build, its volume and the boot. Its kernels do not check the digest of a program (the test hook
`image-digest-skip-canary`, which only a QEMU build with the test keys takes): a program with other bytes runs
under the row of its name, and the console says so. The signatures of the topology and of updates are checked as
ever. A fast repeat is no evidence: a green one exits 10, says FAST and keeps its logs in
`$AZOS_OUT/build/ci-logs-fast`, every other run fails on the line its kernel prints, and the rows that test the
digest refuse it.

`CI_TIER=core` with `CI_CORE_ISA=<aarch64|riscv64|x86_64>` boots what people use on one ISA: the console,
`abitest`, `ntest`, a package installed and upgraded, a file kept over a power-off, a network lease, the
stop and a lost link, an update and its rollback, memory pressure, races on four CPUs, a SATA and an NVMe
disk, and the whole image of the desktop and of the server preset.
Its rows are in `tools/gate/core_rows.tsv`, at most 15 for an ISA. A listed row that is skipped,
for whatever reason, fails the run, and an opt-in variable does not keep one out. The run ends with the
seconds of each row. The lint `core tier rows` (`tools/gate/core_rows.py check`) refuses a topic that has
neither a row nor a reason on an ISA, and a feature that a preset turns on by default and
`tools/gate/core_features.tsv` does not place under a topic, or under `-` with the reason.

A rows run of every row except the robot, flight and stop boot rows: `tools/gate/close_rows.py --kept FILE`
writes the list for `CI_ROWS_FILE`, and `close_rows.py --log LOG` then fails when the run skipped a row the
list should have kept or ran one it sets aside. A row that boots a robot kernel under a robot name or area is
decided in `tools/gate/close_rows.tsv`: `out` with the reason, or `in` when it boots a piece other systems
share. Host suites, builds, lints and rows of a generic kernel can never be set aside, and the lint
`robot rows decided` refuses a candidate missing from the table.

Every aarch64 row starts QEMU through `tools/gate/qemu_a64.py`, which chooses the accelerator:
HVF on an Apple silicon host whose QEMU can use it, TCG otherwise (`ACCEL=tcg` forces TCG, `ACCEL=hvf`
refuses to start where there is no HVF). A row stays on TCG when HVF cannot do what it asks: `-icount`, a
machine that enters at EL2 (`virtualization=on`), a machine other than `virt`, a CPU model other than
`max`, a counter frequency, or the `--tcg` tag of a row that tests CPU features the host lacks (the ktests,
the 64 KiB granule, the ID-register probe). `tools/lint/qemu_accel_lint.py` (n0) fails a gate script that
names `qemu-system-aarch64` itself or an untagged feature row.

The x86_64 launcher, `tools/gate/qemu_x86.py`, selects TCG unless `ACCEL=kvm` asks for KVM. The gate then refuses to
start where QEMU cannot initialize a KVM guest (a Linux x86_64 host with a usable `/dev/kvm`). The first line of a run and
its result line name the accelerator of the x86_64 rows and the cap of QEMUs. Under `ACCEL=kvm` a row still gets TCG with
`-icount`, a CPU model other than `max` or `host`, feature properties on `max`, or its own mark: `X86_TCG="<reason>"` on
its `par` line or in its function, for what KVM cannot give (SVM on an Intel host, supervisor protection keys, a machine
check bank the test fills). A reason that starts with `unverified:` marks a row nobody has judged under KVM yet.
`tools/gate/qemu_tap.py` refuses to start a marked row under anything but TCG, and
`python3 tools/lint/qemu_accel_lint.py --tcg-rows` lists the marks. The `host` CPU model requires KVM. One `ACCEL` covers a
mixed-ISA gate: `hvf` and `kvm` apply to their own ISA and read as `auto` for the other. The gate counts the accelerator
of every start once per row verdict, including failed rows. The accelerator lint checks the x86_64 table, that the marks
are the listed ones, that no script waits at a number of QEMUs of its own, and direct QEMU calls in the gate scripts,
nested directories included.

A QEMU row that reached its marker also fails when its console printed a warning (`tools/gate/console_judge.py`):
a console program that gave up, a component or program that did not run or is not on the volume, lockdep, a
`WARN`/`WARNING` line, a recovery fallback, a ktest bail-out. Every row gets this through `ok()`, so no row calls it:
the gate puts `tools/gate/qemu_tap.py` first on `PATH` as `qemu-system-<arch>`; it notes the file QEMU's console goes
to and becomes QEMU. A warning a row provokes on purpose, or a development image prints on every boot, is listed
with its reason in `tools/gate/console_allow.tsv` (row-label regex, class, line regex, reason). The end of a gate
run prints how many rows were judged. `CI_CONSOLE_JUDGE=0` turns the judge off; `CI_CONSOLE_PLANT=<row label>`
appends a warning line to that row's console first, the canary that a passing row then fails.

The preset boot rows (`preset boot: <preset> <isa>`, ten presets on three ISAs) run what `make defconfig ARCH=<isa>
PRESET=<preset>`, `make build` and `make qemu` do (from a config of their own, `$AZOS_OUT/build/preset-<cell>.config`), and need the console program the
configuration selected to answer on a clean console. The cells `tools/gate/preset_boot_green.tsv` marks green run;
`PRESET_BOOT_ALL=1` runs the others.

`tools/gate/preset_release.tsv` names, for each preset and ISA a release is tested on, what a person does with it and
the gate row that does it, or that there is none. `python3 tools/build/defconfig_menu.py --release` prints the rows a
release needs green, then what has no row or a row the gate skips, and exits 1 while there is any.

The image's RAM region is the configuration's `RAM_SIZE` (`kernel/build.rs` writes it as `azos_ram.ld`, which the
riscv64 and aarch64 linker scripts include), and `azos_limits` refuses a configuration whose kernel heap and
per-task kernel stacks (`MAX_TASKS` x `KERNEL_STACK_SIZE_KB`) alone do not fit it, naming the limits to lower. An
aarch64 image that requires the hypervisor extension (`HV_REQUIRE`, the static-partition postures) is started by
`make qemu` at EL2.

### Cargo ELF prerequisites

After changing a ring-3 crate's dependency graph, regenerate the Make include
with `CARGO_NET_OFFLINE=true python3 tools/build/gen_elf_deps.py`. Commit the
generated include with the manifest change. The gate checks it with
`python3 tools/build/gen_elf_deps.py --check`.

### Lints

N0 runs each lint after its own self-test, so a lint that went blind fails.

| Lint | Command | Rule |
|---|---|---|
| Output directory | `python3 tools/lint/out_dir_lint.py` | nothing writes into the checkout |
| Boot sequence | `python3 tools/lint/boot_seq_lint.py` | the order of boot steps |
| Facade bypass | `python3 tools/lint/arch_cfg_lint.py --facade` | shared code does not reach ISA-specific modules, and its `target_arch` sites only fall; per-file counts are ratcheted in `tools/lint/arch_cfg_lint.baseline` |
| Trap layer | `python3 tools/lint/trap_lint.py` | the trap layer is written once: no dispatch logic in `entry/<isa>/`, a case for every system-call number |
| Crypto source | `python3 tools/lint/crypto_source_lint.py` | no crate outside `crates/core/crypto` declares, names or `#[path]`-includes a RustCrypto or dalek crate; the sites left are ratcheted in `tools/lint/crypto_source_lint.baseline` |
| Dep direction | `python3 tools/lint/dep_direction_lint.py` | a crate depends on its own layer or a lower one (ranks in `tools/lint/layers.tsv`); the upward edges left are ratcheted in `tools/lint/dep_direction.baseline` |
| Service map | `python3 tools/lint/service_map_lint.py` | the kernel's crates are placed in the 9 service groups (`tools/lint/areas/core-abi/services.tsv`); edges from one group to another group's crate are counted per pair and ratcheted in `tools/lint/service_map.baseline`; a kernel file that wires several groups by nature (boot, entry, driver glue) is a `root` row with its reason and is not counted |
| Service hot lanes | `python3 tools/lint/service_hot_lint.py` | `dyn` and function-pointer calls reachable by name from the trap, syscall, fault and IRQ lanes, ratcheted in `tools/lint/service_hot.baseline` |
| Maintainers | `python3 tools/lint/maintainers_lint.py` | every tracked file has exactly one owning subsystem in `MAINTAINERS.d/<area>.tsv`; the most specific glob decides, a tie or no match fails |
| Hooks | `python3 tools/lint/hooks_lint.py` | every runtime hook (`set_*hook`, `set_*sink`, `install_*hooks`, a `ro_hook!` static) is in `tools/lint/areas/*/hooks.tsv` with its installer files and what it becomes |
| Driver matrix | `python3 tools/lint/driver_matrix.py` | every device interface the kernel hosts names a reference driver and the gate row or host test that runs it, or why it has none (`tools/lint/areas/devhost/driver_matrix.tsv`); the table in [drivers.md](drivers.md#reference-drivers) is that list |
| Arch layout | `python3 tools/lint/arch_layout_lint.py` | the three ISAs share one file layout; ISA-only code is under `ext/` |
| Kconfig | `python3 tools/lint/kconfig_lint.py` | Kconfig is the only source of the feature set ([config.md](config.md)) |
| Unsafe budget | `make unsafe-budget` (`python3 tools/lint/unsafe_budget.py`) | a crate carries no more `unsafe` than `tools/lint/areas/*/unsafe_budget.tsv` says, keeps its `#![forbid(unsafe_code)]`, and a kernel crate's share of code lines in files with `unsafe` (and the kernel's total) does not rise; `--report` prints the shares |
| Size budget | `make size-check` | the riscv64 QEMU defconfig kernel's `.text`/`.rodata`/`.data`/`.bss` stay within 0.25% of `tools/lint/size_budget.tsv`; `make size-update REASON=".."` moves it in the commit that changes the image; `python3 tools/lint/size_budget.py --memory [LABEL=ELF[,CONFIG]]` prints an ELF's static memory (sections, per crate, large buffers, board fit) |
| Program memory | `make size-check-programs-<isa>` | each ring-3 program zeroes and covers what its line in `tools/lint/size_programs.tsv` says (a preset may have lines of its own), and a static over 64 KiB has its reason there ([image-budgets.md](image-budgets.md#memory-at-launch)) |
| Presets | `python3 tools/lint/check_presets.py` | every preset expands on every ISA |
| Domain matrix | `python3 tools/build/gen_domain_matrix.py --check` | `Documentation/domain-matrix.md` is what the Kconfig tree yields for each domain (the canary moves an option to another domain) |
| Feature matrix | `python3 tools/build/gen_feature_matrix.py --check` | `Documentation/os-feature-matrix.md` is what the Kconfig tree and the defconfigs yield |
| Make help | `bash tools/lint/check_make_help.sh` | `make help` names no target the Makefile lacks |
| Documentation | `python3 tools/lint/doc_lint.py` | every path and relative link in the public docs exists; `Documentation/README.md` links every file |
| Public text | `python3 tools/lint/public_docs_lint.py` | every `*.md`, Kconfig help, `formal/` comment and Cargo description says what the system does, with no stage or weakness wording and no session or phase wording; the findings left are ratcheted in `tools/lint/public_docs_lint.baseline` |
| Doc references | `python3 tools/lint/doc_refs.py` | a path, `a::b` item or `ALL_CAPS` name in a code span of the public text exists in the tree; the misses left are ratcheted in `tools/lint/doc_refs.baseline`, the justified ones are rows of `tools/lint/doc_refs.tsv` |
| Negative claims | `python3 tools/lint/neg_claims.py` | a public line that denies a feature is a row of `tools/lint/neg_claims.tsv`, which names the file that backs it |
| Comment ratio | `python3 tools/lint/comment_ratio.py` | the `//`, `///` and `//!` lines of a crate stay under the per-mille target or its baseline in `tools/lint/comment_ratio.tsv` |
| Requirement trace | `python3 tools/lint/req_trace.py` | the `// REQ-nnn` tags in the code agree with `formal/INVARIANTS.md` |
| Test table | `python3 tools/lint/test_table.py` | every command, service, default option, syscall, operation, right, Kconfig feature, invariant and safety rule read from the code has a check for each case it needs, or its empty cell is in `tools/lint/test_table.tsv`, which only shrinks. `--show ITEM` lists the cells of an item; the module text says how a check is linked |
| Gate rows manifest | `python3 tools/gate/gate_rows.py --check` | The area manifests name exactly the gate's keyed rows, and each row's globs cover what it reads; `tools/gate/rows_for_diff.py --self-test` runs first |
| SPDX headers | `python3 tools/lint/spdx_headers.py --check` | every tracked source file carries its licence header |
| Conflict markers | `git grep` | no tracked file outside `third_party/` holds a merge-conflict marker line |
| Config index | `python3 tools/build/gen_config_index.py --check` | `Documentation/config.md`'s option index is what the Kconfig tree declares; `--self-test` runs first |
| Kernel constants | `python3 tools/build/export_kernel_consts.py --self-test` | every Kconfig symbol the companion's constant mirror exports is declared (`make ci-full` compares the mirror itself) |
| OTA sender | `python3 tools/dev/ota_send.py --self-test` | the sender's header and its single and fleet sends, against a localhost receiver |
| Claims scanner | `bash tools/lint/claims_check.sh --self-test` | the absolute-claim scanner still finds what it looks for; the scan of the tree (a review aid that always passes) is by hand |
| Supply chain | `cargo deny check licenses bans sources` | licences, bans and sources of the registry crates (`deny.toml`) |

Other checks live in `tools/`: `tools/lint/aarch64_fp_free_check.sh`
(the kernel names no FP register outside the lazy user-FP save and restore),
and `tools/lint/third_party_lint.py` (licences and pins of the third-party trees).

## Moving files

A move of files or directories is its own change: it renames and changes no logic.
`python3 tools/build/move_paths.py MOVES.tsv --apply` takes `SOURCE<TAB>DESTINATION[<TAB>OWNER]` lines
(a directory ends in `/`), runs `git mv`, and rewrites in the same step every path that names a moved
one: tables and baselines, gate rows, the service map, the ownership table, Cargo.toml `path`,
`include!` and `#[path]` (recomputed from the new place), Kconfig `source`, and docs. A moved file keeps
its owner unless the third column names the new one; baseline rows follow the owner to its area. `--check
[--against REV]` fails when a moved path is still named, a baseline key names no file, or a counter
differs from the one at REV once re-keyed. `--replay BRANCH --base REV --onto REV` replays a branch cut
before the move on the moved tree, and `--docs FILE...` rewrites files outside the tree. Moving a file
into another crate also needs `mod` lines, visibility and dependencies: that part is a change of its own.

## What a change affects

`python3 tools/build/affected.py --rev <branch>` prints what validating a diff has to cover: the workspace crates to
type-check (the changed ones and everything that depends on them), the ISAs whose kernel is built, the host suites and
gate rows it reaches, and a lane. A Kconfig or preset edit narrows to the files that name the symbols whose value it
moves (`azos_limits::NAME`, `CONFIG_NAME`, the cargo feature of a `# cargo-feature:` tag, and the symbols that depend
on or select them) plus the `azos_limits` crate; a lock edit narrows to the workspace crates that resolve a changed
package; a manifest edit narrows unless a line that can move the dependency graph changed (any line outside
`[features]` and `[lints]`, and a feature entry `dep:`), and such an edit of a host suite no crate depends on stays on
that suite, its lane joined by the path dependencies it adds. The build-wide files (`Makefile`, `mk/` except the
image, host and lint rules, `kernel/build.rs`, the linker script, the root manifest, `third_party/`), such an edit of
the kernel manifest, an edit the parse cannot place and a change reaching more than `AFFECTED_MAX_CRATES` (60) crates
take the whole tree.
`python3 tools/build/affected.py --self-test` runs the canaries.

## A usual order

```sh
make defconfig              # or: make config, make defconfig-<name>
make check0                 # while editing
make check1                 # before sharing a change
make ci                     # before pushing
```
