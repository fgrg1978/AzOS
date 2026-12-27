# Built-in program memory budgets

The riscv64 incident reported 76 frames for WHY against a ceiling of 64. The table compares each former row ceiling with the image alone, before the program opens a file, maps a view or allocates heap.

The former ceiling is in **4 KiB topology pages**. Each ISA column is in **native frames**. **Bold** means the image exceeds the old ceiling. A dagger (†) means it consumes at least 90% and still fits. On Arm the comparison uses the kernel conversion, rounding the old ceiling up to whole native frames. Multiple old ceilings are given in 4K / 16K / 64K order.

| Program | Old ceiling | Arm 4K | RISC-V 4K | x86 4K | Arm 16K | Arm 64K |
|---|---:|---:|---:|---:|---:|---:|
| ABICHILD | 128 / 128 / 256 | 29 | 27 | 29 | 13 | 9 |
| ABITEST | 2048 | 53 | 49 | 53 | 18 | 10 |
| ACCEL | 80 / 80 / 144 | 24 | 24 | 25 | 12 | 8 |
| AUDIOD | 192 | 35 | 34 | 36 | 14 | 9 |
| AUDREF | 64 | 23 | 23 | 25 | 12 | **8** |
| BEHAVIOR | 32 | 18 | 18 | 20 | **10** | **8** |
| BUZZDRV | 64 / 64 / 128 | 18 | 18 | 20 | 10 | 8† |
| CAPTEST | 512 | 31 | 29 | 29 | 13 | 9 |
| COMPCLI | 1024 | 44 | 47 | 49 | 17 | 10 |
| COMPMGR | 80 / 192 / 512 | 40 | 37 | 39 | 15 | 9 |
| COMPSRV | 512 | 144 | 141 | 143 | 41 | 16 |
| CONFIG | 32 | 18 | 18 | 20 | **10** | **8** |
| COREUTIL | 48 | 34 | 30 | 33 | **14** | **9** |
| Console fallback (TERMD) | 64 | 33 | 35 | 33 | 14 | **9** |
| DECISD | 50 | 23 | 21 | 23 | 11 | **8** |
| EPSRV | 1024 | 14 | 15 | 17 | 9 | 8 |
| EXT4D | 64 | 47 | 45 | 47 | **17** | **9** |
| FD | 1536 | 589 | 549 | 644 | 153 | 44 |
| FLIGHT | 32 | 17 | 18 | 19 | **10** | **8** |
| GPIODRV | 1024 | 18 | 18 | 19 | 10 | 8 |
| HIDDRV | 64 / 64 / 128 | 35 | 35 | 36 | 15† | **9** |
| INADRV | 64 / 64 / 128 | 20 | 20 | 21 | 11 | 8† |
| INPUTD | 64 | 19 | 18 | 20 | 10 | **8** |
| IPCTEST | 160 / 160 / 256 | 24 | 23 | 25 | 12 | 8 |
| KIBI | 512 | 57 | 55 | 60 | 20 | 10 |
| LOGD | 64 | 28 | 26 | 28 | 13 | **8** |
| LOGIND | 48 | 21 | 20 | 22 | 10 | **8** |
| LXHELLO | 48 (x86 64) | 45† | 44† | 20 | **17** | **10** |
| LXSRV | 160 | 68 | 63 | 66 | 23 | **11** |
| LXTHR | 384 | 89 | 89 | — | — | — |
| MCPD | 160 | 82 | 77 | 81 | 26 | **12** |
| MEMPRESS | 4096 | 19 | 19 | 20 | 10 | 8 |
| MLSRV | 80 / 80 / 144 | 54 | 59 | 58 | 19† | 9† |
| NAMESD | 32 | 20 | 19 | 21 | **10** | **8** |
| OTA | 32 | 18 | 18 | 19 | **10** | **8** |
| PKG | 288 | 24 | 23 | 25 | 11 | 8 |
| PKGD | 865 | 671 | 656 | 686 | 172 | 48 |
| POWER | 32 | 25 | 24 | 26 | **12** | **8** |
| PTPD | 33 | 25 | 24 | 25 | **12** | **8** |
| REFLEX | 1024 | 15 | 16 | 17 | 9 | 8 |
| RG | 2048 | 845 | 799 | 908 | 217 | 60 |
| RNGDRV | 64 / 64 / 128 | 18 | 18 | 19 | 10 | 8† |
| RPCQUIC | 1024 | 27 | 27 | 27 | 12 | 8 |
| RPCSRV | 128 | 87 | 85 | 85 | 27 | **12** |
| RTCDRV | 64 / 64 / 128 | 17 | 17 | — | 10 | 8† |
| SH | 64 | 28 | 28 | 30 | 13 | **9** |
| SSHD | 192 | 57 | 60 | 64 | 21 | 11† |
| TERMD | 48 | 33 | 35 | 33 | **14** | **9** |
| TOOLBOX | 64 | 42 | 38 | 41 | **17** | **9** |
| TRACECTL | 64 | 64† | 61† | 63† | **22** | **11** |
| UHELLO | 1024 | 14 | 15 | 16 | 9 | 8 |
| UHELLO (locked) | 64 | 14 | 15 | 16 | 9 | **8** |
| VMMD | 44 | 42† | 38 | 41† | **17** | **9** |
| VSBENCH | 1024 | 138 | 134 | 138 | 27 | 12 |
| VSSRV | 1024 | 16 | 16 | 18 | 10 | 8 |
| WHY | 64 | **78** | **76** | **79** | **25** | **12** |
| ZENOHD | 160 | 64 | 60 | 63 | 22 | **11** |
| HELLO (fallback) | 2048 | 12 | 13 | 14 | 9 | 8 |
| LATBENCH (fallback) | 2048 | 16 | 16 | 17 | 10 | 8 |
| SDKTEST (fallback) | 2048 | 54 | 51 | 53 | 19 | 10 |
| SYSTEST (fallback) | 2048 | 12 | 13 | 14 | 9 | 8 |
| ABITEST (quota probe) | 64 | 53 | 49 | 53 | **18** | **10** |

The calculation walks the loadable segments (including BSS), rounds the ELF stack request to native frames, and counts the root and distinct intermediate tables for the segments, stack and shared vDSO addresses. The stack defaults to 16 KiB when the ELF requests none. x86 measurements use four-level paging. The production bound supports five levels and counts table paths independently. The x86 Linux rows include the hosted runtime's private writable pages and the page tables for its shared text and Linux vDSO. LXHELLO's old ceiling was 64 pages with that runtime enabled. Other columns use the native Linux syscall path where supported. The table excludes deployment-specific MMIO windows and optional shared system images. It measures the linked images without booting them.

The inventory uses locally available release ELFs from the three-ISA userspace build and the granule-specific Arm build. SH and SSHD at 4K, SH at both larger granules, and missing larger-granule programs were rebuilt in this worktree. A dash denotes an ISA or granule outside that image's shipping manifest.

The old values use the SBC profile, a 1 MiB maximum package, a 320-page compositor surface pool, no PTP NIC queue and no example guest. VMMD adds 256 topology pages for each MiB of guest RAM. PTPD adds its NIC ring when configured. The old Linux-personality rows added 16 pages when the in-process runtime was selected. DECISD and PKGD include their configured tables, and COMPMGR includes its 16-native-frame components view. The inherited rows used the profile's 1,024-page default. The fallback console row can name any configured image. TERMD illustrates the fallback comparison and has a dedicated row in normal builds.

The shell's launch grants name images. Local and SSH shells use the destination's topology row at spawn. The generic autorun fallback keeps its deployment ceiling (2,048 topology pages here). The build checks that HELLO, SYSTEST, LATBENCH, SDKTEST and ABITEST fit when shipped. The quota probe uses ABITEST with a smaller working allowance. The HOG admission canary requests 1,048,576 pages without launching an ELF. The MCU task table describes MPU/XIP memory regions on different targets.

## Memory at launch

A row's ceiling says what a program may reach, not what it takes while it does nothing. `tools/lint/size_programs.tsv` records that for every program of the generic configuration, per ISA: the bytes the loader fills with zeros (`p_memsz` past `p_filesz`, which is `.bss` and the padding up to the page) and the 4 KiB pages its segments cover.

`make size-check-programs-<isa>` builds the programs and compares them. A program is refused when it

- zeroes more than its number by over 0.25% (at least 512 bytes), or covers more than one page over it;
- has no number, or has one and is missing from the build;
- fell well under its number, until the lower one is recorded;
- holds a writable static over 64 KiB without a line that says why it is one, or keeps the line of a static that is gone.

`make size-update-programs-<isa>` records lower numbers and new programs. It raises one only with `REASON=".."`, which stays in the program's line.

Kconfig sizes the tables of some programs, so a preset may need a number of its own: a line whose first column is `<isa>/<preset>` (`aarch64/server`), with the reason. Under a configuration of that preset the check holds the programs that have such a line to it, and every other program to its plain number as a ceiling: one over it fails until `REASON=".."` gives it a line of the preset's own, and a lower one is not recorded from the preset. The gate runs the check on the generic, desktop and server cells of each ISA.

What a whole image holds once it is up is recorded apart: `tools/gate/prompt_memory.tsv` has, per desktop and server cell, the KiB in use at the prompt after the component manager settled (the console's `inspect memory/pages_used`: kernel, programs, shared library and page tables together). More than 3 % over is red; more than 3 % under is red until `tools/gate/prompt_memory.py <cell> <log> --update` records it, and a raise needs `--reason`.

`PKGD.ELF` is the one that needs it. It parses the signed topology into one static of the kernel's own limits, because an installer with smaller ones would refuse a topology its kernel boots, or admit a package the kernel then turns away. The server class sets `MAX_TASKS` to 4096 and `MAX_CAPS_TOTAL` to 65536, and that static goes from 73 KB to 3.2 MB on every ISA, some 700 pages more. The value of an empty topology is not all zeros, so those pages are in the file.

## Refusals and idle input

On riscv64 the emitted WHY row reserves 127 topology pages. The conservative image bound takes 77, its twelve allocator blocks take 48 and mapping the shared view can take two table pages. The local and SSH shells now print “image exceeds its topology memory budget” when spawn returns the quota status.

In the watchdog message, 37 identifies the blocked task. Zero means the detector could not resolve a culprit. The log line alone does not identify the endpoint method. An idle local shell issues an indefinite terminal `read_event` IPC, and the terminal server waits for console input. The watchdog exempts that accepted request while the same server owns the console and is waiting indefinitely for input. A queued request, a different method, a finite wait or a server stuck elsewhere remains eligible for a warning.


## Verification

The build checks each enabled built-in row against installed RAM and the optional `PROGRAM_MEM_PAGES_MAX` ceiling. It uses the larger of the resident image plus working memory and the temporary disk staging requirement. Host tests cover an exact fit, a one-page overflow, a missing image, and a staging peak larger than the running program. Removing WHY from the input table and setting the ceiling to one page each stopped the build with a diagnostic naming WHY.ELF. A separate canary that ignored resident image frames failed the real WHY row test.

Kernel type-checks and unsigned topology emission passed for all five columns. The console login path, allocator high-water marks and board-specific MMIO page-table costs still need runtime verification.
