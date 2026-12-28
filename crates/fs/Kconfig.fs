# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# crates/fs/Kconfig.fs — File system write-back and deferred free

config FS_WRITEBACK
    bool "FAT32 write-back block cache (writes queue in RAM; fsync/sync make them durable)"
    default y
    help
      crates/fs/src/fat32.rs, crates/fs/src/bcache.rs: FAT32 writes
      dirty the block cache (FS_BLOCK_CACHE_KB) instead of waiting on the
      device. A journal barrier closes an epoch without I/O; dirty lines go
      out oldest epoch first with a device flush between epochs, and
      contiguous dirty sectors of one epoch as one multi-sector request.
      fsync, sync and every durable record (e-stop and SAFETY records, the
      log flusher, OTA and boot-good marks, CRASH.LOG) still reach the device
      and are flushed before their call returns; a VFS close queues. The
      `fs-wb` task writes the rest back by age (FS_WRITEBACK_MAX_AGE_MS) and
      dirty-line watermark (FS_WRITEBACK_WATERMARK_PCT). Crash consistency:
      a cut leaves a prefix of epochs plus part of one, the same states the
      write-through journal's flushes allow. A device that cannot flush
      mounts write-through.

      Cost: one kernel task (KERNEL_STACK_SIZE_KB) and the run buffer
      (FS_WRITEBACK_RUN_KB) of RAM; per write, a cache copy instead of a
      device request. n: write-through, every write waits on the device
      (the earlier behaviour) and the task and buffer are absent.

config FS_WRITEBACK_MAX_AGE_MS
    int "FAT32 write-back: oldest unsynced write before the fs-wb task writes it (ms)"
    range 50 60000
    default 1000 if USE_ROBOT
    default 5000 if HWCLASS_EMBEDDED || (HWCLASS_SBC || HWCLASS_DESKTOP) || HWCLASS_SERVER
    default 5000
    help
      The bound on how long a write that no fsync/sync followed stays only
      in RAM (and is lost at a power cut). The robot domain keeps 1 s; every
      other domain 5 s (Linux's dirty_expire is 30 s). The task wakes every
      quarter of this, so the bound is this plus a quarter.

      Cost: lower means more, smaller device requests and more flushes; a
      wake-up of the task (a few hundred instructions when nothing is dirty)
      every quarter period.

config FS_WRITEBACK_WATERMARK_PCT
    int "FAT32 write-back: dirty share of the cache that wakes the fs-wb task (%)"
    range 5 95
    default 25 if HWCLASS_EMBEDDED
    default 50 if !HWCLASS_EMBEDDED
    default 50
    help
      When this share of the cache's lines is dirty, a writer wakes the
      fs-wb task instead of waiting for the age. A writer that finds its
      set with no clean line writes back itself whatever this is.

      Cost: lower bounds the RAM held by unsynced data and the work a later
      fsync does; higher coalesces more.

config FAT32_WRITE_RUN_KB
    int "FAT32: bytes one write gathers before it makes room for them (KiB)"
    range 0 64
    default 1 if HWCLASS_EMBEDDED
    default 4
    help
      crates/fs/src/fat32_growth.rs, WRITE_RUN. A write takes this many bytes from
      the program, hangs all the clusters they need on the file with one
      write of each FAT copy for each run of neighbouring clusters, and
      writes each run of sectors at once. A write that finds the buffer
      taken by another goes a sector at a time, and so does every write
      with 0. Past 4 a program's own writes gain nothing: they come in
      steps of 4 KiB.

      Cost: a buffer of this size from the heap for each mounted volume.

config FS_DEFERRED_FREE
    bool "FAT32 write-back: free a truncated or replaced chain once its unlinking entry is durable"
    depends on FS_WRITEBACK
    default y
    help
      crates/fs/src/fat32.rs, `defer_free`: the chain that an O_TRUNC to
      zero, an overwrite or a rename over a file takes away from a name
      stays allocated in the FAT, so no allocation can hand it out, until
      the flush that makes the directory entry no longer naming it durable.
      That flush then frees it into the next epoch, with no flush of its
      own. An in-place rewrite (O_TRUNC, write, fsync) is then two epochs
      and two device flushes, not three, and a cut still leaves the old
      file, an empty one or the new one, whole. statfs counts a held chain
      as free. An allocation that finds the volume full while chains are
      held flushes once, frees them and retries instead of failing.

      Cost: RAM per FS_DEFERRED_FREE_SLOTS entry; per held chain, its free (a
      few hundred instructions) moves from the truncate to the flush. n: the
      truncate frees one epoch after its entry (one more flush per in-place
      rewrite) and the journaled replacements free inside their record, as
      before.

config FS_EXT4_RING3
    # cargo-feature: fs-ext4-ring3
    bool "ext4 volumes, read-only, parsed and served in ring 3 (EXT4D.ELF)"
    depends on CAP_SLOT_EXT
    default y if USE_DESKTOP || USE_SERVER
    default n
    help
      An ext4 volume on a partition is mounted read-only
      at FS_EXT4_RING3_MOUNT: the built-in topology declares it as a
      `[volume.ext4]` row with `format = "ext4"` and starts EXT4D.ELF
      (userspace/services/ext4d), whose row holds READ on that partition
      (`block.gpt.<GUID>`), its endpoint and the region it shares with the
      kernel (`MemObj fs.share`), and nothing else. The server parses the
      image (userspace/lib/ext4: extents and the block map, htree
      directories read as linear, symlinks, 64bit, metadata_csum checked;
      inline_data, encrypt, casefold, meta_bg, MMP and bigalloc refused at
      mount; a volume that was not unmounted read through its journal,
      replayed in memory) and answers the file protocol
      (azos_devif::fs); the kernel's VFS forwards to it
      (azos_fs::endpoint::EndpointFs), so a program reading the mount
      cannot tell. The parser reads untrusted data, so it never runs in the
      kernel. Writes are refused (the read-only stage of the format).

      Cost: one ring-3 task (its stack, a metadata cache, the
      FS_EXT4_RING3_MEM_PAGES frame budget), one kernel call task and two
      pages of shared region; in the kernel image, the forwarding backend
      (crates/fs/src/endpoint.rs). n: no row, no image, no backend.

config FS_EXT4_RING3_PARTITION
    string "GPT GUID of the partition the ext4 volume is on"
    default "20dea7a0-c65c-537e-bd98-035a9b51b9ce"
    help
      The `partition` of the built-in topology's `[volume.ext4]` row, on
      whichever disk it is; the server's row is granted READ on that
      partition alone (`block.gpt.<GUID>`). The default is the GUID
      `tools/image/make_parted_disk.py --gpt --id ext4 --vol` gives the
      volume of the ext4 medium. Text that is no GUID does not build. A
      signed topology file replaces both rows. A machine with no such
      partition, or with two, starts the server, which finds nothing to
      serve and exits; nothing is mounted.

config FS_EXT4_RING3_MOUNT
    string "Mount point of the ext4 volume"
    default "/ext4"
    help
      The `mount` of the built-in topology's `[volume.ext4]` row: an
      absolute path, never `/`, `/fat` or beneath it.

config FS_EXT4_RING3_REPLY_MS
    int "ext4 in ring 3: longest wait for one answer of the server (ms)"
    range 10 60000
    default 2000
    help
      How long a program reading the ext4 mount waits, blocked, for one
      answer of EXT4D.ELF (kernel/src/boot/ext4.rs) before the operation
      fails as an I/O error; and how long the server waits for one block
      entry of its partition. One answer is at most one 4 KiB read, one
      stat or one directory entry, and may read several metadata blocks.

config FS_EXT4_RING3_MEM_PAGES
    int "Working memory of EXT4D.ELF (4 KiB pages)"
    range 48 4096
    default 64
    help
      Allowance for the metadata cache, io_ring and shared-region mappings.
      The topology budgets the linked image and initial stack separately.

config FS_EXT4_RING3_REPLAY_SLOTS
    int "ext4 in ring 3: blocks a journal may have changed"
    range 1024 262144
    default 16384
    help
      Room to replay the journal of an ext4 volume that was not unmounted
      (userspace/lib/ext4/src/journal.rs): one 16-byte slot per block its
      committed transactions changed, one in eight kept free. The slots are
      static memory of EXT4D.ELF (16384: 256 KiB); its log blocks are read in
      place. A volume whose journal needs more is refused at mount, with this
      option's name in the message. A journal never changes more blocks than
      its own length (`dumpe2fs -h`, "Total journal blocks").

config FS_SUBDIR_CAPS
    bool "A task mints a Cap<Dir> for a subdirectory it holds and lends it to a child"
    default y if USERSPACE_SH || PERSONALITY_LINUX
    help
      crates/core/caps/src/file_cap.rs, `NODE_SUBDIR` and `Role::Dir`: a task
      that holds a directory (`Cap<Dir>`) can mint a handle for a STRICT
      subdirectory of it, with rights that are a subset of its own, and lend
      that handle to a child at spawn as `Role::Dir`, so the child works
      beneath that directory and nowhere else. The new handle is a child of
      the old one in the warrant tree (its caveats, deadline and revocation
      are the parent's), is lent at spawn only, never sent in a message, and
      only if it was minted to be lent, and one that changes files is never
      minted at or beneath /fat/PKG (FS_PKG_DIR_RESERVED). A directory a
      topology row granted cannot itself be lent: the spawner narrows it
      first. The root is the one directory minted whole, named `.`, and only
      from a row's own grant of it: to look in and lend once, never to
      change, and what it is lent to cannot lend it on.
      n: `NODE_SUBDIR` answers Unsupported, no minted tree exists, and
      a spawn that lends a directory is refused.

      A directory is lent only to a row that declares `receives_dir = true`
      (the built-in tool rows, TOOLBOX.ELF and COREUTIL.ELF, do when this is
      on); to any other row the spawn is refused. Each minted tree counts the
      handles that name it, in every task's table, and is freed when the
      last one is closed, swept after a revoke, or wiped with its task's
      table at exit, so a full table answers TableFull only while every
      slot is in use.

      On whenever the shell is built (USERSPACE_SH): its `jail [-w] DIR
      command` runs a command with only that subdirectory as its root, and
      without this the command is `Unsupported`. SH.ELF's image profile lists
      NODE_SUBDIR. The hosted Linux personality needs it too: an execve from a
      working directory other than / mints that directory for the new image.

      The handle stands for the folder and not for its name: it goes along
      when the folder or one above it is renamed, and ends when the folder is
      removed or its volume taken out. A call beneath such a handle and a
      rename or removal of the folder wait for each other.

      Cost: kernel RAM for each folder held, charged to the Domain that
      minted it (a small record and the path); one stat and one derive per
      mint; a type and range test on every slot write and clear, and for a
      minted tree's slot one count under the pool's lock; the same lock twice
      for each call that names something beneath such a handle; at a rename
      of anything or a removal of a directory, one look at every folder
      held. No priority is lent to the other side of that wait: a real-time
      task opens its files before its loop, and names nothing in it.

config FS_SUBDIR_CAP_SLOTS
    int "Folders tasks can hold a minted Cap<Dir> on, across the system"
    depends on FS_SUBDIR_CAPS
    range 1 4096
    default 64 if HWCLASS_EMBEDDED
    default 4096 if HWCLASS_SERVER
    default 1024
    help
      The most entries of the pool of minted folders, kept apart from the 16
      trees the topology grants so that minting can never starve a row's
      seeding. Every mint takes one, freed when its last handle goes; a mint
      that finds every one in use answers TableFull. The pool grows by 32
      as they are asked for.

      Cost: a table that grows with this number, and the entries in use.

config FS_SUBDIR_CAPS_PER_DOMAIN
    int "Minted directory handles one Domain can hold at once"
    depends on FS_SUBDIR_CAPS
    range 1 4096
    default 16 if HWCLASS_EMBEDDED
    default 64
    help
      The minted handles one Domain's capability table may hold, so one
      program cannot take every one of FS_SUBDIR_CAP_SLOTS from the others. Counted
      in the table that mints, so closing a handle or exiting gives the
      share back; a directory lent to a child counts for the child. A mint
      past it answers TableFull. At FS_SUBDIR_CAP_SLOTS or above there is
      no share.

      Cost: one pass over the caller's table per mint; no RAM.

config SHARED_TMP
    bool "The rows that need scratch share /tmp instead of each holding a private directory" if USERSPACE_COMPMGR
    default y if HWCLASS_EMBEDDED
    default y if !USERSPACE_COMPMGR
    help
      crates/core/topology/src/builder.rs (`scratch`, `scratch_of`) and
      userspace/services/compmgr/src/scratch.rs. n: each row that needs
      scratch (the shell, the file tools, the editor, the Linux rows) is
      granted read-write its own directory beneath the
      tmpfs, /tmp/<IMAGE> (/tmp/SH, /tmp/COREUTIL, ...), and no other row is
      granted it. The component manager alone holds /tmp read-write: it
      makes every row's directory at start and empties a row's before it
      starts that row; a row another task starts (the shell's tools) finds
      its directory as the boot left it. No row opens another row's
      scratch: the kernel refuses a path beneath /tmp/<IMAGE> reached
      through a wider directory (the read-only root included) unless the
      caller holds a tree at or beneath /tmp covering it
      (crates/core/caps/src/file_cap.rs, `scratch_guarded`). Paths move: a
      file the shell writes is /tmp/SH/x, not /tmp/x.

      y: every such row holds /tmp read-write, as one shared tree. On by
      default on HWCLASS_EMBEDDED (16-64 MiB boards, where the console shell
      and its tools are the only users of /tmp and each private directory
      is one more of the 16 seeded trees) and without the component manager
      (USERSPACE_COMPMGR off: nothing would make the private directories,
      and a row's writes beneath its missing directory would fail; the option
      is then not asked and stays y).

      Cost: n adds one seeded tree per row with scratch, and at boot one
      mkdir per such row; a start by the manager empties the row's directory
      first (one readdir and one unlink or rmdir per entry).
