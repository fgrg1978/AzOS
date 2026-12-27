// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A whole ext2/3/4 image from an untrusted medium: mount, then a bounded walk of every
//! directory, file and link from the root. Every read stays inside its buffer and its file.

use crate::Mem;
use azos_ext4::{DirEntry, Error, Volume, PATH_MAX, ROOT_INO};

const STEPS: u32 = 4096;
const SEEN_MAX: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub mounted: bool,
    pub entries: usize,
    pub files: usize,
    pub links: usize,
}

fn walk(v: &mut Volume<Mem>, out: &mut Outcome) -> Result<(), Error> {
    let mut stack = vec![(v.inode(ROOT_INO)?, 0u32)];
    let mut buf = [0u8; 4096];
    while let Some((d, depth)) = stack.pop() {
        let mut e = DirEntry::new();
        let mut pos = 0;
        while let Some(next) = v.readdir(&d, pos, &mut e)? {
            assert!(next > pos, "readdir went back from {pos} to {next}");
            pos = next;
            out.entries += 1;
            if out.entries > SEEN_MAX {
                return Ok(());
            }
            assert!(!e.name().is_empty() && e.name() != b"." && e.name() != b"..");
            let i = v.inode(e.ino)?;
            if i.is_dir() && depth < 6 {
                stack.push((i, depth + 1));
            } else if i.is_file() {
                let n = v.read(&i, 0, &mut buf)?;
                assert!(n <= buf.len() && n as u64 <= i.size, "a read of {n} bytes from a file of {}", i.size);
                let tail = i.size.saturating_sub(10);
                let n = v.read(&i, tail, &mut buf[..10])?;
                assert!(n as u64 <= i.size - tail, "a read past the end of the file");
                out.files += 1;
            } else if i.is_symlink() {
                let mut t = [0u8; PATH_MAX];
                let n = v.readlink(&i, &mut t)?;
                assert!(n <= t.len());
                out.links += 1;
            }
        }
    }
    Ok(())
}

pub fn ext4_image(data: &[u8]) -> Outcome {
    let mut out = Outcome::default();
    let Ok(mut v) = Volume::mount(Mem(data.to_vec())) else { return out };
    out.mounted = true;
    let start = v.work();
    v.begin_call(STEPS);
    let _ = walk(&mut v, &mut out);
    assert!(v.work() - start <= u64::from(STEPS) + 1, "the walk ran past its step budget: {}", v.work() - start);
    out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "ext4", "ext4_image");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn ext4_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "ext4", "ext4_image", |b| {
            ext4_image(b);
        });
        assert!(n >= 3, "{n} inputs");
    }

    #[test]
    fn ext4_seeds_reach_their_names() {
        assert_eq!(ext4_image(&seed("ext2_tiny")), Outcome { mounted: true, entries: 2, files: 1, links: 1 });
        assert_eq!(ext4_image(&seed("rec_past_block")), Outcome { mounted: true, entries: 1, files: 1, links: 0 });
        assert_eq!(ext4_image(&seed("bad_magic")), Outcome::default());
        let mut v = Volume::mount(Mem(seed("ext2_tiny"))).expect("the tiny image mounts");
        let f = v.resolve(b"hello.txt", true).expect("hello.txt");
        let mut b = [0u8; 64];
        let n = v.read(&f, 0, &mut b).expect("read");
        assert_eq!(&b[..n], b"hello ext2\n");
    }

    #[test]
    fn ext4_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "ext4", "ext4_image", 2_000, |b| { ext4_image(b); }), 2_000);
    }
}
