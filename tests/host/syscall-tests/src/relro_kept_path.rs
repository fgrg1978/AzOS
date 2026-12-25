// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n").split_whitespace().collect()
}

fn from<'a>(src: &'a str, at: &str) -> &'a str {
    &src[src.find(at).unwrap_or_else(|| panic!("{at} moved"))..]
}

#[test]
fn kept_paths_seal_relro() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    assert!(from(&process, "fnload_image(").contains("ElfImage::Cached{pages,kept}=>(load_elf_cached(pages,kept.entry,kept.brk,kept.stack,kept.relro,kept.zero,kept.wide_va),"),
            "an exec from kept frames forgets the RELRO range");
    assert!(spawn.contains("ElfImage::Cached{pages,kept}=>(crate::process::load_elf_cached(pages,kept.entry,kept.brk,kept.stack,kept.relro,kept.zero,kept.wide_va).ok_or("),
            "a spawn from kept frames forgets the RELRO range");
    assert!(from(&process, "pub(crate)fnload_elf_cached(").contains("finish_user_space(user_pt,entry,brkasusize,n,stack,relro,Areas::FIXED,wide_va)"),
            "the kept range does not reach the context");

    let admit = from(&process, "fnexec_admit(");
    let made = admit.find("aspace::create(ctx.user_ptasusize)").expect("the exec builds its space");
    let seal = admit.find("if!seal_relro(space,&ctx){").expect("the exec seals");
    assert!(made < seal && admit[seal..].starts_with("if!seal_relro(space,&ctx){azos_records::kwarn!"), "an exec runs with RELRO writable");
    let made = spawn.find("azos_mm::aspace::create(user_pt)").expect("the spawn builds its space");
    let seal = spawn.find("if!crate::process::seal_relro(space,&ctx){").expect("the spawn seals");
    assert!(made < seal && spawn[seal..].contains("returnErr(SpawnError::BadImage);"), "a spawn runs with RELRO writable");
}

/// The loader leaves the run out, and each launch path backs it with the row's rule before it asks the row's ceiling.
/// The pages themselves: `kernel/src/smokes/zero_run.rs`.
#[test]
fn zero_run_backed_and_charged() {
    let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let spawn = code(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    assert!(from(&process, "fnload_elf_into(").contains("ifva==zero.0&&zero.0<zero.1{va=zero.1;continue;}"), "the loader takes the run");
    assert!(from(&process, "fnback_zero_run(").contains("ctx.frames=ctx.frames.saturating_add(((hi-lo)/PAGE_SIZE)asu32);"), "the run is not charged");
    for (path, backed, ceiling) in [
        (from(&process, "fnexec_admit("), "if!back_zero_run(space,&mutctx,azos_mm::pager::taken_whole(spec.locked,realtime)){aspace::destroy(space);returnNone;}", "exec_fits(d,spec.limit,ctx.frames)"),
        (from(&spawn, "pubfnspawn_prepare("), "if!crate::process::back_zero_run(space,&mutctx,azos_mm::pager::taken_whole(mem.locked,realtime)){azos_mm::aspace::destroy(space);returnErr(SpawnError::NoMemory);}", "ctx.frames>mem.limit"),
    ] {
        let at = path.find(backed).expect("a launch leaves the run unbacked");
        assert!(at < path.find(ceiling).expect("the ceiling is asked"), "the ceiling is asked before the run is counted");
    }
}
