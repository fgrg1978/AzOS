// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Writes the built-in topology as `CAPS.TOM` and `SCHED.TOM`, the two files
//! a kernel loads, verifies and installs instead of it (Kconfig
//! `TOPOLOGY_SOURCE`).
//!
//! ```text
//!   topo_emit <CAPS.TOM out> <SCHED.TOM out> [--device <32 hex>] [--counter <N>] [--floor-now true]
//!             [--capdl <view out>] [--grant-schema <schema out>]
//! ```
//!
//! The topology is `azos_topology::fill_default_minimal`, the one a kernel
//! builds into its image, so the build must match the kernel's: the same
//! `KCONFIG_CONFIG` (row budgets and limits come from it) and the topology
//! features the kernel's own features turn on, plus `emit-target-riscv64`,
//! `emit-target-aarch64` or `emit-target-x86_64` for the rows only a kernel of
//! that ISA declares.
//! `make topology-files` / `make topo-volume` pass all three.
//!
//! CAPS.TOM is format 4 and always names `sched_sha256`, the SHA-256 of the
//! SCHED.TOM written next to it (the one signature, CAPS.SIG, covers both).
//! `--device` and `--counter` add the other two binding keys
//! (`azos_topology::Binding`); `make` passes the image's device id and
//! `TOPO_COUNTER`.
//!
//! The text is read back before the program exits 0: the binding is parsed
//! and compared, the files are parsed (`parse_sched`, then `parse_caps`, as
//! the kernel does), admitted, and compared field by field with the built-in
//! topology (`azos_topology::emit::first_difference`). A difference exits 1
//! and names the field, so no file is shipped that the kernel would install as
//! a different topology.
//!
//! `--capdl` also writes the capDL-shaped view of the topology read back
//! (`emit::emit_capdl`), headed by the generation of the CAPS.TOM written, and
//! `--grant-schema` the grant schema the view names (`emit::emit_grant_schema`).
//! A topology that is not admitted has no view: nothing is written and the
//! program exits 1.

#[cfg(feature = "verdict-only")]
compile_error!("a verdict-only build may stand in for a program that is not built: it signs nothing");

#[path = "../../../../../kernel/build/folders.rs"]
mod folders;

use std::process::exit;

use azos_topology::{emit, Binding, Topology};

struct Args {
    caps_out: String,
    sched_out: String,
    device: Option<[u8; 16]>,
    counter: Option<u64>,
    floor_now: bool,
    capdl_out: Option<String>,
    schema_out: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = std::env::args().skip(1);
    let caps_out = a.next().ok_or("missing <CAPS.TOM out>")?;
    let sched_out = a.next().ok_or("missing <SCHED.TOM out>")?;
    let (mut device, mut counter, mut capdl_out, mut schema_out, mut floor_now) = (None, None, None, None, false);
    while let Some(flag) = a.next() {
        let v = a.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--device" => {
                if v.len() != 32 {
                    return Err("--device takes 32 hex digits".into());
                }
                let mut id = [0u8; 16];
                for (i, b) in id.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&v[2 * i..2 * i + 2], 16).map_err(|_| "--device: bad hex")?;
                }
                device = Some(id);
            }
            "--counter" => {
                let n: u64 = v.parse().map_err(|_| "--counter takes a number")?;
                if n == 0 {
                    return Err("--counter must be at least 1".into());
                }
                counter = Some(n);
            }
            "--floor-now" => {
                if v != "true" {
                    return Err("--floor-now takes true".into());
                }
                floor_now = true;
            }
            "--capdl" => capdl_out = Some(v),
            "--grant-schema" => schema_out = Some(v),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if floor_now && counter.is_none() {
        return Err("--floor-now needs --counter".into());
    }
    Ok(Args { caps_out, sched_out, device, counter, floor_now, capdl_out, schema_out })
}

fn run(args: Args) -> Result<(), String> {
    let mut built = Box::new(Topology::empty());
    azos_topology::fill_default_minimal(&mut built);
    folders::check(&built)?;
    let mut sched = String::new();
    emit::emit_sched(&built, &mut sched).map_err(|e| format!("SCHED.TOM: {e:?}"))?;
    let binding = Binding {
        dtb: None,
        format: emit::EMIT_FORMAT,
        minor: azos_topology::parser::CAPS_FORMAT_MINOR,
        device: args.device,
        counter: args.counter,
        floor_now: args.floor_now,
        sched_sha256: Some(azos_crypto::sha256::sha256(sched.as_bytes())),
    };
    let mut caps = String::new();
    emit::emit_caps(&built, &binding, &mut caps).map_err(|e| format!("CAPS.TOM: {e:?}"))?;
    for (name, text, kib, option) in [
        ("CAPS.TOM", &caps, azos_limits::TOPOLOGY_CAPS_MAX_KB, "TOPOLOGY_CAPS_MAX_KB"),
        ("SCHED.TOM", &sched, azos_limits::TOPOLOGY_SCHED_MAX_KB, "TOPOLOGY_SCHED_MAX_KB"),
    ] {
        if text.len() > kib * 1024 {
            return Err(format!("{name} is {} bytes and the boot reads at most {} (Kconfig {option})", text.len(), kib * 1024));
        }
    }

    let read = azos_topology::parse_binding(caps.as_bytes())
        .map_err(|e| format!("the binding does not parse back: {e:?}"))?;
    if read != binding {
        return Err(format!("the binding reads back as {read:?}, not {binding:?}"));
    }
    let mut parsed = Box::new(Topology::empty());
    azos_topology::parse_sched(sched.as_bytes(), &mut parsed)
        .map_err(|e| format!("SCHED.TOM does not parse back: {e:?}"))?;
    azos_topology::parse_caps(caps.as_bytes(), &mut parsed)
        .map_err(|e| format!("CAPS.TOM does not parse back: {e:?}"))?;
    match parsed.admission_check() {
        Err(azos_topology::AdmissionError::Neverallow(r)) if r.rule().id == "ssh-row-needs-login" => {
            println!("topo_emit: no [login.NAME] row: the kernel refuses this file until one is added and the file is signed again");
        }
        other => other.map_err(|e| format!("the parsed topology is not admitted: {e:?}"))?,
    }
    if let Some(warning) = emit::release_key_warning(&parsed, azos_limits::USE_ROBOT) {
        eprintln!("topo_emit: {warning}");
    }
    if let Some(field) = emit::first_difference(&built, &parsed) {
        return Err(format!("the parsed topology differs from the built-in one: {field}"));
    }
    let view = match &args.capdl_out {
        None => None,
        Some(_) => {
            let generation = azos_topology::signed::Generation::of(caps.as_bytes())
                .map_err(|e| format!("CAPS.TOM has no generation: {e:?}"))?;
            let mut view = String::new();
            emit::emit_capdl(&parsed, Some(&generation), &mut view).map_err(|e| format!("no capDL view: {e:?}"))?;
            Some(view)
        }
    };
    let schema = match &args.schema_out {
        None => None,
        Some(_) => {
            let mut schema = String::new();
            emit::emit_grant_schema(&mut schema).map_err(|e| format!("grant schema: {e:?}"))?;
            Some(schema)
        }
    };
    std::fs::write(&args.caps_out, caps.as_bytes()).map_err(|e| format!("{}: {e}", args.caps_out))?;
    std::fs::write(&args.sched_out, sched.as_bytes()).map_err(|e| format!("{}: {e}", args.sched_out))?;
    for (out, text) in [(&args.capdl_out, &view), (&args.schema_out, &schema)] {
        if let (Some(out), Some(text)) = (out, text) {
            std::fs::write(out, text.as_bytes()).map_err(|e| format!("{out}: {e}"))?;
        }
    }
    println!(
        "topo_emit: {} classes, {} tasks, {} grants, counter {} -> {} ({} B), {} ({} B)",
        built.classes_len(), built.tasks_len(), built.caps_pool_len(),
        args.counter.map_or("none".to_string(), |c| c.to_string()),
        args.caps_out, caps.len(), args.sched_out, sched.len(),
    );
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(why) => {
            eprintln!("topo_emit: {why}");
            eprintln!(
                "usage: topo_emit <CAPS.TOM out> <SCHED.TOM out> [--device <32 hex>] [--counter <N>] [--floor-now true] [--capdl <out>] [--grant-schema <out>]"
            );
            exit(2);
        }
    };
    // A `Topology` is sized by the limits (megabytes on the fleet profile);
    // two of them do not fit the default main-thread stack.
    let worker = std::thread::Builder::new()
        .stack_size(512 << 20)
        .spawn(move || run(args))
        .expect("spawn the emitter thread");
    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(why)) => {
            eprintln!("topo_emit: {why}");
            exit(1);
        }
        Err(_) => exit(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_counts_granted_folders() {
        std::thread::Builder::new().stack_size(512 << 20).spawn(|| {
            use azos_abi::cap::DirRights;
            use azos_topology::{CapSpec, MaybeStr};
            let paths: Vec<_> = (1..azos_topology_tests::file_cap::MAX_TREES).map(|i| format!("/dir{i}")).collect();
            let mut topo = Box::new(Topology::empty());
            let class = MaybeStr::from_bytes(b"best_effort");
            let grants: Vec<_> = paths.iter().map(|p| CapSpec::folder(p.as_bytes(), DirRights::READ)).collect();
            topo.push_task(MaybeStr::from_bytes(b"A"), class, 1, &grants).unwrap();
            topo.push_task(MaybeStr::from_bytes(b"B"), class, 1, &[CapSpec::folder(b"//dir1/", DirRights::READ)]).unwrap();
            assert_eq!(folders::check(&topo), Ok(()));
            topo.push_task(MaybeStr::from_bytes(b"C"), class, 1, &[CapSpec::folder(b"/extra", DirRights::READ)]).unwrap();
            assert!(folders::check(&topo).unwrap_err().contains("C: /extra: more than"));
            let mut invalid = Box::new(Topology::empty());
            invalid.push_task(MaybeStr::from_bytes(b"D"), class, 1, &[CapSpec::folder(b"/dir1/..", DirRights::READ)]).unwrap();
            assert!(folders::check(&invalid).unwrap_err().contains("D: /dir1/..: invalid"));
        }).unwrap().join().unwrap();
    }

    #[test]
    fn emitted_binding_reads_back() {
        let dir = std::env::temp_dir().join(format!("topo_emit_minor_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let caps_out = dir.join("CAPS.TOM").to_string_lossy().into_owned();
        let sched_out = dir.join("SCHED.TOM").to_string_lossy().into_owned();
        let args = Args {
            caps_out: caps_out.clone(),
            sched_out,
            device: Some([7; 16]),
            counter: Some(3),
            floor_now: false,
            capdl_out: None,
            schema_out: None,
        };
        let res = std::thread::Builder::new().stack_size(512 << 20).spawn(move || run(args)).unwrap().join().unwrap();
        let caps = std::fs::read(&caps_out);
        std::fs::remove_dir_all(&dir).unwrap();
        res.unwrap();
        let read = azos_topology::parse_binding(&caps.unwrap()).unwrap();
        assert_eq!(read.minor, azos_topology::parser::CAPS_FORMAT_MINOR);
    }

    #[test]
    fn capdl_view_names_the_generation() {
        let dir = std::env::temp_dir().join(format!("topo_emit_capdl_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let args = Args {
            caps_out: path("CAPS.TOM"),
            sched_out: path("SCHED.TOM"),
            device: None,
            counter: Some(5),
            floor_now: false,
            capdl_out: Some(path("CAPS.DL")),
            schema_out: Some(path("GRANT.TOM")),
        };
        let res = std::thread::Builder::new().stack_size(512 << 20).spawn(move || run(args)).unwrap().join().unwrap();
        let caps = std::fs::read(path("CAPS.TOM"));
        let view = std::fs::read_to_string(path("CAPS.DL"));
        let schema = std::fs::read_to_string(path("GRANT.TOM"));
        std::fs::remove_dir_all(&dir).unwrap();
        if azos_topology::builder::SSHD_ROW {
            assert!(res.unwrap_err().contains("no capDL view"));
            assert!(view.is_err(), "a refused topology wrote a view");
            return;
        }
        res.unwrap();
        let g = azos_topology::signed::Generation::of(&caps.unwrap()).unwrap();
        assert_eq!(g.counter, 5);
        assert!(view.unwrap().contains(&format!("-- generation {g}\n")));
        assert!(schema.unwrap().contains("[kind.endpoint]"));
    }
}
