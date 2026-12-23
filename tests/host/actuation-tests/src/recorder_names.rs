// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recorder's own file names: which paths they are, and that a change to one is refused and recorded.
//!
//! **Canary.** `--features recorder-names-open-canary` (every change admitted): the refusal tests go red.
use crate::logger::*;
use crate::tests::fresh;

/// Every safety record of `code` on the host medium: `(action, detail)`.
fn refusals(code: u8) -> Vec<(u8, u32)> {
    crate::medium::pipeline().iter()
        .flat_map(|f| f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE))
        .map(|r| LogRecord::decode(r.try_into().unwrap()))
        .filter(|r| r.kind == LOG_EVT_SAFETY_VIOLATION && r.payload[0] == code)
        .map(|r| (r.payload[1], u32::from_le_bytes(r.payload[4..8].try_into().unwrap())))
        .collect()
}

#[test]
fn recorder_names_are_told_apart() {
    let name = |p: &[u8]| recorder_name(p);
    assert_eq!(name(b"/LOG/LOG00007.BIN"), Some(RecorderName::File(7)));
    assert_eq!(name(b"LOG/log00007.bin"), Some(RecorderName::File(7)), "any case, no leading slash");
    assert_eq!(name(b"//LOG//LOG99999.BIN"), Some(RecorderName::File(99_999)));
    assert_eq!(name(b"/LOG/LOG00007.BIN\0junk"), Some(RecorderName::File(7)), "a name ends at its terminator");
    assert_eq!(name(b"/LOG"), Some(RecorderName::Dir));
    assert_eq!(name(b"/LOG/"), Some(RecorderName::Dir));
    for other in [
        &b"/LOG/KLOG0.TXT"[..], b"/LOG/LOG0007.BIN", b"/LOG/LOG000070.BIN", b"/LOG/LOG00007.BIN2", b"/LOG/LOGA0007.BIN",
        b"/LOG/LOG00007.TXT", b"/LOG/SUB/LOG00007.BIN", b"/OTHER/LOG00007.BIN", b"/LOGS/LOG00007.BIN", b"/LOG00007.BIN", b"", b"/",
    ] {
        assert_eq!(name(other), None, "{}", String::from_utf8_lossy(other));
    }
}

/// logd's files sit in the same directory and stay open to it.
#[test]
fn logd_files_stay_open() {
    let _g = fresh();
    let before = recorder_name_refusals();
    for slot in b"0123456789ABCDEF" {
        let path = format!("/LOG/KLOG{}.TXT", *slot as char);
        assert!(recorder_name_admitted(path.as_bytes(), 1), "{path}");
        assert!(recorder_name_admitted(path.as_bytes(), 2), "{path}");
        assert!(recorder_name_admitted(path.as_bytes(), 4), "{path}");
    }
    assert_eq!(recorder_name_refusals(), before);
}

#[test]
fn a_recorder_name_is_refused() {
    let _g = fresh();
    let before = recorder_name_refusals();
    for op in 1..=5u8 {
        assert!(!recorder_name_admitted(b"/LOG/LOG00007.BIN", op), "op {op}");
    }
    assert!(!recorder_name_admitted(b"/LOG", 3), "the directory");
    assert_eq!(recorder_name_refusals() - before, 6);
}

/// The refusal says which change, and which file: the 1st and the 2nd are recorded.
/// **Mutant** `names-refusal-silent`: nothing is recorded, red.
#[test]
fn a_refusal_leaves_a_record() {
    let _g = fresh();
    recorder_name_refusals_reset_for_test();
    assert!(!recorder_name_admitted(b"/LOG/LOG00042.BIN", 4));
    assert!(!recorder_name_admitted(b"/LOG", 5));
    logger_flush().expect("the host medium takes it");
    let got = refusals(SAFETY_LOG_NAME_REFUSED);
    assert_eq!(got, vec![(4, 42), (5, RECORDER_DIR_NAMED)]);
}

/// A loop of refusals cannot fill the queue: records come at the 1st, 2nd, 4th, 8th ... refusal.
/// **Mutant** `names-refusal-every`: every refusal is recorded, red.
#[test]
fn refusals_are_recorded_sparsely() {
    let _g = fresh();
    recorder_name_refusals_reset_for_test();
    for _ in 0..200 {
        assert!(!recorder_name_admitted(b"/LOG/LOG00001.BIN", 1));
    }
    logger_flush().expect("the host medium takes it");
    let recorded = refusals(SAFETY_LOG_NAME_REFUSED).len();
    assert_eq!(recorded, 8, "the 1st, 2nd, 4th ... 128th");
}

#[test]
fn serials_come_from_names() {
    assert_eq!(log_serial_of_name(b"LOG00000.BIN"), Some(0));
    assert_eq!(log_serial_of_name(b"log01234.bin"), Some(1234));
    assert_eq!(log_serial_of_name(b"LOG0123.BIN"), None);
    assert_eq!(log_serial_of_name(b"LOG0123X.BIN"), None);
    let mut path = [0u8; 17];
    make_log_path(31_337, &mut path);
    assert_eq!(log_serial_of_name(&path[5..]), Some(31_337), "the name the recorder writes");
}

/// The kernel's side of both: the name gate is installed where the recorder's storage is, and the boot listing reads the directory and fails latched when it cannot.
/// **Mutant** `names-gate-not-installed`: the gate is not set, red. **Mutant** `boot-list-error-ignored`: a failed listing is an empty one, red.
#[test]
fn kernel_wires_the_names() {
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    assert!(board.contains("azos_fs::set_name_gate(recorder_names);"), "the name gate is installed");
    assert!(board.contains("recorder_name_admitted(path, op as u8)"), "and it asks the recorder's rule");
    let list = board.split("fn list(&mut self, f: &mut dyn FnMut(u32))").nth(1).expect("the boot listing");
    let list = list.split("\n        }").next().unwrap();
    assert!(list.contains("fat32_opendir(self.vol, azos_actuation::logger::LOG_DIR_PATH)"), "it lists the directory");
    assert!(list.contains("log_serial_of_name("), "by the recorder's own reading of a name");
    assert_eq!(list.matches("Err(_) => return Err(E::Io),").count(), 2, "a listing that fails is an error, at the open and at each entry");
}

/// The stop state's two files are names of the recorder, whatever the case, and only at the root.
/// **Mutant** `names-state-ungated`: the state names not told apart, red.
#[test]
fn the_state_files_are_names() {
    let _g = fresh();
    assert_eq!(recorder_name(b"/STOPST.A"), Some(RecorderName::State(0)));
    assert_eq!(recorder_name(b"stopst.b"), Some(RecorderName::State(1)));
    assert_eq!(recorder_name(b"/STOPST.C"), None);
    assert_eq!(recorder_name(b"/STOPST.A/x"), None);
    assert!(!recorder_name_admitted(b"/STOPST.B", 1));
    assert!(recorder_name_admitted(b"/OTHER.A", 1));
}

/// The kernel keeps the stop state in place: an existing copy is opened for write without a cut, and a missing copy is made at full size before the first write.
/// **Mutant** `names-state-truncated`: the write opens with a cut, red.
#[test]
fn kernel_state_stays_in_place() {
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    let write = board.split("fn write_state(&self").nth(1).expect("the kernel writes the state");
    let write = write.split("static KERNEL_LOG_STORAGE").next().unwrap();
    assert_eq!(write.matches("TRUNCATE").count(), 1, "only the creation of a missing copy cuts");
    assert!(write.contains("&[0u8; 512]"), "a copy is made at one sector");
    assert!(write.contains("SeekFrom::Start(0)"), "and written from its start");
    assert!(write.contains("fat32_fsync(f)"), "and synced");
}
