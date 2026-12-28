// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[test]
fn process_identity_validation_rejects_name_only_wrong_identity_pid_reuse_and_multiples() {
    let exe = std::path::Path::new(r"C:\Program Files\Cua\spacesd\cua-spacesd.exe");
    let data = std::path::Path::new(r"C:\ProgramData\cua\spacesd\data");
    let sid = "S-1-5-21-1-2-3-1001";

    let join_cmd = r#""C:\Program Files\Cua\spacesd\cua-spacesd.exe" join --relay https://relay.example --machine-id cloud-123 --data-dir "C:\ProgramData\cua\spacesd\data""#;
    assert_eq!(
        extract_spacesd_join_args(join_cmd),
        Some((
            "cloud-123".into(),
            Some(r"C:\ProgramData\cua\spacesd\data".into())
        ))
    );
    assert_eq!(
        extract_spacesd_join_args(
            r#""C:\Program Files\Cua\spacesd\cua-spacesd.exe" serve --port 8000"#
        ),
        None
    );

    let good_id = ProcessIdentity {
        pid: 4200,
        creation_time_100ns: 133_800_000_000_000_000,
        exe_path: r"C:\Program Files\Cua\spacesd\cua-spacesd.exe".into(),
        session_id: 1,
        owner_sid: sid.into(),
    };
    let good_proc = LiveSpacesdProcess {
        identity: good_id.clone(),
        parent_pid: Some(1200),
        bare_exe_cmdline: false,
        join_machine_id: Some("cloud-123".into()),
        join_data_dir: Some(r"C:\ProgramData\cua\spacesd\data".into()),
    };

    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&good_proc),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&good_id),
        ),
        SpacesdMatchOutcome::ExactMatch(good_proc.clone())
    );

    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&good_proc),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::AdoptedValid(good_proc.clone())
    );

    let mut reused_rec = good_id.clone();
    reused_rec.creation_time_100ns += 1;
    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&good_proc),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&reused_rec),
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "recorded_creation_time_mismatch",
        }
    );

    let mut missing_data_dir = good_proc.clone();
    missing_data_dir.join_data_dir = None;
    assert_eq!(
        validate_live_spacesd(
            &[missing_data_dir],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "missing_join_data_dir",
        }
    );

    let mut zero_creation_time = good_proc.clone();
    zero_creation_time.identity.creation_time_100ns = 0;
    assert_eq!(
        validate_live_spacesd(
            &[zero_creation_time],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "missing_creation_time",
        }
    );

    let mut wrong_mid = good_proc.clone();
    wrong_mid.join_machine_id = Some("cloud-other".into());
    assert_eq!(
        validate_live_spacesd(
            &[wrong_mid],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "join_machine_id_mismatch",
        }
    );

    let mut wrong_exe = good_proc.clone();
    wrong_exe.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    assert_eq!(
        validate_live_spacesd(
            &[wrong_exe],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "exe_path_mismatch",
        }
    );

    let mut wrong_owner = good_proc.clone();
    wrong_owner.identity.owner_sid = "S-1-5-21-1-2-3-500".into();
    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&wrong_owner),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "owner_sid_mismatch",
        }
    );
    // Built-in Administrator (RID 500) and Guest (RID 501) must fail closed even
    // when expected_owner_sid is not yet known (None).
    assert_eq!(
        validate_live_spacesd(&[wrong_owner], exe, None, None, "cloud-123", data, None),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "invalid_owner_sid",
        }
    );
    let mut guest_owner = good_proc.clone();
    guest_owner.identity.owner_sid = "S-1-5-21-1-2-3-501".into();
    assert_eq!(
        validate_live_spacesd(&[guest_owner], exe, None, None, "cloud-123", data, None),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4200,
            reason: "invalid_owner_sid",
        }
    );

    let mut second = good_proc.clone();
    second.identity.pid = 4201;
    assert_eq!(
        validate_live_spacesd(
            &[good_proc, second],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4201])
    );
}

#[test]
fn bare_exe_cmdline_and_helper_overlap_validation_enforces_strict_provenance() {
    let exe_str = r"C:\Program Files\Cua\spacesd\cua-spacesd.exe";
    let exe = std::path::Path::new(exe_str);
    let data = std::path::Path::new(r"C:\ProgramData\cua\spacesd\data");
    let sid = "S-1-5-21-1-2-3-1001";

    // Bare executable command line matching `Isolation::current_exe` (empty args).
    assert!(is_bare_exe_cmdline(
        r#""C:\Program Files\Cua\spacesd\cua-spacesd.exe""#,
        exe_str
    ));
    assert!(is_bare_exe_cmdline(
        r#""\\?\C:\Program Files\Cua\spacesd\cua-spacesd.exe"  "#,
        exe_str
    ));
    assert!(!is_bare_exe_cmdline("", exe_str));
    assert!(!is_bare_exe_cmdline(exe_str, ""));
    assert!(!is_bare_exe_cmdline(
        r#""C:\Program Files\Cua\spacesd\cua-spacesd.exe" serve"#,
        exe_str
    ));
    assert!(!is_bare_exe_cmdline(
        r#""C:\Program Files\Cua\spacesd\cua-spacesd.exe" join --machine-id cloud-123"#,
        exe_str
    ));
    assert!(!is_bare_exe_cmdline(
        r#""C:\Temp\cua-spacesd.exe""#,
        exe_str
    ));

    let parent_id = ProcessIdentity {
        pid: 4200,
        creation_time_100ns: 133_800_000_000_000_000,
        exe_path: exe_str.into(),
        session_id: 1,
        owner_sid: sid.into(),
    };
    let parent = LiveSpacesdProcess {
        identity: parent_id.clone(),
        parent_pid: Some(1200),
        bare_exe_cmdline: false,
        join_machine_id: Some("cloud-123".into()),
        join_data_dir: Some(r"C:\ProgramData\cua\spacesd\data".into()),
    };
    let valid_helper = LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 4205,
            creation_time_100ns: parent_id.creation_time_100ns + 50,
            exe_path: exe_str.into(),
            session_id: 1,
            owner_sid: sid.into(),
        },
        parent_pid: Some(4200),
        bare_exe_cmdline: true,
        join_machine_id: None,
        join_data_dir: None,
    };

    // Valid target + verified bare child helper -> TransientHelperOverlap (never ExactMatch/AdoptedValid).
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), valid_helper.clone()],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::TransientHelperOverlap {
            target: parent.clone(),
            helper_pids: vec![4205],
        }
    );
    assert_eq!(
        validate_live_spacesd(
            &[valid_helper.clone(), parent.clone()],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::TransientHelperOverlap {
            target: parent.clone(),
            helper_pids: vec![4205],
        }
    );

    // 1 parent + 6 simultaneous bare child helpers (matching all 6 compiled Windows codec probes) -> TransientHelperOverlap.
    let mut six_helpers_snap = vec![parent.clone()];
    for offset in 1..=6u32 {
        let mut h = valid_helper.clone();
        h.identity.pid = 4200 + offset;
        // Include same-tick creation (offset == 1 -> equal creation_time_100ns) as well as later ticks.
        h.identity.creation_time_100ns = parent_id.creation_time_100ns + u64::from(offset - 1);
        six_helpers_snap.push(h);
    }
    assert_eq!(
        validate_live_spacesd(
            &six_helpers_snap,
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::TransientHelperOverlap {
            target: parent.clone(),
            helper_pids: vec![4201, 4202, 4203, 4204, 4205, 4206],
        }
    );

    // 5 valid bare helpers + 1 inaccessible / unreadable sibling -> fails closed as MultipleInstances!
    let mut mixed_with_inaccessible = six_helpers_snap[..6].to_vec();
    mixed_with_inaccessible.push(LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 4209,
            creation_time_100ns: 0,
            exe_path: String::new(),
            session_id: 1,
            owner_sid: String::new(),
        },
        parent_pid: Some(4200),
        bare_exe_cmdline: false,
        join_machine_id: None,
        join_data_dir: None,
    });
    assert_eq!(
        validate_live_spacesd(
            &mixed_with_inaccessible,
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4201, 4202, 4203, 4204, 4205, 4209])
    );

    // Child running a subcommand (e.g. `serve` or `join`, including `restart()`) fails closed!
    let mut subcommand_child = valid_helper.clone();
    subcommand_child.bare_exe_cmdline = false;
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), subcommand_child],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    let mut restart_child = parent.clone();
    restart_child.identity.pid = 4206;
    restart_child.identity.creation_time_100ns += 50;
    restart_child.parent_pid = Some(4200);
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), restart_child],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4206])
    );

    // Unrelated parent (e.g. external bare `cua-spacesd.exe`, which defaults to `serve`) fails closed!
    for bad_ppid in [None, Some(9999)] {
        let mut unrelated = valid_helper.clone();
        unrelated.parent_pid = bad_ppid;
        assert_eq!(
            validate_live_spacesd(
                &[parent.clone(), unrelated],
                exe,
                Some(1),
                Some(sid),
                "cloud-123",
                data,
                Some(&parent_id),
            ),
            SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
        );
    }

    // PID-reuse spoof (creation_time earlier than parent, or zero) fails closed!
    for bad_ct in [0, parent_id.creation_time_100ns - 1] {
        let mut older = valid_helper.clone();
        older.identity.creation_time_100ns = bad_ct;
        assert_eq!(
            validate_live_spacesd(
                &[parent.clone(), older],
                exe,
                Some(1),
                Some(sid),
                "cloud-123",
                data,
                Some(&parent_id),
            ),
            SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
        );
    }

    // Foreign exe, wrong owner SID, or wrong session ID fails closed!
    let mut foreign_exe = valid_helper.clone();
    foreign_exe.identity.exe_path = r"C:\Temp\cua-spacesd.exe".into();
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), foreign_exe],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    let mut wrong_owner = valid_helper.clone();
    wrong_owner.identity.owner_sid = "S-1-5-21-1-2-3-500".into();
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), wrong_owner],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    let mut wrong_session = valid_helper.clone();
    wrong_session.identity.session_id = 2;
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), wrong_session],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    // Duplicate identical PID in candidates is never silently collapsed (parent or helper).
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), parent.clone()],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4200])
    );
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), valid_helper.clone(), valid_helper.clone()],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent_id),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205, 4205])
    );

    // Recorded identity mismatch on parent still fails closed even with a bare child.
    let mut wrong_rec = parent_id.clone();
    wrong_rec.creation_time_100ns += 999;
    assert_eq!(
        validate_live_spacesd(
            &[parent, valid_helper.clone()],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&wrong_rec),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    // Orphaned bare child alone (parent crashed) fails closed as WrongIdentity.
    assert_eq!(
        validate_live_spacesd(
            &[valid_helper],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4205,
            reason: "missing_join_machine_id",
        }
    );
}

#[test]
fn windows_process_probe_classification_fails_closed_on_ambiguous_errors_and_filters_terminating() {
    use cua_bootstrap::platform::{
        WIN_ERROR_INVALID_PARAMETER, WIN_STATUS_PROCESS_IS_TERMINATING, WinCmdlineQuery,
        WinSpacesdProbe, classify_win_cmdline_error_status, classify_win_pid_query_failure,
        classify_win_spacesd_probe,
    };

    let exe_str = r"C:\Program Files\Cua\spacesd\cua-spacesd.exe";
    let exe = std::path::Path::new(exe_str);
    let data = std::path::Path::new(r"C:\ProgramData\cua\spacesd\data");
    let sid = "S-1-5-21-1-2-3-1001";

    // Only ERROR_INVALID_PARAMETER (87, PID gone) is skipped.
    assert_eq!(
        classify_win_pid_query_failure(4209, 1, WIN_ERROR_INVALID_PARAMETER),
        None
    );

    // ERROR_ACCESS_DENIED (5), ERROR_PRIVILEGE_NOT_HELD (1314), and ambiguous/unknown
    // Win32 errors (0, ERROR_GEN_FAILURE=31, ERROR_PARTIAL_COPY=299, ERROR_NO_SYSTEM_RESOURCES=1450)
    // MUST emit fail-closed placeholders and NEVER be silently ignored.
    let parent = LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 4200,
            creation_time_100ns: 133_800_000_000_000_000,
            exe_path: exe_str.into(),
            session_id: 1,
            owner_sid: sid.into(),
        },
        parent_pid: Some(1200),
        bare_exe_cmdline: false,
        join_machine_id: Some("cloud-123".into()),
        join_data_dir: Some(r"C:\ProgramData\cua\spacesd\data".into()),
    };
    for os_err in [0u32, 5, 31, 299, 1314, 1450] {
        let placeholder = classify_win_pid_query_failure(4209, 1, os_err)
            .expect("ambiguous or access-denied Win32 error must fail closed");
        assert_eq!(
            validate_live_spacesd(
                &[parent.clone(), placeholder],
                exe,
                Some(1),
                Some(sid),
                "cloud-123",
                data,
                Some(&parent.identity),
            ),
            SpacesdMatchOutcome::MultipleInstances(vec![4200, 4209]),
            "os_err={os_err} placeholder must trigger MultipleInstances"
        );
    }

    // STATUS_PROCESS_IS_TERMINATING maps to Terminating; access-denied / partial-copy /
    // generic NTSTATUS errors map to Unavailable (fail closed).
    assert_eq!(
        classify_win_cmdline_error_status(WIN_STATUS_PROCESS_IS_TERMINATING),
        WinCmdlineQuery::Terminating
    );
    for bad_status in [
        0i32,
        0xC000_0022_u32 as i32, // STATUS_ACCESS_DENIED
        0x8000_000D_u32 as i32, // STATUS_PARTIAL_COPY
        0xC000_0001_u32 as i32, // STATUS_UNSUCCESSFUL
    ] {
        assert_eq!(
            classify_win_cmdline_error_status(bad_status),
            WinCmdlineQuery::Unavailable,
            "status=0x{:08X} must remain Unavailable (fail closed)",
            bad_status as u32
        );
    }

    let base_helper_probe = WinSpacesdProbe {
        pid: 4205,
        session_id: 1,
        snapshot_parent_pid: Some(4200),
        handle_parent_pid: Some(4200),
        confirmed_exited: false,
        exe_path: Some(exe_str.into()),
        creation_time_100ns: Some(parent.identity.creation_time_100ns + 50),
        owner_sid: Some(sid.into()),
        cmdline: WinCmdlineQuery::Available(format!(r#""{exe_str}""#)),
    };

    // Process in kernel teardown (STATUS_PROCESS_IS_TERMINATING) is filtered even while
    // GetExitCodeProcess still reports STILL_ACTIVE.
    let mut terminating = base_helper_probe.clone();
    terminating.cmdline = WinCmdlineQuery::Terminating;
    assert_eq!(classify_win_spacesd_probe(terminating), None);

    // Already-exited zombie (confirmed_exited = true) is filtered.
    let mut exited = base_helper_probe.clone();
    exited.confirmed_exited = true;
    assert_eq!(classify_win_spacesd_probe(exited), None);

    // Unreadable command line (e.g. STATUS_ACCESS_DENIED / STATUS_PARTIAL_COPY) is NOT
    // filtered and fails closed as MultipleInstances alongside the live parent.
    let mut unavailable = base_helper_probe.clone();
    unavailable.cmdline = WinCmdlineQuery::Unavailable;
    let unavail_proc =
        classify_win_spacesd_probe(unavailable).expect("unavailable cmdline must not be skipped");
    assert!(!unavail_proc.bare_exe_cmdline);
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), unavail_proc],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent.identity),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    // Snapshot-vs-handle parent PID mismatch clears parent_pid and fails closed.
    let mut mismatched_ppid = base_helper_probe.clone();
    mismatched_ppid.handle_parent_pid = Some(9999);
    let mismatched_proc = classify_win_spacesd_probe(mismatched_ppid).unwrap();
    assert_eq!(mismatched_proc.parent_pid, None);
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), mismatched_proc],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent.identity),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4205])
    );

    // Valid live bare helper probe classifies into TransientHelperOverlap.
    let valid_proc = classify_win_spacesd_probe(base_helper_probe).unwrap();
    assert_eq!(
        validate_live_spacesd(
            &[parent.clone(), valid_proc],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&parent.identity),
        ),
        SpacesdMatchOutcome::TransientHelperOverlap {
            target: parent,
            helper_pids: vec![4205],
        }
    );
}

#[test]
fn windows_session_0_spacesd_is_inspected_and_rejected_fail_closed() {
    use cua_bootstrap::platform::{
        WIN_ERROR_INVALID_PARAMETER, WinCmdlineQuery, WinSessionLookup, WinSpacesdProbe,
        classify_win_session_lookup, classify_win_spacesd_probe,
    };

    let exe_str = r"C:\Program Files\Cua\spacesd\cua-spacesd.exe";
    let exe = std::path::Path::new(exe_str);
    let data = std::path::Path::new(r"C:\ProgramData\cua\spacesd\data");
    let sid = "S-1-5-21-1-2-3-1001";

    // Session 0 must be inspected rather than skipped, while gone PIDs exit cleanly
    // and non-gone ProcessIdToSessionId errors emit fail-closed placeholders.
    assert_eq!(
        classify_win_session_lookup(4300, Some(0), 0),
        WinSessionLookup::Inspect(0)
    );
    assert_eq!(
        classify_win_session_lookup(4301, Some(1), 0),
        WinSessionLookup::Inspect(1)
    );
    assert_eq!(
        classify_win_session_lookup(4302, None, WIN_ERROR_INVALID_PARAMETER),
        WinSessionLookup::Exited
    );
    assert!(matches!(
        classify_win_session_lookup(4303, None, 5),
        WinSessionLookup::Placeholder(ref p) if p.identity.pid == 4303
    ));

    let s0_proc = classify_win_spacesd_probe(WinSpacesdProbe {
        pid: 4300,
        session_id: 0,
        snapshot_parent_pid: Some(500),
        handle_parent_pid: Some(500),
        confirmed_exited: false,
        exe_path: Some(exe_str.into()),
        creation_time_100ns: Some(133_800_000_000_000_100),
        owner_sid: Some("S-1-5-18".into()),
        cmdline: WinCmdlineQuery::Available(format!(
            r#""{exe_str}" join --machine-id cloud-123 --data-dir "C:\ProgramData\cua\spacesd\data""#
        )),
    })
    .expect("live Session 0 cua-spacesd.exe must be retained for validation");
    assert_eq!(s0_proc.identity.session_id, 0);

    // Alone (with or without expected session/owner) -> WrongIdentity("session_0_process").
    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&s0_proc),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4300,
            reason: "session_0_process",
        }
    );
    assert_eq!(
        validate_live_spacesd(
            std::slice::from_ref(&s0_proc),
            exe,
            None,
            None,
            "cloud-123",
            data,
            None,
        ),
        SpacesdMatchOutcome::WrongIdentity {
            pid: 4300,
            reason: "session_0_process",
        }
    );

    // Alongside a valid Session 1 process -> MultipleInstances (never ignored or treated as helper).
    let s1_parent = LiveSpacesdProcess {
        identity: ProcessIdentity {
            pid: 4200,
            creation_time_100ns: 133_800_000_000_000_000,
            exe_path: exe_str.into(),
            session_id: 1,
            owner_sid: sid.into(),
        },
        parent_pid: Some(1200),
        bare_exe_cmdline: false,
        join_machine_id: Some("cloud-123".into()),
        join_data_dir: Some(r"C:\ProgramData\cua\spacesd\data".into()),
    };
    assert_eq!(
        validate_live_spacesd(
            &[s1_parent.clone(), s0_proc],
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&s1_parent.identity),
        ),
        SpacesdMatchOutcome::MultipleInstances(vec![4200, 4300])
    );
}
