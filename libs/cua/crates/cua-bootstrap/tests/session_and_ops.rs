// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Behavioral tests for session eligibility, Task Scheduler XML generation,
//! `launch-spacesd` invocation hygiene, `tscon-recover` selection, and
//! `expire-check` evaluation.

use std::collections::BTreeMap;

use cua_bootstrap::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LiveSpacesdProcess, ProcessIdentity,
    SpacesdMatchOutcome, build_spacesd_invocation, compute_shutdown_delay_secs,
    evaluate_expire_check, extract_spacesd_join_args, validate_live_spacesd,
};
use cua_bootstrap::session::{
    ExplorerCandidate, ForegroundDesktopInfo, SessionProbeOutcome, SessionProcessInfo, SetupState,
    VerifiedSession, WinlogonHint, WtsSessionInfo, WtsSessionState, detect_blocking_setup_ui,
    select_disconnected_session, select_interactive_session,
};
use cua_bootstrap::tasks::{
    encode_utf16le_bom, expire_task_xml, format_utc_iso8601, spacesd_task_xml,
    tscon_recover_task_xml,
};

fn clean_setup() -> SetupState {
    SetupState {
        oobe_in_progress: false,
        system_setup_in_progress: false,
    }
}

#[test]
fn session_selector_rejects_session_0_oobe_defaultuser0_non_admin_and_owner_mismatch() {
    let sessions = vec![
        WtsSessionInfo {
            session_id: 0,
            state: WtsSessionState::Active,
            username: "SYSTEM".into(),
            domain: "NT AUTHORITY".into(),
        },
        WtsSessionInfo {
            session_id: 1,
            state: WtsSessionState::Active,
            username: "defaultuser0".into(),
            domain: "WIN-HOST".into(),
        },
        WtsSessionInfo {
            session_id: 2,
            state: WtsSessionState::Active,
            username: "standard".into(),
            domain: "WIN-HOST".into(),
        },
        WtsSessionInfo {
            session_id: 3,
            state: WtsSessionState::Active,
            username: "cua".into(),
            domain: "WIN-HOST".into(),
        },
    ];

    // OOBE in progress blocks everything.
    let oobe = SetupState {
        oobe_in_progress: true,
        system_setup_in_progress: false,
    };
    let good_explorer = ExplorerCandidate {
        pid: 4000,
        session_id: 3,
        owner_username: "cua".into(),
        owner_domain: "WIN-HOST".into(),
        owner_sid: "S-1-5-21-100-200-300-1001".into(),
        is_local_admin: true,
    };
    assert_eq!(
        select_interactive_session(
            &oobe,
            &WinlogonHint::default(),
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::OobeInProgress
    );

    // defaultuser0 and non-admin and spoofed Explorer owner are all excluded.
    let bad_explorers = vec![
        ExplorerCandidate {
            pid: 1000,
            session_id: 0,
            owner_username: "SYSTEM".into(),
            owner_domain: "NT AUTHORITY".into(),
            owner_sid: "S-1-5-18".into(),
            is_local_admin: true,
        },
        ExplorerCandidate {
            pid: 1001,
            session_id: 1,
            owner_username: "defaultuser0".into(),
            owner_domain: "WIN-HOST".into(),
            owner_sid: "S-1-5-21-100-200-300-1000".into(),
            is_local_admin: true,
        },
        ExplorerCandidate {
            pid: 1002,
            session_id: 2,
            owner_username: "standard".into(),
            owner_domain: "WIN-HOST".into(),
            owner_sid: "S-1-5-21-100-200-300-1002".into(),
            is_local_admin: false,
        },
        // Wrong Explorer owner inside session 3 (Deploy Account Administrator instead of cua).
        ExplorerCandidate {
            pid: 1003,
            session_id: 3,
            owner_username: "Administrator".into(),
            owner_domain: "WIN-HOST".into(),
            owner_sid: "S-1-5-21-100-200-300-500".into(),
            is_local_admin: true,
        },
    ];
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            &sessions,
            &bad_explorers,
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // When Winlogon pins Session Account `cua`, Deploy Account `Administrator` in Session 1 is rejected.
    let winlogon_cua = WinlogonHint {
        auto_admin_logon: true,
        default_user_name: Some(r".\cua".into()),
    };
    let deploy_session = vec![WtsSessionInfo {
        session_id: 1,
        state: WtsSessionState::Active,
        username: "Administrator".into(),
        domain: "WIN-HOST".into(),
    }];
    let deploy_explorer = vec![ExplorerCandidate {
        pid: 2000,
        session_id: 1,
        owner_username: "Administrator".into(),
        owner_domain: "WIN-HOST".into(),
        owner_sid: "S-1-5-21-100-200-300-500".into(),
        is_local_admin: true,
    }];
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &winlogon_cua,
            &deploy_session,
            &deploy_explorer,
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Matching Session Account `cua` with admin Explorer token succeeds.
    assert_eq!(
        select_interactive_session(
            &clean_setup(),
            &winlogon_cua,
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::Ready(VerifiedSession {
            session_id: 3,
            username: "cua".into(),
            domain: "WIN-HOST".into(),
            user_sid: "S-1-5-21-100-200-300-1001".into(),
            explorer_pid: 4000,
        })
    );
}

#[test]
fn oobe_and_wwahost_setup_ui_postpone_join_without_false_positives_on_background_hosts() {
    let sessions = vec![WtsSessionInfo {
        session_id: 1,
        state: WtsSessionState::Active,
        username: "sandbox".into(),
        domain: "WIN-LTSC".into(),
    }];
    let explorers = vec![ExplorerCandidate {
        pid: 3000,
        session_id: 1,
        owner_username: "sandbox".into(),
        owner_domain: "WIN-LTSC".into(),
        owner_sid: "S-1-5-21-1-2-3-1001".into(),
        is_local_admin: true,
    }];

    // Real preflight repro from oobe.txt: OOBEInProgress=0, Explorer present,
    // yet WWAHost hosting CloudExperienceHost privacy screen is running in Session 1.
    let wwahost_oobe = SessionProcessInfo {
        pid: 4500,
        session_id: 1,
        exe_name: "WWAHost.exe".into(),
        image_path: Some(r"C:\Windows\System32\WWAHost.exe".into()),
        package_full_name: Some(
            "Microsoft.Windows.CloudExperienceHost_10.0.26100.1_neutral_neutral_cw5n1h2txyewy"
                .into(),
        ),
        command_line: Some(
            r#""C:\Windows\System32\WWAHost.exe" -ServerName:App.AppX123.mca"#.into(),
        ),
    };
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            &sessions,
            &explorers,
            std::slice::from_ref(&wwahost_oobe),
            None,
        ),
        SessionProbeOutcome::BlockingSetupUi(_)
    ));

    // LogonUI.exe in Session 1 also postpones join.
    let logon_ui = SessionProcessInfo {
        pid: 4501,
        session_id: 1,
        exe_name: "LogonUI.exe".into(),
        image_path: Some(r"C:\Windows\System32\LogonUI.exe".into()),
        package_full_name: None,
        command_line: None,
    };
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            &sessions,
            &explorers,
            &[logon_ui],
            None,
        ),
        SessionProbeOutcome::BlockingSetupUi(_)
    ));

    // Session 1 foreground check catches Winlogon desktop OR foreground WWAHost.
    let fg_winlogon = ForegroundDesktopInfo {
        input_desktop_name: Some("Winlogon".into()),
        foreground_process: None,
    };
    assert!(detect_blocking_setup_ui(1, &[], Some(&fg_winlogon)).is_some());

    let fg_wwahost = ForegroundDesktopInfo {
        input_desktop_name: Some("Default".into()),
        foreground_process: Some(SessionProcessInfo {
            pid: 4502,
            session_id: 1,
            exe_name: "WWAHost.exe".into(),
            image_path: Some(r"C:\Windows\System32\WWAHost.exe".into()),
            package_full_name: None,
            command_line: None,
        }),
    };
    assert!(detect_blocking_setup_ui(1, &[], Some(&fg_wwahost)).is_some());

    // Ordinary background hosts MUST NOT trigger false positives.
    let benign_hosts = vec![
        SessionProcessInfo {
            pid: 5001,
            session_id: 1,
            exe_name: "RuntimeBroker.exe".into(),
            image_path: Some(r"C:\Windows\System32\RuntimeBroker.exe".into()),
            package_full_name: None,
            command_line: Some("RuntimeBroker.exe -Embedding".into()),
        },
        SessionProcessInfo {
            pid: 5002,
            session_id: 1,
            exe_name: "ShellExperienceHost.exe".into(),
            image_path: None,
            package_full_name: Some("Microsoft.Windows.ShellExperienceHost_10.0".into()),
            command_line: None,
        },
        SessionProcessInfo {
            pid: 5003,
            session_id: 1,
            exe_name: "SearchHost.exe".into(),
            image_path: None,
            package_full_name: None,
            command_line: None,
        },
        SessionProcessInfo {
            pid: 5004,
            session_id: 1,
            exe_name: "WWAHost.exe".into(),
            image_path: Some(r"C:\Windows\System32\WWAHost.exe".into()),
            package_full_name: Some("Contoso.BenignHtmlApp_1.0.0_neutral".into()),
            command_line: None,
        },
    ];
    let fg_explorer = ForegroundDesktopInfo {
        input_desktop_name: Some("Default".into()),
        foreground_process: Some(SessionProcessInfo {
            pid: 3000,
            session_id: 1,
            exe_name: "explorer.exe".into(),
            image_path: Some(r"C:\Windows\explorer.exe".into()),
            package_full_name: None,
            command_line: None,
        }),
    };
    assert!(detect_blocking_setup_ui(1, &benign_hosts, Some(&fg_explorer)).is_none());
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            &sessions,
            &explorers,
            &benign_hosts,
            Some(&fg_explorer),
        ),
        SessionProbeOutcome::Ready(_)
    ));
}

#[test]
fn tscon_selector_picks_preferred_disconnected_interactive_session() {
    let sessions = vec![
        WtsSessionInfo {
            session_id: 0,
            state: WtsSessionState::Disconnected,
            username: "SYSTEM".into(),
            domain: "NT AUTHORITY".into(),
        },
        WtsSessionInfo {
            session_id: 1,
            state: WtsSessionState::Disconnected,
            username: "defaultuser0".into(),
            domain: "WIN".into(),
        },
        WtsSessionInfo {
            session_id: 2,
            state: WtsSessionState::Disconnected,
            username: "cua".into(),
            domain: "WIN".into(),
        },
        WtsSessionInfo {
            session_id: 3,
            state: WtsSessionState::Active,
            username: "other".into(),
            domain: "WIN".into(),
        },
    ];
    assert_eq!(
        select_disconnected_session(&sessions, Some(2), Some("cua")),
        Some(2)
    );
    assert_eq!(select_disconnected_session(&sessions, None, None), Some(2));
    assert_eq!(
        select_disconnected_session(&sessions[..2], None, None),
        None
    );
}

#[test]
fn task_scheduler_xml_uses_native_bootstrap_binary_sids_and_utf16le_bom() {
    let session = VerifiedSession {
        session_id: 1,
        username: "cua".into(),
        domain: "WIN-HOST".into(),
        user_sid: "S-1-5-21-100-200-300-1001".into(),
        explorer_pid: 1234,
    };
    let exe = r"C:\Program Files\Cua\bootstrap\cua-bootstrap.exe";

    let spacesd_xml = spacesd_task_xml(exe, &session);
    assert!(spacesd_xml.contains("<UserId>S-1-5-21-100-200-300-1001</UserId>"));
    assert!(spacesd_xml.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(spacesd_xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
    assert!(spacesd_xml.contains("<UserId>WIN-HOST\\cua</UserId>"));
    assert!(spacesd_xml.contains("<Arguments>launch-spacesd</Arguments>"));
    assert!(spacesd_xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(!spacesd_xml.contains("RestartOnFailure"));
    assert!(!spacesd_xml.contains("powershell"));

    let tscon_xml = tscon_recover_task_xml(exe);
    assert!(tscon_xml.contains("<UserId>S-1-5-18</UserId>"));
    assert!(tscon_xml.contains("EventID=24"));
    assert!(tscon_xml.contains("<Arguments>tscon-recover</Arguments>"));
    assert!(!tscon_xml.contains("powershell"));

    assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc_iso8601(1_797_932_836), "2026-12-22T09:47:16Z");
    let utc = format_utc_iso8601(1_900_000_000);
    assert_eq!(utc, "2030-03-17T17:46:40Z");
    let expire_xml = expire_task_xml(exe, &utc);
    assert!(expire_xml.contains("<UserId>S-1-5-18</UserId>"));
    assert!(expire_xml.contains("<Interval>PT2M</Interval>"));
    assert!(expire_xml.contains("<Arguments>expire-check</Arguments>"));
    assert!(expire_xml.contains("<StartBoundary>2030-03-17T17:46:40Z</StartBoundary>"));

    let bytes = encode_utf16le_bom(&spacesd_xml);
    assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
}

#[test]
fn spacesd_invocation_hides_secrets_in_files_and_strips_policy_and_reserved_env() {
    let dir = tempfile::tempdir().unwrap();
    let paths = BootstrapPaths::under_root(dir.path());
    let spec = LaunchSpec {
        relay_url: "https://relay.example.com".into(),
        machine_id: "cloud-abc".into(),
        spacesd_exe: paths.spacesd_exe.to_string_lossy().into_owned(),
        expected_session_id: 1,
        owner_sid: "S-1-5-21-100-200-300-1001".into(),
        has_jwks: true,
        has_env_token: true,
        has_extra_env: true,
    };
    let extra = BTreeMap::from([
        ("APP_MODE".into(), "test".into()),
        ("CUA_ENV_TOKEN".into(), "should_not_override".into()),
        ("CUA_RELAY_TOKEN".into(), "should_not_override".into()),
        ("CUA_DRIVER_POLICY_FILE".into(), "evil".into()),
    ]);

    let inv = build_spacesd_invocation(&paths, &spec, &extra);
    assert_eq!(inv.args[0], "join");
    assert!(inv.args.windows(2).any(|w| w
        == [
            "--relay-token-file",
            paths.relay_token_file().to_string_lossy().as_ref()
        ]));
    assert!(
        inv.args
            .windows(2)
            .any(|w| w == ["--relay-jwks", paths.jwks_file().to_string_lossy().as_ref()])
    );
    assert!(inv.args.windows(2).any(|w| w
        == [
            "--token-file",
            paths.env_token_file().to_string_lossy().as_ref()
        ]));
    assert!(!inv.args.iter().any(|a| a.contains("should_not_override")));
    assert_eq!(
        inv.set_env.get("APP_MODE").map(String::as_str),
        Some("test")
    );
    assert!(!inv.set_env.contains_key("CUA_ENV_TOKEN"));
    assert!(!inv.set_env.contains_key("CUA_RELAY_TOKEN"));
    assert!(!inv.set_env.contains_key("CUA_DRIVER_POLICY_FILE"));
    assert!(inv.remove_env.contains(&"CUA_DRIVER_POLICY_FILE"));
    assert!(inv.remove_env.contains(&"CUA_DRIVER_SESSION_POLICY_FILE"));
}

#[test]
fn expire_check_and_shutdown_delay_respect_immutable_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let exp_path = dir.path().join("expires");

    assert_eq!(
        evaluate_expire_check(&exp_path, 1_900_000_000),
        ExpireDecision::NoFile
    );

    std::fs::write(&exp_path, "1900000100\n").unwrap();
    assert_eq!(
        evaluate_expire_check(&exp_path, 1_900_000_000),
        ExpireDecision::NotDue {
            expires: 1_900_000_100,
            remaining_secs: 100,
        }
    );
    assert_eq!(
        evaluate_expire_check(&exp_path, 1_900_000_100),
        ExpireDecision::Expired {
            expires: 1_900_000_100,
        }
    );
    assert_eq!(
        compute_shutdown_delay_secs(1_900_000_100, 1_900_000_000),
        100
    );
    assert_eq!(compute_shutdown_delay_secs(1_900_000_000, 1_900_000_500), 1);
}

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
    assert!(matches!(
        validate_live_spacesd(
            std::slice::from_ref(&good_proc),
            exe,
            Some(1),
            Some(sid),
            "cloud-123",
            data,
            Some(&reused_rec),
        ),
        SpacesdMatchOutcome::AdoptedValid(_)
    ));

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
            &[wrong_owner],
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
