// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Behavioral tests for session eligibility, Task Scheduler XML generation,
//! `launch-spacesd` invocation hygiene, `tscon-recover` selection, and
//! `expire-check` evaluation.

use std::collections::BTreeMap;

use cua_bootstrap::ops::{
    BootstrapPaths, ExpireDecision, LaunchSpec, LiveSpacesdProcess, ProcessIdentity,
    SpacesdMatchOutcome, build_spacesd_invocation, compute_shutdown_delay_secs,
    evaluate_expire_check, extract_spacesd_join_args, is_bare_exe_cmdline, validate_live_spacesd,
};
use cua_bootstrap::session::{
    EXPECTED_SESSION_ACCOUNT, ExplorerCandidate, ForegroundDesktopInfo, LocalSessionContract,
    SessionProbeOutcome, SessionProcessInfo, SetupState, VerifiedSession, WinlogonHint,
    WtsSessionInfo, WtsSessionState, detect_blocking_setup_ui, select_disconnected_session,
    select_interactive_session,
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

fn sandbox_contract(console_sid: u32) -> LocalSessionContract {
    LocalSessionContract {
        computer_name: "WIN-HOST".into(),
        sandbox_sid: "S-1-5-21-100-200-300-1001".into(),
        active_console_session_id: Some(console_sid),
    }
}

#[test]
fn session_selector_enforces_local_sandbox_sid_console_and_rejects_administrator_or_domain() {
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
            username: EXPECTED_SESSION_ACCOUNT.into(),
            domain: "WIN-HOST".into(),
        },
    ];
    let contract = sandbox_contract(3);

    // OOBE in progress blocks everything.
    let oobe = SetupState {
        oobe_in_progress: true,
        system_setup_in_progress: false,
    };
    let good_explorer = ExplorerCandidate {
        pid: 4000,
        session_id: 3,
        owner_username: EXPECTED_SESSION_ACCOUNT.into(),
        owner_domain: "WIN-HOST".into(),
        owner_sid: "S-1-5-21-100-200-300-1001".into(),
        is_local_admin: true,
    };
    assert_eq!(
        select_interactive_session(
            &oobe,
            &WinlogonHint::default(),
            Some(&contract),
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::OobeInProgress
    );

    // Missing Winlogon hint with ONLY Administrator in console Session 1 MUST NOT return Ready!
    let admin_contract = sandbox_contract(1);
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
            &WinlogonHint::default(),
            Some(&admin_contract),
            &deploy_session,
            &deploy_explorer,
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Domain account CORP\sandbox (same username, non-local domain / different SID) MUST be rejected!
    let domain_session = vec![WtsSessionInfo {
        session_id: 1,
        state: WtsSessionState::Active,
        username: "sandbox".into(),
        domain: "CORP".into(),
    }];
    let domain_explorer = vec![ExplorerCandidate {
        pid: 2001,
        session_id: 1,
        owner_username: "sandbox".into(),
        owner_domain: "CORP".into(),
        owner_sid: "S-1-5-21-999-888-777-1001".into(),
        is_local_admin: true,
    }];
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            Some(&admin_contract),
            &domain_session,
            &domain_explorer,
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Local sandbox in non-console session (console=1, sandbox=3) MUST be rejected!
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            Some(&sandbox_contract(1)),
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Missing local sandbox SID contract fails closed.
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            None,
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Wrong SID (even with local sandbox username and computer domain) fails closed.
    let mut wrong_sid_explorer = good_explorer.clone();
    wrong_sid_explorer.owner_sid = "S-1-5-21-100-200-300-1099".into();
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            Some(&contract),
            &sessions,
            &[wrong_sid_explorer],
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Non-admin local sandbox fails closed.
    let mut non_admin_explorer = good_explorer.clone();
    non_admin_explorer.is_local_admin = false;
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &WinlogonHint::default(),
            Some(&contract),
            &sessions,
            &[non_admin_explorer],
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Winlogon configured to a foreign domain or Administrator rejects even if sandbox exists.
    let bad_winlogon = WinlogonHint {
        auto_admin_logon: true,
        default_user_name: Some("Administrator".into()),
        default_domain_name: Some("WIN-HOST".into()),
    };
    assert!(matches!(
        select_interactive_session(
            &clean_setup(),
            &bad_winlogon,
            Some(&contract),
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::NotReady(_)
    ));

    // Exact local sandbox + matching SID + active console + admin Explorer succeeds.
    let winlogon_sandbox = WinlogonHint {
        auto_admin_logon: true,
        default_user_name: Some(r".\sandbox".into()),
        default_domain_name: Some("WIN-HOST".into()),
    };
    assert_eq!(
        select_interactive_session(
            &clean_setup(),
            &winlogon_sandbox,
            Some(&contract),
            &sessions,
            std::slice::from_ref(&good_explorer),
            &[],
            None,
        ),
        SessionProbeOutcome::Ready(VerifiedSession {
            session_id: 3,
            username: "sandbox".into(),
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

    let contract = LocalSessionContract {
        computer_name: "WIN-LTSC".into(),
        sandbox_sid: "S-1-5-21-1-2-3-1001".into(),
        active_console_session_id: Some(1),
    };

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
            Some(&contract),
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
            Some(&contract),
            &sessions,
            &explorers,
            &[logon_ui],
            None,
        ),
        SessionProbeOutcome::BlockingSetupUi(_)
    ));

    // Unknown / unavailable input desktop name (e.g., OpenInputDesktop failed) MUST wait, not allow!
    let fg_unknown_desk = ForegroundDesktopInfo {
        input_desktop_name: None,
        foreground_process: None,
    };
    assert_eq!(
        detect_blocking_setup_ui(1, &[], Some(&fg_unknown_desk)).as_deref(),
        Some("unknown_input_desktop")
    );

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
            Some(&contract),
            &sessions,
            &explorers,
            &benign_hosts,
            Some(&fg_explorer),
        ),
        SessionProbeOutcome::Ready(_)
    ));
}

#[test]
fn tscon_selector_only_reconnects_recorded_local_sandbox_session_and_never_falls_back() {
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
            username: "Administrator".into(),
            domain: "WIN".into(),
        },
        WtsSessionInfo {
            session_id: 2,
            state: WtsSessionState::Disconnected,
            username: "sandbox".into(),
            domain: "WIN".into(),
        },
        WtsSessionInfo {
            session_id: 3,
            state: WtsSessionState::Disconnected,
            username: "sandbox".into(),
            domain: "CORP".into(),
        },
    ];
    // Matches exact recorded local sandbox session.
    assert_eq!(
        select_disconnected_session(&sessions, Some("WIN"), Some(2), Some("sandbox")),
        Some(2)
    );
    // Recorded session 2 not disconnected -> skips instead of picking Administrator (1) or domain sandbox (3).
    assert_eq!(
        select_disconnected_session(&sessions[..2], Some("WIN"), Some(2), Some("sandbox")),
        None
    );
    assert_eq!(
        select_disconnected_session(&sessions, Some("WIN"), Some(3), Some("sandbox")),
        None
    );
    // Missing recorded session or non-sandbox preferred user never falls back to arbitrary account.
    assert_eq!(
        select_disconnected_session(&sessions, Some("WIN"), None, None),
        None
    );
    assert_eq!(
        select_disconnected_session(&sessions, Some("WIN"), Some(1), Some("Administrator")),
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
    assert!(spacesd_xml.contains("<AllowStartOnDemand>true</AllowStartOnDemand>"));
    assert!(!spacesd_xml.contains("<LogonTrigger>"));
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
        machine_id: "cloud-0123456789abcdef".into(),
        config_sha256: "a".repeat(64),
        expires: 1_900_000_000,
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
        (
            "CUA_SPACESD_TOKEN".into(),
            "should_not_override_alias".into(),
        ),
        (
            "CUA_GUESTD_TOKEN".into(),
            "should_not_override_legacy".into(),
        ),
        (
            "CUA_SPACESD_RELAY_URL".into(),
            "https://evil.example".into(),
        ),
        ("CUA_GUESTD_MACHINE_ID".into(), "evil-machine-id".into()),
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
    for blocked in [
        "CUA_ENV_TOKEN",
        "CUA_SPACESD_TOKEN",
        "CUA_GUESTD_TOKEN",
        "CUA_SPACESD_RELAY_URL",
        "CUA_GUESTD_MACHINE_ID",
        "CUA_RELAY_TOKEN",
        "CUA_DRIVER_POLICY_FILE",
    ] {
        assert!(!inv.set_env.contains_key(blocked), "leaked {blocked}");
    }
    for stripped in [
        "CUA_DRIVER_POLICY_FILE",
        "CUA_DRIVER_SESSION_POLICY_FILE",
        "CUA_ENV_TOKEN",
        "CUA_SPACESD_TOKEN",
        "CUA_GUESTD_TOKEN",
        "CUA_ENV_TOKEN_FILE",
        "CUA_SPACESD_TOKEN_FILE",
        "CUA_GUESTD_TOKEN_FILE",
        "CUA_RELAY_TOKEN",
        "CUA_RELAY_TOKEN_FILE",
        "CUA_ENV_RELAY_URL",
        "CUA_SPACESD_RELAY_URL",
        "CUA_GUESTD_RELAY_URL",
        "CUA_ENV_MACHINE_ID",
        "CUA_SPACESD_MACHINE_ID",
        "CUA_GUESTD_MACHINE_ID",
        "CUA_ENV_MACHINE_ID_FILE",
        "CUA_SPACESD_MACHINE_ID_FILE",
        "CUA_GUESTD_MACHINE_ID_FILE",
        "CUA_HOST_POLICY",
        "CUA_HOST_POLICY_JSON",
        "CUA_RELAY_JWKS",
        "CUA_RELAY_JWKS_JSON",
    ] {
        assert!(
            inv.remove_env.contains(&stripped),
            "missing inherited env strip for {stripped}"
        );
    }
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

#[test]
fn windows_shutdown_now_does_not_treat_scheduled_shutdown_1190_as_immediate_success() {
    use cua_bootstrap::platform::{
        WIN_ERROR_SHUTDOWN_IS_SCHEDULED, classify_win_shutdown_now_exit,
    };

    assert_eq!(WIN_ERROR_SHUTDOWN_IS_SCHEDULED, 1190);
    assert_eq!(classify_win_shutdown_now_exit(0), Ok(()));
    assert_eq!(
        classify_win_shutdown_now_exit(WIN_ERROR_SHUTDOWN_IS_SCHEDULED),
        Err("shutdown_now_blocked_by_scheduled_shutdown_1190".into())
    );
    assert_eq!(
        classify_win_shutdown_now_exit(5),
        Err("shutdown_now_exit_5".into())
    );

    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-expires");
        let link = dir.path().join("expires");
        std::fs::write(&target, "1800000000\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            evaluate_expire_check(&link, 1_900_000_000),
            ExpireDecision::Malformed
        );
    }
}

#[test]
fn windows_schedule_ttl_exit_distinguishes_owned_schedule_from_preexisting_1190() {
    use cua_bootstrap::platform::{
        TtlScheduleStatus, WIN_ERROR_SHUTDOWN_IS_SCHEDULED, classify_win_schedule_ttl_exit,
    };

    assert_eq!(
        classify_win_schedule_ttl_exit(0),
        Ok(TtlScheduleStatus::Scheduled)
    );
    assert_eq!(
        classify_win_schedule_ttl_exit(WIN_ERROR_SHUTDOWN_IS_SCHEDULED),
        Ok(TtlScheduleStatus::AlreadyScheduled)
    );
    assert_eq!(
        classify_win_schedule_ttl_exit(5),
        Err("shutdown_schedule_exit_5".into())
    );
}

#[test]
fn windows_boot_identifier_formatter_rejects_short_or_all_zero_guids() {
    use cua_bootstrap::platform::format_win_boot_identifier;

    assert_eq!(format_win_boot_identifier(&[]), None);
    assert_eq!(format_win_boot_identifier(&[1u8; 15]), None);
    assert_eq!(format_win_boot_identifier(&[0u8; 32]), None);

    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80,
    ]);
    // Trailing firmware_type / boot_flags bytes do not change the boot identifier.
    raw[16..].fill(0xff);
    assert_eq!(
        format_win_boot_identifier(&raw),
        Some("0123456789abcdef1020304050607080".into())
    );
}

#[test]
fn windows_grace_override_shutdown_enforces_local_zero_grace_poweroff_and_restores_privilege() {
    use std::cell::RefCell;

    use cua_bootstrap::platform::{
        WIN_ERROR_ACCESS_DENIED, WIN_ERROR_PRIVILEGE_NOT_HELD, WIN_ERROR_SHUTDOWN_IN_PROGRESS,
        WIN_INITIATE_SHUTDOWN_GRACE_PERIOD_SECS, WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
        WIN_INITIATE_SHUTDOWN_REASON, WIN_SHUTDOWN_FORCE_OTHERS, WIN_SHUTDOWN_FORCE_SELF,
        WIN_SHUTDOWN_GRACE_OVERRIDE, WIN_SHUTDOWN_HYBRID, WIN_SHUTDOWN_POWEROFF,
        WIN_SHUTDOWN_RESTART, WIN_SHUTDOWN_RESTART_BOOTOPTIONS, WIN_SHUTDOWN_RESTARTAPPS,
        WIN_SHUTDOWN_SOFT_REBOOT, WIN_TTL_SHUTDOWN_MESSAGE, WinLocalShutdownApi,
        WinPrivilegeEnableError, execute_win_grace_override_shutdown,
    };

    // Flag & grace-period contract: immediate poweroff with grace override, zero reboot/hybrid bits.
    assert_eq!(WIN_INITIATE_SHUTDOWN_GRACE_PERIOD_SECS, 0);
    assert_eq!(
        WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
        WIN_SHUTDOWN_POWEROFF
            | WIN_SHUTDOWN_FORCE_OTHERS
            | WIN_SHUTDOWN_FORCE_SELF
            | WIN_SHUTDOWN_GRACE_OVERRIDE
    );
    let forbidden_reboot_or_hybrid = WIN_SHUTDOWN_RESTART
        | WIN_SHUTDOWN_RESTARTAPPS
        | WIN_SHUTDOWN_HYBRID
        | WIN_SHUTDOWN_RESTART_BOOTOPTIONS
        | WIN_SHUTDOWN_SOFT_REBOOT;
    assert_eq!(
        WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS & forbidden_reboot_or_hybrid,
        0,
        "grace override flags must never include reboot or hybrid shutdown bits"
    );

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        OpenToken,
        LookupLuid,
        EnablePrivilege {
            token: u32,
            luid: u64,
        },
        InitiateShutdown {
            message: String,
            grace_period_secs: u32,
            flags: u32,
            reason: u32,
        },
        RestorePrivilege {
            token: u32,
            prev: u32,
        },
        CloseToken(u32),
    }

    struct MockWinShutdownApi {
        open_result: Result<u32, u32>,
        lookup_result: Result<u64, u32>,
        enable_result: Result<Option<u32>, WinPrivilegeEnableError>,
        shutdown_rc: u32,
        restore_result: Result<(), u32>,
        calls: RefCell<Vec<Call>>,
    }

    impl WinLocalShutdownApi for MockWinShutdownApi {
        type Token = u32;
        type Luid = u64;
        type PrevState = u32;

        fn open_current_process_token(&self) -> Result<Self::Token, u32> {
            self.calls.borrow_mut().push(Call::OpenToken);
            self.open_result
        }

        fn lookup_local_shutdown_luid(&self) -> Result<Self::Luid, u32> {
            self.calls.borrow_mut().push(Call::LookupLuid);
            self.lookup_result
        }

        fn enable_privilege(
            &self,
            token: &Self::Token,
            luid: Self::Luid,
        ) -> Result<Option<Self::PrevState>, WinPrivilegeEnableError> {
            self.calls.borrow_mut().push(Call::EnablePrivilege {
                token: *token,
                luid,
            });
            self.enable_result
        }

        fn initiate_local_shutdown(
            &self,
            message: &str,
            grace_period_secs: u32,
            flags: u32,
            reason: u32,
        ) -> u32 {
            self.calls.borrow_mut().push(Call::InitiateShutdown {
                message: message.to_string(),
                grace_period_secs,
                flags,
                reason,
            });
            self.shutdown_rc
        }

        fn restore_privilege(
            &self,
            token: &Self::Token,
            prev: &Self::PrevState,
        ) -> Result<(), u32> {
            self.calls.borrow_mut().push(Call::RestorePrivilege {
                token: *token,
                prev: *prev,
            });
            self.restore_result
        }

        fn close_token(&self, token: Self::Token) {
            self.calls.borrow_mut().push(Call::CloseToken(token));
        }
    }

    // 1. Success with disabled prior privilege: enables, calls InitiateShutdownW with 0 grace,
    //    restores exact previous privilege state, then closes token.
    let ok_api = MockWinShutdownApi {
        open_result: Ok(42),
        lookup_result: Ok(19),
        enable_result: Ok(Some(0)),
        shutdown_rc: 0,
        restore_result: Ok(()),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(execute_win_grace_override_shutdown(&ok_api), Ok(()));
    assert_eq!(
        *ok_api.calls.borrow(),
        vec![
            Call::OpenToken,
            Call::LookupLuid,
            Call::EnablePrivilege {
                token: 42,
                luid: 19
            },
            Call::InitiateShutdown {
                message: WIN_TTL_SHUTDOWN_MESSAGE.into(),
                grace_period_secs: 0,
                flags: WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
                reason: WIN_INITIATE_SHUTDOWN_REASON,
            },
            Call::RestorePrivilege { token: 42, prev: 0 },
            Call::CloseToken(42),
        ]
    );

    // 2. Success when SeShutdownPrivilege was already enabled (PrevState = None):
    //    must NOT alter/disable existing privilege, still closes token.
    let already_enabled = MockWinShutdownApi {
        open_result: Ok(43),
        lookup_result: Ok(19),
        enable_result: Ok(None),
        shutdown_rc: 0,
        restore_result: Ok(()),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(
        execute_win_grace_override_shutdown(&already_enabled),
        Ok(())
    );
    assert_eq!(
        *already_enabled.calls.borrow(),
        vec![
            Call::OpenToken,
            Call::LookupLuid,
            Call::EnablePrivilege {
                token: 43,
                luid: 19
            },
            Call::InitiateShutdown {
                message: WIN_TTL_SHUTDOWN_MESSAGE.into(),
                grace_period_secs: 0,
                flags: WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
                reason: WIN_INITIATE_SHUTDOWN_REASON,
            },
            Call::CloseToken(43),
        ]
    );

    // 3. ERROR_NOT_ALL_ASSIGNED (1300) aborts before InitiateShutdownW and still closes token.
    let not_assigned = MockWinShutdownApi {
        open_result: Ok(44),
        lookup_result: Ok(19),
        enable_result: Err(WinPrivilegeEnableError::NotAllAssigned),
        shutdown_rc: 0,
        restore_result: Ok(()),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(
        execute_win_grace_override_shutdown(&not_assigned),
        Err("shutdown_override_privilege_not_assigned_1300".into())
    );
    assert_eq!(
        *not_assigned.calls.borrow(),
        vec![
            Call::OpenToken,
            Call::LookupLuid,
            Call::EnablePrivilege {
                token: 44,
                luid: 19
            },
            Call::CloseToken(44),
        ]
    );

    // 4. Non-zero InitiateShutdownW return codes are NEVER treated as success,
    //    and privilege restoration + handle close still execute in order.
    for (rc, expected_err) in [
        (
            WIN_ERROR_SHUTDOWN_IN_PROGRESS,
            "shutdown_override_in_progress_1115",
        ),
        (1190, "shutdown_override_blocked_by_scheduled_shutdown_1190"),
        (
            WIN_ERROR_PRIVILEGE_NOT_HELD,
            "shutdown_override_privilege_not_held_1314",
        ),
        (WIN_ERROR_ACCESS_DENIED, "shutdown_override_access_denied_5"),
        (87, "shutdown_override_win32_87"),
    ] {
        let failing = MockWinShutdownApi {
            open_result: Ok(50),
            lookup_result: Ok(19),
            enable_result: Ok(Some(0)),
            shutdown_rc: rc,
            restore_result: Ok(()),
            calls: RefCell::new(Vec::new()),
        };
        assert_eq!(
            execute_win_grace_override_shutdown(&failing),
            Err(expected_err.into())
        );
        assert_eq!(
            *failing.calls.borrow(),
            vec![
                Call::OpenToken,
                Call::LookupLuid,
                Call::EnablePrivilege {
                    token: 50,
                    luid: 19
                },
                Call::InitiateShutdown {
                    message: WIN_TTL_SHUTDOWN_MESSAGE.into(),
                    grace_period_secs: 0,
                    flags: WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
                    reason: WIN_INITIATE_SHUTDOWN_REASON,
                },
                Call::RestorePrivilege { token: 50, prev: 0 },
                Call::CloseToken(50),
            ]
        );
    }

    // 5. Token open and LUID lookup errors fail cleanly without leaking token handles.
    let open_err = MockWinShutdownApi {
        open_result: Err(5),
        lookup_result: Ok(19),
        enable_result: Ok(None),
        shutdown_rc: 0,
        restore_result: Ok(()),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(
        execute_win_grace_override_shutdown(&open_err),
        Err("shutdown_override_open_token_failed_5".into())
    );
    assert_eq!(*open_err.calls.borrow(), vec![Call::OpenToken]);

    let lookup_err = MockWinShutdownApi {
        open_result: Ok(51),
        lookup_result: Err(1313),
        enable_result: Ok(None),
        shutdown_rc: 0,
        restore_result: Ok(()),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(
        execute_win_grace_override_shutdown(&lookup_err),
        Err("shutdown_override_lookup_privilege_failed_1313".into())
    );
    assert_eq!(
        *lookup_err.calls.borrow(),
        vec![Call::OpenToken, Call::LookupLuid, Call::CloseToken(51)]
    );

    // 6. Privilege restore failure is surfaced rather than silently swallowed.
    let restore_err = MockWinShutdownApi {
        open_result: Ok(52),
        lookup_result: Ok(19),
        enable_result: Ok(Some(0)),
        shutdown_rc: 0,
        restore_result: Err(5),
        calls: RefCell::new(Vec::new()),
    };
    assert_eq!(
        execute_win_grace_override_shutdown(&restore_err),
        Err("shutdown_override_restore_privilege_failed_5".into())
    );
    assert_eq!(
        *restore_err.calls.borrow(),
        vec![
            Call::OpenToken,
            Call::LookupLuid,
            Call::EnablePrivilege {
                token: 52,
                luid: 19
            },
            Call::InitiateShutdown {
                message: WIN_TTL_SHUTDOWN_MESSAGE.into(),
                grace_period_secs: 0,
                flags: WIN_INITIATE_SHUTDOWN_OVERRIDE_FLAGS,
                reason: WIN_INITIATE_SHUTDOWN_REASON,
            },
            Call::RestorePrivilege { token: 52, prev: 0 },
            Call::CloseToken(52),
        ]
    );
}
