// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

#[cfg(unix)]
use super::{ExpireDecision, evaluate_expire_check};

#[test]
fn windows_shutdown_now_does_not_treat_scheduled_shutdown_1190_as_immediate_success() {
    use cua_bootstrap::platform::{
        ShutdownError, WIN_ERROR_SHUTDOWN_IS_SCHEDULED, classify_win_shutdown_now_exit,
    };

    assert_eq!(WIN_ERROR_SHUTDOWN_IS_SCHEDULED, 1190);
    assert_eq!(classify_win_shutdown_now_exit(0), Ok(()));
    assert_eq!(
        classify_win_shutdown_now_exit(WIN_ERROR_SHUTDOWN_IS_SCHEDULED),
        Err(ShutdownError::AlreadyScheduled)
    );
    assert_eq!(
        classify_win_shutdown_now_exit(5),
        Err(ShutdownError::Failed("shutdown_now_exit_5".into()))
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
