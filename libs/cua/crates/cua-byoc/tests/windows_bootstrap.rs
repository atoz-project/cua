// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Integration contract tests for the Windows Direct VM first-boot `UserData`
//! generator (`bootstrap::win`).
#![cfg(feature = "aliyun-ecs")]

use std::collections::BTreeMap;

use base64::Engine as _;
use cua_byoc::bootstrap::win::{
    ALIYUN_VMINIT_HEADER, MAX_USER_DATA_BYTES, WindowsVmBoot, default_spacesd_version,
    default_windows_spacesd_url, generate_desktop_password, split_download_url, windows_user_data,
};
use cua_byoc::relay::Join;

fn account_join() -> Join {
    Join {
        relay_url: "https://relay.example.com".into(),
        machine_id: "cloud-0123456789abcdef".into(),
        machine_token: "cmt_account_secret_token_999".into(),
        jwks_json: r#"{"keys":[{"kty":"OKP"}]}"#.into(),
        owner: "acct-1".into(),
        owner_email: "ada@example.com".into(),
    }
}

fn static_join() -> Join {
    Join {
        relay_url: "https://relay.selfhosted.local".into(),
        machine_id: "cloud-fedcba9876543210".into(),
        machine_token: "static_relay_secret_token_777".into(),
        jwks_json: String::new(),
        owner: String::new(),
        owner_email: String::new(),
    }
}

fn boot_cfg<'a>(
    join: &'a Join,
    env: &'a BTreeMap<String, String>,
    ttl_secs: u64,
    spacesd_download_url: Option<&'a str>,
    desktop_password: &'a str,
) -> WindowsVmBoot<'a> {
    WindowsVmBoot {
        join,
        env,
        expires: if ttl_secs > 0 { 1_900_000_000 } else { 0 },
        ttl_secs,
        provider: "aliyun-ecs",
        spacesd_download_url,
        desktop_user: "Administrator",
        desktop_password,
    }
}

/// Decodes one staged asset from the first-boot script: `Put` ships it base64,
/// `PutT` ships it verbatim inside a single-quoted here-string.
fn decode_put(script: &str, name: &str) -> Option<String> {
    let put_t = format!("'{name}') @'\n");
    if let Some(idx) = script.find(&put_t) {
        let rest = &script[idx + put_t.len()..];
        let end = rest.find("\n'@")?;
        return Some(rest[..end].to_string());
    }
    let needle = format!("'{name}') '");
    let idx = script.find(&needle)? + needle.len();
    let rest = &script[idx..];
    let raw_b64 = &rest[..rest.find('\'')?];
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw_b64)
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn decode_wts_cs(script: &str) -> Option<String> {
    let (_, data) = script.split_once("[IO.MemoryStream]::new([byte[]](Dec '")?;
    let (payload, _) = data.split_once("'))")?;
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .ok()?;
    let code = miniz_oxide::inflate::decompress_to_vec(&compressed).ok()?;
    String::from_utf8(code).ok()
}

/// The top-level `if ($reuseUser) { ... } else { ... }` that chooses between a
/// discovered desktop session and the `Administrator` fallback.
fn setup_branches(ps: &str) -> (&str, &str) {
    let open = ps
        .find("\nif ($reuseUser) {\n")
        .expect("setup reuse branch");
    let els = open
        + ps[open..]
            .find("\n} else {\n")
            .expect("setup fallback branch");
    let close = els
        + ps[els..]
            .find("\n}\nLog \"staging secrets")
            .expect("setup block end");
    (&ps[open..els], &ps[els..close])
}

/// The `if ($hasSession) { ... } else { ... }` that starts the relay task or
/// schedules the AutoLogon reboot.
fn handoff_branches(ps: &str) -> (&str, &str) {
    let open = ps
        .find("\n  if ($hasSession) {\n")
        .expect("handoff session branch");
    let els = open
        + ps[open..]
            .find("\n  } else {\n")
            .expect("handoff reboot branch");
    (&ps[open..els], &ps[els..])
}

fn decode_dl_url(script: &str) -> Option<String> {
    let needle = "$dlUrl = [Text.Encoding]::UTF8.GetString((Dec '";
    let idx = script.find(needle)? + needle.len();
    let rest = &script[idx..];
    let raw_b64 = &rest[..rest.find('\'')?];
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw_b64)
        .ok()?;
    String::from_utf8(bytes).ok()
}

#[test]
fn account_mode_windows_user_data_contract_and_size() {
    let j = account_join();
    let env = BTreeMap::from([("FOO_BAR".to_string(), "baz".to_string())]);
    let pw = "WinPass!1234Abcd";
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, pw));
    assert!(ps.starts_with("[powershell]\n"));
    assert!(
        ps.len() < MAX_USER_DATA_BYTES,
        "UserData {} >= 16 KiB",
        ps.len()
    );
    // This is the heaviest fixture in the suite; the discovery settle loop,
    // the wts.cs P/Invoke payload, and the SAM account-discovery retry must
    // leave at least 1 KiB free for deployment-specific relay URLs.
    println!(
        "account_mode: {} bytes, headroom {} bytes",
        ps.len(),
        MAX_USER_DATA_BYTES - ps.len()
    );
    assert!(
        MAX_USER_DATA_BYTES - ps.len() >= 1024,
        "UserData {} leaves only {} bytes of headroom",
        ps.len(),
        MAX_USER_DATA_BYTES - ps.len()
    );
    assert!(!ps.contains(&j.machine_token) && !ps.contains(pw) && !ps.contains(&j.jwks_json));

    assert!(ps.contains("*S-1-5-18:(OI)(CI)F"), "{ps}");
    assert!(ps.contains("*S-1-5-32-544:(OI)(CI)F"), "{ps}");
    assert!(
        ps.contains("New-Item -ItemType Directory -Force -Path $sd,$sys,$dd,$ld,$bd,$stg"),
        "{ps}"
    );
    assert!(!ps.contains("Put (Join-Path $stg 'relay-token')"));
    assert!(!ps.contains("Move-Item -LiteralPath $_.FullName -Destination (Join-Path $sd"));
    for f in ["relay-token", "machine-id", "host-policy.json", "jwks.json"] {
        assert!(ps.contains(&format!("Put (Join-Path $sd '{f}')")));
    }
    assert!(ps.contains("Remove-Item -LiteralPath $stg -Recurse -Force"));

    assert_eq!(
        decode_put(&ps, "relay-token").as_deref(),
        Some("cmt_account_secret_token_999")
    );
    assert_eq!(
        decode_put(&ps, "machine-id").as_deref(),
        Some("cloud-0123456789abcdef")
    );
    assert!(decode_put(&ps, "jwks.json").is_some());
    assert!(decode_put(&ps, "env-token").is_none());
    let policy: serde_json::Value =
        serde_json::from_str(&decode_put(&ps, "host-policy.json").unwrap()).unwrap();
    assert_eq!(policy["owner"], "acct-1");

    assert!(ps.contains("Cua\\spacesd") && ps.contains("cua-spacesd.exe"));
    assert!(ps.contains("cua\\spacesd\\cua-spacesd.exe"));
    assert!(ps.contains(&default_windows_spacesd_url()));
    assert!(ps.contains("Get-FileHash -Algorithm SHA256"));
    assert!(ps.contains("SecurityProtocolType]::Tls12"));
    assert!(ps.contains("-UseBasicParsing"));
    assert!(!ps.contains("100.100.100.200") && !ps.contains("New-NetFirewallRule"));
    assert!(ps.contains("S-1-5-21-*-500"));
    assert!(
        ps.contains("& net.exe user $u $pwPlain /active:yes /Y"),
        "expected unconditional SAM password sync with /Y for >14-char passwords: {ps}"
    );
    assert!(!ps.contains("if ($ma.Disabled -or ($u -cne $origU))"));
    assert!(ps.contains("Start-Process") && ps.contains("reboot-wait.ps1"));
    assert!(
        ps.contains(
            r#"-FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe""#
        ) && !ps.contains("'-WindowStyle','Hidden','-File'"),
        "Start-Process should use full SystemRoot PowerShell path without duplicate -WindowStyle: {ps}"
    );
    let reboot_wait = decode_put(&ps, "reboot-wait.ps1").unwrap();
    assert!(reboot_wait.contains(r"C:\ProgramData\aliyun\vminit\POST_Main"));
    assert!(reboot_wait.contains("shutdown.exe"));
    for want in [
        "AutoAdminLogon",
        "DisableLockWorkstation",
        "NoLockScreen",
        "ScreenSaveActive",
        "standby-timeout-ac 0",
        "-AtLogOn",
        "-LogonType Interactive -RunLevel Highest",
        "EventID=24",
        "NT AUTHORITY\\SYSTEM",
        "shutdown.exe /s /t 28800",
    ] {
        assert!(ps.contains(want), "missing {want:?}");
    }

    let launcher = decode_put(&ps, "launch-spacesd.ps1").unwrap();
    assert!(launcher.contains("CUA_DRIVER_POLICY_FILE"));
    assert!(launcher.contains(".SessionId") && launcher.contains("$sid -lt 1"));
    assert!(launcher.contains("--relay-jwks") && !launcher.contains("--token-file"));
    assert!(launcher.contains("$cuaArgs"));
    assert!(!launcher.contains("$args =") && !launcher.contains("@args"));

    let tscon = decode_put(&ps, "tscon-recover.ps1").unwrap();
    assert!(tscon.contains("tscon.exe") && tscon.contains("/dest:console"));
    assert!(tscon.contains("Add-Type -Path") && tscon.contains("[CuaWts]::Ids(4)"));
    assert!(
        !tscon.contains("quser.exe"),
        "tscon must not parse quser: {tscon}"
    );
    assert!(decode_put(&ps, "expire-check.ps1").is_some());
}

#[test]
fn account_discovery_retries_and_fails_closed() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 0, None, "WinPass!1234Abcd"));
    assert!(
        !ps.contains("Win32_UserAccount"),
        "generated UserData must not use WMI for local account discovery"
    );
    let retry_and_failure = concat!(
        "$ma = $null\n",
        "for ($attempt = 1; $attempt -le 30 -and -not $ma; $attempt++) {\n",
        "  $la = @(Get-LocalUser -ErrorAction SilentlyContinue)\n",
        "  $ma = $la | Where-Object { $_.Name -eq $u } | Select-Object -First 1\n",
        "  if (-not $ma) { $ma = $la | Where-Object { $_.SID -like 'S-1-5-21-*-500' } | Select-Object -First 1 }\n",
        "  if (-not $ma -and $attempt -lt 30) { Start-Sleep -Seconds 2 }\n",
        "}\n",
        "if (-not $ma) { throw \"local administrator account not found after 30 attempts\" }\n",
    );
    let discovery = ps.find(retry_and_failure);
    assert!(
        discovery.is_some(),
        "generated UserData must retry account discovery and fail closed"
    );
    assert!(
        discovery.unwrap() < ps.find("Log \"staging secrets").unwrap(),
        "account discovery must fail before staging secrets, AutoLogon, or reboot"
    );
}

#[test]
fn static_mode_custom_mirror_sha256_and_no_ttl() {
    let j = static_join();
    let env = BTreeMap::from([("CUA_ENV_TOKEN".into(), "env_secret_static_42".into())]);
    let pw = generate_desktop_password();
    assert!(pw.len() >= 16 && !pw.contains('\''));
    let hex = "ab".repeat(32);
    let mirror = format!("http://10.0.0.10:8080/mirror/cua-spacesd.exe#sha256={hex}");
    let ps = windows_user_data(&boot_cfg(&j, &env, 0, Some(&mirror), &pw));
    assert!(ps.starts_with(&format!("{ALIYUN_VMINIT_HEADER}\n")) && ps.len() < MAX_USER_DATA_BYTES);
    assert!(
        !ps.contains("static_relay_secret_token_777")
            && !ps.contains("env_secret_static_42")
            && !ps.contains(&pw)
    );
    assert!(decode_put(&ps, "jwks.json").is_none());
    assert_eq!(
        decode_put(&ps, "env-token").as_deref(),
        Some("env_secret_static_42")
    );
    let policy: serde_json::Value =
        serde_json::from_str(&decode_put(&ps, "host-policy.json").unwrap()).unwrap();
    assert!(policy.get("owner").is_none());

    let launcher = decode_put(&ps, "launch-spacesd.ps1").unwrap();
    assert!(!launcher.contains("--relay-jwks") && launcher.contains("--token-file"));
    assert!(ps.contains("http://10.0.0.10:8080/mirror/cua-spacesd.exe"));
    assert!(!ps.contains("#sha256=") && ps.contains(&hex));
    assert!(!ps.contains("shutdown.exe /s") && decode_put(&ps, "expire-check.ps1").is_none());
}

#[test]
fn mirror_url_expands_version_arch_and_trailing_slash_preserving_query() {
    let ver = default_spacesd_version();
    let hex = "cd".repeat(32);

    let templated =
        format!("https://mirror.example.com/v{{version}}/cua-spacesd-{{arch}}.exe#sha256={hex}");
    let (url, sha) = split_download_url(Some(&templated));
    assert_eq!(
        url,
        format!("https://mirror.example.com/v{ver}/cua-spacesd-x86_64.exe")
    );
    assert_eq!(sha, Some(hex.as_str()));

    let j = static_join();
    let env = BTreeMap::new();
    let q_url = format!(
        "https://mirror.example.com/v{ver}/x86_64/cua-spacesd-x86_64-pc-windows-msvc.exe?sig=SecretToken99"
    );
    let ps = windows_user_data(&boot_cfg(
        &j,
        &env,
        0,
        Some("https://mirror.example.com/v{version}/{arch}/?sig=SecretToken99"),
        "WinPass!1234Abcd",
    ));
    assert_eq!(decode_dl_url(&ps).as_deref(), Some(q_url.as_str()));
    assert!(!ps.contains("SecretToken99"), "query leaked in plaintext");
    assert!(ps.contains(&format!(
        "https://mirror.example.com/v{ver}/x86_64/cua-spacesd-x86_64-pc-windows-msvc.exe"
    )));
    assert!(ps.contains("Fetch $dlUrl $dlTmp"));
    assert!(ps.contains("Fetch \"$dlUrl.sha256\" $sumTmp"));
}

#[test]
fn utf8_without_bom_for_bin_path_and_utf8_reads_in_launcher() {
    let j = account_join();
    let env = BTreeMap::from([("GREETING".to_string(), "你好世界".to_string())]);
    let ps = windows_user_data(&boot_cfg(&j, &env, 0, None, "WinPass!1234Abcd"));

    assert!(
        ps.contains(
            "[IO.File]::WriteAllBytes((Join-Path $sd 'bin-path'), [Text.Encoding]::UTF8.GetBytes($exe))"
        ),
        "{ps}"
    );
    assert!(!ps.contains("Set-Content -LiteralPath (Join-Path $sd 'bin-path')"));

    let launcher = decode_put(&ps, "launch-spacesd.ps1").unwrap();
    assert!(
        launcher.contains(
            "[IO.File]::ReadAllText((Join-Path $sd 'bin-path'), [Text.Encoding]::UTF8).Trim()"
        ),
        "{launcher}"
    );
    assert!(
        launcher.contains(
            "[IO.File]::ReadAllText((Join-Path $sd 'extra-env.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json"
        ),
        "{launcher}"
    );
    assert!(
        !launcher.contains("Get-Content"),
        "launcher must not use bare Get-Content on BOM-less UTF-8 files: {launcher}"
    );
    let extra: serde_json::Value =
        serde_json::from_str(&decode_put(&ps, "extra-env.json").unwrap()).unwrap();
    assert_eq!(extra["GREETING"], "你好世界");
}

#[test]
fn windows_vm_boot_debug_redacts_secrets_and_url_credentials_and_blocks_curly_quotes() {
    let mut j = static_join();
    j.relay_url = "https://relay.example\u{2019};Invoke-Expression(whoami)".into();
    let env = BTreeMap::from([("CUA_ENV_TOKEN".into(), "env_secret_static_99".into())]);
    let pw = "WinPass!Secret9988";
    let secret_mirror = format!(
        "https://dluser:MyPass998877@mirror.example.com/cua-spacesd.exe?sig=DeadBeefCafe9988#sha256={}",
        "ab".repeat(32)
    );
    let boot = boot_cfg(&j, &env, 0, Some(&secret_mirror), pw);
    let dbg = format!("{boot:?}");
    for secret in [
        pw,
        "MyPass998877",
        "DeadBeefCafe9988",
        "env_secret_static_99",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
    }
    assert!(
        dbg.contains("<redacted>") && dbg.contains("https://mirror.example.com/cua-spacesd.exe")
    );

    let ps = windows_user_data(&boot);
    for secret in ["MyPass998877", "DeadBeefCafe9988", "dluser"] {
        assert!(!ps.contains(secret), "{ps}");
    }
    assert!(
        ps.contains("https://mirror.example.com/cua-spacesd.exe"),
        "{ps}"
    );
    for q in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
        assert!(!ps.contains(q), "raw curly quote {q:?} in UserData");
        let j2 = static_join();
        let curly_url = format!(
            "https://mirror.example.com/cua{q};Invoke-Expression(whoami);#sha256={}",
            "ab".repeat(32)
        );
        let ps2 = windows_user_data(&boot_cfg(&j2, &env, 0, Some(&curly_url), pw));
        assert!(!ps2.contains(q) && !ps2.contains("Invoke-Expression"));
    }
    let launcher = decode_put(&ps, "launch-spacesd.ps1").unwrap();
    assert!(!launcher.contains('\u{2019}') && !launcher.contains("Invoke-Expression"));
    assert!(ps.contains("function Fetch(") && ps.contains("Fetch $dlUrl $dlTmp"));
}

#[test]
fn aliyun_vminit_header_and_wow64_guard_contract() {
    let j = static_join();
    let env = BTreeMap::from([("CUA_ENV_TOKEN".into(), "env_secret_static_vminit".into())]);
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));
    let mut lines = ps.lines();
    assert_eq!(lines.next(), Some("[powershell]"));
    let guard_line = lines.next().unwrap();
    for want in [
        "Is64BitOperatingSystem",
        "Is64BitProcess",
        r"Sysnative\WindowsPowerShell\v1.0\powershell.exe",
        "$PSCommandPath",
    ] {
        assert!(guard_line.contains(want), "missing {want}");
    }
    assert!(
        ps.len() < MAX_USER_DATA_BYTES,
        "UserData {} >= 16 KiB",
        ps.len()
    );
}

#[test]
fn registry_and_finally_cleanup_guards() {
    let j = static_join();
    let env = BTreeMap::from([("CUA_ENV_TOKEN".into(), "env_secret_static_guards".into())]);
    let pinned_mirror = format!(
        "https://mirror.example.com/cua-spacesd.exe#sha256={}",
        "ab".repeat(32)
    );
    for url in [None, Some(pinned_mirror.as_str())] {
        let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, url, "WinPass!1234Abcd"));
        assert!(ps.len() < MAX_USER_DATA_BYTES);
        assert!(ps.contains(
            "if (-not (Test-Path -LiteralPath $sp)) { New-Item -Path $sp -Force | Out-Null }"
        ));
        assert!(ps.contains(
            "if (-not (Test-Path -LiteralPath $pp)) { New-Item -Path $pp -Force | Out-Null }"
        ));
        for line in ps.lines() {
            let trimmed = line.trim_start();
            assert!(
                !trimmed.starts_with("New-Item -Path $sp")
                    && !trimmed.starts_with("New-Item -Path $pp"),
                "unguarded New-Item: {line}"
            );
        }
        let finally_block = &ps[ps.find("} finally {").expect("finally block")..];
        for expected in [
            "if ($dlTmp) { Remove-Item -LiteralPath $dlTmp -Force -ErrorAction SilentlyContinue }",
            "if ($sumTmp) { Remove-Item -LiteralPath $sumTmp -Force -ErrorAction SilentlyContinue }",
            "if ($stg) { Remove-Item -LiteralPath $stg -Recurse -Force -ErrorAction SilentlyContinue }",
        ] {
            assert!(finally_block.contains(expected), "{finally_block}");
        }
        for line in ps.lines() {
            for stmt in line.split(';') {
                let trimmed = stmt.trim_start();
                assert!(
                    !trimmed.starts_with("Remove-Item -LiteralPath $dlTmp")
                        && !trimmed.starts_with("Remove-Item -LiteralPath $sumTmp")
                        && !trimmed.starts_with("Remove-Item -LiteralPath $stg"),
                    "unguarded Remove-Item: {line}"
                );
            }
        }
    }
}

#[test]
fn ordinary_boot_cannot_overwrite_a_prewarmed_session_or_run_on_an_early_image() {
    let ps = windows_user_data(&boot_cfg(
        &static_join(),
        &BTreeMap::new(),
        3600,
        None,
        "test",
    ));
    let reject_accel = ps
        .find("requires ecs-v1")
        .expect("reject an unlabelled accelerated image");
    assert!(reject_accel < ps.find("New-Item -ItemType Directory").unwrap());
    let pin = ps
        .find("$pin =")
        .expect("pin the prewarmed user before WTS discovery");
    let probe = ps.find("Add-Type -Path").unwrap();
    let reject_missing = ps
        .find("prewarmed session unavailable")
        .expect("fail closed");
    assert!(pin < probe && probe < reject_missing);
    assert!(reject_missing < ps.find("& net.exe user").unwrap());
    assert!(reject_missing < ps.find("Log \"staging secrets").unwrap());
    assert!(ps.contains("if ($pin -and -not $reuseUser)"));
    assert!(ps.contains("[CuaWts]::Console()"));
    let cs = decode_wts_cs(&ps).unwrap();
    assert!(cs.contains("WTSGetActiveConsoleSessionId"));
    assert!(cs.contains("WindowsIdentity"));
}

#[test]
fn oobe_explorer_does_not_suppress_target_user_autologon_reboot() {
    let j = static_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    assert!(
        ps.contains("Set-ItemProperty -Path $wl -Name 'AutoLogonCount' -Value 1 -Type DWord"),
        "AutoLogon must be limited to one boot: {ps}"
    );
    assert!(
        !ps.contains("quser"),
        "the handoff must not depend on localized quser output: {ps}"
    );
    assert!(
        ps.contains("$hasSession = [bool]$reuseUser"),
        "the target-user probe must fail closed into the reboot path: {ps}"
    );
    assert!(
        ps.contains("if ([CuaWts]::User([int]$s) -ine $u) { continue }"),
        "the handoff must match the target user through the locale-free WTS probe: {ps}"
    );
    assert!(
        ps.contains("if (@(ExpPids $s).Count -gt 0) { $hasSession = $true; break }"),
        "explorer.exe must be bound to the matched WTS session: {ps}"
    );
    assert!(
        ps.contains("Where-Object { $_.SessionId -eq $s }"),
        "the shared probe must filter on the matched WTS session: {ps}"
    );
    assert!(
        !ps.contains("$_.SessionId -ge 1"),
        "an unrelated session's explorer.exe must not suppress the reboot: {ps}"
    );
}

#[test]
fn active_local_admin_desktop_session_is_reused_without_autologon_or_reboot() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    let wts = decode_wts_cs(&ps).expect("wts.cs P/Invoke payload");
    for want in [
        "WTSEnumerateSessionsW",
        "WTSQuerySessionInformationW",
        "CharSet = CharSet.Unicode",
        "WTSFreeMemory",
    ] {
        assert!(wts.contains(want), "wts.cs missing {want}: {wts}");
    }

    let probe = ps
        .find("[CuaWts]::Ids(0)")
        .expect("numeric WTSActive probe");
    let net_user = ps
        .find("& net.exe user $u $pwPlain /active:yes /Y")
        .expect("fallback password reset");
    let winlogon_guard = ps
        .find("if (-not $reuseUser) {")
        .expect("Winlogon write guard");
    assert!(
        probe < net_user,
        "session discovery must precede the password reset: {ps}"
    );
    assert!(
        probe < winlogon_guard,
        "session discovery must precede the Winlogon writes: {ps}"
    );

    for want in [
        "Add-Type -Path (Join-Path $sys 'wts.cs')",
        "[CuaWts]::HasGroup($ep,'S-1-5-32-544',$owner)",
        "ExpPids $s | Select-Object -First 1",
        "$un -ieq 'defaultuser0'",
    ] {
        assert!(ps.contains(want), "discovery missing {want}: {ps}");
    }

    // One top-level branch decides between a discovered session and the
    // Administrator fallback; the Winlogon writes stay behind their own guard.
    let (setup_reuse, setup_fallback) = setup_branches(&ps);
    assert!(setup_reuse.contains("$u = $reuseUser"), "{setup_reuse}");
    assert!(
        !setup_reuse.contains("net.exe user"),
        "reused session must not reset a password: {setup_reuse}"
    );
    assert!(
        setup_fallback.contains("net.exe user") && setup_fallback.contains("S-1-5-21-*-500"),
        "{setup_fallback}"
    );

    let desktop_policy = ps
        .find("DisableLockWorkstation")
        .expect("desktop lock policy");
    let winlogon_block = &ps[winlogon_guard..desktop_policy];
    for want in [
        "AutoAdminLogon",
        "DefaultUserName",
        "DefaultPassword",
        "AutoLogonCount",
    ] {
        assert!(winlogon_block.contains(want), "{winlogon_block}");
    }
    assert!(
        !ps[..winlogon_guard].contains("Set-ItemProperty"),
        "Winlogon keys must never be written before the discovery guard: {ps}"
    );
    for want in [
        "DisableLockWorkstation",
        "NoLockScreen",
        "ScreenSaveActive",
        "standby-timeout-ac 0",
        "monitor-timeout-ac 0",
        "hibernate-timeout-ac 0",
    ] {
        assert!(ps.contains(want), "desktop stability missing {want}: {ps}");
    }

    let (handoff_reuse, handoff_fallback) = handoff_branches(&ps);
    assert!(
        handoff_reuse.contains("Start-ScheduledTask -TaskName 'cua-spacesd'"),
        "{handoff_reuse}"
    );
    assert!(
        handoff_reuse.contains("shutdown.exe /s /t 28800"),
        "reused session keeps the TTL backstop: {handoff_reuse}"
    );
    assert!(
        !handoff_reuse.contains("reboot-wait.ps1"),
        "reused session must not reboot: {handoff_reuse}"
    );
    assert!(
        handoff_fallback.contains("reboot-wait.ps1"),
        "{handoff_fallback}"
    );

    for want in [
        "Register-ScheduledTask -TaskName 'cua-spacesd'",
        "Register-ScheduledTask -TaskName 'cua-tscon-recover'",
        "Register-ScheduledTask -TaskName 'cua-expire'",
        "New-ScheduledTaskTrigger -AtLogOn -User $u",
        "-UserId $u -LogonType Interactive -RunLevel Highest",
    ] {
        assert!(ps.contains(want), "missing {want}: {ps}");
    }
}

#[test]
fn absent_active_local_admin_session_keeps_pr31_autologon_reboot_path() {
    let j = static_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    assert!(
        ps.contains("$reuseUser = $null"),
        "discovery must fail closed into the fallback: {ps}"
    );
    assert!(
        ps.contains("$un -ieq 'defaultuser0'"),
        "OOBE defaultuser0 must be rejected: {ps}"
    );

    let (setup_reuse, setup_fallback) = setup_branches(&ps);
    assert!(
        setup_fallback.contains("S-1-5-21-*-500")
            && setup_fallback.contains("& net.exe user $u $pwPlain /active:yes /Y"),
        "{setup_fallback}"
    );
    assert!(
        !setup_reuse.contains("net.exe user"),
        "a reused session must never reset a password: {setup_reuse}"
    );
    assert!(
        ps.contains("Set-ItemProperty -Path $wl -Name 'AutoLogonCount' -Value 1 -Type DWord"),
        "the fallback must still arm AutoLogon: {ps}"
    );

    let (handoff_reuse, handoff_fallback) = handoff_branches(&ps);
    assert!(
        handoff_fallback.contains("reboot-wait.ps1"),
        "an absent session must schedule the AutoLogon reboot: {handoff_fallback}"
    );
    assert!(
        !handoff_fallback.contains("Start-ScheduledTask -TaskName 'cua-spacesd'")
            && !handoff_reuse.contains("reboot-wait.ps1"),
        "the two handoff outcomes must stay mutually exclusive: {ps}"
    );
    assert!(
        ps.contains("Register-ScheduledTask -TaskName 'cua-spacesd'"),
        "the relay task is registered before the handoff decides how to start it: {ps}"
    );
}

#[test]
fn prewarmed_autologon_image_settles_before_overwriting_winlogon() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    // vminit runs UserData in Session 0 while the pre-warmed Session 1
    // AutoLogon is still launching userinit.exe -> explorer.exe, so a single
    // probe loses that race and the fallback would overwrite the pre-warmed
    // Winlogon contract and force a reboot.
    let read = ps
        .find("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'")
        .expect("discovery must read the pre-warmed Winlogon contract");
    let probe = ps
        .find("[CuaWts]::Ids(0)")
        .expect("numeric WTSActive probe");
    assert!(
        read < probe,
        "the Winlogon read must precede the probe: {ps}"
    );
    assert!(
        !ps[..probe].contains("Set-ItemProperty"),
        "the discovery may read Winlogon but must never write it: {ps}"
    );

    for want in [
        "$wln.AutoAdminLogon -eq '1'",
        "$wln.DefaultUserName",
        "-ine 'defaultuser0'",
        "$settleMs = 0",
        "$settleMs = 42000",
        "$sw = [Diagnostics.Stopwatch]::StartNew()",
        "if ($reuseUser -or $settleMs -le 0) { break }",
        "$rem = $settleMs - $sw.ElapsedMilliseconds",
        "if ($rem -le 0) { break }",
        "Start-Sleep -Milliseconds ([Math]::Min(500,[int]$rem))",
    ] {
        assert!(ps.contains(want), "settle loop missing {want}: {ps}");
    }
    assert!(
        !ps.contains("Start-Sleep 3"),
        "legacy 3s sleep must be replaced by 500ms bounded sleeps: {ps}"
    );

    let settle = ps.find("while ($true) {").expect("settle loop");
    let settle_end = settle + ps[settle..].find("\n} catch {").unwrap();
    let settle_body = &ps[settle..settle_end];
    for want in ["[CuaWts]::Ids(0)", "ExpPids $s"] {
        assert!(
            settle_body.contains(want),
            "every settle attempt must re-probe {want}: {settle_body}"
        );
    }
    // Immediate first probe before any sleep, immediate exit on success or bare
    // image ($settleMs -le 0), and a final boundary probe after the last clamped
    // sleep.
    let inner_probe = settle_body.find("[CuaWts]::Ids(0)").unwrap();
    let exit_guard = settle_body
        .find("if ($reuseUser -or $settleMs -le 0) { break }")
        .unwrap();
    let rem_guard = settle_body.find("if ($rem -le 0) { break }").unwrap();
    let sleep = settle_body.find("Start-Sleep -Milliseconds").unwrap();
    assert!(
        inner_probe < exit_guard && exit_guard < rem_guard && rem_guard < sleep,
        "probe -> success/bare exit -> remaining check -> bounded sleep ordering violated: {settle_body}"
    );
}

#[test]
fn discovery_poll_isolates_each_attempt_and_skips_wmi() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    assert!(
        !ps.contains("Get-CimInstance Win32_Process"),
        "WMI is often still starting when vminit runs: {ps}"
    );
    assert!(
        !ps.contains("Name='explorer.exe'"),
        "the WQL explorer filter must be gone: {ps}"
    );

    let loop_open = ps.find("while ($true) {").expect("settle loop");
    let loop_close = loop_open
        + ps[loop_open..]
            .find("\n} catch {")
            .expect("outer probe catch");
    let body = &ps[loop_open..loop_close];
    for want in [
        "ExpPids $s | Select-Object -First 1",
        "[CuaWts]::HasGroup($ep,'S-1-5-32-544',$owner)",
        "Log 'session probe attempt failed'",
    ] {
        assert!(body.contains(want), "settle attempt missing {want}: {body}");
    }
    let attempt_try = body.find("\n    try {\n").expect("per-attempt try");
    let probe = body
        .find("foreach ($s in [CuaWts]::Ids(0))")
        .expect("per-attempt probe");
    assert!(
        attempt_try < probe,
        "one transient failure must cost one attempt, not the whole poll: {body}"
    );

    // The shared probe enumerates through .NET (WMI is often still starting
    // when vminit runs) and releases every native handle it opened.
    let helper = ps.find("function ExpPids(").expect("explorer probe helper");
    let helper_body = &ps[helper..helper + ps[helper..].find('\n').unwrap()];
    for want in [
        "[Diagnostics.Process]::GetProcessesByName('explorer')",
        "Where-Object { $_.SessionId -eq $s }",
        "$eps | ForEach-Object { $_.Dispose() }",
    ] {
        assert!(
            helper_body.contains(want),
            "ExpPids missing {want}: {helper_body}"
        );
    }
}

#[test]
fn guest_boot_log_stage_markers_distinguish_dispatch_and_task_start_without_secrets() {
    let j = static_join();
    let env = BTreeMap::from([("CUA_ENV_TOKEN".into(), "env_secret_timing_99".into())]);
    let pw = "WinPass!Timing99";
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, pw));

    // Monotonic boot stopwatch + UTC ISO-8601 prefix in boot.log.
    assert!(ps.contains("$bw = [Diagnostics.Stopwatch]::StartNew()"));
    assert!(ps.contains("(Get-Date).ToUniversalTime().ToString('o')"));
    assert!(ps.contains("+$($bw.ElapsedMilliseconds)ms"));
    assert!(ps.contains(r#"try { Add-Content "$ld\boot.log" $ln -Encoding UTF8 } catch {}"#));

    // Ordered guest UserData timing markers (reusing existing reuse/fallback/dispatch lines).
    let markers = [
        "Log 'userdata start'",
        "Log \"wts compiled elapsed_ms=$($bw.ElapsedMilliseconds-$t0)\"",
        "Log \"session probe start settle_ms=$settleMs\"",
        "Log \"session probe done outcome=$(if($reuseUser){'reuse'}elseif($pin){'unavailable'}else{'fallback'}) attempts=$tries elapsed_ms=$($sw.ElapsedMilliseconds)\"",
        "Log \"reusing active local-admin desktop session $u\"",
        "Log \"ensuring active local admin account $u\"",
        "Log 'starting cua-spacesd in the active desktop session'",
        "Start-ScheduledTask -TaskName 'cua-spacesd'",
        "Log 'scheduling detached reboot after vminit POST_Main archival'",
    ];
    let mut prev = 0usize;
    for marker in markers {
        let pos = ps
            .find(marker)
            .unwrap_or_else(|| panic!("missing guest timing marker {marker:?}"));
        assert!(
            pos >= prev,
            "guest timing marker out of order: {marker:?} at {pos} < {prev}"
        );
        prev = pos;
    }

    // Event 6005 is external Windows Event Log evidence, never queried by UserData.
    assert!(
        !ps.contains("6005"),
        "UserData must treat Windows Event 6005 as external evidence: {ps}"
    );

    // Interactive task start in Session >= 1 is logged separately from Session 0 dispatch.
    let launcher = decode_put(&ps, "launch-spacesd.ps1").expect("launcher script");
    let task_start = launcher
        .find("task start sid=$sid")
        .expect("launcher must record interactive task start");
    let exec_line = launcher
        .find("& $exe @cuaArgs")
        .expect("launcher must invoke cua-spacesd");
    assert!(
        task_start < exec_line,
        "task start marker must precede cua-spacesd launch: {launcher}"
    );
    assert!(
        launcher.contains("try{Add-Content 'C:\\ProgramData\\cua\\logs\\boot.log'")
            && launcher.contains("}catch{}"),
        "task start boot.log append must be best-effort so it never aborts spacesd launch: {launcher}"
    );

    // New timing lines must not leak secrets, usernames ($dun), or URLs.
    for new_marker in [
        "Log 'userdata start'",
        "Log \"wts compiled",
        "Log \"session probe start",
        "Log \"session probe done",
    ] {
        let idx = ps.find(new_marker).unwrap();
        let line = &ps[idx..idx + ps[idx..].find('\n').unwrap()];
        for forbidden in ["$dun", "$pwPlain", "$dlUrl", pw, &j.machine_token] {
            assert!(
                !line.contains(forbidden),
                "new timing log line leaked {forbidden:?}: {line}"
            );
        }
    }
}

#[test]
fn stage_acl_is_locked_before_wts_cs_is_written_and_sys_stays_system_only() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    let lock_sd = ps.find("\nLock $sd\n").expect("stage lockdown");
    let wts_write = ps
        .find("PutT (Join-Path $sys 'wts.cs')")
        .expect("wts.cs write");
    let add_type = ps
        .find("Add-Type -Path (Join-Path $sys 'wts.cs')")
        .expect("Add-Type compile");
    assert!(
        lock_sd < wts_write,
        "the stage directory must be locked before SYSTEM writes into it: {ps}"
    );
    assert!(wts_write < add_type, "{ps}");

    let grant = ps
        .find(r#"& icacls.exe $sd /grant:r "$u`:(OI)(CI)M" /T"#)
        .expect("desktop user Modify grant");
    let strip = ps
        .find(r#"& icacls.exe $sys /remove:g "$u" /T"#)
        .expect("SYSTEM-only grant strip");
    let lock_sys = ps.rfind("\nLock $sys\n").expect("SYSTEM-only lockdown");
    assert!(
        grant < strip && strip < lock_sys,
        "icacls /T writes an EXPLICIT $u ACE into $sys, and /grant:r only replaces \
         the two well-known SIDs, so the grant must be stripped before the re-lock: {ps}"
    );
    assert!(
        !ps.contains("$sys /grant"),
        "$sys must never receive the desktop user's Modify grant: {ps}"
    );

    let lock = ps.find("function Lock(").expect("Lock helper");
    let lock_body = &ps[lock..lock + ps[lock..].find('\n').unwrap()];
    for want in [
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        "/T",
    ] {
        assert!(
            lock_body.contains(want),
            "Lock helper missing {want}: {lock_body}"
        );
    }
}

#[test]
fn system_only_helper_scripts_ship_as_ascii_here_strings() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    for name in ["tscon-recover.ps1", "reboot-wait.ps1", "expire-check.ps1"] {
        let body = decode_put(&ps, name).unwrap_or_else(|| panic!("missing {name}"));
        assert!(
            body.is_ascii(),
            "{name} must stay ASCII inside a single-quoted here-string"
        );
        for line in body.lines() {
            assert!(
                !line.starts_with("'@"),
                "{name} would terminate its here-string early: {line}"
            );
        }
    }
    assert!(
        ps.contains("Put (Join-Path $sd 'launch-spacesd.ps1')"),
        "launch-spacesd.ps1 interpolates dynamic relay values, so it stays base64: {ps}"
    );
}

/// Prints the exact `UserData` size of every fixture shape this suite builds.
/// `account_mode_windows_user_data_contract_and_size` owns the >= 1024 byte
/// headroom floor; this only proves no combination outgrows the vminit budget.
#[test]
fn every_suite_fixture_fits_the_vminit_budget() {
    let account = account_join();
    let stat = static_join();
    let hex = "ab".repeat(32);
    let pinned = format!("https://mirror.example.com/cua-spacesd.exe#sha256={hex}");
    let env_full = BTreeMap::from([
        (
            "CUA_ENV_TOKEN".to_string(),
            "env_secret_static_42".to_string(),
        ),
        ("GREETING".to_string(), "你好世界".to_string()),
    ]);
    let env_empty = BTreeMap::new();

    for (label, ps) in [
        (
            "account_mode_ttl",
            windows_user_data(&boot_cfg(
                &account,
                &env_full,
                8 * 3600,
                None,
                "WinPass!1234Abcd",
            )),
        ),
        (
            "account_mode_no_ttl",
            windows_user_data(&boot_cfg(&account, &env_empty, 0, None, "WinPass!1234Abcd")),
        ),
        (
            "static_mode_pinned_mirror",
            windows_user_data(&boot_cfg(
                &stat,
                &env_full,
                0,
                Some(&pinned),
                "WinPass!1234Abcd",
            )),
        ),
        (
            "static_mode_ttl",
            windows_user_data(&boot_cfg(
                &stat,
                &env_empty,
                8 * 3600,
                None,
                "WinPass!1234Abcd",
            )),
        ),
    ] {
        println!(
            "{label}: {} bytes, headroom {} bytes",
            ps.len(),
            MAX_USER_DATA_BYTES - ps.len()
        );
        assert!(
            ps.len() < MAX_USER_DATA_BYTES,
            "{label} UserData {} >= 16 KiB",
            ps.len()
        );
    }
}

#[test]
fn local_admin_check_reads_explorer_token_groups_without_account_translation() {
    let j = account_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 8 * 3600, None, "WinPass!1234Abcd"));

    // Get-LocalGroupMember throws before emitting any member when the local
    // Administrators group holds an orphaned SID, which silently empties the
    // membership set and loses a reusable session.
    assert!(
        !ps.contains("Get-LocalGroupMember"),
        "orphaned SIDs must not break the local-admin check: {ps}"
    );
    assert!(
        !ps.contains("GetOwnerSid"),
        "the token check supersedes the owner-SID lookup: {ps}"
    );
    assert!(
        !ps.contains("Administrators"),
        "the check must stay locale-free: zh-CN renames the group: {ps}"
    );

    let wts = decode_wts_cs(&ps).expect("wts.cs P/Invoke payload");
    for want in [
        "OpenProcess",
        "OpenProcessToken",
        "GetTokenInformation",
        "SecurityIdentifier",
    ] {
        assert!(wts.contains(want), "wts.cs missing {want}: {wts}");
    }
    assert!(
        !wts.contains("4096"),
        "a fixed buffer truncates a token carrying many group SIDs: {wts}"
    );
    assert!(
        wts.contains("GetTokenInformation(t, 2, IntPtr.Zero, 0, out len);"),
        "the buffer must be sized from the token itself: {wts}"
    );
    assert!(
        wts.contains("Marshal.AllocHGlobal(len)") && wts.contains("Marshal.FreeHGlobal(b)"),
        "{wts}"
    );
    assert!(
        wts.contains("Marshal.ReadIntPtr(b, o + i * o * 2)"),
        "SID_AND_ATTRIBUTES strides at IntPtr.Size * 2 on x64 and x86: {wts}"
    );
    assert!(
        !wts.contains('\''),
        "zero single quotes: the payload sits in a PowerShell here-string: {wts}"
    );
    assert!(
        ps.contains("[CuaWts]::HasGroup($ep,'S-1-5-32-544',$owner)"),
        "discovery must ask the explorer.exe token for the Administrators SID: {ps}"
    );
    assert!(ps.contains("$un -ieq 'defaultuser0'"), "{ps}");
}

#[test]
fn disconnect_never_selects_an_arbitrary_session() {
    let j = static_join();
    let env = BTreeMap::new();
    let ps = windows_user_data(&boot_cfg(&j, &env, 0, None, "WinPass!1234Abcd"));
    let tscon = decode_put(&ps, "tscon-recover.ps1").unwrap();

    assert!(ps.contains("EventID=24"));
    assert!(!tscon.contains("Get-WinEvent") && !tscon.contains("$d[0]"));
    let guard = tscon
        .find("[CuaWts]::HasGroup")
        .expect("verify process owner");
    assert!(guard < tscon.find("tscon.exe").unwrap());
    assert!(tscon.contains("$p.Count -ne 1"));
    assert!(tscon.contains("desktop.sid") && ps.contains("PutT (Join-Path $sys 'desktop.sid')"));
    assert!(
        tscon.contains("Add-Type -Path (Join-Path $PSScriptRoot 'wts.cs')"),
        "tscon-recover.ps1 must compile the sibling wts.cs: {tscon}"
    );
    assert!(
        tscon.contains("[CuaWts]::Ids(4)"),
        "must probe numeric WTSDisconnected: {tscon}"
    );
    assert!(tscon.contains("tscon.exe") && tscon.contains("/dest:console"));
    for forbidden in ["quser", "Disc", "-match"] {
        assert!(
            !tscon.contains(forbidden),
            "locale-dependent {forbidden:?} in {tscon}"
        );
    }
}
