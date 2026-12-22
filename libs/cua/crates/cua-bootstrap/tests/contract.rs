// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Public contract tests for `cua_bootstrap::Config` and its v1 UserData envelope.

use std::collections::BTreeMap;

use cua_bootstrap::{
    ALIYUN_VMINIT_HEADER, CONFIG_VERSION, Config, DEFAULT_INSTALL_EXE_PATH, ENVELOPE_BEGIN,
    ENVELOPE_END, MAX_USER_DATA_BYTES, PROVIDER_ALIYUN_ECS,
};

fn sample_config() -> Config {
    Config {
        version: CONFIG_VERSION,
        machine_id: "cloud-0123456789abcdef".into(),
        relay_url: "https://relay.example.com".into(),
        machine_token: "cmt_super_secret_machine_token_999".into(),
        jwks_json: r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"abc"}]}"#.into(),
        policy_json: r#"{"owner":"acct-1","sharing":true,"trust_relay_allowlist":true}"#.into(),
        env: BTreeMap::from([
            ("CUA_ENV_TOKEN".into(), "env_super_secret_token_888".into()),
            ("CUSTOM_VAR".into(), "custom_secret_val_777".into()),
        ]),
        expires: 1_900_000_000,
        provider: PROVIDER_ALIYUN_ECS.into(),
    }
}

#[test]
fn valid_config_renders_compact_powershell_userdata_and_round_trips() {
    let cfg = sample_config();
    let ud = cfg.user_data().expect("valid config renders UserData");

    assert!(ud.starts_with(&format!("{ALIYUN_VMINIT_HEADER}\n")));
    assert!(
        ud.len() < MAX_USER_DATA_BYTES,
        "UserData {} >= {MAX_USER_DATA_BYTES}",
        ud.len()
    );
    assert!(
        ud.is_ascii(),
        "UserData must be pure ASCII so PS 5.1 stdin piping preserves bytes on zh-CN locales"
    );
    assert!(ud.contains(DEFAULT_INSTALL_EXE_PATH));
    assert!(ud.contains("vminit --stdin"));
    assert_eq!(ud.matches(ENVELOPE_BEGIN).count(), 1);
    assert_eq!(ud.matches(ENVELOPE_END).count(), 1);

    // No raw secrets or deploy passwords in UserData or Debug output.
    for secret in [
        "cmt_super_secret_machine_token_999",
        "env_super_secret_token_888",
        "custom_secret_val_777",
        r#"{"keys":[{"kty":"OKP""#,
        r#"{"owner":"acct-1""#,
    ] {
        assert!(!ud.contains(secret), "UserData leaked {secret:?}");
    }

    let dbg = format!("{cfg:?}");
    for secret in [
        "cmt_super_secret_machine_token_999",
        "env_super_secret_token_888",
        "custom_secret_val_777",
        "OKP",
        "acct-1",
    ] {
        assert!(
            !dbg.contains(secret),
            "Debug output leaked {secret:?}: {dbg}"
        );
    }
    assert!(dbg.contains("cloud-0123456789abcdef"), "{dbg}");
    assert!(dbg.contains("CUA_ENV_TOKEN"), "{dbg}");

    let parsed = Config::parse_user_data(&ud)
        .expect("strict envelope parses")
        .expect("envelope present");
    assert_eq!(parsed, cfg);
}

#[test]
fn static_relay_mode_allows_empty_jwks_and_rejects_url_secrets_and_cleartext() {
    let mut cfg = sample_config();
    cfg.jwks_json = String::new();
    let ud = cfg.user_data().expect("static relay config is valid");
    let parsed = Config::parse_user_data(&ud).unwrap().unwrap();
    assert_eq!(parsed, cfg);

    // Userinfo, query, and fragment are strictly rejected to prevent secrets in CLI args.
    for bad_url in [
        "https://user:pass_secret@relay.example.com/path",
        "https://relay.example.com/path?sig=QuerySecret",
        "https://relay.example.com/path#FragSecret",
        "http://relay.example.com",
        "ws://10.0.0.5:8080",
    ] {
        let mut bad = sample_config();
        bad.relay_url = bad_url.into();
        let err = bad.user_data().unwrap_err();
        assert!(
            matches!(err, cua_bootstrap::ConfigError::InvalidRelayUrl(_)),
            "expected InvalidRelayUrl for {bad_url}, got {err:?}"
        );
        let msg = format!("{err} / {err:?}");
        assert!(!msg.contains("pass_secret"), "{msg}");
        assert!(!msg.contains("QuerySecret"), "{msg}");
        assert!(!msg.contains("FragSecret"), "{msg}");
        assert!(!msg.contains("relay.example.com"), "{msg}");
    }

    // TLS wss:// and loopback local test http://127.0.0.1 are accepted (without secrets).
    for ok_url in [
        "wss://relay.example.com/ws",
        "https://relay.example.com:8443/gw",
        "http://127.0.0.1:18080",
    ] {
        let mut ok = sample_config();
        ok.relay_url = ok_url.into();
        ok.user_data()
            .unwrap_or_else(|e| panic!("{ok_url} failed: {e}"));
    }
}

#[test]
fn config_errors_never_echo_raw_external_field_values() {
    let mut bad_provider = sample_config();
    bad_provider.provider = "ExternalSecretProvider999".into();
    let err = bad_provider.validate().unwrap_err();
    let rendered = format!("{err} / {err:?}");
    assert!(
        !rendered.contains("ExternalSecretProvider999"),
        "provider error echoed external value: {rendered}"
    );

    let mut bad_env = sample_config();
    bad_env
        .env
        .insert("BAD=SecretKeyValue999".into(), "SecretVal999".into());
    let err = bad_env.validate().unwrap_err();
    let rendered = format!("{err} / {err:?}");
    assert!(
        !rendered.contains("SecretKeyValue999") && !rendered.contains("SecretVal999"),
        "env error echoed external value: {rendered}"
    );
}

#[test]
fn validation_rejects_invalid_contracts_before_provisioning() {
    let mut bad_ver = sample_config();
    bad_ver.version = 2;
    assert!(matches!(
        bad_ver.user_data(),
        Err(cua_bootstrap::ConfigError::UnsupportedVersion(2))
    ));

    let mut bad_provider = sample_config();
    bad_provider.provider = "qemu".into();
    assert!(matches!(
        bad_provider.user_data(),
        Err(cua_bootstrap::ConfigError::UnsupportedProvider)
    ));

    let mut bad_mid = sample_config();
    bad_mid.machine_id = "../escape".into();
    assert!(matches!(
        bad_mid.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidMachineId(_))
    ));

    let mut bad_url = sample_config();
    bad_url.relay_url = "ftp://relay.example.com".into();
    assert!(matches!(
        bad_url.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidRelayUrl(_))
    ));

    let mut empty_tok = sample_config();
    empty_tok.machine_token = "   ".into();
    assert!(matches!(
        empty_tok.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidMachineToken(_))
    ));

    let mut bad_jwks = sample_config();
    bad_jwks.jwks_json = "[]".into();
    assert!(matches!(
        bad_jwks.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidJwksJson(_))
    ));

    let mut bad_policy = sample_config();
    bad_policy.policy_json = String::new();
    assert!(matches!(
        bad_policy.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidPolicyJson(_))
    ));

    let mut bad_env = sample_config();
    bad_env.env.insert("BAD=KEY".into(), "ok".into());
    assert!(matches!(
        bad_env.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidEnv(_))
    ));

    let mut zero_exp = sample_config();
    zero_exp.expires = 0;
    assert!(matches!(
        zero_exp.user_data(),
        Err(cua_bootstrap::ConfigError::InvalidExpires(_))
    ));

    let cfg = sample_config();
    assert!(cfg.validate_at(cfg.expires - 1).is_ok());
    assert!(matches!(
        cfg.validate_at(cfg.expires),
        Err(cua_bootstrap::ConfigError::Expired { .. })
    ));
    assert!(matches!(
        cfg.validate_at(cfg.expires + 10),
        Err(cua_bootstrap::ConfigError::Expired { .. })
    ));

    let mut huge = sample_config();
    huge.env
        .insert("BIG_BLOB".into(), "A".repeat(MAX_USER_DATA_BYTES));
    assert!(matches!(
        huge.user_data(),
        Err(cua_bootstrap::ConfigError::UserDataTooLarge { .. })
    ));
}

#[test]
fn envelope_parser_distinguishes_absent_from_corrupt_duplicate_unknown_and_expired() {
    // Ordinary unconfigured or unrelated UserData -> Ok(None)
    assert_eq!(Config::parse_user_data("").unwrap(), None);
    assert_eq!(
        Config::parse_user_data("[powershell]\nWrite-Output 'hello'\n").unwrap(),
        None
    );

    let cfg = sample_config();
    let ud = cfg.user_data().unwrap();

    // CRLF line endings round-trip cleanly.
    let crlf = ud.replace('\n', "\r\n");
    assert_eq!(Config::parse_user_data(&crlf).unwrap().unwrap(), cfg);

    // Truncated envelope -> Err (NOT Ok(None))
    let truncated = ud.replace(ENVELOPE_END, "");
    assert!(matches!(
        Config::parse_user_data(&truncated),
        Err(cua_bootstrap::ConfigError::MalformedEnvelope(_))
    ));

    // Duplicate envelope -> Err
    let dup = format!("{ud}\n{ud}");
    assert!(matches!(
        Config::parse_user_data(&dup),
        Err(cua_bootstrap::ConfigError::MalformedEnvelope(_))
    ));

    // Tampered base64 payload -> DigestMismatch
    let lines: Vec<&str> = ud.lines().collect();
    let b64_idx = lines.iter().position(|l| l.starts_with("sha256:")).unwrap() + 1;
    let mut tampered_lines = lines.clone();
    let mut tampered_b64 = tampered_lines[b64_idx].to_string();
    let replacement = if tampered_b64.starts_with('e') {
        "f"
    } else {
        "e"
    };
    tampered_b64.replace_range(0..1, replacement);
    tampered_lines[b64_idx] = &tampered_b64;
    let tampered = tampered_lines.join("\n");
    assert!(Config::parse_user_data(&tampered).is_err());

    // Unknown field (e.g. deploy_password) with valid sha256 -> rejected, and error leaks no secrets.
    let mut val = serde_json::to_value(&cfg).unwrap();
    val.as_object_mut().unwrap().insert(
        "deploy_password".into(),
        serde_json::json!("SecretDeployPw999"),
    );
    let json = serde_json::to_vec(&val).unwrap();
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&json));
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &json);
    let unknown_env = format!("{ENVELOPE_BEGIN}\nsha256:{digest}\n{b64}\n{ENVELOPE_END}\n");
    let err = Config::parse_user_data(&unknown_env).unwrap_err();
    let err_str = format!("{err} / {err:?}");
    assert!(
        !err_str.contains("SecretDeployPw999"),
        "leaked secret: {err_str}"
    );
    assert!(
        !err_str.contains("cmt_super_secret"),
        "leaked token: {err_str}"
    );

    // Wrong field type containing a secret value -> error must NOT echo the secret string.
    let bad_type_json = br#"{"version":"SecretVersionValue999","machine_id":"m1"}"#;
    let bad_digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bad_type_json));
    let bad_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bad_type_json);
    let bad_type_env =
        format!("{ENVELOPE_BEGIN}\nsha256:{bad_digest}\n{bad_b64}\n{ENVELOPE_END}\n");
    let err = Config::parse_user_data(&bad_type_env).unwrap_err();
    let err_str = format!("{err} / {err:?}");
    assert!(
        !err_str.contains("SecretVersionValue999"),
        "JSON parse error leaked secret value: {err_str}"
    );

    // Expired config fails parse_user_data_at.
    assert!(matches!(
        Config::parse_user_data_at(&ud, cfg.expires),
        Err(cua_bootstrap::ConfigError::Expired { .. })
    ));
}

#[test]
fn fingerprint_tracks_every_immutable_field_without_leaking_secrets() {
    let base = sample_config();
    let fp = base.fingerprint();
    assert_eq!(fp.len(), 64);
    assert_eq!(fp, base.fingerprint());
    assert!(!fp.contains("cmt_super_secret"));

    let mut diff_id = base.clone();
    diff_id.machine_id.push('x');
    assert_ne!(fp, diff_id.fingerprint());

    let mut diff_tok = base.clone();
    diff_tok.machine_token.push('x');
    assert_ne!(fp, diff_tok.fingerprint());

    let mut diff_exp = base.clone();
    diff_exp.expires += 1;
    assert_ne!(fp, diff_exp.fingerprint());

    let mut diff_env = base.clone();
    diff_env.env.insert("EXTRA".into(), "1".into());
    assert_ne!(fp, diff_env.fingerprint());
}

#[test]
fn envelope_parser_rejects_unknown_envelope_versions_instead_of_treating_as_absent() {
    let v2_envelope = "\
[powershell]
-----BEGIN CUA BOOTSTRAP V2-----
sha256:0000000000000000000000000000000000000000000000000000000000000000
e30=
-----END CUA BOOTSTRAP V2-----
";
    assert!(
        matches!(
            Config::parse_user_data(v2_envelope),
            Err(cua_bootstrap::ConfigError::UnsupportedVersion(2))
        ),
        "expected UnsupportedVersion(2), got {:?}",
        Config::parse_user_data(v2_envelope)
    );

    let mismatched_envelope = "\
-----BEGIN CUA BOOTSTRAP V1-----
sha256:0000000000000000000000000000000000000000000000000000000000000000
e30=
-----END CUA BOOTSTRAP V2-----
";
    assert!(matches!(
        Config::parse_user_data(mismatched_envelope),
        Err(cua_bootstrap::ConfigError::MalformedEnvelope(_))
    ));

    let bad_ver_label = "\
-----BEGIN CUA BOOTSTRAP Vfoo-----
sha256:0000000000000000000000000000000000000000000000000000000000000000
e30=
-----END CUA BOOTSTRAP Vfoo-----
";
    assert!(matches!(
        Config::parse_user_data(bad_ver_label),
        Err(cua_bootstrap::ConfigError::MalformedEnvelope(_))
    ));
}

#[test]
fn machine_id_validation_matches_relay_and_spacesd_client_contract() {
    for good in [
        "0123abcd".to_string(),
        "cloud-0123456789abcdef".to_string(),
        "a".repeat(64),
    ] {
        let mut cfg = sample_config();
        cfg.machine_id = good.clone();
        cfg.validate()
            .unwrap_or_else(|e| panic!("expected valid machine_id {good:?}, got {e:?}"));
    }

    for bad in [
        "A._".to_string(),
        "short".to_string(),
        "1234567".to_string(),
        "UPPERCASE1".to_string(),
        "-leading-dash".to_string(),
        "trailing-dash-".to_string(),
        "has_underscore".to_string(),
        "has.dot.123".to_string(),
        "a".repeat(65),
    ] {
        let mut cfg = sample_config();
        cfg.machine_id = bad.clone();
        assert!(
            matches!(
                cfg.validate(),
                Err(cua_bootstrap::ConfigError::InvalidMachineId(_))
            ),
            "expected InvalidMachineId for {bad:?}, got {:?}",
            cfg.validate()
        );
    }
}

#[test]
fn config_token_env_aliases_resolve_uniformly_and_reject_conflicts() {
    // Single alias via CUA_SPACESD_TOKEN or CUA_GUESTD_TOKEN resolves cleanly.
    for alias in [
        "CUA_ENV_TOKEN",
        "CUA_SPACESD_TOKEN",
        "CUA_GUESTD_TOKEN",
        "cua_spacesd_token",
    ] {
        let mut cfg = sample_config();
        cfg.env.clear();
        cfg.env.insert(alias.into(), "tok_single_123".into());
        cfg.validate()
            .unwrap_or_else(|e| panic!("single alias {alias} failed: {e:?}"));
        assert_eq!(cfg.resolved_env_token().unwrap(), Some("tok_single_123"));
    }

    // Identical values across aliases are accepted.
    let mut same = sample_config();
    same.env.clear();
    same.env.insert("CUA_ENV_TOKEN".into(), "same_tok".into());
    same.env
        .insert("CUA_SPACESD_TOKEN".into(), "same_tok".into());
    same.validate().unwrap();
    assert_eq!(same.resolved_env_token().unwrap(), Some("same_tok"));

    // Conflicting values across aliases fail closed without echoing secrets.
    let mut conflict = sample_config();
    conflict.env.clear();
    conflict
        .env
        .insert("CUA_ENV_TOKEN".into(), "SecretTokAlpha999".into());
    conflict
        .env
        .insert("CUA_SPACESD_TOKEN".into(), "SecretTokBeta888".into());
    let err = conflict.validate().unwrap_err();
    assert!(matches!(err, cua_bootstrap::ConfigError::InvalidEnv(_)));
    let msg = format!("{err} / {err:?}");
    assert!(!msg.contains("SecretTokAlpha999") && !msg.contains("SecretTokBeta888"));

    let mut guest_conflict = sample_config();
    guest_conflict.env.clear();
    guest_conflict
        .env
        .insert("CUA_ENV_TOKEN".into(), "tok_a".into());
    guest_conflict
        .env
        .insert("CUA_GUESTD_TOKEN".into(), "tok_b".into());
    assert!(matches!(
        guest_conflict.validate(),
        Err(cua_bootstrap::ConfigError::InvalidEnv(_))
    ));
}

#[test]
fn config_contains_secret_detects_raw_and_base64_encoded_values_in_all_fields() {
    let secret = "FreshDeployPass!7788";
    let secret_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        secret.as_bytes(),
    );

    let clean = sample_config();
    assert!(!clean.contains_secret(secret));
    assert!(!clean.contains_secret(""));

    let mut raw_in_env = sample_config();
    raw_in_env
        .env
        .insert("DEPLOY_PW".into(), format!("prefix-{secret}-suffix"));
    assert!(raw_in_env.contains_secret(secret));

    let mut b64_in_env = sample_config();
    b64_in_env
        .env
        .insert("DEPLOY_PW_B64".into(), secret_b64.clone());
    assert!(b64_in_env.contains_secret(secret));

    let mut b64_in_policy = sample_config();
    b64_in_policy.policy_json = format!(r#"{{"note":"{secret_b64}"}}"#);
    assert!(b64_in_policy.contains_secret(secret));
}
