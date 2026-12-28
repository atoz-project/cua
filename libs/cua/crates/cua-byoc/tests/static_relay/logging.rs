// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[derive(Clone, Default)]
pub(super) struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl LogBuf {
    pub(super) fn read(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn info_capture() -> (LogBuf, impl tracing::Subscriber + Send + Sync) {
    let buf = LogBuf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || w.clone())
        .finish();
    (buf, sub)
}

#[cfg(feature = "aliyun-ecs")]
#[tokio::test]
async fn aliyun_ecs_provision_logs_run_instances_stages_without_secrets() {
    use cua_byoc::CloudApi as _;
    use cua_byoc::bootstrap::win::{WindowsVmBoot, windows_user_data};
    use cua_byoc::relay::Join;
    use cua_byoc::testing::fake_aliyun::start_fake;

    let (api, _state, _store) = start_fake(std::time::Duration::from_millis(5)).await;
    let ak_id = "LTAI_TEST_AK";
    let ak_secret = "secret123";
    let target = Target {
        provider: "aliyun-ecs".into(),
        token: Some(format!("{ak_id}:{ak_secret}")),
        ..Default::default()
    };
    api.stage_secret(&target);
    let conn = api.resolve(&target).unwrap();
    let machine = "cloud-0011223344556677";
    let desktop_pw = "WinPass!AliyunLogSecret99";
    let join = Join {
        relay_url: "https://relay.secret.aliyun.local".into(),
        machine_id: machine.into(),
        machine_token: "static_secret_aliyun_token_999".into(),
        jwks_json: String::new(),
        owner: String::new(),
        owner_email: String::new(),
    };
    let env = std::collections::BTreeMap::from([(
        "CUA_ENV_TOKEN".into(),
        "env_secret_aliyun_999".into(),
    )]);
    let user_data = windows_user_data(&WindowsVmBoot {
        join: &join,
        env: &env,
        expires: 0,
        ttl_secs: 0,
        provider: "aliyun-ecs",
        spacesd_download_url: None,
        desktop_user: "Administrator",
        desktop_password: desktop_pw,
    });
    let spec = cua_byoc::model::ProvisionSpec {
        name: "cua-aliyun-ecs-001122334455".into(),
        family: "windows".into(),
        kind: "vm".into(),
        runtime: "native".into(),
        machine_type: cua_byoc::aliyun::WINDOWS_INSTANCE_TYPE.into(),
        disk_gb: cua_byoc::aliyun::WINDOWS_DEFAULT_DISK_GB,
        tags: model::tags("owner-1", "win-timing", machine, 0),
        user_data,
        desktop_password: Some(desktop_pw.into()),
        ..Default::default()
    };

    let (buf, sub) = info_capture();
    let made = api
        .provision(&conn, &spec)
        .with_subscriber(sub)
        .await
        .unwrap();
    let inst_id = &made[0].id;
    let logs = buf.read();

    for want in [
        "stage=\"run_instances_request\"",
        "stage=\"run_instances_response\"",
        "provider=\"aliyun-ecs\"",
        "family=windows",
        &format!("machine=\"{machine}\""),
        &format!("resource=\"{inst_id}\""),
        "region=cn-hangzhou",
        "elapsed_ms=",
        "network_ms=",
        "outcome=\"ok\"",
    ] {
        assert!(
            logs.contains(want),
            "missing {want} in aliyun logs:\n{logs}"
        );
    }
    for forbidden in [
        ak_id,
        ak_secret,
        desktop_pw,
        "static_secret_aliyun_token_999",
        "env_secret_aliyun_999",
        "relay.secret.aliyun.local",
        "[powershell]",
        "Administrator",
    ] {
        assert!(
            !logs.contains(forbidden),
            "secret/payload {forbidden:?} leaked into aliyun logs:\n{logs}"
        );
    }
}
