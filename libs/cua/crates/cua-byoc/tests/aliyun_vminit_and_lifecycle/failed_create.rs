// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

// Leave the relay offline, and advance the readiness deadline only once
// wait_online has started. ECS requests and rollback run on real time.
async fn timeout_windows_create(fix: &ForbiddenDeleteFixture, opts: CreateOptions) -> Error {
    let launched = Arc::new(std::sync::OnceLock::new());
    let at_launch = launched.clone();
    let relay = fix._relay.clone();
    let state = Arc::downgrade(&fix.s);
    {
        let mut f = fix.s.lock().unwrap();
        f.forbidden_actions.remove("ecs:DeleteInstance");
        f.delete_instance_error = Some((
            403,
            "IncorrectInstanceStatus.Initializing".into(),
            "The specified instance status does not support this operation.".into(),
        ));
        f.on_run_instance = Some(Arc::new(move |id, _| {
            let state = state.upgrade().unwrap();
            state.lock().unwrap().instances.get_mut(id).unwrap().status = "Starting".into();
            at_launch.set(relay.requests()).unwrap();
        }));
    }
    let mut create = std::pin::pin!(fix.sbx.create(opts));
    let first_poll = async {
        while launched
            .get()
            .is_none_or(|before| fix._relay.requests() <= *before)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        res = &mut create => panic!("create finished before waiting for the relay: {res:?}"),
        started = tokio::time::timeout(Duration::from_secs(10), first_poll) => started.unwrap(),
    }
    tokio::time::pause();
    tokio::time::advance(cua_byoc::provider::ONLINE_WAIT + Duration::from_secs(1)).await;
    tokio::time::resume();
    let err = tokio::time::timeout(Duration::from_secs(15), create)
        .await
        .expect("rollback must be bounded")
        .unwrap_err();
    assert!(
        matches!(&err, Error::Timeout(s) if s.contains("did not come online on the relay")),
        "{err}"
    );
    err
}

#[tokio::test]
async fn timed_out_windows_create_arms_ecs_release_without_ttl_or_daemon() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let mut opts = windows_options("timeout-no-ttl");
    opts.ttl = Some(Duration::ZERO);
    let before = model::now();
    let err = timeout_windows_create(&fix, opts).await;
    let store = cua_byoc::Store::new(fix.home.path());
    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:timeout-no-ttl")
        .expect("unconfirmed release needs a sweepable record");
    assert_eq!(record.state, "failed");
    let f = fix.s.lock().unwrap();
    let instance = &f.instances[&record.id];
    let release = instance
        .auto_release_time
        .as_ref()
        .expect("the cloud must reclaim a failed create even after this process exits");
    assert!(release >= &model::rfc3339(before + 30 * 60));
    assert!(release <= &model::rfc3339(model::now() + 32 * 60));
    assert_eq!(record.extra.get("auto_release_time"), Some(release));
    assert!(err.to_string().contains(release), "{err}");
    assert!(!instance.tags.contains_key("cua-decommissioned"));
}

#[tokio::test]
async fn initializing_rollback_does_not_release_another_creation_or_delay_an_earlier_expiry() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    for change in ["earlier", "owner", "request"] {
        let fix = ForbiddenDeleteFixture::start().await;
        let state = Arc::downgrade(&fix.s);
        let earlier = model::rfc3339((model::now() / 60 + 10) * 60);
        let deadline = earlier.clone();
        // Change the cloud evidence between DeleteInstance and the fallback.
        fix.s.lock().unwrap().on_delete_error = Some(Arc::new(move |id| {
            let state = state.upgrade().unwrap();
            let mut f = state.lock().unwrap();
            let inst = f.instances.get_mut(id).unwrap();
            if change == "earlier" {
                inst.auto_release_time = Some(deadline.clone());
            } else {
                inst.tags.insert(format!("cua-{change}"), "other".into());
            }
        }));
        let mut opts = windows_options("rollback-guard");
        opts.ttl = Some(Duration::ZERO);
        let err = timeout_windows_create(&fix, opts).await;
        assert_eq!(
            fix.s
                .lock()
                .unwrap()
                .count_calls("ModifyInstanceAutoReleaseTime"),
            0,
            "{change}"
        );
        if change == "earlier" {
            assert!(err.to_string().contains(&earlier), "{err}");
        } else {
            assert!(
                err.to_string()
                    .contains("No automatic release was confirmed"),
                "{err}"
            );
            fix.s.lock().unwrap().delete_instance_error = None;
            fix.clouds().auto_sweep().await.unwrap();
            let f = fix.s.lock().unwrap();
            assert_eq!(f.count_calls("DeleteInstance"), 1, "{change}");
            assert_eq!(f.instances.len(), 1);
        }
    }
}

#[tokio::test]
async fn initializing_rollback_retries_after_return_when_release_is_denied() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    for fault in ["describe", "permission"] {
        recover_after_initialization(fault).await;
    }
}

#[tokio::test]
async fn stale_rollback_must_not_replace_a_new_binding() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let store = Arc::new(cua_byoc::Store::new(fix.home.path()));
    let local = store.clone();
    fix.s.lock().unwrap().on_delete_error = Some(Arc::new(move |id| {
        let mut other = local
            .resources()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        other.sandbox = "aliyun-ecs:new-binding".into();
        other.state = "running".into();
        other.extra.remove("failed_create");
        local.record(other).unwrap();
    }));
    timeout_windows_create(&fix, windows_options("old-binding")).await;
    assert!(
        store
            .resources()
            .unwrap()
            .iter()
            .any(|r| r.sandbox == "aliyun-ecs:new-binding" && r.state == "running")
    );
    assert_eq!(fix.s.lock().unwrap().count_calls("DeleteInstance"), 1);
}

async fn recover_after_initialization(fault: &str) {
    let fix = ForbiddenDeleteFixture::start().await;
    if fault == "permission" {
        fix.s
            .lock()
            .unwrap()
            .forbidden_actions
            .insert("ecs:ModifyInstanceAutoReleaseTime".into());
    } else {
        let state = Arc::downgrade(&fix.s);
        fix.s.lock().unwrap().on_delete_error = Some(Arc::new(move |_| {
            state
                .upgrade()
                .unwrap()
                .lock()
                .unwrap()
                .describe_instances_omit_total_count = true;
        }));
    }
    let mut opts = windows_options("delayed-recovery");
    opts.ttl = Some(Duration::ZERO);
    let err = timeout_windows_create(&fix, opts).await;
    assert!(
        err.to_string()
            .contains("No automatic release was confirmed"),
        "{err}"
    );
    let store = cua_byoc::Store::new(fix.home.path());
    let record = store
        .resources()
        .unwrap()
        .into_iter()
        .find(|r| r.sandbox == "aliyun-ecs:delayed-recovery")
        .unwrap();
    {
        let mut f = fix.s.lock().unwrap();
        let inst = f.instances.get_mut(&record.id).unwrap();
        assert!(inst.auto_release_time.is_none());
        inst.status = "Running".into();
        f.delete_instance_error = None;
        f.describe_instances_omit_total_count = false;
        if fault == "describe" {
            assert_eq!(f.count_calls("ModifyInstanceAutoReleaseTime"), 0);
            assert_eq!(f.count_calls("DeleteInstance"), 1);
        }
    }
    // Reconnect the same account to another relay while cleanup is pending.
    let mut conn = store.connection("aliyun-ecs").unwrap().unwrap();
    conn.relay_mode = Some(cua_sandbox_core::byoc::RelayMode::Static);
    conn.relay_url = Some("http://127.0.0.1:1".into());
    store.connect(conn).unwrap();
    assert!(fix._relay.machine(&record.machine).is_some());

    // No daemon or explicit sweep. Only the original runtime remains.
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(3), async {
        while store.resources().unwrap().iter().any(|r| r.id == record.id)
            || fix._relay.machine(&record.machine).is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("{fault}: rollback must delete ECS and the original relay registration")
    });
    assert!(!fix.s.lock().unwrap().instances.contains_key(&record.id));
    assert!(
        store
            .audit_entries(100)
            .unwrap()
            .iter()
            .any(|e| e.id == record.id
                && e.action == "resource_deleted"
                && e.outcome == "ok"
                && e.actor == "rollback")
    );
}

#[tokio::test]
async fn sweep_preserves_failed_create_for_each_verified_zone() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = ForbiddenDeleteFixture::start().await;
    let store = cua_byoc::Store::new(fix.home.path());
    let pending = r7_pending_with_own_instance_removed(&fix, &store, "multi-init").await;
    {
        let mut f = fix.s.lock().unwrap();
        let tags = r7_owned_tags(
            &pending.tags["cua-machine"],
            &pending.tags["cua-request"],
            &fix.owner_tag,
        );
        for (id, zone) in [("i-one", "cn-hangzhou-i"), ("i-two", "cn-hangzhou-j")] {
            r7_seed_vm_in_zone(&mut f, id, &pending.name, "cn-hangzhou", zone, &tags);
        }
        f.delete_instance_error = Some((
            403,
            "IncorrectInstanceStatus.Initializing".into(),
            "still starting".into(),
        ));
    }
    fix.clouds().auto_sweep().await.unwrap();
    assert!(!r7_no_empty_pending(&store));
    let f = fix.s.lock().unwrap();
    for id in ["i-one", "i-two"] {
        assert!(f.instances[id].auto_release_time.is_some(), "{id}");
    }
}

#[tokio::test]
async fn creation_reports_unconfirmed_deletion_even_when_persistence_fails() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = EnvGuard::clear();
    let fix = r7_persist_fixture(R7PersistFault::TmpDirOnPersist).await;
    fix.s.lock().unwrap().delete_instance_error = Some((
        403,
        "IncorrectInstanceStatus.Initializing".into(),
        "still starting".into(),
    ));
    let provider = fix.sbx.contrib_provider("aliyun-ecs").unwrap().clone();
    let err = provider
        .create(&r7_provider_create("init-store-fault"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "{err}");
    assert!(
        err.to_string().contains("ECS deletion is unconfirmed"),
        "{err}"
    );
}
