// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Rollback of a provisioned instance whose cloud ID is already known.

use super::{CloudSandboxes, Connection, Duration, Error, Resource, audit};

/// A retained row can be safely handed off to the sweeper, but does not
/// prove the instance is gone. Only confirmed deletion retires the relay.
pub(super) struct Rollback {
    pub(super) settled: bool,
    pub(super) deleted: bool,
}

#[cfg(feature = "aliyun-ecs")]
fn retryable(r: &Resource, error: &Error, after_initializing: bool) -> bool {
    r.provider == "aliyun-ecs"
        && r.resource_type == "instance"
        && crate::aliyun::client::is_retryable_rollback_delete_error(error, after_initializing)
}

#[cfg(not(feature = "aliyun-ecs"))]
fn retryable(_: &Resource, _: &Error, _: bool) -> bool {
    false
}

impl CloudSandboxes {
    pub(super) fn rollback_record(&self, original: &Resource) -> Option<Resource> {
        self.record_of(&original.id)
            .ok()?
            .filter(|r| r.is_failed_create() && r.same_creation(original))
    }

    fn record_rollback_deletion(&self, conn: &Connection, r: &Resource, tracked: bool) -> bool {
        let forgotten = if tracked {
            self.store
                .finish_rollback(r, &conn.account)
                .unwrap_or(false)
        } else {
            // Allocation may have succeeded while its local write failed.
            let _ = self.store.mark_confirmed_deleted(r, &conn.account);
            self.store.forget(r).is_ok()
        };
        self.store.audit(audit::of_resource(
            "resource_deleted",
            r,
            "rollback",
            "ok",
            "the create failed",
        ));
        forgotten
    }

    fn retry_initializing_rollback(&self, original: Resource, owner: String, launch: Connection) {
        let cloud = Self::new(self.api.clone(), self.store.clone(), self.relay.clone());
        tokio::spawn(async move {
            // Embedded runtimes have no periodic sweeper. The final attempt
            // at ~35 minutes observes releases scheduled 31–32 minutes out.
            for attempt in 0..12 {
                tokio::time::sleep(Duration::from_secs((5 << attempt).min(300))).await;
                let Some(r) = cloud.rollback_record(&original) else {
                    return;
                };
                let Ok(conn) = cloud.connection() else {
                    return;
                };
                if r.account_id() != Some(conn.account.trim())
                    || cloud.store.owner_id().as_deref().ok() != Some(owner.as_str())
                    || !matches!(
                        cloud
                            .store
                            .is_id_bound_by_other_sandbox(&r.provider, &r.id, ""),
                        Ok(false)
                    )
                {
                    return;
                }
                // Every attempt verifies the account, tags and exact absence.
                if let Err(e) = cloud.api.delete(&conn, &r, &owner).await {
                    if retryable(&r, &e, true) && attempt < 11 {
                        continue;
                    }
                    cloud.store.audit(audit::of_resource(
                        "resource_deleted",
                        &r,
                        "rollback",
                        "failed",
                        &e.to_string(),
                    ));
                    return;
                }
                if cloud.record_rollback_deletion(&conn, &r, true)
                    && !r.machine.is_empty()
                    && !r.has_untrusted_relay_machine()
                    && matches!(
                        cloud
                            .store
                            .is_machine_in_use_excluding(&r.provider, &r.machine, None),
                        Ok(false)
                    )
                {
                    // A reconnect can change relay mode within the same account.
                    cloud.forget_connection_machine(&launch, &r.machine).await;
                }
                return;
            }
        });
    }

    pub(super) async fn rollback_delete_concrete(
        &self,
        scoped: &Connection,
        owner: &str,
        original: &Resource,
    ) -> Rollback {
        let mut failed = original.clone();
        failed.set_failed_create(None);
        let ecs = original.provider == "aliyun-ecs" && original.resource_type == "instance";
        // Hand off the intent before the first network wait. If the store is
        // unavailable, still try to delete the allocation and arm its release.
        let tracked = ecs
            && self
                .store
                .record_rollback(original, failed.clone())
                .unwrap_or(false);
        let r = if ecs { &failed } else { original };
        let mut retry = 0;
        let error = loop {
            if retry > 0 && tracked && self.rollback_record(original).is_none() {
                return Rollback {
                    settled: false,
                    deleted: false,
                };
            }
            match self.api.delete(scoped, r, owner).await {
                Ok(()) => {
                    return Rollback {
                        settled: self.record_rollback_deletion(scoped, r, tracked),
                        deleted: true,
                    };
                }
                Err(e) if retryable(r, &e, retry > 0) => {
                    retry += 1;
                    let Some(wait) = crate::api::retry_backoff(retry) else {
                        break e;
                    };
                    tracing::info!(resource = %r.id, retry, delay_ms = wait.as_millis(), "retrying ECS rollback");
                    tokio::time::sleep(wait).await;
                }
                Err(e) => break e,
            }
        };
        self.store.audit(audit::of_resource(
            "resource_deleted",
            r,
            "rollback",
            "failed",
            &error.to_string(),
        ));
        tracing::warn!(resource = %r.id, "rollback could not confirm deletion: {error}");
        let recorded = self.refresh_record(scoped, owner, &failed).await
            || if tracked {
                self.rollback_record(original).is_some()
            } else if ecs {
                self.store
                    .record_rollback(original, failed.clone())
                    .unwrap_or(false)
            } else {
                self.store.record(failed.clone()).is_ok()
            };
        if recorded && retryable(r, &error, retry > 0) {
            self.retry_initializing_rollback(failed, owner.into(), scoped.clone());
        }
        Rollback {
            settled: recorded,
            deleted: false,
        }
    }
}
