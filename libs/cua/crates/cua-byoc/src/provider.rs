// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! [`CloudSandboxes`]: one cloud as a sandbox-layer
//! [`cua_sandbox_core::Provider`]. The provider-independent flow of a
//! create, get, delete, stop and start: the relay machine the sandbox joins
//! as, the record before the cloud call, tags, the wait until it is online,
//! and rollback of everything a failed create made. The cloud's own calls
//! are its [`CloudApi`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg_attr(not(feature = "aliyun-ecs"), allow(dead_code))]
struct ManagedProvisionContext {
    store: Arc<Store>,
    pending: Resource,
    unallocated: AtomicBool,
    persisted_unallocated: AtomicBool,
}

tokio::task_local! {
    /// Per-call context scoped around [`CloudApi::provision`] inside
    /// [`CloudSandboxes::create`] so providers attach and immediately persist
    /// allocation certainty directly to this create call without global
    /// name-keyed state, and know whether a Store-backed rollback will run next.
    static MANAGED_PROVISION: ManagedProvisionContext;
}

/// Whether the current [`CloudApi::provision`] call runs inside
/// [`CloudSandboxes::create`] (which performs crash-safe Store-backed rollback).
#[cfg_attr(not(feature = "aliyun-ecs"), allow(dead_code))]
pub(crate) fn in_managed_provision() -> bool {
    MANAGED_PROVISION.try_with(|_| ()).is_ok()
}

/// Records on the current [`CloudSandboxes::create`] call whether provisioning
/// failed explicitly before or without allocating a cloud resource, and when
/// `true` synchronously persists that fact to `Store` before any subsequent
/// network cleanup await.
#[cfg_attr(not(feature = "aliyun-ecs"), allow(dead_code))]
pub(crate) fn mark_provision_unallocated(unallocated: bool) {
    let _ = MANAGED_PROVISION.try_with(|ctx| {
        ctx.unallocated.store(unallocated, Ordering::Relaxed);
        if unallocated && !ctx.persisted_unallocated.swap(true, Ordering::Relaxed) {
            let mut rec = ctx.pending.clone();
            rec.extra.insert(
                model::CREATE_ALLOCATION.into(),
                model::ALLOCATION_UNALLOCATED.into(),
            );
            let _ = ctx.store.record(rec);
        }
    });
}

use async_trait::async_trait;
use cua_sandbox_core::byoc::DETAIL_RELAY_MACHINE;
use cua_sandbox_core::provider::{
    ImageMode, PortExposure, ProviderCapabilities, ProviderCreate, ProviderInstance, RunKind,
};
use cua_sandbox_core::{Error, ServiceEndpoint, Status};

use crate::api::{CloudApi, Result};
use crate::audit;
use crate::bootlog;
use crate::bootstrap::{VmBoot, WindowsVmBoot, cloud_init, linux_native_cloud_init};
use crate::model::{self, Connection, ProvisionSpec, Resource, Tier, now};
use crate::relay::{ConnectionRelay, RelayAccess};
use crate::state::Store;
use crate::target::{CreateTarget, create_family, resolve_create_target, resolve_kind_and_runtime};

/// How long a new cloud machine may take to come online on the relay: a
/// VM's first boot installs Docker or runs Windows `vminit`, binary download, and AutoLogon reboot.
pub const ONLINE_WAIT: Duration = Duration::from_secs(20 * 60);

/// Instance details (`provider_details`).
pub mod detail {
    /// Where it runs ("AWS · us-west-2").
    pub const PLACE: &str = cua_sandbox_core::byoc::DETAIL_PLACE;
    /// The provider-attested automatic release time (RFC 3339).
    pub const AUTO_RELEASE_TIME: &str = "auto_release_time";
    /// Windows first-boot contract, retained across resource refreshes.
    pub const WINDOWS_BOOTSTRAP: &str = "windows_bootstrap";
    /// The machine type.
    pub const MACHINE_TYPE: &str = "machine_type";
    /// The provider-attested cloud image ID.
    pub const CLOUD_IMAGE_ID: &str = "cloud_image_id";
    /// The estimated cost per hour (US dollars).
    pub const USD_PER_HOUR: &str = "usd_per_hour";
    /// When it expires (RFC 3339), when it does.
    pub const EXPIRES: &str = "expires";
    /// The engine it runs on, when the cloud offers a choice (`vm`).
    pub const RUNTIME: &str = "runtime";
}

/// The image family a reference belongs to (what [`CloudApi::kinds`]
/// prices).
pub fn family_of(reference: &str) -> &'static str {
    let r = reference.to_ascii_lowercase();
    if r.contains("windows") {
        "windows"
    } else if r.contains("omarchy") {
        "omarchy"
    } else if r.contains("macos") {
        "macos"
    } else if r.contains("-slim") {
        "linux-slim"
    } else {
        "linux"
    }
}

/// One cloud as a sandbox provider.
pub struct CloudSandboxes {
    api: Arc<dyn CloudApi>,
    store: Arc<Store>,
    relay: RelayAccess,
}

pub(crate) fn merge_refreshed_record(rec: &Resource, fresh: Resource) -> Resource {
    let mut updated = rec.clone();
    let orig_account = rec.account_id().map(str::to_string);
    let orig_request = rec.create_request_id().map(str::to_string);
    let orig_relay_source = rec.extra.get(model::RELAY_MACHINE_SOURCE).cloned();
    let was_failed = rec.is_failed_create();
    if updated.id.is_empty() && !fresh.id.is_empty() {
        updated.id = fresh.id;
    }
    if !fresh.name.is_empty() {
        updated.name = fresh.name;
    }
    if updated.region.trim().is_empty() && !fresh.region.trim().is_empty() {
        updated.region = fresh.region;
    }
    if !fresh.zone.is_empty() {
        updated.zone = fresh.zone;
    }
    if updated.machine.is_empty() && !fresh.machine.is_empty() {
        updated.machine = fresh.machine;
    }
    let observed_state = fresh.state;
    if was_failed {
        updated.mark_failed_create();
        updated.state = rec.state.clone();
        if !observed_state.trim().is_empty() {
            updated
                .extra
                .insert(model::CLOUD_STATE.into(), observed_state);
        }
    } else {
        updated.state = observed_state;
        updated.extra.remove(model::CLOUD_STATE);
    }
    updated.expires = fresh.expires;
    updated.tags = fresh.tags;
    updated.extra.remove(detail::AUTO_RELEASE_TIME);
    updated.extra.extend(fresh.extra);
    // Preserve bound account, creation correlation, and relay provenance across refreshes.
    if let Some(acc) = orig_account {
        updated.extra.insert(model::RESOURCE_ACCOUNT.into(), acc);
    }
    if let Some(req) = orig_request {
        updated.extra.insert(model::CREATE_REQUEST.into(), req);
    }
    if let Some(src) = orig_relay_source {
        updated
            .extra
            .insert(model::RELAY_MACHINE_SOURCE.into(), src);
    }
    updated
}

impl CloudSandboxes {
    /// `api`, recording into `store`, joining its sandboxes to `relay`.
    pub fn new(api: Arc<dyn CloudApi>, store: Arc<Store>, relay: RelayAccess) -> Self {
        CloudSandboxes { api, store, relay }
    }

    /// The cloud's API.
    pub fn api(&self) -> &Arc<dyn CloudApi> {
        &self.api
    }

    fn io(e: std::io::Error) -> Error {
        Error::Io(e)
    }

    fn connection(&self) -> Result<Connection> {
        self.store
            .connection(self.api.name())
            .map_err(Self::io)?
            .ok_or_else(|| {
                Error::ContribNotConfigured(format!(
                    "{} is not connected: run `cua cloud connect {}` first (it checks the \
                     account without creating anything)",
                    self.api.title(),
                    self.api.name()
                ))
            })
    }

    fn connection_relay(&self, conn: &Connection) -> Result<ConnectionRelay> {
        ConnectionRelay::for_connection(conn, &self.relay)
    }

    async fn forget_connection_machine(&self, conn: &Connection, machine: &str) {
        match self.connection_relay(conn) {
            Ok(relay) => {
                relay
                    .forget_machine(&self.store, self.api.name(), machine)
                    .await;
            }
            Err(e) => {
                tracing::warn!(machine, "skipping relay cleanup: {e}");
                if conn.is_static_relay() {
                    let _ = crate::relay::remove_env_token(
                        self.store.home().as_deref(),
                        self.api.name(),
                        machine,
                    );
                }
            }
        }
    }

    /// What the sandbox's relay machine says about it (no secrets): every
    /// device of the account labels it with it and knows where it can be
    /// deleted permanently.
    fn meta(&self, conn: &Connection, sandbox: &str, owner: &str) -> BTreeMap<String, String> {
        use cua_sandbox_core::byoc::meta;
        let mut m = BTreeMap::from([
            (meta::PROVIDER.to_string(), self.api.name().to_string()),
            (meta::PLACE.to_string(), conn.label(self.api.title())),
            (meta::SANDBOX.to_string(), sandbox.to_string()),
            (meta::OWNER.to_string(), owner.to_string()),
            (meta::DEVICE.to_string(), cua_host::device_name()),
        ]);
        // This home is a host on the relay: other devices ask it to delete.
        if let Some(home) = self.store.home()
            && let Ok(Some(c)) = cua_host::Host::new(&home).config()
            && c.mode == "relay"
            && let Some(id) = c.machine_id.filter(|i| !i.is_empty())
        {
            m.insert(meta::HOST.to_string(), id);
        }
        m.retain(|_, v| !v.is_empty());
        for v in m.values_mut() {
            if v.chars().count() > 256 {
                *v = v.chars().take(256).collect();
            }
        }
        m
    }

    fn record_of(&self, id: &str) -> Result<Option<Resource>> {
        Ok(self
            .store
            .resources()
            .map_err(Self::io)?
            .into_iter()
            .find(|r| {
                r.provider == self.api.name()
                    && matches!(r.resource_type.as_str(), "instance" | "sandbox")
                    && r.id == id
            }))
    }

    async fn refresh_record(&self, conn: &Connection, owner: &str, rec: &Resource) -> bool {
        if let Some(rec_acc) = rec.account_id() {
            let conn_acc = conn.account.trim();
            if conn_acc.is_empty() || conn_acc != rec_acc {
                return false;
            }
        }
        if self.api.name() == "aliyun-ecs"
            && rec.resource_type == "instance"
            && rec.region.trim().is_empty()
        {
            return false;
        }
        let scoped = crate::sweep::scoped_connection(conn, rec);
        let listed = match self.api.list_owned(&scoped, owner).await {
            Ok(listed) => listed,
            Err(e) => {
                tracing::warn!(resource = %rec.id, "could not refresh retained resource: {e}");
                return false;
            }
        };
        let Some(fresh) = listed.into_iter().find(|r| {
            r.provider == rec.provider && r.resource_type == rec.resource_type && r.id == rec.id
        }) else {
            return false;
        };
        if let (Some(rec_m), Some(fresh_m)) = (rec.machine_id(), fresh.machine_id())
            && rec_m != fresh_m
        {
            return false;
        }
        let updated = merge_refreshed_record(rec, fresh);
        if let Err(e) = self.store.record(updated) {
            tracing::warn!(resource = %rec.id, "could not save refreshed resource: {e}");
            return false;
        }
        true
    }

    fn instance(&self, r: &Resource, status: Status, conn: &Connection) -> ProviderInstance {
        let mut i = ProviderInstance::new(
            r.id.clone(),
            r.sandbox
                .split_once(':')
                .map_or(r.sandbox.clone(), |(_, n)| n.to_string()),
            status,
        );
        if !r.machine.is_empty() {
            i.details
                .insert(DETAIL_RELAY_MACHINE.into(), r.machine.clone());
        }
        i.details
            .insert(detail::PLACE.into(), conn.label(self.api.title()));
        for k in [
            detail::MACHINE_TYPE,
            detail::CLOUD_IMAGE_ID,
            detail::AUTO_RELEASE_TIME,
            detail::USD_PER_HOUR,
            detail::RUNTIME,
        ] {
            if let Some(v) = r.extra.get(k) {
                i.details.insert(k.into(), v.clone());
            }
        }
        if r.expires > 0 {
            i.details
                .insert(detail::EXPIRES.into(), model::rfc3339(r.expires));
        }
        i
    }

    /// A newly allocated Aliyun Windows instance can report Stopped between
    /// Pending and Starting. Only the first observed Stopped consumes the single
    /// deferral; Pending, Running and transient describe errors do not. The relay
    /// must still report online (Account) or answer an authenticated probe (Static).
    async fn alive(
        &self,
        conn: &Connection,
        r: &Resource,
        first_stopped_grace: Option<Arc<FirstStoppedGrace>>,
    ) -> Result<()> {
        match self.api.describe(conn, r).await {
            Ok(Some((state, _))) => {
                if state == "stopped"
                    && let Some(grace) = first_stopped_grace.as_ref()
                    && !grace.used.swap(true, Ordering::Relaxed)
                {
                    tracing::info!(
                        stage = "alive_deferred",
                        provider = self.api.name(),
                        machine = %r.machine,
                        resource = %r.id,
                        state = "stopped",
                        elapsed_ms = grace.started.elapsed().as_millis() as u64,
                        "deferring first observed stopped state during create"
                    );
                    return Ok(());
                }
                if is_dead(&state) {
                    return Err(Error::Cloud(format!(
                        "{}: {} {} is {state} before its sandbox came online (its boot log is saved before cleanup)",
                        self.api.name(),
                        r.resource_type,
                        r.id
                    )));
                }
                Ok(())
            }
            Ok(None) => Err(Error::Cloud(format!(
                "{}: {} {} is gone before its sandbox came online",
                self.api.name(),
                r.resource_type,
                r.id
            ))),
            // A transient API error is not a verdict on the machine.
            Err(_) => Ok(()),
        }
    }

    /// Returns `(durably_settled, confirmed_deleted)`.
    async fn rollback_delete_concrete(
        &self,
        scoped: &Connection,
        owner: &str,
        r: &Resource,
    ) -> (bool, bool) {
        let mut result = self.api.delete(scoped, r, owner).await;
        let mut retry = 1;
        while let Err(e) = &result {
            if !retryable_rollback_delete_error(self.api.name(), &r.resource_type, e) {
                break;
            }
            let Some(wait) = crate::api::retry_backoff(retry) else {
                break;
            };
            tracing::info!(
                resource = %r.id,
                retry,
                delay_ms = wait.as_millis(),
                "transient Aliyun initialization during rollback; retrying delete"
            );
            tokio::time::sleep(wait).await;
            result = self.api.delete(scoped, r, owner).await;
            retry += 1;
        }
        match result {
            Ok(()) => {
                let _ = self.store.mark_confirmed_deleted(r, &scoped.account);
                let forgotten = self.store.forget(r).is_ok();
                self.store.audit(audit::of_resource(
                    "resource_deleted",
                    r,
                    "rollback",
                    "ok",
                    "the create failed",
                ));
                (forgotten, true)
            }
            Err(e) => {
                self.store.audit(audit::of_resource(
                    "resource_deleted",
                    r,
                    "rollback",
                    "failed",
                    &e.to_string(),
                ));
                tracing::warn!(resource = %r.id, "rollback left it for the sweeper: {e}");
                let mut failed = r.clone();
                failed.set_failed_create(None);
                let recorded = self.refresh_record(scoped, owner, &failed).await
                    || self.store.record(failed).is_ok();
                (recorded, false)
            }
        }
    }

    fn retain_pending_rollback(
        &self,
        r: &Resource,
        observed_cloud_state: Option<&str>,
        detail: &str,
    ) {
        self.store.audit(audit::of_resource(
            "resource_deleted",
            r,
            "rollback",
            "failed",
            detail,
        ));
        tracing::warn!(
            resource = %r.name,
            "rollback left pending record for the sweeper: {detail}"
        );
        let mut failed = r.clone();
        failed.set_failed_create(observed_cloud_state);
        let _ = self.store.record(failed);
    }

    /// Deletes what a failed create made (best effort; what could not be
    /// deleted or verified stays recorded, for the sweeper). Returns whether
    /// every target was confirmed gone or durably recorded under its identity.
    async fn rollback(
        &self,
        conn: &Connection,
        owner: &str,
        made: &[Resource],
        machine: &str,
    ) -> bool {
        let mut all_settled = true;
        let mut all_deleted = true;
        for r in made {
            let scoped = crate::sweep::scoped_connection(conn, r);
            if r.id.is_empty() {
                let pending_conn = if r.provider == "aliyun-ecs" && r.resource_type == "instance" {
                    conn
                } else {
                    &scoped
                };
                match crate::sweep::evaluate_pending(
                    self.api.as_ref(),
                    pending_conn,
                    r,
                    owner,
                    now(),
                    true,
                )
                .await
                {
                    crate::sweep::PendingDisposition::ConfirmedAbsent => {
                        if self.store.forget(r).is_err() {
                            all_settled = false;
                        }
                    }
                    crate::sweep::PendingDisposition::InGrace => {
                        all_settled = false;
                        all_deleted = false;
                    }
                    crate::sweep::PendingDisposition::Owned(matched) => {
                        // Persist cleanup intent before issuing async deletion so a crash
                        // mid-delete leaves the bound record eligible for sweep cleanup,
                        // while refusing deletion if binding conflicts with an existing
                        // record/sandbox or fails to persist.
                        let mut found = merge_refreshed_record(r, *matched);
                        found.set_failed_create(None);
                        if let Err(e) = self.store.upgrade_pending(r, found.clone()) {
                            self.retain_pending_rollback(
                                r,
                                Some(found.cloud_state()),
                                &format!("could not bind pending record to {}: {e}", found.id),
                            );
                            all_settled = false;
                            all_deleted = false;
                            continue;
                        }
                        let (settled, deleted) =
                            self.rollback_delete_concrete(&scoped, owner, &found).await;
                        all_settled &= settled;
                        all_deleted &= deleted;
                    }
                    crate::sweep::PendingDisposition::OwnedMany(found_list) => {
                        let mut claimable = true;
                        for found in &found_list {
                            let exact_exists = self
                                .store
                                .resources()
                                .map(|rows| {
                                    rows.iter().any(|x| {
                                        x.provider == r.provider
                                            && x.resource_type == r.resource_type
                                            && !x.id.is_empty()
                                            && x.id == found.id
                                    })
                                })
                                .unwrap_or(true);
                            if exact_exists
                                || !matches!(
                                    self.store.is_id_bound_by_other_sandbox(
                                        &r.provider,
                                        &found.id,
                                        &r.sandbox,
                                    ),
                                    Ok(false)
                                )
                            {
                                claimable = false;
                                break;
                            }
                        }
                        if !claimable {
                            self.retain_pending_rollback(
                                r,
                                None,
                                "multiple matching instances could not be uniquely bound for rollback",
                            );
                            all_settled = false;
                            all_deleted = false;
                            continue;
                        }
                        let mut all_settled_group = true;
                        let mut all_deleted_group = true;
                        for found in found_list {
                            let mut concrete = merge_refreshed_record(r, found);
                            concrete.set_failed_create(None);
                            if let Err(e) = self.store.record(concrete.clone()) {
                                self.retain_pending_rollback(
                                    r,
                                    None,
                                    &format!("could not persist concrete cleanup row: {e}"),
                                );
                                all_settled_group = false;
                                all_deleted_group = false;
                                continue;
                            }
                            let (settled, deleted) = self
                                .rollback_delete_concrete(&scoped, owner, &concrete)
                                .await;
                            all_settled_group &= settled;
                            all_deleted_group &= deleted;
                        }
                        all_deleted &= all_deleted_group;
                        if all_settled_group {
                            if self.store.forget(r).is_err() {
                                all_settled = false;
                            }
                        } else {
                            self.retain_pending_rollback(
                                r,
                                None,
                                "not every positively owned duplicate instance was confirmed deleted",
                            );
                            all_settled = false;
                        }
                    }
                    crate::sweep::PendingDisposition::Keep { state, reason, .. } => {
                        self.retain_pending_rollback(r, state.as_deref(), &reason);
                        all_settled = false;
                        all_deleted = false;
                    }
                }
                continue;
            }
            let (settled, deleted) = self.rollback_delete_concrete(&scoped, owner, r).await;
            all_settled &= settled;
            all_deleted &= deleted;
        }
        if all_deleted && !machine.is_empty() {
            self.forget_connection_machine(conn, machine).await;
        }
        all_settled
    }

    /// Rolls back the allocated primary instance returned by `provision` after a
    /// post-allocation store or readiness failure, keeping concrete IDs on
    /// rollback targets and retained records. Shared VPC/security-group rows in
    /// `made` are not torn down here (same `all[..1]` scope as readiness rollback).
    /// Drops the superseded empty-ID pending row only when the concrete target
    /// was durably settled (confirmed deleted and forgotten, or retained under
    /// its concrete failed identity).
    async fn rollback_allocated(
        &self,
        conn: &Connection,
        owner: &str,
        pending: &Resource,
        made: &[Resource],
        machine: &str,
    ) {
        if made.is_empty() {
            let _ = self
                .rollback(conn, owner, std::slice::from_ref(pending), machine)
                .await;
            return;
        }
        if self.rollback(conn, owner, &made[..1], machine).await {
            let _ = self.store.forget(pending);
        }
    }

    /// Reads `r`'s boot log (bounded, never failing), keeps the filtered
    /// tail under `<home>/cloud/boot-logs/` and returns what the error
    /// should add (`None`: the cloud had nothing to show).
    async fn keep_boot_log(
        &self,
        conn: &Connection,
        r: &Resource,
        secrets: &[&str],
    ) -> Option<String> {
        let raw = match tokio::time::timeout(bootlog::FETCH_TIMEOUT, self.api.boot_log(conn, r))
            .await
        {
            Ok(Ok(Some(raw))) => raw,
            Ok(Ok(None)) => return None,
            Ok(Err(e)) => {
                tracing::warn!(resource = %r.id, "boot log not read: {e}");
                return None;
            }
            Err(_) => {
                tracing::warn!(resource = %r.id, "boot log not read: the cloud did not answer in time");
                return None;
            }
        };
        let lines = bootlog::filter(&raw, secrets);
        if lines.is_empty() {
            return None;
        }
        let path = self
            .store
            .home()
            .and_then(|h| match bootlog::save(&h, &r.id, &lines) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!(resource = %r.id, "boot log not saved: {e}");
                    None
                }
            });
        Some(bootlog::summary(path.as_deref(), &lines))
    }
}

#[cfg(feature = "aliyun-ecs")]
fn retryable_rollback_delete_error(api_name: &str, resource_type: &str, error: &Error) -> bool {
    api_name == "aliyun-ecs"
        && resource_type == "instance"
        && crate::aliyun::client::is_retryable_rollback_delete_error(error)
}

#[cfg(not(feature = "aliyun-ecs"))]
fn retryable_rollback_delete_error(_api_name: &str, _resource_type: &str, _error: &Error) -> bool {
    false
}

/// A state a machine does not come back from on its own.
/// `e` with the boot log evidence appended to its message.
fn with_evidence(e: Error, evidence: Option<String>) -> Error {
    let Some(ev) = evidence else { return e };
    match e {
        Error::Timeout(m) => Error::Timeout(format!("{m}\n{ev}")),
        Error::Cloud(m) => Error::Cloud(format!("{m}\n{ev}")),
        other => other,
    }
}
struct FirstStoppedGrace {
    started: tokio::time::Instant,
    used: AtomicBool,
}

/// Transient `Stopped` between `Pending` and `Starting` is an Aliyun Windows boot
/// property, not a relay-mode property: Account and Static relay VMs get the same
/// single grace, while relay readiness itself is never relaxed.
fn allows_first_stopped_grace(api_name: &str, family: &str, resource_type: &str) -> bool {
    api_name == "aliyun-ecs" && family == "windows" && resource_type == "instance"
}

#[derive(Debug)]
struct IoOrigin {
    source: std::io::Error,
    origin: String,
}

impl std::fmt::Display for IoOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{}", self.source, self.origin)
    }
}

impl std::error::Error for IoOrigin {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn with_allocation_origin(e: Error, origin: &str) -> Error {
    match e {
        Error::InvalidArgument(m) => Error::InvalidArgument(format!("{m}\n{origin}")),
        Error::Timeout(m) => Error::Timeout(format!("{m}\n{origin}")),
        Error::Cloud(m) => Error::Cloud(format!("{m}\n{origin}")),
        Error::Io(e) => {
            let kind = e.kind();
            Error::Io(std::io::Error::new(
                kind,
                IoOrigin {
                    source: e,
                    origin: origin.to_string(),
                },
            ))
        }
        other => other,
    }
}

pub(crate) fn is_dead(state: &str) -> bool {
    matches!(
        state,
        "terminated" | "shutting-down" | "stopping" | "stopped" | "gone" | "deleted"
    )
}

fn status_of(state: &str) -> Status {
    match state {
        "running" => Status::Running,
        // A stopped VM is what `suspend` makes (its disk stays; `resume`
        // starts it): the sandbox layer shows it as suspended, not exited.
        "stopped" | "stopping" | "suspended" => Status::Suspended,
        "pending" | "starting" | "provisioning" => Status::Provisioning,
        other => Status::Unknown(other.to_string()),
    }
}

/// The runtime word a create asked for, checked against what the cloud
/// offers (empty: its default).
pub fn runtime_word(
    api: &dyn CloudApi,
    asked: &cua_sandbox_core::placement::Runtime,
) -> Result<String> {
    use cua_sandbox_core::placement::{Axis, PlacementError, Runtime};
    if *asked == Runtime::Auto {
        return Ok(String::new());
    }
    let offered = api.runtimes();
    if offered.contains(asked) {
        return Ok(asked.as_str().to_string());
    }
    let mut valid = vec!["auto".to_string()];
    valid.extend(offered.iter().map(|r| r.as_str().to_string()));
    Err(PlacementError::new(
        Axis::Runtime,
        asked.as_str(),
        format!(
            "--runtime {asked} does not apply to {} (it offers: {})",
            api.name(),
            valid.join(", ")
        ),
        valid,
    )
    .into())
}

/// The boot disk a family needs, in GiB.
pub fn disk_for(family: &str) -> u32 {
    match family {
        "windows" => 100,
        "omarchy" | "linux-vm" => 50,
        _ => 30,
    }
}

#[async_trait]
impl cua_sandbox_core::Provider for CloudSandboxes {
    fn name(&self) -> &'static str {
        self.api.name()
    }

    fn supported_oses(&self) -> &'static [&'static str] {
        self.api.supported_oses()
    }

    fn capabilities(&self) -> ProviderCapabilities {
        let oses = self.api.supported_oses().to_vec();
        let mut kinds = vec![RunKind::Container];
        if self.api.runtimes().iter().any(|r| r.as_str() == "native")
            || oses.iter().any(|o| o.eq_ignore_ascii_case("windows"))
        {
            kinds.push(RunKind::Vm);
        }
        let custom = self.api.supports_custom_image_and_sizing();
        ProviderCapabilities {
            kinds,
            // The default engine (`--runtime` picks another where offered).
            runtime: match (self.api.tier(), self.api.runtimes().first()) {
                (_, Some(cua_sandbox_core::placement::Runtime::Gvisor)) => "gvisor",
                (Tier::Vm, _) => "docker-on-vm",
                (Tier::Sandbox, _) => "platform",
            },
            arches: self.api.arches(),
            image_mode: ImageMode::Direct,
            // Every port is reached through the relay (cua-spacesd's own
            // gRPC-Web and WebSocket there).
            ports: PortExposure::Https,
            command: self.api.tier() == Tier::Sandbox,
            env_to_entrypoint: true,
            private_registry: false,
            suspend: self.api.tier() == Tier::Vm,
            max_cpus: None,
            max_memory_mb: None,
            credential_env: &[],
            // No GPU in your cloud (yet): GPU machine types are off.
            gpus: vec![],
            oses,
            custom_disk_gb: custom,
            custom_cloud_image: custom,
        }
    }

    fn check_configured(&self) -> Result<()> {
        self.connection().map(|_| ())
    }

    fn joins_relay(&self) -> bool {
        true
    }

    fn takes_network_rules(&self) -> bool {
        self.api.takes_network_rules()
    }

    /// A VM-per-sandbox cloud: the computer's own firewall (installed by
    /// bootstrap before the sandbox starts, [`crate::hostnet`]) keeps it to
    /// the internet.
    fn keeps_internet_only(&self) -> bool {
        matches!(self.api.tier(), Tier::Vm)
    }

    async fn create(&self, spec: &ProviderCreate) -> Result<ProviderInstance> {
        let create_started = tokio::time::Instant::now();
        let conn = self.connection()?;
        if self.api.name() == "aliyun-ecs" && conn.account.trim().is_empty() {
            return Err(Error::Cloud(
                "aliyun-ecs: connection has no bound account ID; reconnect with `cua cloud connect aliyun-ecs`"
                    .into(),
            ));
        }
        let relay_mode = if conn.is_static_relay() {
            "static"
        } else {
            "account"
        };
        let family = create_family(spec);
        if let Some(url) = conn.spacesd_download_url.as_deref() {
            crate::target::normalize_spacesd_download_url(url)?;
            let os_family = match family {
                "windows" => "windows",
                "macos" => "macos",
                _ => "linux",
            };
            cua_sandbox_core::byoc::validate_spacesd_url_for_os(url, os_family)
                .map_err(Error::InvalidArgument)?;
        }
        let kinds = self.api.kinds(&conn);
        let offer = kinds.iter().find(|k| k.image == family).ok_or_else(|| {
            let ran = kinds
                .iter()
                .filter(|k| k.supported)
                .map(|k| k.image.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Error::UnsupportedImage(format!(
                "{} does not run {family} sandboxes (it runs: {ran})",
                self.api.title()
            ))
        })?;
        if !offer.supported {
            return Err(Error::UnsupportedImage(format!(
                "{family} on {}: {}",
                self.api.title(),
                offer.reason
            )));
        }
        let (effective_kind, effective_runtime) =
            resolve_kind_and_runtime(self.api.as_ref(), family, spec)?;
        let is_linux_native = matches!(self.api.tier(), Tier::Vm)
            && matches!(family, "linux" | "linux-slim")
            && effective_runtime == "native";
        crate::bootstrap::validate_env_keys(&spec.env, is_linux_native)?;
        let CreateTarget {
            cloud_image_id,
            instance_type,
            disk_gb,
        } = resolve_create_target(self.api.as_ref(), &conn, family, spec)?;
        let machine_type_explicit = instance_type.is_some();
        let mut machine_type = instance_type.unwrap_or_else(|| offer.machine_type.clone());
        let owner = self.store.owner_id().map_err(Self::io)?;
        let created = now();
        let ttl_secs = match spec.ttl {
            Some(t) => t.as_secs(),
            None => u64::from(conn.ttl_hours) * 3600,
        };
        let expires = if ttl_secs == 0 {
            0
        } else {
            created.checked_add(ttl_secs).ok_or_else(|| {
                Error::InvalidArgument("sandbox TTL overflows unix timestamp".into())
            })?
        };
        let suffix = format!("{:016x}", rand::random::<u64>());
        let machine = format!("cloud-{suffix}");
        let resource_name = format!("cua-{}-{}", self.api.name(), &suffix[..12]);
        let sandbox = format!("{}:{}", self.api.name(), spec.name);
        let conn_relay = ConnectionRelay::for_create(
            &conn,
            &self.relay,
            self.store.home().as_deref(),
            self.api.name(),
            self.api.title(),
        )?;
        // The network rules the Space asked for: kept by the cloud itself or
        // refused, before anything is made (never created without them).
        let network = if spec.egress.is_empty() && !spec.no_network && !spec.protect {
            None
        } else if self.api.takes_network_rules() {
            crate::modal_net::request(
                &spec.egress,
                spec.no_network,
                spec.protect,
                conn_relay.url(),
            )?
        } else if spec.egress.is_empty() && !spec.no_network && matches!(self.api.tier(), Tier::Vm)
        {
            // Internet only, kept by the computer's own firewall.
            None
        } else {
            return Err(Error::InvalidArgument(format!(
                "{} cannot keep a Space's network rules: it runs the Space on a computer cua \
                 does not control the network of. Use Modal, or run the Space on this machine \
                 or one of yours",
                self.api.title()
            )));
        };
        let mut provision = ProvisionSpec {
            name: resource_name.clone(),
            family: family.into(),
            image: spec.image.pinned_ref.clone(),
            kind: effective_kind.into(),
            machine_type: machine_type.clone(),
            machine_type_explicit,
            disk_gb,
            cpus: Some(spec.cpus),
            memory_mb: Some(spec.memory_mb),
            tags: BTreeMap::new(),
            ttl_secs,
            arch: spec.image.arch.clone(),
            runtime: effective_runtime.clone(),
            network,
            spacesd_download_url: conn.spacesd_download_url.clone(),
            desktop_password: None,
            cloud_image_id,
            ..Default::default()
        };
        // Say a budget share passed before a new machine adds to it.
        crate::alerts::check_all(&self.store, now());
        let spent = self
            .store
            .spent_for_limits(&conn, now())
            .await
            .map_err(Self::io)?;
        if self.api.supports_custom_image_and_sizing() {
            let (min_cpus, min_mem_mb) = self.api.check_size_for(family, spec.cpus, spec.memory_mb);
            let min_usd_floor = if machine_type_explicit {
                0.0
            } else {
                f64::from(min_cpus.unwrap_or(2)) * 0.01
                    + f64::from(disk_gb) * self.api.disk_usd_per_gb_hour()
            };
            crate::limits::check_new_machine_with_disk(
                &conn,
                self.api.title(),
                min_cpus,
                min_mem_mb,
                Some(disk_gb),
                min_usd_floor,
                spent,
            )?;
        }
        let prep_started = tokio::time::Instant::now();
        let prep = self.api.prepare_provision(&conn, &provision).await?;
        let prepare_provision_ms = prep_started.elapsed().as_millis() as u64;
        prep.apply_to(&mut provision);
        let desktop_password = if family == "windows" {
            Some(crate::bootstrap_win::generate_desktop_password())
        } else {
            None
        };
        provision.desktop_password = desktop_password.clone();
        if provision.windows_bootstrap.is_accelerated() && (ttl_secs == 0 || expires <= created) {
            return Err(Error::InvalidArgument(format!(
                "{}: accelerated bootstrap ({}) requires a finite future TTL",
                self.api.name(),
                provision.windows_bootstrap.as_str()
            )));
        }
        if !provision.machine_type.is_empty() {
            machine_type = provision.machine_type.clone();
        } else {
            machine_type = offer.machine_type.clone();
            provision.machine_type = machine_type.clone();
        }
        let (eff_cpus, eff_mem_mb, eff_disk_gb, eff_usd) = match &prep.sizing {
            Some(s) => (
                Some(s.vcpus.max(spec.cpus)),
                Some(s.memory_mb.max(spec.memory_mb)),
                s.disk_gb.unwrap_or(disk_gb),
                s.usd_per_hour,
            ),
            None => {
                let (c, m) = self.api.check_size_for(family, spec.cpus, spec.memory_mb);
                (c, m, disk_gb, offer.usd_per_hour)
            }
        };
        crate::limits::check_new_machine_with_disk(
            &conn,
            self.api.title(),
            eff_cpus,
            eff_mem_mb,
            Some(eff_disk_gb),
            eff_usd,
            spent,
        )?;
        let caller_env_token = if family == "windows" {
            cua_bootstrap::config::resolve_env_token(&spec.env)
                .map_err(|e| Error::InvalidArgument(e.to_string()))?
        } else {
            spec.env.get("CUA_ENV_TOKEN").map(String::as_str)
        };
        let join_started = tokio::time::Instant::now();
        let (join, static_env_token) = conn_relay
            .prepare_join(
                &self.store,
                self.api.name(),
                &machine,
                &spec.name,
                self.meta(&conn, &spec.name, &owner),
                caller_env_token,
            )
            .await?;
        let prepare_join_ms = join_started.elapsed().as_millis() as u64;
        let mut guest_env = spec.env.clone();
        if family == "windows" {
            guest_env.retain(|key, _| !cua_bootstrap::is_env_token_alias(key));
        }
        if let Some(tok) = static_env_token.as_deref().or(caller_env_token) {
            guest_env.insert("CUA_ENV_TOKEN".into(), tok.to_owned());
        }
        let mut rec = Resource {
            provider: self.api.name().into(),
            resource_type: match self.api.tier() {
                Tier::Vm => "instance".into(),
                Tier::Sandbox => "sandbox".into(),
            },
            name: resource_name.clone(),
            region: conn.region.clone(),
            zone: conn.zone.clone(),
            project: if conn.project.is_empty() {
                conn.environment.clone()
            } else {
                conn.project.clone()
            },
            sandbox: sandbox.clone(),
            machine: machine.clone(),
            created,
            expires,
            tags: model::tags(&owner, &spec.name, &machine, expires),
            state: "pending".into(),
            ..Default::default()
        };
        rec.extra.insert(detail::MACHINE_TYPE.into(), machine_type);
        rec.extra
            .insert(detail::USD_PER_HOUR.into(), format!("{eff_usd:.4}"));
        if rec.provider == "aliyun-ecs" && rec.resource_type == "instance" {
            if !conn.account.trim().is_empty() {
                rec.extra
                    .insert(model::RESOURCE_ACCOUNT.into(), conn.account.trim().into());
            }
            let req_id = format!("req-{:016x}", rand::random::<u64>());
            rec.tags
                .insert(model::CREATE_REQUEST_TAG.into(), req_id.clone());
            rec.extra.insert(model::CREATE_REQUEST.into(), req_id);
        }
        if matches!(self.api.tier(), Tier::Vm) {
            let detail_rt = if effective_runtime == "native" {
                "native"
            } else {
                "docker-on-vm"
            };
            rec.extra.insert(detail::RUNTIME.into(), detail_rt.into());
        } else if !effective_runtime.is_empty() {
            rec.extra
                .insert(detail::RUNTIME.into(), effective_runtime.clone());
        }
        if provision.windows_bootstrap.is_accelerated() {
            rec.extra.insert(
                detail::WINDOWS_BOOTSTRAP.into(),
                provision.windows_bootstrap.as_str().into(),
            );
        }
        provision.tags = rec.tags.clone();
        // The join is live. Any failure before the durable pending record
        // must release that exact registration or static credential.
        let prepared = (|| -> Result<()> {
            match self.api.tier() {
                Tier::Vm if family == "windows" => {
                    let boot = WindowsVmBoot {
                        join: &join,
                        env: &guest_env,
                        expires,
                        ttl_secs,
                        provider: self.api.name(),
                        spacesd_download_url: conn.spacesd_download_url.as_deref(),
                        desktop_user: "Administrator",
                        desktop_password: desktop_password.as_deref().unwrap_or_default(),
                    };
                    provision.user_data = boot.render(provision.windows_bootstrap, created)?;
                }
                Tier::Vm => {
                    let (net_guard, share_slots) = VmBoot::switches();
                    let boot = VmBoot {
                        join: &join,
                        image: &spec.image.pinned_ref,
                        env: &guest_env,
                        expires,
                        ttl_secs,
                        shm_mb: 2048,
                        provider: self.api.name(),
                        net_guard,
                        share_slots,
                    };
                    provision.user_data = if matches!(family, "linux" | "linux-slim")
                        && provision.runtime == "native"
                    {
                        linux_native_cloud_init(&boot, conn.spacesd_download_url.as_deref())
                    } else {
                        cloud_init(&boot)
                    };
                }
                Tier::Sandbox => {
                    let mut env = guest_env.clone();
                    env.extend(join.guest_env());
                    provision.env = env;
                    provision.command = spec.command.clone();
                }
            }
            self.store.record(rec.clone()).map_err(Self::io)
        })();
        if let Err(e) = prepared {
            conn_relay
                .forget_machine(&self.store, self.api.name(), &machine)
                .await;
            return Err(e);
        }
        self.store.audit(audit::of_resource(
            "resource_recorded",
            &rec,
            "user",
            "ok",
            "recorded before the cloud call",
        ));
        let runtime_label = rec
            .extra
            .get(detail::RUNTIME)
            .map(String::as_str)
            .unwrap_or("platform");
        let pre_launch_ms = create_started.elapsed().as_millis() as u64;
        tracing::info!(
            stage = "pre_launch",
            provider = self.api.name(),
            family,
            runtime = runtime_label,
            bootstrap_mode = provision.windows_bootstrap.as_str(),
            relay_mode,
            machine = %machine,
            prepare_provision_ms,
            prepare_join_ms,
            elapsed_ms = pre_launch_ms,
            "sandbox create pre-launch work finished"
        );
        let provision_started = tokio::time::Instant::now();
        let provision_ctx = ManagedProvisionContext {
            store: self.store.clone(),
            pending: rec.clone(),
            unallocated: AtomicBool::new(false),
            persisted_unallocated: AtomicBool::new(false),
        };
        let (provision_res, unallocated, persisted_unallocated) = MANAGED_PROVISION
            .scope(provision_ctx, async {
                let res = self.api.provision(&conn, &provision).await;
                MANAGED_PROVISION.with(|ctx| {
                    (
                        res,
                        ctx.unallocated.load(Ordering::Relaxed),
                        ctx.persisted_unallocated.load(Ordering::Relaxed),
                    )
                })
            })
            .await;
        let provision_ms = provision_started.elapsed().as_millis() as u64;
        tracing::info!(
            stage = "provision",
            provider = self.api.name(),
            family,
            relay_mode,
            machine = %machine,
            resource = provision_res
                .as_ref()
                .ok()
                .and_then(|items| items.first())
                .map(|r| r.id.as_str()),
            elapsed_ms = provision_ms,
            total_ms = create_started.elapsed().as_millis() as u64,
            outcome = if provision_res.is_ok() { "ok" } else { "error" },
            "sandbox cloud provision finished"
        );
        let log_complete = |outcome: &str,
                            resource: Option<&str>,
                            wait_online_ms: Option<u64>,
                            rollback: Option<Duration>| {
            tracing::info!(
                stage = "create_complete",
                provider = self.api.name(),
                family,
                relay_mode,
                machine = %machine,
                resource,
                pre_launch_ms,
                provision_ms,
                wait_online_ms,
                rollback_ms = rollback.map(|d| d.as_millis() as u64),
                total_ms = create_started.elapsed().as_millis() as u64,
                outcome,
                "sandbox create finished"
            );
        };
        let made = match provision_res {
            Ok(m) => m,
            Err(e) => {
                self.store.audit(audit::of_resource(
                    "resource_created",
                    &rec,
                    "user",
                    "failed",
                    &e.to_string(),
                ));
                if unallocated {
                    rec.extra.insert(
                        model::CREATE_ALLOCATION.into(),
                        model::ALLOCATION_UNALLOCATED.into(),
                    );
                    if !persisted_unallocated {
                        // Persist confirmed non-allocation before any rollback network await
                        // so task cancellation or restart cannot lose the refusal evidence.
                        let _ = self.store.record(rec.clone());
                    }
                }
                let rollback_started = tokio::time::Instant::now();
                let _ = self.rollback(&conn, &owner, &[rec], &machine).await;
                log_complete("error", None, None, Some(rollback_started.elapsed()));
                return Err(e);
            }
        };
        let pending_rec = rec.clone();
        let mut all = Vec::new();
        for (i, r) in made.into_iter().enumerate() {
            let mut r = if i == 0 {
                rec.id = r.id.clone();
                rec.state = r.state.clone();
                rec.extra.extend(r.extra.clone());
                rec.clone()
            } else {
                r
            };
            if r.provider == "aliyun-ecs"
                && r.resource_type == "instance"
                && !conn.account.trim().is_empty()
                && !r.extra.contains_key(model::RESOURCE_ACCOUNT)
            {
                r.extra
                    .insert(model::RESOURCE_ACCOUNT.into(), conn.account.trim().into());
            }
            all.push(r);
        }
        let concrete_ids = if all.is_empty() {
            rec.id.clone()
        } else {
            all.iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        let origin = format!(
            "allocated {} instance {} in region {} (account {})",
            self.api.name(),
            concrete_ids,
            rec.region,
            conn.account
        );
        let persisted = (|| -> std::io::Result<()> {
            for (i, r) in all.iter().enumerate() {
                if i == 0 && r.provider == "aliyun-ecs" && r.resource_type == "instance" {
                    self.store.upgrade_pending(&pending_rec, r.clone())?;
                } else {
                    self.store.record(r.clone())?;
                }
                self.store.audit(audit::of_resource(
                    "resource_created",
                    r,
                    "user",
                    "ok",
                    "the cloud created it",
                ));
            }
            Ok(())
        })();
        if let Err(e) = persisted {
            self.store.audit(audit::of_resource(
                "resource_created",
                &rec,
                "user",
                "failed",
                &format!("could not persist allocated resource {}: {e}", rec.id),
            ));
            self.rollback_allocated(&conn, &owner, &pending_rec, &all, &machine)
                .await;
            return Err(with_allocation_origin(Self::io(e), &origin));
        }
        let budget = spec.timeout.max(ONLINE_WAIT);
        let first_stopped_grace =
            allows_first_stopped_grace(self.api.name(), family, &rec.resource_type).then(|| {
                Arc::new(FirstStoppedGrace {
                    started: tokio::time::Instant::now(),
                    used: AtomicBool::new(false),
                })
            });
        let wait_started = tokio::time::Instant::now();
        let joined = conn_relay
            .wait_online(
                self.store.home().as_deref(),
                self.api.name(),
                &machine,
                static_env_token.as_deref(),
                budget,
                || self.alive(&conn, &rec, first_stopped_grace.clone()),
            )
            .await;
        let wait_online_ms = wait_started.elapsed().as_millis() as u64;
        if let Err(e) = joined {
            let outcome = match &e {
                Error::Timeout(_) => "timeout",
                _ => "error",
            };
            // The evidence first: the rollback deletes the machine and its
            // log with it.
            let owned_secrets = bootlog::collect_boot_log_secrets(
                &conn,
                &join,
                desktop_password.as_deref(),
                &guest_env,
                &provision.user_data,
            );
            let secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();
            let evidence = self
                .keep_boot_log(&conn, all.first().unwrap_or(&rec), &secrets)
                .await;
            let rollback_started = tokio::time::Instant::now();
            self.rollback_allocated(&conn, &owner, &pending_rec, &all, &machine)
                .await;
            log_complete(
                outcome,
                Some(&rec.id),
                Some(wait_online_ms),
                Some(rollback_started.elapsed()),
            );
            return Err(with_allocation_origin(with_evidence(e, evidence), &origin));
        }
        rec.state = "running".into();
        if let Err(e) = self.store.record(rec.clone()) {
            self.rollback_allocated(&conn, &owner, &pending_rec, &all, &machine)
                .await;
            return Err(with_allocation_origin(Self::io(e), &origin));
        }
        self.store.audit(audit::of_resource(
            "resource_confirmed",
            &rec,
            "user",
            "ok",
            "joined the relay",
        ));
        log_complete("ok", Some(&rec.id), Some(wait_online_ms), None);
        Ok(self.instance(&rec, Status::Running, &conn))
    }

    async fn get(&self, id: &str) -> Result<ProviderInstance> {
        let conn = self.connection()?;
        let rec = self
            .record_of(id)?
            .ok_or_else(|| Error::NotFound(format!("{}:{id}", self.api.name())))?;
        match self.api.describe(&conn, &rec).await? {
            Some((state, _)) => Ok(self.instance(&rec, status_of(&state), &conn)),
            None => Err(Error::NotFound(format!("{}:{id}", self.api.name()))),
        }
    }

    async fn list(&self) -> Result<Vec<ProviderInstance>> {
        let conn = self.connection()?;
        let owner = self.store.owner_id().map_err(Self::io)?;
        let records = self.store.resources().map_err(Self::io)?;
        Ok(self
            .api
            .list_owned(&conn, &owner)
            .await?
            .into_iter()
            .filter(|r| matches!(r.resource_type.as_str(), "instance" | "sandbox"))
            .map(|r| {
                let rec = records
                    .iter()
                    .find(|x| x.provider == r.provider && x.id == r.id)
                    .cloned()
                    .unwrap_or(r.clone());
                self.instance(&rec, status_of(&r.state), &conn)
            })
            .collect())
    }

    async fn delete(&self, id: &str) -> Result<()> {
        if id.trim().is_empty() {
            return Err(Error::InvalidArgument(format!(
                "{}: cannot delete resource with an empty ID",
                self.api.name()
            )));
        }
        let conn = self.connection()?;
        if self.api.name() == "aliyun-ecs" && conn.account.trim().is_empty() {
            return Err(Error::Cloud(
                "aliyun-ecs: connection has no bound account ID; refusing to delete or confirm absence"
                    .into(),
            ));
        }
        let owner = self.store.owner_id().map_err(Self::io)?;
        let (rec, recovered) = match self.record_of(id)? {
            Some(r) => (r, false),
            None => {
                if self.api.name() == "aliyun-ecs"
                    && let Some(provenance) = self
                        .store
                        .confirmed_deletion(self.api.name(), "instance", id, &conn)
                        .map_err(Self::io)?
                    && self.api.describe(&conn, &provenance).await?.is_none()
                {
                    return Ok(());
                }
                // Not recorded here: only a resource verified in this owner's
                // current region listing may be deleted. For Aliyun ECS, a miss
                // in a filtered listing alone cannot prove absence across
                // regions, accounts, or changed ownership tags.
                let listed = self.api.list_owned(&conn, &owner).await?;
                match listed.into_iter().find(|r| {
                    r.provider == self.api.name()
                        && matches!(r.resource_type.as_str(), "instance" | "sandbox")
                        && r.id == id
                }) {
                    Some(mut r) => {
                        if !r.machine.is_empty()
                            && !matches!(
                                self.store.local_sandbox_binds_machine(
                                    self.api.name(),
                                    &r.id,
                                    &r.machine,
                                ),
                                Ok(true)
                            )
                        {
                            r.extra.insert(
                                model::RELAY_MACHINE_SOURCE.into(),
                                model::RELAY_MACHINE_SOURCE_CLOUD_TAG.into(),
                            );
                        }
                        (r, true)
                    }
                    None if self.api.name() == "aliyun-ecs" => {
                        return Err(Error::Cloud(format!(
                            "{}: cannot confirm deletion of unrecorded {} {id} from the current {} ownership listing alone \
                             (it may exist in another region, under changed ownership tags, or in another account)",
                            self.api.name(),
                            match self.api.tier() {
                                Tier::Vm => "instance",
                                Tier::Sandbox => "sandbox",
                            },
                            if conn.region.is_empty() {
                                "connection"
                            } else {
                                conn.region.as_str()
                            }
                        )));
                    }
                    None => return Ok(()),
                }
            }
        };
        if let Err(e) = self.api.delete(&conn, &rec, &owner).await {
            if !self.refresh_record(&conn, &owner, &rec).await && recovered {
                let _ = self.store.record(rec.clone());
            }
            self.store.audit(audit::of_resource(
                "resource_deleted",
                &rec,
                "user",
                "failed",
                &e.to_string(),
            ));
            return Err(e);
        }
        self.store
            .mark_confirmed_deleted(&rec, &conn.account)
            .map_err(Self::io)?;
        self.store.forget(&rec).map_err(Self::io)?;
        self.store.audit(audit::of_resource(
            "resource_deleted",
            &rec,
            "user",
            "ok",
            "deleted with its sandbox",
        ));
        if !rec.machine.is_empty() {
            let trusted_binding = if !recovered && !rec.has_untrusted_relay_machine() {
                true
            } else {
                matches!(
                    self.store
                        .local_sandbox_binds_machine(self.api.name(), &rec.id, &rec.machine,),
                    Ok(true)
                )
            };
            if trusted_binding
                && matches!(
                    self.store.is_machine_in_use_excluding(
                        self.api.name(),
                        &rec.machine,
                        Some(&rec.id),
                    ),
                    Ok(false)
                )
            {
                self.forget_connection_machine(&conn, &rec.machine).await;
            }
        }
        Ok(())
    }

    fn endpoint(&self, instance: &ProviderInstance, _port: u16) -> Result<ServiceEndpoint> {
        let machine = instance
            .details
            .get(DETAIL_RELAY_MACHINE)
            .ok_or_else(|| Error::NotFound(format!("the relay computer of {}", instance.id)))?;
        let url = match self.connection() {
            Ok(conn) => self.connection_relay(&conn)?.machine_url(machine),
            Err(_) => self.relay.machine_url(machine),
        };
        Ok(ServiceEndpoint {
            url,
            headers: vec![],
        })
    }

    fn connect_options(
        &self,
        instance: &ProviderInstance,
        _port: u16,
    ) -> Option<Result<cua_spacesd_client::ConnectOptions>> {
        let machine = instance.details.get(DETAIL_RELAY_MACHINE)?;
        let conn = match self.connection() {
            Ok(c) => c,
            Err(_) => return Some(self.relay.connect_options(machine)),
        };
        let relay = match self.connection_relay(&conn) {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        };
        Some(relay.connect_options(self.store.home().as_deref(), self.api.name(), machine))
    }

    // A cloud VM stops (compute billing stops, its disk stays) and starts
    // again; a cloud sandbox platform (Modal) cannot.
    fn power(&self) -> Option<cua_sandbox_core::PowerControl> {
        (self.api.tier() == Tier::Vm).then_some(cua_sandbox_core::PowerControl::Stop)
    }

    async fn suspend(&self, id: &str) -> Result<()> {
        cua_sandbox_core::Provider::stop(self, id).await
    }

    async fn resume(&self, id: &str) -> Result<ProviderInstance> {
        cua_sandbox_core::Provider::start(self, id).await
    }

    async fn stop(&self, id: &str) -> Result<()> {
        let conn = self.connection()?;
        let owner = self.store.owner_id().map_err(Self::io)?;
        let mut rec = self
            .record_of(id)?
            .ok_or_else(|| Error::NotFound(format!("{}:{id}", self.api.name())))?;
        self.api.stop(&conn, &rec, &owner).await?;
        rec.state = "stopped".into();
        self.store.record(rec).map_err(Self::io)
    }

    async fn start(&self, id: &str) -> Result<ProviderInstance> {
        let conn = self.connection()?;
        let owner = self.store.owner_id().map_err(Self::io)?;
        let mut rec = self
            .record_of(id)?
            .ok_or_else(|| Error::NotFound(format!("{}:{id}", self.api.name())))?;
        self.api.start(&conn, &rec, &owner).await?;
        if !rec.machine.is_empty() {
            let relay = self.connection_relay(&conn)?;
            relay
                .wait_online(
                    self.store.home().as_deref(),
                    self.api.name(),
                    &rec.machine,
                    None,
                    ONLINE_WAIT,
                    || self.alive(&conn, &rec, None),
                )
                .await?;
        }
        rec.state = "running".into();
        self.store.record(rec.clone()).map_err(Self::io)?;
        Ok(self.instance(&rec, Status::Running, &conn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_and_states() {
        assert_eq!(family_of("ghcr.io/trycua/linux:24.04"), "linux");
        assert_eq!(family_of("ghcr.io/trycua/linux:24.04-slim"), "linux-slim");
        assert_eq!(family_of("ghcr.io/trycua/windows:2022"), "windows");
        assert_eq!(status_of("running"), Status::Running);
        assert_eq!(status_of("stopped"), Status::Suspended);
        assert_eq!(status_of("gone"), Status::Unknown("gone".into()));
        assert!(is_dead("terminated") && !is_dead("pending"));
    }
    #[test]
    fn allocation_origin_preserves_error_category_and_sources() {
        let err = with_allocation_origin(
            Error::InvalidArgument("bad relay URL".into()),
            "allocated aliyun-ecs instance i-test in region cn-hangzhou (account acct)",
        );
        assert!(
            matches!(&err, Error::InvalidArgument(m) if m.contains("bad relay URL") && m.contains("instance i-test")),
            "{err:?}"
        );

        let err = with_allocation_origin(
            Error::Io(std::io::Error::other("disk failed")),
            "allocated aliyun-ecs instance i-io in region cn-hangzhou (account acct)",
        );
        let Error::Io(io_err) = &err else {
            panic!("expected Error::Io, got {err:?}");
        };
        assert_eq!(io_err.kind(), std::io::ErrorKind::Other);
        assert!(
            io_err.to_string().contains("disk failed")
                && io_err.to_string().contains("instance i-io"),
            "{io_err}"
        );
        let source = std::error::Error::source(io_err)
            .expect("original io error remains in the source chain");
        assert_eq!(source.to_string(), "disk failed");
        assert!(source.downcast_ref::<std::io::Error>().is_some());
    }

    type DescribeOutcome = Result<Option<(String, BTreeMap<String, String>)>>;

    #[cfg_attr(not(feature = "aliyun-ecs"), allow(dead_code))]
    struct ScriptedDescribeApi {
        name: &'static str,
        outcomes: std::sync::Mutex<std::collections::VecDeque<DescribeOutcome>>,
        calls: std::sync::atomic::AtomicUsize,
        delete_outcomes: std::sync::Mutex<std::collections::VecDeque<Result<()>>>,
        delete_calls: std::sync::atomic::AtomicUsize,
    }

    #[cfg_attr(not(feature = "aliyun-ecs"), allow(dead_code))]
    impl ScriptedDescribeApi {
        fn new(name: &'static str, outcomes: Vec<DescribeOutcome>) -> Self {
            Self {
                name,
                outcomes: std::sync::Mutex::new(outcomes.into()),
                calls: std::sync::atomic::AtomicUsize::new(0),
                delete_outcomes: std::sync::Mutex::new(std::collections::VecDeque::new()),
                delete_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn with_delete_outcomes(name: &'static str, outcomes: Vec<Result<()>>) -> Self {
            let mut api = Self::new(name, vec![]);
            api.delete_outcomes = std::sync::Mutex::new(outcomes.into());
            api
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn delete_calls(&self) -> usize {
            self.delete_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl CloudApi for ScriptedDescribeApi {
        fn name(&self) -> &'static str {
            self.name
        }
        fn title(&self) -> &'static str {
            "Scripted"
        }
        fn tier(&self) -> model::Tier {
            model::Tier::Vm
        }
        fn arches(&self) -> Vec<&'static str> {
            vec!["amd64"]
        }
        fn detect(&self) -> cua_sandbox_core::byoc::CloudCredentials {
            Default::default()
        }
        fn resolve(&self, _t: &crate::api::Target) -> Result<Connection> {
            unimplemented!()
        }
        fn kinds(&self, _c: &Connection) -> Vec<cua_sandbox_core::byoc::CloudKind> {
            vec![]
        }
        async fn test(&self, _c: &Connection) -> crate::api::Tested {
            unimplemented!()
        }
        async fn provision(
            &self,
            _c: &Connection,
            _s: &model::ProvisionSpec,
        ) -> Result<Vec<Resource>> {
            unimplemented!()
        }
        async fn describe(
            &self,
            _c: &Connection,
            _r: &Resource,
        ) -> Result<Option<(String, BTreeMap<String, String>)>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted describe outcomes exhausted")
        }
        async fn stop(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
            Ok(())
        }
        async fn start(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
            Ok(())
        }
        async fn delete(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            self.delete_outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }
        async fn list_owned(&self, _c: &Connection, _o: &str) -> Result<Vec<Resource>> {
            Ok(vec![])
        }
    }

    fn state_ok(s: &str) -> Result<Option<(String, BTreeMap<String, String>)>> {
        Ok(Some((s.to_string(), BTreeMap::new())))
    }

    fn stopped_grace_err(id: &str) -> String {
        format!(
            "aliyun-ecs: instance {id} is stopped before its sandbox came online (its boot log is saved before cleanup)"
        )
    }

    fn test_sandboxes(api: Arc<dyn CloudApi>, home: &std::path::Path) -> CloudSandboxes {
        CloudSandboxes::new(
            api,
            Arc::new(Store::new(home)),
            RelayAccess::new(
                "http://127.0.0.1:1",
                Arc::new(cua_host::relay::StaticToken("tok".into())),
            ),
        )
    }

    fn test_instance(id: &str) -> Resource {
        Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "instance".into(),
            id: id.into(),
            name: id.into(),
            region: "cn-hangzhou".into(),
            state: "running".into(),
            machine: "m-test".into(),
            ..Default::default()
        }
    }

    fn new_grace() -> Arc<FirstStoppedGrace> {
        Arc::new(FirstStoppedGrace {
            started: tokio::time::Instant::now(),
            used: AtomicBool::new(false),
        })
    }

    #[tokio::test]
    async fn first_stopped_grace_consumed_only_by_first_observed_stopped() {
        let home = tempfile::tempdir().unwrap();

        // Pending -> error -> Pending -> Stopped -> Running: the single grace
        // survives every non-Stopped observation and defers the first Stopped.
        let grace = new_grace();
        let api = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![
                state_ok("pending"),
                Err(Error::Cloud("transient describe 503".into())),
                state_ok("pending"),
                state_ok("stopped"),
                state_ok("running"),
            ],
        ));
        let sb = test_sandboxes(api.clone(), home.path());
        let conn = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            ..Default::default()
        };
        let r = test_instance("i-grace");
        for expected_used in [false, false, false, true, true] {
            sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
            assert_eq!(
                grace.used.load(Ordering::Relaxed),
                expected_used,
                "unexpected grace consumption after call {}",
                api.calls()
            );
        }
        assert_eq!(api.calls(), 5);

        // Pending -> Stopped -> Running directly.
        let grace2 = new_grace();
        let api2 = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![
                state_ok("pending"),
                state_ok("stopped"),
                state_ok("running"),
            ],
        ));
        let sb2 = test_sandboxes(api2, home.path());
        sb2.alive(&conn, &r, Some(grace2.clone())).await.unwrap();
        assert!(!grace2.used.load(Ordering::Relaxed));
        sb2.alive(&conn, &r, Some(grace2.clone())).await.unwrap();
        assert!(grace2.used.load(Ordering::Relaxed));
        sb2.alive(&conn, &r, Some(grace2.clone())).await.unwrap();

        // Stopped -> Running -> Stopped: grace is not re-armed after recovery.
        let grace3 = new_grace();
        let api3 = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![
                state_ok("stopped"),
                state_ok("running"),
                state_ok("stopped"),
            ],
        ));
        let sb3 = test_sandboxes(api3, home.path());
        sb3.alive(&conn, &r, Some(grace3.clone())).await.unwrap();
        sb3.alive(&conn, &r, Some(grace3.clone())).await.unwrap();
        let err = sb3
            .alive(&conn, &r, Some(grace3.clone()))
            .await
            .unwrap_err();
        let Error::Cloud(m) = &err else {
            panic!("expected Error::Cloud, got {err:?}")
        };
        assert_eq!(m, &stopped_grace_err("i-grace"));
    }

    #[tokio::test]
    async fn persistent_stopped_fails_on_second_stopped_and_disabled_grace_is_immediate() {
        let home = tempfile::tempdir().unwrap();
        let grace = new_grace();
        let api = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![
                state_ok("pending"),
                Err(Error::Cloud("transient describe timeout".into())),
                state_ok("stopped"),
                state_ok("stopped"),
            ],
        ));
        let sb = test_sandboxes(api.clone(), home.path());
        let conn = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            ..Default::default()
        };
        let r = test_instance("i-grace");
        sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
        sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
        assert!(!grace.used.load(Ordering::Relaxed));
        sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
        assert!(grace.used.load(Ordering::Relaxed));
        let err = sb.alive(&conn, &r, Some(grace.clone())).await.unwrap_err();
        let Error::Cloud(m) = &err else {
            panic!("expected Error::Cloud, got {err:?}")
        };
        assert_eq!(m, &stopped_grace_err("i-grace"));

        // No grace (start path, or non-eligible family/provider): immediate Stopped refusal.
        let api_no = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![state_ok("stopped")],
        ));
        let sb_no = test_sandboxes(api_no, home.path());
        let err = sb_no.alive(&conn, &r, None).await.unwrap_err();
        let Error::Cloud(m) = &err else {
            panic!("expected Error::Cloud, got {err:?}")
        };
        assert_eq!(m, &stopped_grace_err("i-grace"));

        // Non-Stopped terminal states and disappearance are never deferred by grace.
        let grace_term = new_grace();
        let api_term = Arc::new(ScriptedDescribeApi::new(
            "aliyun-ecs",
            vec![state_ok("terminated"), Ok(None)],
        ));
        let sb_term = test_sandboxes(api_term, home.path());
        let err = sb_term
            .alive(&conn, &r, Some(grace_term.clone()))
            .await
            .unwrap_err();
        let Error::Cloud(m) = &err else {
            panic!("expected Error::Cloud, got {err:?}")
        };
        assert_eq!(
            m,
            "aliyun-ecs: instance i-grace is terminated before its sandbox came online (its boot log is saved before cleanup)"
        );
        let err = sb_term
            .alive(&conn, &r, Some(grace_term.clone()))
            .await
            .unwrap_err();
        let Error::Cloud(m) = &err else {
            panic!("expected Error::Cloud, got {err:?}")
        };
        assert_eq!(
            m,
            "aliyun-ecs: instance i-grace is gone before its sandbox came online"
        );
        assert!(!grace_term.used.load(Ordering::Relaxed));

        assert!(allows_first_stopped_grace(
            "aliyun-ecs",
            "windows",
            "instance"
        ));
        assert!(!allows_first_stopped_grace(
            "aliyun-ecs",
            "linux",
            "instance"
        ));
        assert!(!allows_first_stopped_grace(
            "aliyun-ecs",
            "windows",
            "sandbox"
        ));
        assert!(!allows_first_stopped_grace("aws", "windows", "instance"));
    }

    #[tokio::test]
    async fn account_and_static_relay_connections_share_deliberate_grace_semantics() {
        use crate::relay::ConnectionRelay;

        let relay_srv = cua_host::testing::FakeRelay::start().await;
        relay_srv.add_account("acct-tok", "user-1", Some("ada@example.com"));
        let relay_access = RelayAccess::new(
            relay_srv.url.clone(),
            Arc::new(cua_host::relay::StaticToken("acct-tok".into())),
        );
        let acct_conn = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            account: "acct-1".into(),
            ..Default::default()
        };
        assert!(!acct_conn.is_static_relay());
        assert!(matches!(
            ConnectionRelay::for_connection(&acct_conn, &relay_access).unwrap(),
            ConnectionRelay::Account(_)
        ));

        // Account relay readiness is never relaxed by instance grace: once the relay
        // reports online, wait_online completes on poll 1 without running alive at all.
        let mid = "m-acct-grace";
        relay_access.register(mid, "test-vm").await.unwrap();
        assert_eq!(relay_access.online(mid).await.unwrap(), Some(false));
        relay_srv.set_online(mid, true, "0.16.5");
        assert_eq!(relay_access.online(mid).await.unwrap(), Some(true));
        let grace_online = new_grace();
        let home0 = tempfile::tempdir().unwrap();
        let sb0 = test_sandboxes(
            Arc::new(ScriptedDescribeApi::new("aliyun-ecs", vec![])),
            home0.path(),
        );
        ConnectionRelay::for_connection(&acct_conn, &relay_access)
            .unwrap()
            .wait_online(
                None,
                "aliyun-ecs",
                mid,
                None,
                Duration::from_secs(30),
                || {
                    let sb = &sb0;
                    let conn = &acct_conn;
                    let r = test_instance("i-acct");
                    let grace = grace_online.clone();
                    async move { sb.alive(conn, &r, Some(grace)).await }
                },
            )
            .await
            .unwrap();
        assert!(!grace_online.used.load(Ordering::Relaxed));

        let home = tempfile::tempdir().unwrap();
        let r = test_instance("i-acct");

        // Both Account and Static connections apply the identical alive grace state
        // machine: Pending and transient errors do not consume it; the first Stopped
        // is deferred once; a later Stopped fails with the exact refusal error.
        for relay_mode in [None, Some(cua_sandbox_core::byoc::RelayMode::Static)] {
            let mut conn = acct_conn.clone();
            conn.relay_mode = relay_mode;
            if relay_mode.is_some() {
                assert!(conn.is_static_relay());
            } else {
                assert!(!conn.is_static_relay());
            }

            let grace = new_grace();
            let api = Arc::new(ScriptedDescribeApi::new(
                "aliyun-ecs",
                vec![
                    state_ok("pending"),
                    Err(Error::Cloud("transient describe 503".into())),
                    state_ok("stopped"),
                    state_ok("running"),
                ],
            ));
            let sb = test_sandboxes(api, home.path());
            sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
            assert!(!grace.used.load(Ordering::Relaxed));
            sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
            assert!(!grace.used.load(Ordering::Relaxed));
            sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();
            assert!(grace.used.load(Ordering::Relaxed));
            sb.alive(&conn, &r, Some(grace.clone())).await.unwrap();

            let grace2 = new_grace();
            let api2 = Arc::new(ScriptedDescribeApi::new(
                "aliyun-ecs",
                vec![
                    state_ok("pending"),
                    state_ok("stopped"),
                    state_ok("stopped"),
                ],
            ));
            let sb2 = test_sandboxes(api2, home.path());
            sb2.alive(&conn, &r, Some(grace2.clone())).await.unwrap();
            sb2.alive(&conn, &r, Some(grace2.clone())).await.unwrap();
            let err = sb2
                .alive(&conn, &r, Some(grace2.clone()))
                .await
                .unwrap_err();
            let Error::Cloud(m) = &err else {
                panic!("expected Error::Cloud, got {err:?}");
            };
            assert_eq!(m, &stopped_grace_err("i-acct"));
        }
    }

    #[cfg(feature = "aliyun-ecs")]
    fn initializing_delete_error() -> Error {
        Error::Cloud(
            "aliyun-ecs: DeleteInstance: IncorrectInstanceStatus.Initializing: instance is initializing"
                .into(),
        )
    }

    #[cfg(feature = "aliyun-ecs")]
    #[tokio::test(start_paused = true)]
    async fn rollback_retries_only_initializing_and_keeps_static_identity_until_deleted() {
        let conn = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            extras: crate::model::ConnectionExtras {
                relay_url: Some("http://127.0.0.1:1".into()),
                relay_mode: Some(cua_sandbox_core::byoc::RelayMode::Static),
                ..Default::default()
            },
            ..Default::default()
        };

        // Initializing once, then confirmed deletion: retry once and clean up both
        // the exact instance record and its Static Relay connection identity.
        let home = tempfile::tempdir().unwrap();
        let api = Arc::new(ScriptedDescribeApi::with_delete_outcomes(
            "aliyun-ecs",
            vec![Err(initializing_delete_error()), Ok(())],
        ));
        let sb = test_sandboxes(api.clone(), home.path());
        let r = test_instance("i-transient");
        sb.store.record(r.clone()).unwrap();
        crate::relay::save_env_token(
            Some(home.path()),
            "aliyun-ecs",
            &r.machine,
            "transient-env-secret",
        )
        .unwrap();
        assert!(sb.rollback(&conn, "owner", &[r], "m-test").await);
        assert_eq!(api.delete_calls(), 2);
        assert!(sb.store.resources().unwrap().is_empty());
        assert!(
            crate::relay::load_env_token(Some(home.path()), "aliyun-ecs", "m-test")
                .unwrap()
                .is_none(),
            "confirmed rollback deletion must remove Static Relay env_token"
        );

        // Persistent Initializing exhausts the existing three-retry budget. The
        // failed-create record and connection identity remain for a later sweep.
        let home = tempfile::tempdir().unwrap();
        let api = Arc::new(ScriptedDescribeApi::with_delete_outcomes(
            "aliyun-ecs",
            (0..4).map(|_| Err(initializing_delete_error())).collect(),
        ));
        let sb = test_sandboxes(api.clone(), home.path());
        let r = test_instance("i-persistent");
        sb.store.record(r.clone()).unwrap();
        crate::relay::save_env_token(
            Some(home.path()),
            "aliyun-ecs",
            &r.machine,
            "persistent-env-secret",
        )
        .unwrap();
        assert!(
            sb.rollback(&conn, "owner", std::slice::from_ref(&r), "m-test")
                .await
        );
        assert_eq!(api.delete_calls(), 4);
        let retained = sb.store.resources().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, r.id);
        assert_eq!(retained[0].state, "failed");
        assert_eq!(
            crate::relay::load_env_token(Some(home.path()), "aliyun-ecs", "m-test").unwrap(),
            Some("persistent-env-secret".into()),
            "unverified rollback deletion must retain Static Relay env_token"
        );

        // A different IncorrectInstanceStatus code is not Initializing and is
        // never retried; its Static Relay identity is retained as well.
        let home = tempfile::tempdir().unwrap();
        let api = Arc::new(ScriptedDescribeApi::with_delete_outcomes(
            "aliyun-ecs",
            vec![Err(Error::Cloud(
                "aliyun-ecs: DeleteInstance: IncorrectInstanceStatus: wrong state".into(),
            ))],
        ));
        let sb = test_sandboxes(api.clone(), home.path());
        crate::relay::save_env_token(
            Some(home.path()),
            "aliyun-ecs",
            "m-test",
            "nonretryable-env-secret",
        )
        .unwrap();
        assert!(
            sb.rollback(&conn, "owner", &[test_instance("i-final")], "m-test")
                .await
        );
        assert_eq!(api.delete_calls(), 1);
        assert_eq!(
            crate::relay::load_env_token(Some(home.path()), "aliyun-ecs", "m-test").unwrap(),
            Some("nonretryable-env-secret".into())
        );
    }
}
