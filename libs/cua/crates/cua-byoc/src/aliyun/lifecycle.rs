// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Instance lifecycle operations (`describe`, `stop`, `start`, `delete`,
//! `list_owned`, `boot_log`) for `aliyun-ecs`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use base64::Engine as _;
use cua_sandbox_core::Error;

use super::AliyunEcs;
use super::client::{
    ApiBody, ECS_API_VERSION, STS_API_VERSION, api_error_code_message, instance_page,
    is_instance_not_found, map_api_error, state_of,
};
use super::existing_vpc;
use super::net;
use crate::api::{PendingVerification, Result, SweepDelete};
use crate::model::{self, Connection, Resource, tag};
use crate::provider::detail;

pub(crate) const DECOMMISSIONED_TAG_KEY: &str = "cua-decommissioned";

// ecs-v1 consumes its handoff once. A power cycle retains that record but
// loses its process. Deletion still uses stop_owned_instance directly.
fn require_restartable(r: &Resource) -> Result<()> {
    if r.extra.get(detail::WINDOWS_BOOTSTRAP).map(String::as_str)
        == Some(super::image::BOOTSTRAP_ECS_V1)
    {
        return Err(Error::Unsupported {
            provider: cua_sandbox_core::ProviderKind::Contrib,
            op: "aliyun-ecs Windows ecs-v1 cannot resume after a stop. Create a new sandbox or use a standard image for suspend and resume".into(),
        });
    }
    Ok(())
}

fn is_permission_denied(code: &str) -> bool {
    matches!(
        code,
        "Forbidden.RAM" | "Forbidden.Unauthorized" | "UnauthorizedOperation" | "NoPermission"
    )
}

fn matches_expected_request(cand: &Resource, expected_request: Option<&str>) -> bool {
    expected_request.is_some_and(|req| cand.create_request_id() == Some(req))
}

pub(crate) fn require_non_empty_id(r: &Resource, verb: &str) -> Result<()> {
    if r.id.trim().is_empty() {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: {verb} requires one non-empty {} ID",
            r.resource_type
        )));
    }
    Ok(())
}

pub(crate) fn effective_region<'a>(conn: &'a Connection, r: &'a Resource) -> &'a str {
    if r.region.trim().is_empty() {
        conn.region.trim()
    } else {
        r.region.trim()
    }
}

fn require_instance_region(r: &Resource) -> Result<&str> {
    let region = r.region.trim();
    if region.is_empty() {
        return Err(Error::Cloud(format!(
            "aliyun-ecs: instance {} has no recorded origin region; refusing to fall back to the connection region",
            if r.id.is_empty() {
                r.name.as_str()
            } else {
                r.id.as_str()
            }
        )));
    }
    Ok(region)
}

/// Normalizes Alibaba Cloud ECS ISO-8601 timestamps into RFC3339 strings
/// accepted by [`humantime::parse_rfc3339`], expanding ECS `DescribeInstances`
/// minute-precision `YYYY-MM-DDTHH:MMZ` (17 chars) to `YYYY-MM-DDTHH:MM:00Z`.
pub(crate) fn normalize_aliyun_iso8601(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() == 17 && s.is_ascii() && s.as_bytes()[10] == b'T' && s.ends_with('Z') {
        Some(format!("{}:00Z", &s[..16]))
    } else {
        Some(s.to_string())
    }
}

fn parse_auto_release_secs(inst: &serde_json::Value) -> Option<u64> {
    inst["AutoReleaseTime"]
        .as_str()
        .and_then(normalize_aliyun_iso8601)
        .and_then(|s| humantime::parse_rfc3339(&s).ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

pub(super) struct InstanceDescription {
    pub(super) state: String,
    pub(super) tags: BTreeMap<String, String>,
    pub(super) cloud_auto_release: Option<u64>,
    pub(super) cloud_image_id: Option<String>,
    pub(super) stopped_mode: Option<String>,
}

impl AliyunEcs {
    pub(crate) async fn with_verified_account<T, F, Fut>(
        &self,
        conn: &Connection,
        resource: Option<&Resource>,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.with_pinned_credentials(self.profile_hint(conn), async move {
            let verified = self.verify_caller_account(conn, resource).await?;
            f(verified).await
        })
        .await
    }

    pub(crate) async fn verify_caller_account(
        &self,
        conn: &Connection,
        resource: Option<&Resource>,
    ) -> Result<String> {
        let conn_account = conn.account.trim();
        let conn_account = (!conn_account.is_empty()).then_some(conn_account);
        let rec_account = resource.and_then(Resource::account_id);
        let expected = match (rec_account, conn_account) {
            (Some(rec_acc), Some(conn_acc)) if rec_acc != conn_acc => {
                let target = resource.map_or("", |r| {
                    if r.id.is_empty() {
                        r.name.as_str()
                    } else {
                        r.id.as_str()
                    }
                });
                return Err(Error::Cloud(format!(
                    "aliyun-ecs: resource {target} belongs to account {rec_acc}, but connection is bound to account {conn_acc}"
                )));
            }
            (Some(acc), _) | (None, Some(acc)) => Some(acc),
            (None, None) => None,
        };
        let profile_hint = self.profile_hint(conn);
        let identity = self
            .call_ok(
                &self.sts_endpoint,
                "GET",
                "GetCallerIdentity",
                STS_API_VERSION,
                &[],
                profile_hint,
            )
            .await?;
        let actual = identity["AccountId"]
            .as_str()
            .map(str::trim)
            .unwrap_or_default();
        if actual.is_empty() {
            return Err(Error::Cloud(
                "aliyun-ecs: sts:GetCallerIdentity returned an empty AccountId".into(),
            ));
        }
        if let Some(expected) = expected
            && actual != expected
        {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: active credentials belong to account {actual}, expected {expected}"
            )));
        }
        Ok(actual.to_string())
    }

    pub(super) async fn describe_instance_in_region(
        &self,
        conn: &Connection,
        id: &str,
        region: &str,
    ) -> Result<Option<InstanceDescription>> {
        let profile_hint = self.profile_hint(conn);
        let ids_json = serde_json::to_string(&[id]).unwrap_or_default();
        let v = self
            .call_ok(
                &self.ecs_endpoint(region),
                "GET",
                "DescribeInstances",
                ECS_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("InstanceIds".into(), ids_json),
                ],
                profile_hint,
            )
            .await?;
        let (rows, total) = instance_page(&v)?;
        // An exact ID lookup fits on one page. An empty page alone cannot prove absence.
        if total != rows.len() as u64 {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: DescribeInstances for {id} expected TotalCount to match {} rows",
                rows.len()
            )));
        }
        let inst = match rows {
            [] => return Ok(None),
            [inst] if inst["InstanceId"].as_str() == Some(id) => inst,
            [inst] => {
                return Err(Error::Cloud(format!(
                    "aliyun-ecs: DescribeInstances for {id} returned instance {:?}",
                    inst["InstanceId"].as_str().unwrap_or_default()
                )));
            }
            _ => {
                return Err(Error::Cloud(format!(
                    "aliyun-ecs: DescribeInstances for {id} returned {} instances",
                    rows.len()
                )));
            }
        };
        let row_region = inst["RegionId"].as_str().map(str::trim).unwrap_or_default();
        if !row_region.is_empty() && row_region != region {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: DescribeInstances for {id} in {region} returned instance in contradictory region {row_region}"
            )));
        }
        let cloud_image_id = inst["ImageId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let stopped_mode = inst["StoppedMode"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Some(InstanceDescription {
            state: state_of(inst["Status"].as_str().unwrap_or("")),
            tags: net::tags_of(inst),
            cloud_auto_release: parse_auto_release_secs(inst),
            cloud_image_id,
            stopped_mode,
        }))
    }

    pub(super) async fn describe_instance_raw(
        &self,
        conn: &Connection,
        r: &Resource,
    ) -> Result<Option<InstanceDescription>> {
        if r.id.trim().is_empty() || r.resource_type != "instance" {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: DescribeInstances requires one non-empty instance ID, got {} {:?}",
                r.resource_type, r.id
            )));
        }
        let region = require_instance_region(r)?;
        self.describe_instance_in_region(conn, &r.id, region).await
    }

    fn refuse_unowned(verb: &str, r: &Resource, owner: &str) -> Error {
        Error::Cloud(format!(
            "aliyun-ecs: refusing to {verb} {} {} (it does not carry {}=true and {}={})",
            r.resource_type,
            r.id,
            tag::MANAGED,
            tag::OWNER,
            model::label_value(owner)
        ))
    }

    async fn reject_non_instance_stop_start(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
        verb: &str,
    ) -> Result<()> {
        if net::is_network_type(&r.resource_type) {
            let Some((_, tags)) = self.describe_resource(conn, r).await? else {
                return Err(Error::NotFound(format!(
                    "aliyun-ecs {} {}",
                    r.resource_type, r.id
                )));
            };
            if !model::is_ours(&tags, owner) {
                return Err(Self::refuse_unowned(verb, r, owner));
            }
        }
        Err(Error::InvalidArgument(format!(
            "aliyun-ecs: cannot {verb} {}",
            r.resource_type
        )))
    }

    async fn inspect_owned_instance(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
        verb: &str,
    ) -> Result<Option<InstanceDescription>> {
        let Some(described) = self.describe_instance_raw(conn, r).await? else {
            return Ok(None);
        };
        Self::check_ownership(&described, r, owner, verb)?;
        Ok(Some(described))
    }

    fn check_ownership(
        described: &InstanceDescription,
        r: &Resource,
        owner: &str,
        verb: &str,
    ) -> Result<()> {
        if !model::is_ours(&described.tags, owner) {
            return Err(Self::refuse_unowned(verb, r, owner));
        }
        if r.failed_create_request_conflicts(&described.tags) {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: refusing to {verb} instance {} (creation request tag does not match)",
                r.id
            )));
        }
        if let Some(expected_machine) = r.machine_id() {
            let actual_machine = described
                .tags
                .get(tag::MACHINE)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(actual) = actual_machine
                && actual != expected_machine
            {
                return Err(Error::Cloud(format!(
                    "aliyun-ecs: refusing to {verb} instance {} (recorded machine ID {expected_machine} conflicts with cloud tag {actual})",
                    r.id
                )));
            }
        }
        Ok(())
    }

    async fn stop_owned_instance(
        &self,
        conn: &Connection,
        r: &Resource,
        initial_state: &str,
        force: bool,
    ) -> Result<()> {
        let mut state = initial_state.to_string();
        if matches!(state.as_str(), "stopped" | "terminated" | "deleted") {
            return Ok(());
        }
        if force && state == "pending" {
            for _ in 0..30 {
                tokio::time::sleep(self.poll_interval()).await;
                match self
                    .describe_instance_raw(conn, r)
                    .await?
                    .map(|d| d.state)
                    .as_deref()
                {
                    Some("pending") => {}
                    Some("stopped" | "terminated" | "deleted") | None => return Ok(()),
                    Some(next) => {
                        state = next.to_string();
                        break;
                    }
                }
            }
        }
        if matches!(state.as_str(), "stopped" | "terminated" | "deleted") {
            return Ok(());
        }
        let region = require_instance_region(r)?;
        let profile_hint = self.profile_hint(conn);
        if state != "stopping" {
            let mut params = vec![
                ("InstanceId".into(), r.id.clone()),
                ("StoppedMode".into(), "StopCharging".into()),
            ];
            if force {
                params.push(("ForceStop".into(), "true".into()));
            }
            let (s_status, s_body) = self
                .call_raw(
                    &self.ecs_endpoint(region),
                    "POST",
                    "StopInstance",
                    ECS_API_VERSION,
                    &params,
                    profile_hint,
                )
                .await?;
            if !s_status.is_success() {
                let s_code = match &s_body {
                    ApiBody::Json(v) => api_error_code_message(v).0,
                    ApiBody::Text(_) => "",
                };
                if is_instance_not_found(s_code) {
                    return Ok(());
                }
                if !(force && s_code == "IncorrectInstanceStatus") {
                    return Err(map_api_error(
                        "StopInstance",
                        ECS_API_VERSION,
                        s_status,
                        &s_body,
                    ));
                }
            }
        }
        for _ in 0..60 {
            match self
                .describe_instance_raw(conn, r)
                .await?
                .map(|d| d.state)
                .as_deref()
            {
                Some("stopped" | "terminated" | "deleted") | None => return Ok(()),
                _ => tokio::time::sleep(self.poll_interval()).await,
            }
        }
        Err(Error::Timeout(format!(
            "aliyun-ecs: instance {} did not reach Stopped state",
            r.id
        )))
    }

    async fn verify_absent_in_conn_region(
        &self,
        conn: &Connection,
        id: &str,
        rec_region: &str,
    ) -> Result<()> {
        let conn_region = conn.region.trim();
        if !conn_region.is_empty()
            && conn_region != rec_region
            && let Some(other) = self
                .describe_instance_in_region(conn, id, conn_region)
                .await?
        {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: instance {id} is recorded in {rec_region}, but exists in connection region {conn_region} as {}; refusing to confirm absence or delete",
                other.state
            )));
        }
        Ok(())
    }

    pub(crate) async fn describe_resource(
        &self,
        conn: &Connection,
        r: &Resource,
    ) -> Result<Option<(String, BTreeMap<String, String>)>> {
        require_non_empty_id(r, "describe")?;
        self.with_verified_account(conn, Some(r), |_| async move {
            if net::is_network_type(&r.resource_type) {
                return net::describe_part(self, conn, r).await;
            }
            let region = require_instance_region(r)?;
            if let Some(described) = self
                .describe_instance_in_region(conn, &r.id, region)
                .await?
            {
                return Ok(Some((described.state, described.tags)));
            }
            self.verify_absent_in_conn_region(conn, &r.id, region)
                .await?;
            Ok(None)
        })
        .await
    }

    pub(crate) async fn stop_resource(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
    ) -> Result<()> {
        if r.resource_type != "instance" {
            return self
                .reject_non_instance_stop_start(conn, r, owner, "stop")
                .await;
        }
        require_non_empty_id(r, "stop")?;
        self.with_verified_account(conn, Some(r), |_| async move {
            let Some(owned) = self.inspect_owned_instance(conn, r, owner, "stop").await? else {
                return Err(Error::NotFound(format!("aliyun-ecs instance {}", r.id)));
            };
            if matches!(owned.state.as_str(), "terminated" | "deleted") {
                return Err(Error::NotFound(format!("aliyun-ecs instance {}", r.id)));
            }
            require_restartable(r)?;
            self.stop_owned_instance(conn, r, &owned.state, false).await
        })
        .await
    }

    pub(crate) async fn start_resource(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
    ) -> Result<()> {
        if r.resource_type != "instance" {
            return self
                .reject_non_instance_stop_start(conn, r, owner, "start")
                .await;
        }
        require_non_empty_id(r, "start")?;
        self.with_verified_account(conn, Some(r), |_| async move {
            let Some(owned) = self.inspect_owned_instance(conn, r, owner, "start").await? else {
                return Err(Error::NotFound(format!("aliyun-ecs instance {}", r.id)));
            };
            if matches!(owned.state.as_str(), "terminated" | "deleted") {
                return Err(Error::NotFound(format!("aliyun-ecs instance {}", r.id)));
            }
            let state = owned.state;
            if state == "running" {
                return Ok(());
            }
            require_restartable(r)?;
            if state == "stopping" {
                for _ in 0..60 {
                    match self
                        .describe_instance_raw(conn, r)
                        .await?
                        .map(|d| d.state)
                        .as_deref()
                    {
                        Some("stopping") => tokio::time::sleep(self.poll_interval()).await,
                        _ => break,
                    }
                }
            }
            let region = require_instance_region(r)?;
            let profile_hint = self.profile_hint(conn);
            self.call_ok(
                &self.ecs_endpoint(region),
                "POST",
                "StartInstance",
                ECS_API_VERSION,
                &[("InstanceId".into(), r.id.clone())],
                profile_hint,
            )
            .await?;
            Ok(())
        })
        .await
    }

    async fn decommissioned_outcome(
        &self,
        conn: &Connection,
        r: &Resource,
        denial: &str,
    ) -> Result<SweepDelete> {
        let Some(current) = self.describe_instance_raw(conn, r).await? else {
            return Ok(SweepDelete::Deleted);
        };
        if current.state != "stopped" || current.stopped_mode.as_deref() != Some("StopCharging") {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: {denial}; instance {} remains visible as {} with StoppedMode={}",
                r.id,
                current.state,
                current.stopped_mode.as_deref().unwrap_or("unknown")
            )));
        }
        let Some(auto_release) = current.cloud_auto_release else {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: {denial}; stopped instance {} has no valid AutoReleaseTime",
                r.id
            )));
        };
        let auto_release = model::rfc3339(auto_release);
        Ok(SweepDelete::Held {
            reason: format!(
                "{denial}; instance remains stopped with StopCharging and AutoReleaseTime ({auto_release})"
            ),
        })
    }

    // ECS accepts whole minutes at least 30 minutes in the future. Never
    // postpone a release that is already closer than this safety margin.
    async fn tighten_auto_release(
        &self,
        conn: &Connection,
        r: &Resource,
        owned: &InstanceDescription,
    ) -> Result<()> {
        let region = require_instance_region(r)?;
        let deadline = model::now() + 32 * 60;
        if owned.cloud_auto_release.is_none_or(|ts| ts > deadline) {
            let release_ts = (deadline / 60) * 60;
            let release_time = model::rfc3339(release_ts);
            let (m_status, m_body) = self
                .call_raw(
                    &self.ecs_endpoint(region),
                    "POST",
                    "ModifyInstanceAutoReleaseTime",
                    ECS_API_VERSION,
                    &[
                        ("RegionId".into(), region.to_string()),
                        ("InstanceId".into(), r.id.clone()),
                        ("AutoReleaseTime".into(), release_time),
                    ],
                    self.profile_hint(conn),
                )
                .await?;
            if !m_status.is_success() {
                let m_code = match &m_body {
                    ApiBody::Json(v) => api_error_code_message(v).0,
                    ApiBody::Text(_) => "",
                };
                if is_instance_not_found(m_code) {
                    // The fresh exact describe below decides whether it is absent.
                } else if is_permission_denied(m_code)
                    && let Some(existing_ts) = owned.cloud_auto_release
                {
                    tracing::warn!(
                        instance_id = %r.id,
                        auto_release = existing_ts,
                        "ecs:ModifyInstanceAutoReleaseTime denied, relying on existing AutoReleaseTime"
                    );
                } else {
                    return Err(map_api_error(
                        "ModifyInstanceAutoReleaseTime",
                        ECS_API_VERSION,
                        m_status,
                        &m_body,
                    ));
                }
            }
        }
        Ok(())
    }

    async fn decommission_without_delete(
        &self,
        conn: &Connection,
        r: &Resource,
        owned: &InstanceDescription,
        denial: &str,
    ) -> Result<SweepDelete> {
        self.stop_owned_instance(conn, r, &owned.state, true)
            .await?;
        self.tighten_auto_release(conn, r, owned).await?;
        let region = effective_region(conn, r);
        let profile_hint = self.profile_hint(conn);
        let ecs_ep = self.ecs_endpoint(region);
        match self
            .call_raw(
                &ecs_ep,
                "POST",
                "TagResources",
                ECS_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("ResourceType".into(), "instance".into()),
                    ("ResourceId.1".into(), r.id.clone()),
                    ("Tag.1.Key".into(), tag::MANAGED.into()),
                    ("Tag.1.Value".into(), "true".into()),
                    ("Tag.2.Key".into(), DECOMMISSIONED_TAG_KEY.into()),
                    ("Tag.2.Value".into(), "true".into()),
                ],
                profile_hint,
            )
            .await
        {
            Ok((t_status, _)) if t_status.is_success() => {}
            Ok((t_status, t_body)) => {
                let err = map_api_error("TagResources", ECS_API_VERSION, t_status, &t_body);
                tracing::warn!(
                    instance_id = %r.id,
                    "failed to tag {DECOMMISSIONED_TAG_KEY}=true after StopCharging fallback: {err}"
                );
            }
            Err(e) => {
                tracing::warn!(
                    instance_id = %r.id,
                    "failed to tag {DECOMMISSIONED_TAG_KEY}=true after StopCharging fallback: {e}"
                );
            }
        }
        self.decommissioned_outcome(conn, r, denial).await
    }

    pub(crate) async fn delete_resource(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
    ) -> Result<()> {
        match self.delete_resource_in_sweep(conn, r, owner).await? {
            SweepDelete::Deleted => Ok(()),
            SweepDelete::Held { reason } => Err(net::held_delete_error(r, &reason)),
        }
    }

    pub(crate) async fn delete_resource_in_sweep(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
    ) -> Result<SweepDelete> {
        existing_vpc::guard_user_network_untouched(conn, r)?;
        require_non_empty_id(r, "delete")?;
        if net::is_network_type(&r.resource_type) {
            return self
                .with_verified_account(conn, Some(r), |_| async move {
                    net::delete_part_owned(self, conn, r, Some(owner)).await
                })
                .await;
        }
        if r.resource_type != "instance" {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: cannot delete {}",
                r.resource_type
            )));
        }
        let region = require_instance_region(r)?;
        self.with_verified_account(conn, Some(r), |_| async move {
            let Some(owned) = self
                .inspect_owned_instance(conn, r, owner, "delete")
                .await?
            else {
                self.verify_absent_in_conn_region(conn, &r.id, region)
                    .await?;
                // Without a bound origin account on the record, an empty lookup in
                // the active account cannot prove the instance does not still run
                // in another account.
                if r.account_id().is_none() {
                    return Err(Error::Cloud(format!(
                        "aliyun-ecs: instance {} has no bound origin account and was not found in the active account; cannot confirm absence across accounts",
                        r.id
                    )));
                }
                return Ok(SweepDelete::Deleted);
            };
            if owned.tags.get(DECOMMISSIONED_TAG_KEY).map(String::as_str) == Some("true") {
                return self
                    .decommissioned_outcome(
                        conn,
                        r,
                        "DeleteInstance was denied when this instance was decommissioned",
                    )
                    .await;
            }
            let profile_hint = self.profile_hint(conn);
            let (status, body) = self
                .call_raw(
                    &self.ecs_endpoint(region),
                    "POST",
                    "DeleteInstance",
                    ECS_API_VERSION,
                    &[
                        ("InstanceId".into(), r.id.clone()),
                        ("Force".into(), "true".into()),
                    ],
                    profile_hint,
                )
                .await?;
            if !status.is_success() {
                let code = match &body {
                    ApiBody::Json(v) => api_error_code_message(v).0,
                    ApiBody::Text(_) => "",
                };
                if is_instance_not_found(code) {
                    return match self.describe_instance_raw(conn, r).await? {
                        None => Ok(SweepDelete::Deleted),
                        Some(current) => Err(Error::Cloud(format!(
                            "aliyun-ecs: DeleteInstance reported {code} for {}, but a fresh DescribeInstances returned it as {}",
                            r.id, current.state
                        ))),
                    };
                }
                if is_permission_denied(code) {
                    let denial =
                        map_api_error("DeleteInstance", ECS_API_VERSION, status, &body).to_string();
                    return self
                        .decommission_without_delete(conn, r, &owned, &denial)
                        .await;
                }
                // An initializing VM may refuse both deletion and stopping. Arm
                // a cloud-side release independently of guest boot, the daemon,
                // and the caller's lifetime. Leave the instance eligible for
                // DeleteInstance retries until ECS confirms its absence.
                if code == "IncorrectInstanceStatus.Initializing" && r.is_failed_create() {
                    // Keep the delete error retryable on an inconclusive read.
                    // A verified ownership conflict, however, ends rollback.
                    let release = match self.describe_instance_raw(conn, r).await {
                        Ok(None) => return Ok(SweepDelete::Deleted),
                        Ok(Some(current)) => {
                            Self::check_ownership(&current, r, owner, "schedule automatic release of")?;
                            self.tighten_auto_release(conn, r, &current).await
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = release {
                        let mut refusal = map_api_error("DeleteInstance", ECS_API_VERSION, status, &body);
                        if let Error::Cloud(message) = &mut refusal {
                            message.push_str(&format!(". Could not schedule automatic release: {e}"));
                        }
                        return Err(refusal);
                    }
                }
                return Err(map_api_error(
                    "DeleteInstance",
                    ECS_API_VERSION,
                    status,
                    &body,
                ));
            }
            for _ in 0..30 {
                match self.describe_instance_raw(conn, r).await? {
                    None => return Ok(SweepDelete::Deleted),
                    Some(_) => tokio::time::sleep(self.poll_interval()).await,
                }
            }
            Err(Error::Timeout(format!(
                "aliyun-ecs: instance {} remained visible after 30 DeleteInstance presence checks",
                r.id
            )))
        })
        .await
    }

    fn instance_resource_from_json(
        inst: &serde_json::Value,
        default_region: &str,
        verified_account: &str,
    ) -> Result<Resource> {
        let id = inst["InstanceId"].as_str().unwrap_or_default();
        if id.trim().is_empty() {
            return Err(Error::Cloud(
                "aliyun-ecs: DescribeInstances returned a missing or duplicate InstanceId".into(),
            ));
        }
        let row_region = inst["RegionId"].as_str().map(str::trim).unwrap_or_default();
        if !row_region.is_empty() && row_region != default_region {
            return Err(Error::Cloud(format!(
                "aliyun-ecs: DescribeInstances in {default_region} returned {id} with contradictory RegionId {row_region}"
            )));
        }
        let tags = net::tags_of(inst);
        let st = state_of(inst["Status"].as_str().unwrap_or(""));
        let mut r = Resource {
            provider: "aliyun-ecs".into(),
            id: id.to_string(),
            resource_type: "instance".into(),
            name: inst["InstanceName"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            region: if row_region.is_empty() {
                default_region.to_string()
            } else {
                row_region.to_string()
            },
            zone: inst["ZoneId"].as_str().unwrap_or_default().to_string(),
            machine: tags.get(tag::MACHINE).cloned().unwrap_or_default(),
            state: st,
            expires: model::tag_expires(&tags),
            tags,
            ..Default::default()
        };
        if let Some(vpc) = inst["VpcAttributes"]["VpcId"].as_str()
            && !vpc.is_empty()
        {
            r.extra.insert("vpc".into(), vpc.into());
        }
        if let Some(vsw) = inst["VpcAttributes"]["VSwitchId"].as_str()
            && !vsw.is_empty()
        {
            r.extra.insert("vswitch".into(), vsw.into());
        }
        if let Some(auto_release) = parse_auto_release_secs(inst) {
            r.extra.insert(
                detail::AUTO_RELEASE_TIME.into(),
                model::rfc3339(auto_release),
            );
        }
        if !verified_account.trim().is_empty() {
            r.extra
                .insert(model::RESOURCE_ACCOUNT.into(), verified_account.to_string());
        }
        Ok(r)
    }

    /// Parses a `DescribeInstances` page sequence, rejecting missing or
    /// duplicate `InstanceId` rows in one place.
    fn parse_unique_instances(
        rows: &[serde_json::Value],
        default_region: &str,
        verified_account: &str,
    ) -> Result<Vec<Resource>> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(rows.len());
        for inst in rows {
            // Missing IDs or overlapping pages can hide a resource even when totals agree.
            let id = inst["InstanceId"].as_str().unwrap_or_default();
            if id.trim().is_empty() || !seen.insert(id) {
                return Err(Error::Cloud(
                    "aliyun-ecs: DescribeInstances returned a missing or duplicate InstanceId"
                        .into(),
                ));
            }
            out.push(Self::instance_resource_from_json(
                inst,
                default_region,
                verified_account,
            )?);
        }
        Ok(out)
    }

    pub(crate) async fn list_owned_resources(
        &self,
        conn: &Connection,
        owner: &str,
    ) -> Result<Vec<Resource>> {
        if conn.region.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "aliyun-ecs: region is required to list owned resources".into(),
            ));
        }
        self.with_verified_account(conn, None, |verified_account| async move {
            let profile_hint = self.profile_hint(conn);
            let mut base = vec![("RegionId".into(), conn.region.clone())];
            base.extend(net::owner_tag_filters(owner));
            let instances = self
                .paginated_page_number(
                    &self.ecs_endpoint(&conn.region),
                    "DescribeInstances",
                    ECS_API_VERSION,
                    &base,
                    ("Instances", "Instance"),
                    profile_hint,
                )
                .await?;
            let parsed = Self::parse_unique_instances(&instances, &conn.region, &verified_account)?;

            let mut decomm_holds: BTreeMap<String, Option<String>> = BTreeMap::new();
            let mut record_hold = |id: &str, rel: Option<&str>| {
                if id.is_empty() {
                    return;
                }
                let entry = decomm_holds.entry(id.to_string()).or_insert(None);
                if let Some(ts) = rel
                    && entry.as_deref().is_none_or(|cur| ts > cur)
                {
                    *entry = Some(ts.to_string());
                }
            };

            let mut out = Vec::new();
            for (inst, r) in instances.iter().zip(parsed) {
                if !model::is_ours(&r.tags, owner) {
                    continue;
                }
                let decommissioned =
                    r.tags.get(DECOMMISSIONED_TAG_KEY).map(String::as_str) == Some("true");
                if decommissioned && !matches!(r.state.as_str(), "terminated" | "deleted") {
                    let rel = inst["AutoReleaseTime"]
                        .as_str()
                        .and_then(normalize_aliyun_iso8601);
                    if let Some(vpc) = inst["VpcAttributes"]["VpcId"].as_str() {
                        record_hold(vpc, rel.as_deref());
                    }
                    if let Some(vsw) = inst["VpcAttributes"]["VSwitchId"].as_str() {
                        record_hold(vsw, rel.as_deref());
                    }
                    if let Some(sgs) = inst["SecurityGroupIds"]["SecurityGroupId"].as_array() {
                        for sg in sgs.iter().filter_map(|v| v.as_str()) {
                            record_hold(sg, rel.as_deref());
                        }
                    }
                }
                out.push(r);
            }
            let mut parts = net::list_parts(self, conn, owner).await?;
            for part in &mut parts {
                if let Some(rel_opt) = decomm_holds.get(&part.id) {
                    part.extra.insert(
                        model::DECOMMISSIONING_HOLD.into(),
                        net::auto_release_hold_reason(rel_opt.as_deref()),
                    );
                }
            }
            out.extend(parts);
            Ok(out)
        })
        .await
    }

    /// Verifies an empty-ID pending ECS instance in its bound origin account
    /// and region without filtering by `cua-owner`, so stripped ownership tags,
    /// incomplete rows, renames, or name collisions cannot cause false absence
    /// or broadened deletion.
    pub(crate) async fn verify_pending_resource(
        &self,
        conn: &Connection,
        r: &Resource,
        owner: &str,
    ) -> Result<PendingVerification> {
        if r.resource_type != "instance" {
            return Ok(PendingVerification::UseListing);
        }
        let region = r.region.trim();
        if region.is_empty() {
            return Ok(PendingVerification::Ambiguous(
                "pending record has no recorded origin region".into(),
            ));
        }
        let conn_account = conn.account.trim();
        if conn_account.is_empty() {
            return Ok(PendingVerification::Ambiguous(
                "connection has no bound account ID".into(),
            ));
        }
        let rec_account = r.account_id();
        if let Some(rec_acc) = rec_account
            && rec_acc != conn_account
        {
            return Ok(PendingVerification::Ambiguous(format!(
                "pending record belongs to account {rec_acc}, outside this connection"
            )));
        }
        let expected_name = r.name.trim();
        if expected_name.is_empty() {
            return Ok(PendingVerification::Ambiguous(
                "pending record has no creation name".into(),
            ));
        }
        let expected_machine = r.machine_id().map(str::to_string);
        let expected_request = r.create_request_id().map(str::to_string);
        let has_bound_account = rec_account.is_some();
        let unallocated = r.is_unallocated_create();
        self.with_verified_account(conn, Some(r), |verified_account| async move {
            let profile_hint = self.profile_hint(conn);
            let ep = self.ecs_endpoint(region);

            let by_name_raw = self
                .paginated_page_number(
                    &ep,
                    "DescribeInstances",
                    ECS_API_VERSION,
                    &[
                        ("RegionId".into(), region.to_string()),
                        ("InstanceName".into(), expected_name.to_string()),
                    ],
                    ("Instances", "Instance"),
                    profile_hint,
                )
                .await?;
            let by_name = Self::parse_unique_instances(&by_name_raw, region, &verified_account)?;
            for cand in &by_name {
                if cand.name != expected_name {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "DescribeInstances(InstanceName={expected_name}) returned {} with incomplete or mismatched name {:?}",
                        cand.id, cand.name
                    )));
                }
            }

            if unallocated {
                // Explicit non-allocation never authorizes claiming or deleting any
                // existing instance. Only confirm absence once the name check is clean
                // and does not unexpectedly carry this request's correlation token.
                if !has_bound_account {
                    return Ok(PendingVerification::Ambiguous(
                        "pending record has no recorded origin account and was not found in the active account"
                            .into(),
                    ));
                }
                if let Some(ref req) = expected_request
                    && let Some(cand) = by_name
                        .iter()
                        .find(|c| c.create_request_id() == Some(req.as_str()))
                {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "unallocated pending record {expected_name} unexpectedly matched request {req} on {}",
                        cand.id
                    )));
                }
                return Ok(PendingVerification::Absent);
            }

            let by_machine = if let Some(ref machine) = expected_machine {
                let raw = self
                    .paginated_page_number(
                        &ep,
                        "DescribeInstances",
                        ECS_API_VERSION,
                        &[
                            ("RegionId".into(), region.to_string()),
                            ("Tag.1.Key".into(), tag::MACHINE.into()),
                            ("Tag.1.Value".into(), machine.clone()),
                        ],
                        ("Instances", "Instance"),
                        profile_hint,
                    )
                    .await?;
                let parsed = Self::parse_unique_instances(&raw, region, &verified_account)?;
                for cand in &parsed {
                    if cand.machine_id() != Some(machine.as_str()) {
                        return Ok(PendingVerification::Ambiguous(format!(
                            "DescribeInstances(cua-machine={machine}) returned {} with incomplete or mismatched machine tag",
                            cand.id
                        )));
                    }
                }
                Some(parsed)
            } else {
                None
            };

            // Cross-check consistency between the name and machine-tag queries.
            if let (Some(machine), Some(machine_rows)) =
                (expected_machine.as_deref(), by_machine.as_deref())
            {
                let name_ids: BTreeSet<&str> = by_name.iter().map(|c| c.id.as_str()).collect();
                let machine_ids: BTreeSet<&str> =
                    machine_rows.iter().map(|c| c.id.as_str()).collect();
                for cand in &by_name {
                    if cand.machine_id() == Some(machine) && !machine_ids.contains(cand.id.as_str())
                    {
                        return Ok(PendingVerification::Ambiguous(format!(
                            "inconsistent DescribeInstances results for {} across name and machine queries",
                            cand.id
                        )));
                    }
                }
                for cand in machine_rows {
                    if cand.name == expected_name && !name_ids.contains(cand.id.as_str()) {
                        return Ok(PendingVerification::Ambiguous(format!(
                            "inconsistent DescribeInstances results for {} across machine and name queries",
                            cand.id
                        )));
                    }
                }
            }

            let mut merged: BTreeMap<String, Resource> = BTreeMap::new();
            for cand in by_name {
                merged.insert(cand.id.clone(), cand);
            }
            if let Some(machine_rows) = by_machine {
                for cand in machine_rows {
                    merged.entry(cand.id.clone()).or_insert(cand);
                }
            }

            // Positive foreign provenance (a different `cua-request` token, a different
            // `cua-machine` tag, or another Cua owner's `cua-owner` label) that our
            // atomic RunInstances tag set could not have written proves a row belongs
            // to a different create. Provenance-free untagged rows (which a 503 or
            // timeout can leave behind before tags apply) and rows matching our
            // request or machine tags remain evidence about this create. Legacy
            // records without a correlation token keep the conservative guards.
            let our_owner_label = model::label_value(owner);
            let proves_unrelated = |cand: &Resource| -> bool {
                if expected_request.is_none()
                    || matches_expected_request(cand, expected_request.as_deref())
                    || (expected_machine.is_some()
                        && cand.machine_id() == expected_machine.as_deref())
                {
                    return false;
                }
                cand.create_request_id().is_some()
                    || cand.machine_id().is_some()
                    || cand
                        .tags
                        .get(tag::OWNER)
                        .map(String::as_str)
                        .is_some_and(|o| !o.is_empty() && o != our_owner_label.as_str())
            };
            // Unfiltered listings only correlate on positive creation machine
            // tag or creation request token matches; an untagged row's lack of
            // foreign tags is never evidence that it belongs to this create.
            let positive_tag_correlation = |cand: &Resource| -> bool {
                (expected_machine.is_some() && cand.machine_id() == expected_machine.as_deref())
                    || matches_expected_request(cand, expected_request.as_deref())
            };
            // Only rows carrying no `cua-*` tags at all are provenance-free
            // untagged candidates; a row with partial Cua ownership tags (e.g.
            // `cua-managed`/`cua-owner` without a machine tag) is positively
            // Cua-linked and keeps the `OwnershipChanged` guard.
            let provenance_free_untagged = |cand: &Resource| -> bool {
                cand.machine_id().is_none()
                    && cand.create_request_id().is_none()
                    && !cand.tags.keys().any(|k| k.starts_with("cua-"))
            };
            let mut untagged_residue_state: Option<String> = None;

            if let Some(ref machine) = expected_machine {
                let mut exact_matches = Vec::new();
                let mut machine_conflicts = Vec::new();
                let mut untagged_name_matches = Vec::new();
                let mut other_machine_name_matches = Vec::new();

                for cand in merged.into_values() {
                    let cand_req = cand.create_request_id();
                    let req_matches = match expected_request.as_deref() {
                        Some(req) => cand_req == Some(req),
                        None => true,
                    };

                    match cand.machine_id() {
                        Some(m) if m == machine.as_str() => {
                            if req_matches {
                                exact_matches.push(cand);
                            } else {
                                machine_conflicts.push(cand);
                            }
                        }
                        None if cand.name == expected_name => untagged_name_matches.push(cand),
                        Some(_) if cand.name == expected_name => {
                            other_machine_name_matches.push(cand)
                        }
                        _ => {
                            return Ok(PendingVerification::Ambiguous(format!(
                                "DescribeInstances returned {} which could not be reconciled with pending record {expected_name}",
                                cand.id
                            )));
                        }
                    }
                }

                if !machine_conflicts.is_empty() {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "another instance in {region} carries machine tag {machine} without matching creation request for {expected_name}"
                    )));
                }
                if !exact_matches.is_empty() {
                    // Exact positive ownership wins over untagged or other-machine
                    // name collisions, which are never claimed on name alone.
                    if let [found] = exact_matches.as_slice() {
                        if model::is_ours(&found.tags, owner) {
                            return Ok(PendingVerification::Owned(Box::new(found.clone())));
                        }
                        return Ok(PendingVerification::OwnershipChanged {
                            state: found.state.clone(),
                        });
                    }
                    if exact_matches.iter().all(|c| model::is_ours(&c.tags, owner)) {
                        // Multi-zone RunInstances retries use a distinct ClientToken
                        // per zone, so one uncertain create can leave duplicates in
                        // distinct zones. Same-zone duplicates (ClientToken dedups
                        // within a zone) stay ambiguous and are never batch-deleted.
                        let distinct_zones: BTreeSet<&str> = exact_matches
                            .iter()
                            .map(|c| c.zone.trim())
                            .filter(|z| !z.is_empty())
                            .collect();
                        if expected_request.is_some()
                            && distinct_zones.len() == exact_matches.len()
                        {
                            exact_matches.sort_by(|a, b| a.id.cmp(&b.id));
                            return Ok(PendingVerification::OwnedMany(exact_matches));
                        }
                    }
                    return Ok(PendingVerification::Ambiguous(format!(
                        "multiple instances in {region} match pending creation identity {expected_name}"
                    )));
                }
                if other_machine_name_matches
                    .iter()
                    .any(|c| !proves_unrelated(c))
                {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "another instance with a different machine ID in {region} shares pending name {expected_name}"
                    )));
                }
                // A row with proven foreign provenance belongs to another create
                // and is left untouched. Non-provenance-free rows that still
                // correlate (our request token or Cua ownership tags without a
                // machine tag) keep `OwnershipChanged`. Provenance-free untagged
                // same-name rows are deferred to a grace-bounded local-pending
                // outcome if no positive tag correlation appears.
                if let Some(untagged) = untagged_name_matches
                    .iter()
                    .find(|cand| !proves_unrelated(cand) && !provenance_free_untagged(cand))
                {
                    return Ok(PendingVerification::OwnershipChanged {
                        state: untagged.state.clone(),
                    });
                }
                if let Some(untagged) = untagged_name_matches
                    .iter()
                    .find(|cand| provenance_free_untagged(cand))
                {
                    untagged_residue_state = Some(untagged.state.clone());
                }
            } else if !merged.is_empty() {
                // Without a stable creation machine ID on the pending record,
                // mutable InstanceName alone must never authorize claiming or
                // deleting an instance. Provenance-free untagged rows carry no
                // positive correlation and get the bounded residue outcome;
                // Cua-tagged rows stay ambiguous.
                if merged.values().any(|c| !provenance_free_untagged(c)) {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "pending record {expected_name} has no creation machine ID; refusing to claim instance by mutable name alone"
                    )));
                }
                if let Some(untagged) = merged.values().next() {
                    untagged_residue_state = Some(untagged.state.clone());
                }
            }

            if !has_bound_account {
                return Ok(PendingVerification::Ambiguous(
                    "pending record has no recorded origin account and was not found in the active account"
                        .into(),
                ));
            }
            // Filtered name/machine misses alone cannot prove absence for an
            // allocated-or-uncertain create if both the mutable name and tags
            // changed. Verify against an unfiltered region listing.
            let all_raw = self
                .paginated_page_number(
                    &ep,
                    "DescribeInstances",
                    ECS_API_VERSION,
                    &[("RegionId".into(), region.to_string())],
                    ("Instances", "Instance"),
                    profile_hint,
                )
                .await?;
            let all_in_region =
                Self::parse_unique_instances(&all_raw, region, &verified_account)?;
            // Only positive machine/request correlation in an unfiltered region
            // listing blocks absence; ordinary untagged/non-Cua VMs (even with a
            // different InstanceName) never wedge pending convergence here.
            let correlated_unfiltered: Vec<&Resource> = all_in_region
                .iter()
                .filter(|c| positive_tag_correlation(c))
                .collect();
            if !correlated_unfiltered.is_empty() {
                return Ok(PendingVerification::Ambiguous(format!(
                    "filtered name/machine queries missed in {region}, but {} instance(s) correlate with pending creation {expected_name}",
                    correlated_unfiltered.len()
                )));
            }

            // When the recorded origin region differs from the active connection
            // region, an empty listing in the recorded region cannot override
            // conflicting evidence in the connection region.
            let conn_region = conn.region.trim();
            if !conn_region.is_empty() && conn_region != region {
                let conn_ep = self.ecs_endpoint(conn_region);
                let conn_by_name_raw = self
                    .paginated_page_number(
                        &conn_ep,
                        "DescribeInstances",
                        ECS_API_VERSION,
                        &[
                            ("RegionId".into(), conn_region.to_string()),
                            ("InstanceName".into(), expected_name.to_string()),
                        ],
                        ("Instances", "Instance"),
                        profile_hint,
                    )
                    .await?;
                let conn_by_name =
                    Self::parse_unique_instances(&conn_by_name_raw, conn_region, &verified_account)?;
                if untagged_residue_state.is_none()
                    && let Some(untagged) = conn_by_name
                        .iter()
                        .find(|c| provenance_free_untagged(c))
                {
                    untagged_residue_state = Some(untagged.state.clone());
                }
                let conn_name_correlated: Vec<&Resource> = conn_by_name
                    .iter()
                    .filter(|c| {
                        positive_tag_correlation(c)
                            || (!provenance_free_untagged(c) && !proves_unrelated(c))
                    })
                    .collect();
                if !conn_name_correlated.is_empty() {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "pending record {expected_name} is recorded in {region}, but {} matching instance(s) exist in connection region {conn_region}; refusing to confirm absence or delete",
                        conn_name_correlated.len()
                    )));
                }
                if let Some(ref machine) = expected_machine {
                    let conn_by_machine_raw = self
                        .paginated_page_number(
                            &conn_ep,
                            "DescribeInstances",
                            ECS_API_VERSION,
                            &[
                                ("RegionId".into(), conn_region.to_string()),
                                ("Tag.1.Key".into(), tag::MACHINE.into()),
                                ("Tag.1.Value".into(), machine.clone()),
                            ],
                            ("Instances", "Instance"),
                            profile_hint,
                        )
                        .await?;
                    let conn_by_machine = Self::parse_unique_instances(
                        &conn_by_machine_raw,
                        conn_region,
                        &verified_account,
                    )?;
                    if !conn_by_machine.is_empty() {
                        return Ok(PendingVerification::Ambiguous(format!(
                            "pending record {expected_name} is recorded in {region}, but {} instance(s) with machine tag {machine} exist in connection region {conn_region}; refusing to confirm absence or delete",
                            conn_by_machine.len()
                        )));
                    }
                }
                let conn_all_raw = self
                    .paginated_page_number(
                        &conn_ep,
                        "DescribeInstances",
                        ECS_API_VERSION,
                        &[("RegionId".into(), conn_region.to_string())],
                        ("Instances", "Instance"),
                        profile_hint,
                    )
                    .await?;
                let conn_all =
                    Self::parse_unique_instances(&conn_all_raw, conn_region, &verified_account)?;
                let conn_all_correlated: Vec<&Resource> = conn_all
                    .iter()
                    .filter(|c| positive_tag_correlation(c))
                    .collect();
                if !conn_all_correlated.is_empty() {
                    return Ok(PendingVerification::Ambiguous(format!(
                        "pending record {expected_name} is recorded in {region}, which is empty, while {} correlated instance(s) exist in connection region {conn_region}; refusing to confirm absence",
                        conn_all_correlated.len()
                    )));
                }
            }
            if let Some(state) = untagged_residue_state {
                return Ok(PendingVerification::UntaggedNameResidue { state });
            }
            Ok(PendingVerification::Absent)
        })
        .await
    }

    /// Best-effort cleanup when a direct [`CloudApi::provision`] call (without
    /// [`crate::CloudSandboxes`] rollback) receives a 2xx `RunInstances` reply
    /// missing its `InstanceId`. Reuses [`Self::verify_pending_resource`] so
    /// deletion is strictly restricted to one uniquely verified owned instance.
    pub(super) async fn cleanup_missing_id_instance(
        &self,
        conn: &Connection,
        verified_account: &str,
        spec: &model::ProvisionSpec,
        owner: &str,
        request_id: &str,
    ) {
        let machine = spec
            .tags
            .get(tag::MACHINE)
            .map(String::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if machine.is_empty() {
            // Without a stable creation machine ID, mutable InstanceName alone
            // cannot safely identify which instance belongs to this call.
            return;
        }
        let mut bound_conn = conn.clone();
        if bound_conn.account.trim().is_empty() {
            bound_conn.account = verified_account.to_string();
        }
        let mut probe_tags = spec.tags.clone();
        if !request_id.trim().is_empty() {
            probe_tags.insert(model::CREATE_REQUEST_TAG.into(), request_id.to_string());
        }
        let mut probe = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "instance".into(),
            name: spec.name.clone(),
            region: bound_conn.region.clone(),
            machine: machine.to_string(),
            tags: probe_tags,
            ..Default::default()
        };
        probe
            .extra
            .insert(model::RESOURCE_ACCOUNT.into(), verified_account.to_string());
        if !request_id.trim().is_empty() {
            probe
                .extra
                .insert(model::CREATE_REQUEST.into(), request_id.to_string());
        }
        if let Ok(PendingVerification::Owned(found)) = self
            .verify_pending_resource(&bound_conn, &probe, owner)
            .await
        {
            let _ = self.delete_resource(&bound_conn, &found, owner).await;
        }
    }

    pub(crate) async fn fetch_boot_log(
        &self,
        conn: &Connection,
        r: &Resource,
    ) -> Result<Option<String>> {
        if r.id.is_empty() || r.resource_type != "instance" {
            return Ok(None);
        }
        let region = effective_region(conn, r);
        let profile_hint = self.profile_hint(conn);
        let (status, body) = self
            .call_raw(
                &self.ecs_endpoint(region),
                "GET",
                "GetInstanceConsoleOutput",
                ECS_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("InstanceId".into(), r.id.clone()),
                    ("RemoveSymbols".into(), "true".into()),
                ],
                profile_hint,
            )
            .await?;
        if !status.is_success() {
            let code = match &body {
                ApiBody::Json(v) => api_error_code_message(v).0,
                ApiBody::Text(_) => "",
            };
            if is_instance_not_found(code) {
                return Ok(None);
            }
            return Err(map_api_error(
                "GetInstanceConsoleOutput",
                ECS_API_VERSION,
                status,
                &body,
            ));
        }
        let ApiBody::Json(v) = body else {
            return Ok(None);
        };
        let Some(encoded) = v["ConsoleOutput"].as_str() else {
            return Ok(None);
        };
        let compact: String = encoded.split_whitespace().collect();
        if compact.is_empty() {
            return Ok(None);
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| encoded.to_string());
        Ok(Some(decoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_aliyun_iso8601_expands_17_char_ecs_timestamps_and_parses_auto_release_secs() {
        assert_eq!(
            normalize_aliyun_iso8601("2026-11-25T22:25Z").as_deref(),
            Some("2026-11-25T22:25:00Z")
        );
        assert_eq!(
            normalize_aliyun_iso8601(" 2026-11-25T22:25Z ").as_deref(),
            Some("2026-11-25T22:25:00Z")
        );
        assert_eq!(
            normalize_aliyun_iso8601("2026-11-25T22:25:00Z").as_deref(),
            Some("2026-11-25T22:25:00Z")
        );
        assert_eq!(normalize_aliyun_iso8601("   "), None);

        let ecs_17 = serde_json::json!({ "AutoReleaseTime": "2026-11-25T22:25Z" });
        let rfc_20 = serde_json::json!({ "AutoReleaseTime": "2026-11-25T22:25:00Z" });
        let empty = serde_json::json!({ "AutoReleaseTime": "" });
        let missing = serde_json::json!({});

        let parsed_17 = parse_auto_release_secs(&ecs_17).expect("17-char ECS format must parse");
        let parsed_20 =
            parse_auto_release_secs(&rfc_20).expect("20-char RFC3339 format must parse");
        assert_eq!(parsed_17, parsed_20);
        assert_eq!(parse_auto_release_secs(&empty), None);
        assert_eq!(parse_auto_release_secs(&missing), None);
    }
}
