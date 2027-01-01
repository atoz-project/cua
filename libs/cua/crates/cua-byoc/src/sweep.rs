// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! `cloud_sweep`: what Cua left in a cloud. The rules, in one place:
//!
//! - A resource is a candidate only when the cloud shows it tagged
//!   `cua-managed=true` and `cua-owner=<this home's owner>` (the provider
//!   lists by those tags and they are checked again here) AND it is either
//!   recorded in this home's state or carries this owner id. Untagged
//!   resources, other owners' resources and anything Cua did not create
//!   are never candidates, whatever their names.
//! - A candidate is deleted when it has expired (its `cua-expires` tag or
//!   record), when its sandbox is gone (an instance or sandbox no record
//!   names, older than a grace period so a create under way is left
//!   alone), or with `all`. Shared resources (a security group, a
//!   firewall rule) go only with `all` and only once no Cua instance is
//!   left.
//! - A record whose resource the cloud no longer has is forgotten, but only
//!   when the cloud was asked in the record's own region ([`in_scope`]):
//!   a listing covers one connection's region, so a record from another
//!   region (an elastic host placed elsewhere) is "not seen", never "gone".
//!   The automatic sweep only retires a missing failed ECS creation after
//!   verifying its concrete ID is absent and no sandbox binds it.
//! - Dry run by default: nothing is deleted.

use std::collections::{BTreeMap, BTreeSet};

use cua_sandbox_core::byoc::{CloudSweepItem, CloudSweepReport};

use crate::api::{CloudApi, PendingVerification, Result, SweepDelete};
use crate::audit;
use crate::model::{self, Connection, Resource, now};
use crate::state::Store;

/// A create younger than this is never "orphaned" (it is still booting).
pub const GRACE_SECS: u64 = 30 * 60;

/// What to do with one resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Delete it (else keep).
    pub delete: bool,
    /// Why.
    pub reason: String,
}

fn is_shared(r: &Resource) -> bool {
    !matches!(r.resource_type.as_str(), "instance" | "sandbox")
}

fn is_aliyun_instance(r: &Resource) -> bool {
    r.provider == "aliyun-ecs" && r.resource_type == "instance"
}

fn require_aliyun_bound_account(provider_name: &str, conn: &Connection) -> Result<()> {
    if provider_name == "aliyun-ecs" && conn.account.trim().is_empty() {
        return Err(cua_sandbox_core::Error::Cloud(
            "aliyun-ecs: connection has no bound account ID; reconnect with `cua cloud connect aliyun-ecs`"
                .into(),
        ));
    }
    Ok(())
}

fn exact_record<'a>(records: &'a [Resource], r: &Resource) -> Option<&'a Resource> {
    if r.id.is_empty() {
        return None;
    }
    records.iter().find(|x| {
        x.provider == r.provider
            && x.resource_type == r.resource_type
            && !x.id.is_empty()
            && x.id == r.id
    })
}

fn aliyun_concrete_origin_conflict(
    rec: &Resource,
    cloud: &Resource,
    conn: &Connection,
) -> Option<String> {
    if !is_aliyun_instance(rec) {
        return None;
    }
    let conn_acc = conn.account.trim();
    if conn_acc.is_empty() {
        return Some("connection has no bound account ID: not deleted, record kept".into());
    }
    if let Some(rec_acc) = rec.account_id()
        && (rec_acc != conn_acc || cloud.account_id().is_some_and(|ca| ca != rec_acc))
    {
        return Some(
            "recorded in a different account than this connection: not deleted, record kept".into(),
        );
    }
    let rec_region = rec.region.trim();
    if rec_region.is_empty() {
        return Some("recorded without an origin region: not deleted, record kept".into());
    }
    if !cloud.region.trim().is_empty() && rec_region != cloud.region.trim() {
        return Some(format!(
            "recorded in {rec_region}, but listed in {}: not deleted, record kept",
            cloud.region.trim()
        ));
    }
    if let (Some(rec_machine), Some(cloud_machine)) = (rec.machine_id(), cloud.machine_id())
        && rec_machine != cloud_machine
    {
        return Some(format!(
            "recorded machine ID {rec_machine} conflicts with cloud tag {cloud_machine}: not deleted, record kept"
        ));
    }
    if rec.failed_create_request_conflicts(&cloud.tags) {
        return Some("creation request tag does not match: not deleted, record kept".into());
    }
    None
}

fn aliyun_pending_collides(pending: &Resource, cloud: &Resource) -> bool {
    pending.id.is_empty()
        && !cloud.id.is_empty()
        && is_aliyun_instance(pending)
        && is_aliyun_instance(cloud)
        && ((!pending.name.is_empty() && pending.name == cloud.name)
            || (pending.machine_id().is_some() && pending.machine_id() == cloud.machine_id()))
}

/// Unified disposition for an empty-ID pending record, shared by rollback,
/// sweep, and disconnect so all entry points make consistent decisions from
/// the same evidence.
pub(crate) enum PendingDisposition {
    InGrace,
    ConfirmedAbsent,
    Owned(Box<Resource>),
    OwnedMany(Vec<Resource>),
    Keep {
        state: Option<String>,
        reason: String,
        unverified: Option<String>,
    },
}

pub(crate) async fn evaluate_pending(
    provider: &dyn CloudApi,
    conn: &Connection,
    rec: &Resource,
    owner: &str,
    now_ts: u64,
    in_rollback: bool,
) -> PendingDisposition {
    match provider.verify_pending(conn, rec, owner).await {
        Ok(PendingVerification::UseListing) => {
            if in_rollback {
                if let Ok(listed) = provider.list_owned(conn, owner).await
                    && !listed.iter().any(|x| x.name == rec.name)
                {
                    PendingDisposition::ConfirmedAbsent
                } else {
                    PendingDisposition::InGrace
                }
            } else if now_ts.saturating_sub(rec.created) < GRACE_SECS {
                PendingDisposition::InGrace
            } else {
                PendingDisposition::ConfirmedAbsent
            }
        }
        Ok(PendingVerification::Absent) => {
            if is_aliyun_instance(rec) {
                if rec.is_unallocated_create() {
                    PendingDisposition::ConfirmedAbsent
                } else if in_rollback || now_ts.saturating_sub(rec.created) < GRACE_SECS {
                    let msg = if in_rollback {
                        "create allocation is uncertain; empty rollback listing cannot confirm absence"
                    } else {
                        "create allocation is uncertain and within grace period"
                    }
                    .to_string();
                    PendingDisposition::Keep {
                        state: None,
                        reason: format!("{msg}: left alone"),
                        unverified: Some(msg),
                    }
                } else {
                    PendingDisposition::ConfirmedAbsent
                }
            } else if !rec.is_failed_create() && now_ts.saturating_sub(rec.created) < GRACE_SECS {
                PendingDisposition::InGrace
            } else {
                PendingDisposition::ConfirmedAbsent
            }
        }
        Ok(PendingVerification::Owned(found)) => PendingDisposition::Owned(found),
        Ok(PendingVerification::OwnedMany(found)) => PendingDisposition::OwnedMany(found),
        Ok(PendingVerification::UntaggedNameResidue { state }) => {
            // Never authorizes touching any cloud VM: keep local pending during
            // grace/rollback, then treat the local record as absent so manual
            // sweep / disconnect retire it while leaving untagged VMs alone.
            if !rec.is_unallocated_create()
                && (in_rollback || now_ts.saturating_sub(rec.created) < GRACE_SECS)
            {
                let msg = if in_rollback {
                    "same-name untagged instance has no positive creation correlation and rollback cannot confirm absence"
                } else {
                    "same-name untagged instance has no positive creation correlation and create absence is not proven past grace"
                };
                PendingDisposition::Keep {
                    state: Some(state),
                    reason: format!("{msg}: local pending record kept, cloud VM left untouched"),
                    unverified: Some(msg.to_string()),
                }
            } else {
                PendingDisposition::ConfirmedAbsent
            }
        }
        Ok(PendingVerification::OwnershipChanged { state }) => PendingDisposition::Keep {
            state: Some(state.clone()),
            reason: "still exists in the cloud, not Cua-owned: not deleted, record kept".into(),
            unverified: Some(format!(
                "recorded in {}, still exists as {state} with changed ownership tags",
                rec.region
            )),
        },
        Ok(PendingVerification::Ambiguous(why)) => PendingDisposition::Keep {
            state: None,
            reason: format!("{why}: not checked, left alone"),
            unverified: Some(why),
        },
        Err(e) => {
            let place = if rec.region.is_empty() {
                conn.region.as_str()
            } else {
                rec.region.as_str()
            };
            PendingDisposition::Keep {
                state: None,
                reason: format!("could not verify in {place}: {e}; its record is left alone"),
                unverified: Some(format!("recorded in {place}, could not be checked: {e}")),
            }
        }
    }
}

fn verdict_with_record(
    r: &Resource,
    tags: &BTreeMap<String, String>,
    owner: &str,
    recorded: Option<&Resource>,
    all: bool,
    instances_left: bool,
    now: u64,
) -> Verdict {
    let keep = |reason: &str| Verdict {
        delete: false,
        reason: reason.into(),
    };
    let del = |reason: &str| Verdict {
        delete: true,
        reason: reason.into(),
    };
    if !model::is_ours(tags, owner) {
        return keep("not Cua's (tags): never touched");
    }
    let expires = recorded
        .map(|x| x.expires)
        .filter(|e| *e > 0)
        .unwrap_or_else(|| model::tag_expires(tags));
    if is_shared(r) {
        if !all || instances_left {
            return keep("shared by Cua sandboxes here");
        }
        if let Some(why) = r.extra.get(model::DECOMMISSIONING_HOLD) {
            return keep(why);
        }
        return del("shared resource, no Cua instance left");
    }
    if all {
        return del("--all");
    }
    if expires > 0 && now >= expires {
        return del("expired");
    }
    match recorded {
        Some(x) if x.is_failed_create() => del("a failed create left it"),
        // A pool host (`host:<name>`) has no sandbox of its own: its record
        // stays as the cloud returned it (Hetzner: pending) however long it
        // serves. Its TTL ends it (above), and the pool removes it when idle
        // or when it never joined.
        Some(x) if x.sandbox.starts_with("host:") && !x.id.is_empty() => {
            keep("a pool host (its TTL and the pool end it)")
        }
        Some(x) if x.state != "pending" && !x.sandbox.is_empty() && !x.id.is_empty() => {
            keep("its sandbox exists")
        }
        Some(x) if now.saturating_sub(x.created) < GRACE_SECS => keep("being created"),
        Some(_) => del("its sandbox was never created"),
        None => {
            let created = r.created;
            if created > 0 && now.saturating_sub(created) < GRACE_SECS {
                keep("being created elsewhere")
            } else {
                del("no sandbox refers to it")
            }
        }
    }
}

/// The sweeper's decision for `r`, as the cloud shows it with `tags`,
/// given this home's `records`. Pure, so the rules are tested directly.
pub fn verdict(
    r: &Resource,
    tags: &BTreeMap<String, String>,
    owner: &str,
    records: &[Resource],
    all: bool,
    instances_left: bool,
    now: u64,
) -> Verdict {
    // An exact concrete-ID record always takes precedence over any pending
    // (empty-ID) record so a renamed instance cannot be shadowed as failed.
    let recorded = exact_record(records, r).or_else(|| records.iter().find(|x| x.same_identity(r)));
    verdict_with_record(r, tags, owner, recorded, all, instances_left, now)
}

/// The audit actor, and the pass, of the daemon's automatic sweep.
pub const AUTO_ACTOR: &str = "auto-sweep";

/// How one sweep runs.
#[derive(Clone, Copy, Debug)]
pub struct SweepOpts<'a> {
    /// Delete nothing.
    pub dry_run: bool,
    /// Every Cua resource, not only expired and orphaned ones.
    pub all: bool,
    /// What the audit log names as the one who deleted (`sweep`,
    /// `auto-sweep`, `disconnect`).
    pub actor: &'a str,
    /// May forget the record of a resource the cloud confirms is gone.
    /// The automatic sweep only completes verified failed ECS rollbacks.
    pub forget_missing: bool,
}

fn account_matches(rec: &Resource, conn: &Connection) -> bool {
    match rec.account_id() {
        Some(rec_account) => !conn.account.trim().is_empty() && conn.account.trim() == rec_account,
        None => !is_aliyun_instance(rec),
    }
}

pub(crate) fn scoped_connection(conn: &Connection, rec: &Resource) -> Connection {
    let mut there = conn.clone();
    if !rec.region.is_empty() && rec.region != conn.region {
        there.region = rec.region.clone();
        there.zone = rec.zone.clone();
    } else if !rec.zone.is_empty() && rec.zone != conn.zone {
        there.zone = rec.zone.clone();
    }
    there
}

fn unverified_scope_reason(rec: &Resource, conn: &Connection) -> Option<String> {
    if !account_matches(rec, conn) {
        return Some(if rec.account_id().is_none() {
            "recorded without a bound origin account: not checked, left alone".into()
        } else {
            "recorded in a different account than this connection: not checked, left alone".into()
        });
    }
    if rec.region.trim().is_empty() && (is_aliyun_instance(rec) || !in_scope(rec, conn)) {
        return Some(format!(
            "recorded in an unknown region, outside this connection's {}",
            conn.region
        ));
    }
    None
}

/// Whether the cloud, asked through `conn`, can answer for `rec`: the
/// record is from the connection's account, region (and zone). A record from
/// anywhere else is only unverified when it is not listed.
pub fn in_scope(rec: &Resource, conn: &Connection) -> bool {
    account_matches(rec, conn)
        && !rec.region.is_empty()
        && rec.region == conn.region
        && (rec.zone.is_empty() || conn.zone.is_empty() || rec.zone == conn.zone)
}

/// Sweeps one connected provider.
pub async fn sweep_provider(
    provider: &dyn CloudApi,
    conn: &Connection,
    store: &Store,
    opts: SweepOpts<'_>,
) -> Result<Vec<CloudSweepItem>> {
    require_aliyun_bound_account(provider.name(), conn)?;
    let SweepOpts {
        dry_run,
        all,
        actor,
        forget_missing,
    } = opts;
    let owner = store.owner_id().map_err(cua_sandbox_core::Error::Io)?;
    let records: Vec<Resource> = store
        .resources()
        .map_err(cua_sandbox_core::Error::Io)?
        .into_iter()
        .filter(|r| r.provider == provider.name())
        .collect();
    // Every region this home recorded something in, and the connection's:
    // a host or group made in another region is listed (and deleted) there,
    // never taken for gone because the connection's region does not have it.
    let mut regions: Vec<String> = vec![conn.region.clone()];
    for r in &records {
        if !r.region.is_empty() && !regions.contains(&r.region) {
            regions.push(r.region.clone());
        }
    }
    let conns: Vec<Connection> = regions
        .iter()
        .map(|region| {
            let mut c = conn.clone();
            if *region != conn.region {
                c.region = region.clone();
                c.zone = String::new();
            }
            c
        })
        .collect();
    let mut listed: Vec<(Resource, usize)> = Vec::new();
    let mut swept: Vec<&Connection> = Vec::new();
    for (c_idx, c) in conns.iter().enumerate() {
        match provider.list_owned(c, &owner).await {
            Ok(rows) => {
                swept.push(c);
                for mut r in rows {
                    if r.region.is_empty() {
                        r.region = c.region.clone();
                    }
                    if r.zone.is_empty() && !c.zone.is_empty() {
                        r.zone = c.zone.clone();
                    }
                    if !listed.iter().any(|(x, _)| x.same_identity(&r)) {
                        listed.push((r, c_idx));
                    }
                }
            }
            // The connection's own region must answer; another recorded
            // region that does not is only left unchecked.
            Err(e) if c.region == conn.region => return Err(e),
            Err(e) => tracing::warn!(region = c.region, "not swept: {e}"),
        }
    }
    let conn_for = |region: &str, zone: &str| -> &Connection {
        if !zone.is_empty()
            && let Some(c) = swept
                .iter()
                .copied()
                .find(|c| c.region == region && c.zone == zone)
        {
            return c;
        }
        swept
            .iter()
            .copied()
            .find(|c| c.region == region)
            .unwrap_or(conn)
    };
    let t = now();

    // Pre-verify empty-ID Aliyun instance records against the unfiltered cloud
    // scope once so pending claims, ambiguity (hidden twins), and renames use
    // one consistent source of truth across listed and missing passes.
    let mut pending_dispositions: BTreeMap<usize, PendingDisposition> = BTreeMap::new();
    let mut pending_claims_by_id: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, rec) in records.iter().enumerate() {
        if rec.id.is_empty() && is_aliyun_instance(rec) {
            let disp = evaluate_pending(provider, conn, rec, &owner, t, false).await;
            match &disp {
                PendingDisposition::Owned(found) => {
                    pending_claims_by_id
                        .entry(found.id.clone())
                        .or_default()
                        .push(idx);
                }
                PendingDisposition::OwnedMany(found) => {
                    for f in found {
                        pending_claims_by_id
                            .entry(f.id.clone())
                            .or_default()
                            .push(idx);
                    }
                }
                _ => {}
            }
            pending_dispositions.insert(idx, disp);
        }
    }
    let pending_indices: Vec<usize> = pending_dispositions.keys().copied().collect();
    let mut unique_pending_claim: BTreeMap<String, usize> = BTreeMap::new();
    let mut multi_pending_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut claimed_pending_indices: BTreeSet<usize> = BTreeSet::new();
    for idx in pending_indices {
        let (is_multi, mut ids): (bool, Vec<String>) = match pending_dispositions.get(&idx) {
            Some(PendingDisposition::Owned(found)) => (false, vec![found.id.clone()]),
            Some(PendingDisposition::OwnedMany(found)) => {
                (true, found.iter().map(|f| f.id.clone()).collect::<Vec<_>>())
            }
            _ => continue,
        };
        ids.sort();
        ids.dedup();
        // All-or-nothing per pending record: never half-claim a multi-zone duplicate set.
        let valid = !ids.is_empty()
            && ids.iter().all(|id| {
                pending_claims_by_id
                    .get(id)
                    .is_some_and(|c| c.len() == 1 && c[0] == idx)
                    && !records.iter().any(|x| {
                        x.provider == provider.name()
                            && x.resource_type == "instance"
                            && !x.id.is_empty()
                            && x.id == *id
                    })
                    && matches!(
                        store.is_id_bound_by_other_sandbox(
                            provider.name(),
                            id,
                            &records[idx].sandbox,
                        ),
                        Ok(false)
                    )
            });
        if valid {
            claimed_pending_indices.insert(idx);
            if !is_multi {
                if let Some(first) = ids.first() {
                    unique_pending_claim.insert(first.clone(), idx);
                }
            } else {
                for id in ids {
                    multi_pending_by_id.insert(id, idx);
                }
            }
        } else {
            let what = if ids.len() == 1 {
                format!("instance {}", ids[0])
            } else {
                format!("{} instances", ids.len())
            };
            pending_dispositions.insert(
                idx,
                PendingDisposition::Keep {
                    state: None,
                    reason: format!(
                        "multiple records or local sandboxes refer to {what}: not checked, left alone"
                    ),
                    unverified: Some(format!(
                        "multiple records or local sandboxes refer to {what}"
                    )),
                },
            );
        }
    }

    let mut unresolved_pending_by_region: BTreeMap<String, String> = BTreeMap::new();
    for (idx, disp) in &pending_dispositions {
        if matches!(
            disp,
            PendingDisposition::Keep { .. } | PendingDisposition::InGrace
        ) && !claimed_pending_indices.contains(idx)
        {
            let rec = &records[*idx];
            if !rec.region.trim().is_empty() {
                unresolved_pending_by_region
                    .entry(rec.region.trim().to_string())
                    .or_insert_with(|| rec.name.clone());
            }
            if !conn.region.trim().is_empty() && conn.region.trim() != rec.region.trim() {
                unresolved_pending_by_region
                    .entry(conn.region.trim().to_string())
                    .or_insert_with(|| rec.name.clone());
            }
        }
    }

    let decide = |r: &Resource, instances_left: bool| -> (Verdict, Option<&Resource>) {
        if is_aliyun_instance(r) {
            if let Some(exact) = exact_record(&records, r) {
                if let Some(why) = aliyun_concrete_origin_conflict(exact, r, conn) {
                    return (
                        Verdict {
                            delete: false,
                            reason: why,
                        },
                        Some(exact),
                    );
                }
                return (
                    verdict_with_record(r, &r.tags, &owner, Some(exact), all, instances_left, t),
                    Some(exact),
                );
            }
            if let Some(&pending_idx) = unique_pending_claim.get(&r.id) {
                let rec = &records[pending_idx];
                return (
                    verdict_with_record(r, &r.tags, &owner, Some(rec), all, instances_left, t),
                    Some(rec),
                );
            }
            if let Some(&pending_idx) = multi_pending_by_id.get(&r.id) {
                let rec = &records[pending_idx];
                // Matched by exact positive ownership, so pending collision must not
                // veto it; matched_rec stays None to avoid one-shot upgrade_pending
                // per VM (the empty-ID record is retired once every duplicate is deleted).
                return (
                    verdict_with_record(r, &r.tags, &owner, Some(rec), all, instances_left, t),
                    None,
                );
            }
            if let Some(p) = records
                .iter()
                .find(|p| p.id.is_empty() && is_aliyun_instance(p) && aliyun_pending_collides(p, r))
            {
                return (
                    Verdict {
                        delete: false,
                        reason: format!(
                            "ambiguous match with pending record {}: not deleted",
                            p.name
                        ),
                    },
                    None,
                );
            }
            if !all && let Some(pending_name) = unresolved_pending_by_region.get(r.region.trim()) {
                return (
                    Verdict {
                        delete: false,
                        reason: format!(
                            "unresolved pending record {pending_name} in {}: not deleted as orphan",
                            r.region.trim()
                        ),
                    },
                    None,
                );
            }
            return (
                verdict_with_record(r, &r.tags, &owner, None, all, instances_left, t),
                None,
            );
        }
        let matched =
            exact_record(&records, r).or_else(|| records.iter().find(|x| x.same_identity(r)));
        (
            verdict_with_record(r, &r.tags, &owner, matched, all, instances_left, t),
            matched,
        )
    };
    let instances_left = listed.iter().any(|(r, _)| {
        matches!(r.resource_type.as_str(), "instance" | "sandbox") && !decide(r, true).0.delete
    });
    let mut out = Vec::new();
    let mut matched_record_indices: Vec<usize> = Vec::new();
    // Instances and sandboxes first, shared resources after them.
    let mut ordered: Vec<&(Resource, usize)> = listed.iter().collect();
    ordered.sort_by_key(|(r, _)| r.delete_rank());
    let mut multi_group_total: BTreeMap<usize, usize> = BTreeMap::new();
    for &idx in multi_pending_by_id.values() {
        *multi_group_total.entry(idx).or_insert(0) += 1;
    }
    let mut multi_group_seen: BTreeMap<usize, usize> = BTreeMap::new();
    let mut multi_group_deleted: BTreeMap<usize, usize> = BTreeMap::new();
    for (r, c_idx) in ordered {
        let listing_conn = &conns[*c_idx];
        let multi_pending_idx = multi_pending_by_id.get(&r.id).copied();
        if let Some(idx) = multi_pending_idx {
            *multi_group_seen.entry(idx).or_insert(0) += 1;
            if !matched_record_indices.contains(&idx) {
                matched_record_indices.push(idx);
            }
        }
        let (mut v, matched_rec) = decide(r, instances_left);
        if let Some(m) = matched_rec
            && let Some(idx) = records.iter().position(|rec| std::ptr::eq(rec, m))
            && !matched_record_indices.contains(&idx)
        {
            matched_record_indices.push(idx);
        }
        if !v.delete && r.extra.contains_key(model::DEFAULT_VPC) {
            v.reason.push_str(
                "; in the account's default VPC: it is replaced on its next replacement, and \
                 new machines go to Cua's own VPC",
            );
        }
        let mut item = CloudSweepItem {
            resource: r.wire(t),
            action: if v.delete {
                "delete".into()
            } else {
                "keep".into()
            },
            reason: v.reason.clone(),
        };
        if v.delete && !dry_run {
            let mut upgraded_pending: Option<Resource> = None;
            if let Some(rec) = matched_rec.filter(|rec| rec.id.is_empty()) {
                let bound = crate::provider::merge_refreshed_record(rec, r.clone());
                match store.upgrade_pending(rec, bound.clone()) {
                    Ok(()) => upgraded_pending = Some(bound),
                    Err(e) => {
                        item.action = "failed".into();
                        item.reason = format!(
                            "{}: could not bind pending record to {}: {e}",
                            v.reason, r.id
                        );
                        store.audit(audit::of_resource(
                            "resource_deleted",
                            r,
                            actor,
                            "failed",
                            &item.reason,
                        ));
                        out.push(item);
                        continue;
                    }
                }
            }
            let effective_rec = upgraded_pending.as_ref().or(matched_rec);
            // A multi-zone claim shares one pending record. Use that record's
            // origin and cleanup intent for each verified ID, but only retire
            // the pending record once the whole group is gone.
            let origin = effective_rec.or_else(|| multi_pending_idx.map(|idx| &records[idx]));
            let delete_target = match origin {
                Some(rec) if is_aliyun_instance(r) => {
                    crate::provider::merge_refreshed_record(rec, r.clone())
                }
                _ => r.clone(),
            };
            match provider
                .delete_in_sweep(listing_conn, &delete_target, &owner)
                .await
            {
                Ok(SweepDelete::Deleted) => {
                    item.action = "deleted".into();
                    if let Some(idx) = multi_pending_idx {
                        *multi_group_deleted.entry(idx).or_insert(0) += 1;
                    }
                    let _ = store.mark_confirmed_deleted(&delete_target, &conn.account);
                    store.audit(audit::of_resource(
                        "resource_deleted",
                        r,
                        actor,
                        "ok",
                        &v.reason,
                    ));
                    // Its relay machine goes too, but never from an unverified
                    // Aliyun cloud tag alone and never while another tracked
                    // resource or local sandbox file still references it.
                    let machine = effective_rec
                        .filter(|x| !x.has_untrusted_relay_machine())
                        .map(|x| x.machine.clone())
                        .filter(|m| !m.is_empty())
                        .or_else(|| {
                            (!is_aliyun_instance(r))
                                .then(|| r.tags.get(model::tag::MACHINE).cloned())
                                .flatten()
                        })
                        .filter(|m| !m.is_empty());
                    if let Some(rec) = effective_rec {
                        let _ = store.forget(rec);
                    } else {
                        for rec in records.iter().filter(|x| {
                            x.provider == r.provider
                                && x.resource_type == r.resource_type
                                && !x.id.is_empty()
                                && x.id == r.id
                        }) {
                            let _ = store.forget(rec);
                        }
                    }
                    if let Some(m) = machine
                        && matches!(
                            store.is_machine_in_use_excluding(&r.provider, &m, Some(&r.id)),
                            Ok(false)
                        )
                    {
                        crate::relay::ConnectionRelay::cleanup_deleted_machine_for_resource(
                            conn,
                            store,
                            &r.provider,
                            &m,
                            Some(&r.id),
                            t,
                        );
                    }
                }
                Ok(SweepDelete::Held { reason }) => {
                    let fresh = provider
                        .list_owned(listing_conn, &owner)
                        .await?
                        .into_iter()
                        .find(|current| current.same_identity(r))
                        .ok_or_else(|| {
                            cua_sandbox_core::Error::Cloud(format!(
                                "{} was held after deletion but missing from the provider refresh",
                                r.id
                            ))
                        })?;
                    item.action = "keep".into();
                    item.reason = reason;
                    if let Some(rec) = effective_rec {
                        let updated = crate::provider::merge_refreshed_record(rec, fresh);
                        item.resource = updated.wire(t);
                        store.record(updated).map_err(cua_sandbox_core::Error::Io)?;
                    } else {
                        item.resource = fresh.wire(t);
                    }
                }
                Err(e) => {
                    item.action = "failed".into();
                    item.reason = format!("{}: {e}", v.reason);
                    store.audit(audit::of_resource(
                        "resource_deleted",
                        r,
                        actor,
                        "failed",
                        &item.reason,
                    ));
                }
            }
        }
        out.push(item);
    }
    for (&idx, &expected_total) in &multi_group_total {
        let seen = multi_group_seen.get(&idx).copied().unwrap_or(0);
        let deleted = multi_group_deleted.get(&idx).copied().unwrap_or(0);
        if expected_total > 0 && seen == expected_total && deleted == expected_total {
            let rec = &records[idx];
            if store.forget(rec).is_ok() {
                let m = rec.machine.clone();
                if !m.is_empty()
                    && !rec.has_untrusted_relay_machine()
                    && matches!(
                        store.is_machine_in_use_excluding(&rec.provider, &m, None),
                        Ok(false)
                    )
                {
                    crate::relay::ConnectionRelay::cleanup_deleted_machine_for_resource(
                        conn,
                        store,
                        &rec.provider,
                        &m,
                        None,
                        t,
                    );
                }
            }
        }
    }
    // Records whose resource is not in the verified ownership listing.
    enum MissingOutcome {
        ConfirmedAbsent,
        Unowned,
        Keep {
            state: Option<String>,
            reason: String,
        },
    }
    for (idx, rec) in records.iter().enumerate() {
        if rec.resource_type == model::RELAY_MACHINE {
            continue;
        }
        if matched_record_indices.contains(&idx) {
            continue;
        }
        if !is_aliyun_instance(rec) && listed.iter().any(|(r, _)| rec.same_identity(r)) {
            continue;
        }
        let outcome = if rec.id.is_empty() {
            let disp = match pending_dispositions.remove(&idx) {
                Some(d) => d,
                None => evaluate_pending(provider, conn, rec, &owner, t, false).await,
            };
            match disp {
                PendingDisposition::InGrace => continue,
                PendingDisposition::ConfirmedAbsent => MissingOutcome::ConfirmedAbsent,
                PendingDisposition::Owned(found) => MissingOutcome::Keep {
                    state: Some(found.state),
                    reason: "still exists in the cloud: its record is left alone".into(),
                },
                PendingDisposition::OwnedMany(found) => MissingOutcome::Keep {
                    state: found.first().map(|f| f.state.clone()),
                    reason: "still exists in the cloud: its record is left alone".into(),
                },
                PendingDisposition::Keep { state, reason, .. } => {
                    MissingOutcome::Keep { state, reason }
                }
            }
        } else if let Some(reason) = unverified_scope_reason(rec, conn) {
            MissingOutcome::Keep {
                state: None,
                reason,
            }
        } else if swept.iter().any(|c| in_scope(rec, c)) {
            let target_conn = if is_aliyun_instance(rec) {
                conn.clone()
            } else {
                scoped_connection(conn_for(&rec.region, &rec.zone), rec)
            };
            match provider.describe(&target_conn, rec).await {
                Ok(None) => MissingOutcome::ConfirmedAbsent,
                Ok(Some((state, tags))) if !model::is_ours(&tags, &owner) => {
                    if is_aliyun_instance(rec) {
                        MissingOutcome::Keep {
                            state: Some(state),
                            reason:
                                "still exists in the cloud, not Cua-owned: not deleted, record kept"
                                    .to_string(),
                        }
                    } else {
                        MissingOutcome::Unowned
                    }
                }
                Ok(Some((state, _))) => MissingOutcome::Keep {
                    state: Some(state),
                    reason: "still exists in the cloud: its record is left alone".to_string(),
                },
                Err(e) => MissingOutcome::Keep {
                    state: None,
                    reason: format!(
                        "could not verify in {}: {e}; its record is left alone",
                        if rec.region.is_empty() {
                            conn.region.as_str()
                        } else {
                            rec.region.as_str()
                        }
                    ),
                },
            }
        } else {
            MissingOutcome::Keep {
                state: None,
                reason: format!(
                    "recorded in {}, which did not answer (this connection is in {}): not checked, left alone",
                    if rec.region.is_empty() {
                        "an unknown region"
                    } else {
                        &rec.region
                    },
                    conn.region
                ),
            }
        };
        let mut w = rec.wire(t);
        // ECS may have honored AutoReleaseTime after the original runtime
        // exited. Only a verified absence can complete that failed create.
        let released = actor == AUTO_ACTOR
            && matches!(outcome, MissingOutcome::ConfirmedAbsent)
            && is_aliyun_instance(rec)
            && !rec.id.is_empty()
            && rec.is_failed_create()
            && rec.create_request_id().is_some()
            && matches!(
                store.is_id_bound_by_other_sandbox(&rec.provider, &rec.id, ""),
                Ok(false)
            );
        match outcome {
            MissingOutcome::ConfirmedAbsent | MissingOutcome::Unowned
                if forget_missing || released =>
            {
                let is_absent = matches!(outcome, MissingOutcome::ConfirmedAbsent);
                if !dry_run {
                    let forgotten = if released {
                        if !store
                            .finish_rollback(rec, &conn.account)
                            .map_err(cua_sandbox_core::Error::Io)?
                        {
                            continue;
                        }
                        true
                    } else {
                        if is_absent {
                            let _ = store.mark_confirmed_deleted(rec, &conn.account);
                        }
                        store.forget(rec).is_ok()
                    };
                    if forgotten
                        && is_absent
                        && !rec.machine.is_empty()
                        && !rec.has_untrusted_relay_machine()
                        && matches!(
                            store.is_machine_in_use_excluding(
                                &rec.provider,
                                &rec.machine,
                                (!rec.id.is_empty()).then_some(rec.id.as_str()),
                            ),
                            Ok(false)
                        )
                    {
                        crate::relay::ConnectionRelay::cleanup_deleted_machine_for_resource(
                            conn,
                            store,
                            &rec.provider,
                            &rec.machine,
                            (!rec.id.is_empty()).then_some(rec.id.as_str()),
                            t,
                        );
                    }
                }
                w.state = "gone".into();
                out.push(CloudSweepItem {
                    resource: w,
                    action: if dry_run {
                        "forget".into()
                    } else {
                        "forgotten".into()
                    },
                    reason: if is_absent {
                        "no longer in the cloud".into()
                    } else {
                        "not Cua-owned in the cloud".into()
                    },
                });
            }
            MissingOutcome::ConfirmedAbsent | MissingOutcome::Unowned => {
                if !rec.id.is_empty() {
                    let reason = "not seen in the cloud: its record is left alone".to_string();
                    tracing::debug!(resource = %rec.id, "{reason}");
                    out.push(CloudSweepItem {
                        resource: w,
                        action: "keep".into(),
                        reason,
                    });
                }
            }
            MissingOutcome::Keep { state, reason } => {
                if let Some(s) = state {
                    if !dry_run
                        && is_aliyun_instance(rec)
                        && !s.trim().is_empty()
                        && rec.cloud_state() != s
                    {
                        let mut updated = rec.clone();
                        if updated.is_failed_create() {
                            updated.extra.insert(model::CLOUD_STATE.into(), s.clone());
                        } else {
                            updated.state = s.clone();
                        }
                        let _ = store.record(updated);
                    }
                    w.state = s;
                }
                tracing::debug!(
                    resource = %if rec.id.is_empty() { &rec.name } else { &rec.id },
                    "{reason}"
                );
                out.push(CloudSweepItem {
                    resource: w,
                    action: "keep".into(),
                    reason,
                });
            }
        }
    }
    Ok(out)
}

/// A report from the rows of every provider.
pub fn report(dry_run: bool, resources: Vec<CloudSweepItem>) -> CloudSweepReport {
    CloudSweepReport { dry_run, resources }
}

/// One resource `live_resources` found, and why it could not be confirmed (if it could not).
pub(crate) struct Live {
    pub resource: Resource,
    pub unverified: Option<String>,
}

/// What to do about resources the connection cannot see.
pub(crate) fn unverified_hint(rs: &[Live]) -> String {
    if rs.iter().all(|l| l.unverified.is_none()) {
        return String::new();
    }
    " An unverified one is recorded but this connection cannot see it (another region, \
     or the cloud did not answer): it was NOT assumed deleted. Connect the cloud again \
     with the region it is in (`cua cloud connect <cloud> --region <region>`) and delete it there."
        .to_string()
}

/// "instance i-1, instance i-2 (unverified: recorded in eu-west-1, ...) and 3 more".
pub(crate) fn describe_live(rs: &[Live]) -> String {
    const SHOWN: usize = 5;
    let mut s = rs
        .iter()
        .take(SHOWN)
        .map(|l| {
            let r = &l.resource;
            let id = if r.id.is_empty() { &r.name } else { &r.id };
            match &l.unverified {
                Some(why) => format!("{} {id} (unverified: {why})", r.resource_type),
                None => match r.extra.get(model::DECOMMISSIONING_HOLD) {
                    Some(why) => format!("{} {id} ({why})", r.resource_type),
                    None => format!("{} {id}", r.resource_type),
                },
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    if rs.len() > SHOWN {
        s.push_str(&format!(" and {} more", rs.len() - SHOWN));
    }
    s
}

/// Guidance appended to `disconnect --delete` errors when stopped decommissioned
/// instances awaiting scheduled cloud release keep Cua's network resources attached.
pub(crate) fn decommissioning_hint(rs: &[Live], provider_name: &str) -> String {
    if !rs
        .iter()
        .any(|l| l.resource.extra.contains_key(model::DECOMMISSIONING_HOLD))
    {
        return String::new();
    }
    format!(
        " Stopped decommissioned instances awaiting scheduled cloud release keep these network resources attached until their release timer fires; wait until then and retry `cua cloud disconnect {provider_name} --delete`."
    )
}

/// Every Cua resource of `provider` that may still be there: what the cloud
/// lists by this owner's tags, plus recorded ones it did not list.
pub(crate) async fn live_resources(
    store: &Store,
    has_relay: bool,
    p: &dyn CloudApi,
    conn: &Connection,
    shared: bool,
) -> Result<Vec<Live>> {
    require_aliyun_bound_account(p.name(), conn)?;
    let owner = store.owner_id().map_err(cua_sandbox_core::Error::Io)?;
    let listed = p.list_owned(conn, &owner).await?;
    let wanted =
        |r: &Resource| shared || matches!(r.resource_type.as_str(), "instance" | "sandbox");
    let t = now();
    let mut out: Vec<Live> = listed
        .iter()
        .filter(|r| wanted(r))
        .map(|r| Live {
            resource: r.clone(),
            unverified: None,
        })
        .collect();
    for rec in store
        .resources()
        .map_err(cua_sandbox_core::Error::Io)?
        .into_iter()
        .filter(|r| r.provider == p.name())
    {
        if listed.iter().any(|r| rec.same_identity(r)) {
            continue;
        }
        if rec.resource_type == model::RELAY_MACHINE {
            if shared && has_relay {
                out.push(Live {
                    resource: rec,
                    unverified: None,
                });
            }
            continue;
        }
        if !wanted(&rec) {
            continue;
        }
        if rec.id.is_empty() {
            match evaluate_pending(p, conn, &rec, &owner, t, false).await {
                PendingDisposition::ConfirmedAbsent => {}
                PendingDisposition::InGrace
                | PendingDisposition::Owned(_)
                | PendingDisposition::OwnedMany(_) => out.push(Live {
                    resource: rec,
                    unverified: None,
                }),
                PendingDisposition::Keep { unverified, .. } => out.push(Live {
                    resource: rec,
                    unverified,
                }),
            }
            continue;
        }
        let unverified = if let Some(why) = unverified_scope_reason(&rec, conn) {
            Some(why)
        } else {
            let there = if is_aliyun_instance(&rec) {
                conn.clone()
            } else {
                scoped_connection(conn, &rec)
            };
            match p.describe(&there, &rec).await {
                Ok(Some((_, tags))) if model::is_ours(&tags, &owner) => None,
                Ok(Some((state, _))) if is_aliyun_instance(&rec) => Some(format!(
                    "recorded in {}, still exists as {state} with changed ownership tags",
                    if rec.region.is_empty() {
                        there.region.as_str()
                    } else {
                        rec.region.as_str()
                    }
                )),
                Ok(_) => continue,
                Err(e) => Some(format!(
                    "recorded in {}, could not be checked: {e}",
                    if rec.region.is_empty() {
                        there.region.as_str()
                    } else {
                        rec.region.as_str()
                    }
                )),
            }
        };
        out.push(Live {
            resource: rec,
            unverified,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tags;

    fn inst(id: &str, tags: BTreeMap<String, String>, created: u64) -> Resource {
        Resource {
            provider: "aws".into(),
            id: id.into(),
            resource_type: "instance".into(),
            created,
            tags,
            ..Default::default()
        }
    }

    const NOW: u64 = 1_000_000;

    #[test]
    fn untagged_and_foreign_resources_are_never_touched() {
        let mine = tags("me", "s", "h", 0);
        let theirs = tags("someone-else", "s", "h", 0);
        let mut unmanaged = mine.clone();
        unmanaged.remove(model::tag::MANAGED);
        for (t, why) in [
            (BTreeMap::new(), "untagged"),
            (theirs, "other owner"),
            (unmanaged, "no managed tag"),
        ] {
            let r = inst("i-x", t.clone(), 1);
            // Even with all=true, even recorded, even expired.
            let recorded = vec![Resource {
                expires: 1,
                ..r.clone()
            }];
            for all in [false, true] {
                let v = verdict(&r, &t, "me", &recorded, all, false, NOW);
                assert!(!v.delete, "{why} all={all}: {v:?}");
            }
        }
    }

    #[test]
    fn ours_go_when_expired_orphaned_or_all() {
        let live = tags("me", "s", "h", NOW + 100);
        let expired = tags("me", "s", "h", NOW - 1);
        let rec_live = Resource {
            sandbox: "aws:space-1".into(),
            state: "running".into(),
            ..inst("i-1", live.clone(), NOW - 10)
        };
        // Recorded with its sandbox, not expired: kept.
        assert!(
            !verdict(
                &rec_live,
                &live,
                "me",
                std::slice::from_ref(&rec_live),
                false,
                true,
                NOW
            )
            .delete
        );
        // Expired: deleted.
        assert!(verdict(&rec_live, &expired, "me", &[], false, true, NOW).delete);
        // Unrecorded and old: an orphan of this owner.
        let old = inst("i-2", live.clone(), NOW - GRACE_SECS - 1);
        assert_eq!(
            verdict(&old, &live, "me", &[], false, true, NOW).reason,
            "no sandbox refers to it"
        );
        // Unrecorded but young: being created.
        let young = inst("i-3", live.clone(), NOW - 5);
        assert!(!verdict(&young, &live, "me", &[], false, true, NOW).delete);
        // all: everything ours.
        assert!(
            verdict(
                &rec_live,
                &live,
                "me",
                std::slice::from_ref(&rec_live),
                true,
                true,
                NOW
            )
            .delete
        );
    }

    /// A joined pool host is never an orphan to the automatic sweep, however
    /// long it serves (its record keeps the state the cloud returned at
    /// create, Hetzner's "pending"); its TTL still ends it.
    #[test]
    fn a_pool_host_is_kept_until_its_ttl() {
        let live = tags("me", "host:hetzner-1", "h", NOW + 3600);
        let host = Resource {
            provider: "hetzner".into(),
            sandbox: "host:hetzner-1".into(),
            state: "pending".into(),
            ..inst("171928710", live.clone(), NOW - GRACE_SECS - 60)
        };
        let recs = std::slice::from_ref(&host);
        let v = verdict(&host, &live, "me", recs, false, true, NOW);
        assert!(!v.delete, "{v:?}");
        let expired = tags("me", "host:hetzner-1", "h", NOW - 1);
        let gone = Resource {
            expires: NOW - 1,
            ..host.clone()
        };
        assert!(
            verdict(
                &gone,
                &expired,
                "me",
                std::slice::from_ref(&gone),
                false,
                true,
                NOW
            )
            .delete
        );
    }

    #[test]
    fn what_a_failed_create_left_goes_without_the_grace_period() {
        let t = tags("me", "s", "c", NOW + 3600);
        let r = Resource {
            state: "failed".into(),
            sandbox: "aws:s".into(),
            created: NOW - 5,
            ..inst("i-9", t.clone(), NOW - 5)
        };
        let v = verdict(&r, &t, "me", std::slice::from_ref(&r), false, true, NOW);
        assert!(v.delete, "{v:?}");
        assert_eq!(v.reason, "a failed create left it");
    }

    #[test]
    fn shared_resources_go_only_with_all_and_no_instance_left() {
        let t = tags("me", "", "", 0);
        let sg = Resource {
            provider: "aws".into(),
            id: "sg-1".into(),
            resource_type: "security_group".into(),
            ..Default::default()
        };
        assert!(!verdict(&sg, &t, "me", &[], false, false, NOW).delete);
        assert!(!verdict(&sg, &t, "me", &[], true, true, NOW).delete);
        assert!(verdict(&sg, &t, "me", &[], true, false, NOW).delete);
    }

    #[test]
    fn delete_rank_orders_inside_out_with_vswitch_after_security_group() {
        assert!(
            Resource::delete_rank_for("instance") < Resource::delete_rank_for("security_group")
        );
        assert!(Resource::delete_rank_for("security_group") < Resource::delete_rank_for("vswitch"));
        assert_eq!(
            Resource::delete_rank_for("vswitch"),
            Resource::delete_rank_for("subnet")
        );
        assert!(Resource::delete_rank_for("vswitch") < Resource::delete_rank_for("vpc"));
    }

    #[test]
    fn same_distinguishes_distinct_ids_with_same_name_and_matches_pending() {
        let sg1 = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "security_group".into(),
            id: "sg-1".into(),
            name: "cua-sandboxes-owner1".into(),
            ..Default::default()
        };
        let sg2 = Resource {
            id: "sg-2".into(),
            ..sg1.clone()
        };
        let sg1_unnamed = Resource {
            name: String::new(),
            ..sg1.clone()
        };
        let pending = Resource {
            id: String::new(),
            ..sg1.clone()
        };
        assert!(!sg1.same_identity(&sg2));
        assert!(sg1.same_identity(&sg1_unnamed));
        assert!(pending.same_identity(&sg1));
        assert!(sg2.same_identity(&pending));
    }

    #[test]
    fn decommissioning_hold_keeps_shared_resource_and_formats_hint() {
        let t = tags("me", "", "", 0);
        let mut sg = Resource {
            provider: "aliyun-ecs".into(),
            id: "sg-hold".into(),
            resource_type: "security_group".into(),
            ..Default::default()
        };
        sg.extra.insert(
            model::DECOMMISSIONING_HOLD.into(),
            "held by stopped Cua instances awaiting AutoReleaseTime (2026-11-25T06:30:00Z)".into(),
        );
        let v_unforced = verdict(&sg, &t, "me", &[], false, false, NOW);
        assert!(!v_unforced.delete, "{v_unforced:?}");
        assert_eq!(v_unforced.reason, "shared by Cua sandboxes here");

        let v_live = verdict(&sg, &t, "me", &[], true, true, NOW);
        assert!(!v_live.delete, "{v_live:?}");
        assert_eq!(v_live.reason, "shared by Cua sandboxes here");

        let v = verdict(&sg, &t, "me", &[], true, false, NOW);
        assert!(!v.delete, "{v:?}");
        assert!(v.reason.contains("AutoReleaseTime"), "{v:?}");
        assert!(v.reason.contains("2026-11-25T06:30:00Z"), "{v:?}");

        let live = vec![Live {
            resource: sg,
            unverified: None,
        }];
        let desc = describe_live(&live);
        assert!(desc.contains("AutoReleaseTime"), "{desc}");
        let hint = decommissioning_hint(&live, "aliyun-ecs");
        assert!(
            hint.contains("cua cloud disconnect aliyun-ecs --delete"),
            "{hint}"
        );
    }

    #[tokio::test]
    async fn sweep_provider_converts_single_pass_decommissioning_hold_error_to_keep() {
        struct HoldApi {
            sg_tags: BTreeMap<String, String>,
        }
        #[async_trait::async_trait]
        impl CloudApi for HoldApi {
            fn name(&self) -> &'static str {
                "aliyun-ecs"
            }
            fn title(&self) -> &'static str {
                "Alibaba Cloud ECS"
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
                Ok(None)
            }
            async fn stop(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
                Ok(())
            }
            async fn start(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
                Ok(())
            }
            async fn delete(&self, _c: &Connection, _r: &Resource, _o: &str) -> Result<()> {
                Ok(())
            }
            async fn delete_in_sweep(
                &self,
                _c: &Connection,
                r: &Resource,
                _o: &str,
            ) -> Result<SweepDelete> {
                if is_shared(r) {
                    return Ok(SweepDelete::Held {
                        reason: "held by stopped Cua instances awaiting AutoReleaseTime (2026-11-25T06:45:00Z)".into(),
                    });
                }
                Ok(SweepDelete::Deleted)
            }
            async fn list_owned(&self, _c: &Connection, _o: &str) -> Result<Vec<Resource>> {
                Ok(vec![
                    Resource {
                        provider: "aliyun-ecs".into(),
                        id: "i-1".into(),
                        resource_type: "instance".into(),
                        region: "cn-hangzhou".into(),
                        tags: self.sg_tags.clone(),
                        state: "running".into(),
                        ..Default::default()
                    },
                    Resource {
                        provider: "aliyun-ecs".into(),
                        id: "sg-1".into(),
                        resource_type: "security_group".into(),
                        region: "cn-hangzhou".into(),
                        tags: self.sg_tags.clone(),
                        state: "available".into(),
                        ..Default::default()
                    },
                ])
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let owner = store.owner_id().unwrap();
        let api = HoldApi {
            sg_tags: tags(&owner, "", "", 0),
        };
        let conn = Connection {
            provider: "aliyun-ecs".into(),
            region: "cn-hangzhou".into(),
            account: "123456789012".into(),
            ..Default::default()
        };
        let rows = sweep_provider(
            &api,
            &conn,
            &store,
            SweepOpts {
                dry_run: false,
                all: true,
                actor: "sweep",
                forget_missing: false,
            },
        )
        .await
        .unwrap();
        let sg_row = rows.iter().find(|r| r.resource.id == "sg-1").unwrap();
        assert_eq!(sg_row.action, "keep", "{sg_row:?}");
        assert!(sg_row.reason.contains("2026-11-25T06:45:00Z"), "{sg_row:?}");
        assert!(
            !store
                .audit_entries(20)
                .unwrap()
                .iter()
                .any(|a| a.outcome == "failed")
        );
    }
}
