// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Read-only preflight checks (`cua cloud test aliyun-ecs` / `connect` and
//! per-create `ProvisionSpec` preflight) verifying credentials, region, machine
//! offerings, official & configured Cloud Image IDs, existing VPC/VSwitch
//! validity, and RAM permissions without creating resources.

use std::collections::BTreeMap;

use super::AliyunEcs;
use super::client::{
    ApiBody, ECS_API_VERSION, STS_API_VERSION, VPC_API_VERSION, api_error_code_message,
    map_api_error, validate_region,
};
use super::existing_vpc;
use super::image;
use super::net;
use super::sizing::{
    InstanceTypeMeta, LINUX_INSTANCE_TYPE, WINDOWS_INSTANCE_TYPE, default_instance_type_for,
    describe_instance_types_batch, ecs_instance_spec, is_excluded_instance_family,
    lookup_instance_type, query_available_instance_types, select_best_dynamic_candidate,
    system_disk_for, target_compute_for, validate_disk_gb,
};
use crate::api::Tested;
use crate::model::{Connection, MaxSize, ProvisionSpec, tag};

async fn check_credentials_and_region(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    t: &mut Tested,
) -> Option<()> {
    let profile_hint = api.profile_hint(conn);

    let (_, source) = match api.resolve_credentials(profile_hint) {
        Ok(v) => v,
        Err(e) => {
            t.check("credentials", false, e.to_string());
            return None;
        }
    };

    let identity = match api
        .call_ok(
            &api.sts_endpoint,
            "GET",
            "GetCallerIdentity",
            STS_API_VERSION,
            &[],
            profile_hint,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            t.check("credentials", false, e.to_string());
            return None;
        }
    };
    let account_id = identity["AccountId"]
        .as_str()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    if account_id.is_empty() {
        t.check(
            "credentials",
            false,
            "sts:GetCallerIdentity returned an empty AccountId",
        );
        return None;
    }
    t.account = account_id.clone();
    t.check(
        "credentials",
        true,
        format!("{}; account {account_id}", source.describe()),
    );

    let ecs = api.ecs_endpoint(region);
    match api
        .call_ok(
            &ecs,
            "GET",
            "DescribeRegions",
            ECS_API_VERSION,
            &[],
            profile_hint,
        )
        .await
    {
        Ok(v) => {
            let found = v["Regions"]["Region"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|r| r["RegionId"].as_str() == Some(region));
            if found {
                t.check("region", true, format!("{region} available"));
                Some(())
            } else {
                t.check(
                    "region",
                    false,
                    format!("region {region:?} is not enabled in this account"),
                );
                None
            }
        }
        Err(e) => {
            t.check("region", false, e.to_string());
            None
        }
    }
}

async fn validate_explicit_instance_type(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    available_types: &[String],
    custom_type: &str,
    t: &mut Tested,
) -> Option<String> {
    if !available_types.iter().any(|x| x == custom_type) {
        t.check(
            "machine",
            false,
            format!("instance type {custom_type:?} is not available for PostPaid ECS in {region}"),
        );
        return None;
    }
    let (vcpus, mem_mb, usd) = match lookup_instance_type(api, conn, region, custom_type).await {
        Ok(s) => s,
        Err(e) => {
            t.check("machine", false, e.to_string());
            return None;
        }
    };
    if let Some(max) = conn.max_size
        && !max.fits(vcpus, mem_mb)
    {
        t.check(
            "machine",
            false,
            format!(
                "instance type {custom_type:?} ({vcpus} vCPU, {} GB) exceeds --max-size {max}",
                mem_mb.div_ceil(1024)
            ),
        );
        return None;
    }
    t.check(
        "machine",
        true,
        format!(
            "{} instance types in {region}; configured {custom_type} ({vcpus} vCPU, {} GB, ~${usd:.3}/h)",
            available_types.len(),
            mem_mb.div_ceil(1024),
        ),
    );
    Some(custom_type.to_string())
}

#[allow(clippy::too_many_arguments)]
fn pick_dynamic_baseline(
    family: &str,
    target_vcpus: u32,
    target_mem_mb: u64,
    default_fallback: &str,
    max_size: Option<MaxSize>,
    available_types: &[String],
    cands: &[(String, Vec<String>)],
    meta_map: &BTreeMap<String, InstanceTypeMeta>,
) -> (String, f64) {
    if let Some((id, meta, _)) = select_best_dynamic_candidate(
        family,
        target_vcpus,
        target_mem_mb,
        max_size,
        cands,
        meta_map,
    ) {
        return (id, meta.usd_per_hour);
    }
    if family == "windows"
        && let Some((id, meta, _)) =
            select_best_dynamic_candidate("linux", 2, 4096, max_size, cands, meta_map)
    {
        return (id, meta.usd_per_hour);
    }
    if let Some(first) = available_types
        .iter()
        .find(|id| !is_excluded_instance_family(id, None, None))
        .or_else(|| available_types.first())
    {
        let u = meta_map
            .get(first)
            .map(|m| m.usd_per_hour)
            .or_else(|| ecs_instance_spec(first).map(|(_, _, u)| u))
            .unwrap_or(0.043);
        (first.clone(), u)
    } else {
        let u = ecs_instance_spec(default_fallback)
            .map(|(_, _, u)| u)
            .unwrap_or(0.043);
        (default_fallback.to_string(), u)
    }
}

async fn check_existing_vpc<'a>(
    api: &AliyunEcs,
    conn: &'a Connection,
    region: &str,
    t: &mut Tested,
) -> Option<Option<(&'a str, &'a str)>> {
    let existing_vpc_pair = conn.vpc_id.as_deref().zip(conn.vswitch_id.as_deref());
    if let Some((vpc_id, vswitch_id)) = existing_vpc_pair {
        let profile_hint = api.profile_hint(conn);
        match existing_vpc::validate_existing_vpc(api, region, vpc_id, vswitch_id, profile_hint)
            .await
        {
            Ok(info) => {
                t.check(
                    "vpc",
                    true,
                    format!(
                        "VPC {vpc_id} / VSwitch {vswitch_id} available in {region} ({})",
                        if info.zone_id.is_empty() {
                            "zone unknown"
                        } else {
                            info.zone_id.as_str()
                        }
                    ),
                );
            }
            Err(e) => {
                t.check("vpc", false, e.to_string());
                return None;
            }
        }
    }
    Some(existing_vpc_pair)
}

async fn check_permissions_and_dry_run(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    existing_vpc_pair: Option<(&str, &str)>,
    dry_run_targets: &[(String, String)],
    t: &mut Tested,
) {
    if dry_run_targets.is_empty() {
        t.check("permissions", false, "no target image resolved for DryRun");
        return;
    }

    let profile_hint = api.profile_hint(conn);
    let ecs = api.ecs_endpoint(region);
    let vpc = api.vpc_endpoint(region);

    // Alibaba Cloud ECS `CreateSecurityGroup` does not support `DryRun=true`, so
    // preflight never invokes `CreateSecurityGroup`.
    if let Err(e) = api
        .call_ok(
            &ecs,
            "GET",
            "DescribeInstances",
            ECS_API_VERSION,
            &[
                ("RegionId".into(), region.to_string()),
                ("PageSize".into(), "1".into()),
            ],
            profile_hint,
        )
        .await
    {
        t.check("permissions", false, e.to_string());
        return;
    }

    let (vsw_id, matching_sg_id) = if let Some((vpc_id, vswitch_id)) = existing_vpc_pair {
        let sgs = match api
            .call_ok(
                &ecs,
                "GET",
                "DescribeSecurityGroups",
                ECS_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("VpcId".into(), vpc_id.to_string()),
                    ("PageSize".into(), "50".into()),
                ],
                profile_hint,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                t.check("permissions", false, e.to_string());
                return;
            }
        };
        let sg_id = sgs["SecurityGroups"]["SecurityGroup"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|sg| {
                sg["VpcId"].as_str() == Some(vpc_id)
                    && net::tags_of(sg).get(tag::MANAGED).map(String::as_str) == Some("true")
            })
            .and_then(|sg| sg["SecurityGroupId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (Some(vswitch_id.to_string()), sg_id)
    } else {
        if let Err(e) = api
            .call_ok(
                &vpc,
                "GET",
                "DescribeVpcs",
                VPC_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("PageSize".into(), "1".into()),
                ],
                profile_hint,
            )
            .await
        {
            t.check("permissions", false, e.to_string());
            return;
        }

        let vsw = match api
            .call_ok(
                &vpc,
                "GET",
                "DescribeVSwitches",
                VPC_API_VERSION,
                &[
                    ("RegionId".into(), region.to_string()),
                    ("PageSize".into(), "1".into()),
                ],
                profile_hint,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                t.check("permissions", false, e.to_string());
                return;
            }
        };

        let first_vsw = vsw["VSwitches"]["VSwitch"]
            .as_array()
            .and_then(|a| a.first());
        let vsw_id = first_vsw
            .and_then(|x| x["VSwitchId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let vsw_vpc_id = first_vsw
            .and_then(|x| x["VpcId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut sg_params = vec![
            ("RegionId".into(), region.to_string()),
            ("PageSize".into(), "10".into()),
        ];
        if let Some(ref vpc_id) = vsw_vpc_id {
            sg_params.push(("VpcId".into(), vpc_id.clone()));
        }
        let sgs = match api
            .call_ok(
                &ecs,
                "GET",
                "DescribeSecurityGroups",
                ECS_API_VERSION,
                &sg_params,
                profile_hint,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                t.check("permissions", false, e.to_string());
                return;
            }
        };

        let matching_sg_id = vsw_vpc_id.as_deref().and_then(|vpc_id| {
            sgs["SecurityGroups"]["SecurityGroup"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|sg| sg["VpcId"].as_str() == Some(vpc_id))
                .and_then(|sg| sg["SecurityGroupId"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        (vsw_id, matching_sg_id)
    };

    if existing_vpc_pair.is_none() {
        let vpc_dry_params = vec![
            ("RegionId".into(), region.to_string()),
            ("CidrBlock".into(), net::VPC_CIDR.into()),
            ("VpcName".into(), "cua-sb-dryrun".into()),
            ("Tag.1.Key".into(), tag::MANAGED.into()),
            ("Tag.1.Value".into(), "true".into()),
            ("DryRun".into(), "true".into()),
        ];
        match api
            .call_raw(
                &vpc,
                "POST",
                "CreateVpc",
                VPC_API_VERSION,
                &vpc_dry_params,
                profile_hint,
            )
            .await
        {
            Ok((status, body)) => {
                let code = match &body {
                    ApiBody::Json(v) => api_error_code_message(v).0,
                    ApiBody::Text(_) => "",
                };
                if status.is_success() || code != "DryRunOperation" {
                    t.check(
                        "permissions",
                        false,
                        map_api_error("CreateVpc", VPC_API_VERSION, status, &body).to_string(),
                    );
                    return;
                }
            }
            Err(e) => {
                t.check("permissions", false, e.to_string());
                return;
            }
        }
    }

    let has_matching_sg = matching_sg_id.is_some();
    let has_vswitch = vsw_id.is_some();
    let mut passed_auth_without_vswitch = false;

    for (dry_run_image, instance_type) in dry_run_targets {
        let mut run_params = vec![
            ("RegionId".into(), region.to_string()),
            ("ImageId".into(), dry_run_image.clone()),
            ("InstanceType".into(), instance_type.clone()),
            ("Tag.1.Key".into(), tag::MANAGED.into()),
            ("Tag.1.Value".into(), "true".into()),
            ("DryRun".into(), "true".into()),
        ];
        if conn.no_public_ip {
            run_params.push(("InternetMaxBandwidthOut".into(), "0".into()));
        }
        if let Some(ref id) = vsw_id {
            run_params.push(("VSwitchId".into(), id.clone()));
            if let Some(ref sg_id) = matching_sg_id {
                run_params.push(("SecurityGroupId".into(), sg_id.clone()));
            }
        }

        match api
            .call_raw(
                &ecs,
                "POST",
                "RunInstances",
                ECS_API_VERSION,
                &run_params,
                profile_hint,
            )
            .await
        {
            Ok((status, body)) => {
                let code = match &body {
                    ApiBody::Json(v) => api_error_code_message(v).0,
                    ApiBody::Text(_) => "",
                };
                if !status.is_success() && code == "DryRunOperation" {
                    continue;
                }
                if !has_vswitch && !status.is_success() && code == "InvalidVSwitchId.NotFound" {
                    passed_auth_without_vswitch = true;
                    continue;
                }
                if existing_vpc_pair.is_some()
                    && !has_matching_sg
                    && !status.is_success()
                    && matches!(
                        code,
                        "InvalidSecurityGroupId" | "InvalidSecurityGroupId.NotFound"
                    )
                {
                    continue;
                }
                t.check(
                    "permissions",
                    false,
                    format!(
                        "{} (ImageId={dry_run_image}, InstanceType={instance_type})",
                        map_api_error("RunInstances", ECS_API_VERSION, status, &body)
                    ),
                );
                return;
            }
            Err(e) => {
                t.check("permissions", false, e.to_string());
                return;
            }
        }
    }

    let msg = if passed_auth_without_vswitch {
        "RAM permissions verified (RunInstances DryRun passed auth check)"
    } else if existing_vpc_pair.is_some() {
        "RAM permissions verified (RunInstances DryRun passed)"
    } else {
        "RAM permissions verified (RunInstances, CreateVpc DryRun passed)"
    };
    t.check("permissions", true, msg);
}

pub(crate) async fn run_preflight_test(api: &AliyunEcs, conn: &Connection) -> Tested {
    let mut t = Tested::default();
    if check_credentials_and_region(api, conn, &conn.region, &mut t)
        .await
        .is_none()
    {
        return t;
    }

    let available_types: Vec<String> =
        match query_available_instance_types(api, conn, &conn.region, None, None, None).await {
            Ok(available) => {
                let list: Vec<String> = available.into_iter().map(|(id, _)| id).collect();
                if list.is_empty() {
                    t.check(
                        "machine",
                        false,
                        format!(
                            "no PostPaid ECS instance types available in {}",
                            conn.region
                        ),
                    );
                    return t;
                }
                list
            }
            Err(e) => {
                t.check("machine", false, e.to_string());
                return t;
            }
        };

    let windows_only = conn.windows_image_id.is_some() && conn.linux_image_id.is_none();
    let (linux_type, windows_type) = if let Some(ref custom_type) = conn.instance_type {
        let Some(validated) = validate_explicit_instance_type(
            api,
            conn,
            &conn.region,
            &available_types,
            custom_type,
            &mut t,
        )
        .await
        else {
            return t;
        };
        (validated.clone(), validated)
    } else {
        let meta_map =
            describe_instance_types_batch(api, conn, &conn.region, &available_types).await;
        let cands: Vec<(String, Vec<String>)> = available_types
            .iter()
            .cloned()
            .map(|id| (id, Vec::new()))
            .collect();
        if windows_only {
            let (picked, est_usd) = pick_dynamic_baseline(
                "windows",
                4,
                8192,
                WINDOWS_INSTANCE_TYPE,
                conn.max_size,
                &available_types,
                &cands,
                &meta_map,
            );
            t.check(
                "machine",
                true,
                format!(
                    "{} instance types in {}; baseline {picked} (~${est_usd:.3}/h)",
                    available_types.len(),
                    conn.region,
                ),
            );
            (picked.clone(), picked)
        } else {
            let (picked_linux, est_usd) = pick_dynamic_baseline(
                "linux",
                2,
                4096,
                LINUX_INSTANCE_TYPE,
                conn.max_size,
                &available_types,
                &cands,
                &meta_map,
            );
            t.check(
                "machine",
                true,
                format!(
                    "{} instance types in {}; baseline {picked_linux} (~${est_usd:.3}/h)",
                    available_types.len(),
                    conn.region,
                ),
            );
            let picked_windows = if conn.windows_image_id.is_some() {
                pick_dynamic_baseline(
                    "windows",
                    4,
                    8192,
                    WINDOWS_INSTANCE_TYPE,
                    conn.max_size,
                    &available_types,
                    &cands,
                    &meta_map,
                )
                .0
            } else {
                picked_linux.clone()
            };
            (picked_linux, picked_windows)
        }
    };

    let has_custom_images = conn.windows_image_id.is_some() || conn.linux_image_id.is_some();
    let mut dry_run_targets: Vec<(String, String)> = Vec::new();
    if !has_custom_images {
        match image::resolve_official_image_for_instance_type(
            api,
            conn,
            &conn.region,
            "linux",
            Some(&linux_type),
        )
        .await
        {
            Ok(img) => {
                t.check("image", true, format!("Ubuntu 24.04 ({})", img.image_id));
                dry_run_targets.push((img.image_id, linux_type.clone()));
            }
            Err(e) => {
                t.check("image", false, e.to_string());
                return t;
            }
        }
    }

    let Some(existing_vpc_pair) = check_existing_vpc(api, conn, &conn.region, &mut t).await else {
        return t;
    };

    if has_custom_images {
        let mut custom_images_ok = true;
        if let Some(ref win_id) = conn.windows_image_id {
            match image::validate_image_id(api, conn, &conn.region, win_id, "windows").await {
                Ok(img) => {
                    t.check(
                        "windows_image",
                        true,
                        format!("Windows Cloud Image ID {} available", img.image_id),
                    );
                    dry_run_targets.push((img.image_id, windows_type.clone()));
                }
                Err(e) => {
                    t.check("windows_image", false, e.to_string());
                    custom_images_ok = false;
                }
            }
        }
        if let Some(ref lin_id) = conn.linux_image_id {
            match image::validate_image_id(api, conn, &conn.region, lin_id, "linux").await {
                Ok(img) => {
                    t.check(
                        "linux_image",
                        true,
                        format!("Linux Cloud Image ID {} available", img.image_id),
                    );
                    dry_run_targets.push((img.image_id, linux_type.clone()));
                }
                Err(e) => {
                    t.check("linux_image", false, e.to_string());
                    custom_images_ok = false;
                }
            }
        }
        if !custom_images_ok {
            return t;
        }
    }

    check_permissions_and_dry_run(
        api,
        conn,
        &conn.region,
        existing_vpc_pair,
        &dry_run_targets,
        &mut t,
    )
    .await;
    t
}

pub(crate) async fn run_preflight_for_spec(
    api: &AliyunEcs,
    conn: &Connection,
    spec: &ProvisionSpec,
) -> Tested {
    let mut t = Tested::default();
    let region = match validate_region(spec.region_or(conn)) {
        Ok(r) => r,
        Err(e) => {
            t.check("region", false, e.to_string());
            return t;
        }
    };
    let mut effective_conn = conn.clone();
    if effective_conn.region != region {
        effective_conn.region = region.clone();
    }

    if check_credentials_and_region(api, &effective_conn, &region, &mut t)
        .await
        .is_none()
    {
        return t;
    }

    if let Err(e) = AliyunEcs::validate_family_runtime(spec) {
        t.check("machine", false, e.to_string());
        return t;
    }
    if spec.disk_gb > 0
        && let Err(e) = validate_disk_gb(spec.disk_gb)
    {
        t.check("machine", false, e.to_string());
        return t;
    }
    let (effective_disk_gb, _) = system_disk_for(spec);
    if let Err(e) = validate_disk_gb(effective_disk_gb) {
        t.check("machine", false, e.to_string());
        return t;
    }
    if let Some(max) = effective_conn.max_size
        && !max.fits_disk(effective_disk_gb)
    {
        t.check(
            "machine",
            false,
            format!("disk size {effective_disk_gb} GiB exceeds --max-size {max}"),
        );
        return t;
    }

    let is_windows = spec.family == "windows";
    let normalized_cloud_image_id = match cua_sandbox_core::byoc::normalize_optional_token(
        "cloud_image_id",
        spec.cloud_image_id.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => {
            t.check(
                if is_windows {
                    "windows_image"
                } else {
                    "linux_image"
                },
                false,
                e.to_string(),
            );
            return t;
        }
    };

    let available_types: Vec<String> =
        match query_available_instance_types(api, &effective_conn, &region, None, None, None).await
        {
            Ok(available) => {
                let list: Vec<String> = available.into_iter().map(|(id, _)| id).collect();
                if list.is_empty() {
                    t.check(
                        "machine",
                        false,
                        format!("no PostPaid ECS instance types available in {region}"),
                    );
                    return t;
                }
                list
            }
            Err(e) => {
                t.check("machine", false, e.to_string());
                return t;
            }
        };

    let spec_explicit = spec.machine_type.trim();
    let explicit_type = if spec.machine_type_explicit {
        if spec_explicit.is_empty() {
            t.check(
                "machine",
                false,
                "aliyun-ecs: instance_type cannot be empty",
            );
            return t;
        }
        Some(spec_explicit.to_string())
    } else if !spec_explicit.is_empty() && spec_explicit != default_instance_type_for(&spec.family)
    {
        Some(spec_explicit.to_string())
    } else {
        effective_conn
            .instance_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let target_type = if let Some(ref custom_type) = explicit_type {
        let Some(validated) = validate_explicit_instance_type(
            api,
            &effective_conn,
            &region,
            &available_types,
            custom_type,
            &mut t,
        )
        .await
        else {
            return t;
        };
        validated
    } else {
        let (target_vcpus, target_mem_gib) = target_compute_for(spec);
        let target_mem_mb = u64::from(target_mem_gib) * 1024;
        if let Some(max) = effective_conn.max_size
            && !max.fits(target_vcpus, target_mem_mb)
        {
            t.check(
                "machine",
                false,
                format!(
                    "{} baseline ({target_vcpus} vCPU, {target_mem_gib} GB) exceeds --max-size {max}",
                    spec.family
                ),
            );
            return t;
        }
        let meta_map =
            describe_instance_types_batch(api, &effective_conn, &region, &available_types).await;
        let cands: Vec<(String, Vec<String>)> = available_types
            .iter()
            .cloned()
            .map(|id| (id, Vec::new()))
            .collect();
        let (picked, est_usd) = if let Some((id, meta, _)) = select_best_dynamic_candidate(
            &spec.family,
            target_vcpus,
            target_mem_mb,
            effective_conn.max_size,
            &cands,
            &meta_map,
        ) {
            (id, meta.usd_per_hour)
        } else if let Some(max) = effective_conn.max_size {
            t.check(
                "machine",
                false,
                format!(
                    "no available PostPaid ECS instance type in {region} fits --max-size {max}"
                ),
            );
            return t;
        } else {
            pick_dynamic_baseline(
                &spec.family,
                target_vcpus,
                target_mem_mb,
                default_instance_type_for(&spec.family),
                None,
                &available_types,
                &cands,
                &meta_map,
            )
        };
        t.check(
            "machine",
            true,
            format!(
                "{} instance types in {region}; baseline {picked} (~${est_usd:.3}/h)",
                available_types.len(),
            ),
        );
        picked
    };

    let Some(existing_vpc_pair) = check_existing_vpc(api, &effective_conn, &region, &mut t).await
    else {
        return t;
    };

    let mut normalized_spec = spec.clone();
    normalized_spec.cloud_image_id = normalized_cloud_image_id;
    let resolved_image = match image::resolve_image_id_for_instance_type(
        api,
        &effective_conn,
        &normalized_spec,
        Some(&target_type),
    )
    .await
    {
        Ok(img) => {
            if img.source == "official-fallback" {
                let label = if is_windows {
                    "Windows Server"
                } else {
                    "Ubuntu 24.04"
                };
                t.check("image", true, format!("{label} ({})", img.image_id));
            } else if is_windows {
                t.check(
                    "windows_image",
                    true,
                    format!(
                        "Windows Cloud Image ID {} available ({})",
                        img.image_id, img.source
                    ),
                );
            } else {
                t.check(
                    "linux_image",
                    true,
                    format!(
                        "Linux Cloud Image ID {} available ({})",
                        img.image_id, img.source
                    ),
                );
            }
            img.image_id
        }
        Err(e) => {
            let has_explicit = normalized_spec.cloud_image_id.is_some()
                || (is_windows && effective_conn.windows_image_id.is_some())
                || (!is_windows && effective_conn.linux_image_id.is_some());
            let chk_name = if has_explicit {
                if is_windows {
                    "windows_image"
                } else {
                    "linux_image"
                }
            } else {
                "image"
            };
            t.check(chk_name, false, e.to_string());
            return t;
        }
    };

    check_permissions_and_dry_run(
        api,
        &effective_conn,
        &region,
        existing_vpc_pair,
        &[(resolved_image, target_type)],
        &mut t,
    )
    .await;
    t
}
