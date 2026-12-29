// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Read-only permission checks using the selected image and disk capacity.
use super::super::client::{
    ApiBody, ECS_API_VERSION, VPC_API_VERSION, api_error_code_message, map_api_error,
};
use super::super::{AliyunEcs, net};
use crate::api::Tested;
use crate::model::{Connection, tag};

pub(super) struct DryRunImage {
    pub id: String,
    pub disk_gb: Option<u32>,
}

pub(super) async fn check_permissions_and_dry_run(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    existing_vpc_pair: Option<(&str, &str)>,
    dry_run_targets: &[(DryRunImage, String)],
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

    for (image, instance_type) in dry_run_targets {
        let dry_run_image = &image.id;
        let mut run_params = vec![
            ("RegionId".into(), region.to_string()),
            ("ImageId".into(), dry_run_image.clone()),
            ("InstanceType".into(), instance_type.clone()),
            ("Tag.1.Key".into(), tag::MANAGED.into()),
            ("Tag.1.Value".into(), "true".into()),
            ("DryRun".into(), "true".into()),
        ];
        if let Some(size) = image.disk_gb {
            run_params.push(("SystemDisk.Size".into(), size.to_string()));
        }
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
