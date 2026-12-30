// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Availability zone discovery and stock-first candidate ordering for `aliyun-ecs`.

use std::collections::BTreeSet;

use cua_sandbox_core::Error;

use super::AliyunEcs;
use super::client::ECS_API_VERSION;
use crate::api::Result;
use crate::model::Connection;

/// ECS still sells ClosedWithStock capacity, but will not replenish it.
/// Only an explicit request for this exact type may use that capacity.
/// Automatic sizing and zone ranking prefer replenishable stock.
pub(super) fn available_instance_type<'a>(
    resource: &'a serde_json::Value,
    explicit_type: Option<&str>,
) -> Option<&'a str> {
    let name = resource["Value"].as_str()?.trim();
    if name.is_empty() || resource["Status"].as_str()? != "Available" {
        return None;
    }
    match resource["StatusCategory"].as_str()?.trim() {
        "WithStock" => Some(name),
        "ClosedWithStock" if explicit_type == Some(name) => Some(name),
        _ => None,
    }
}

/// Discovers availability zones in deterministic order: stock-available zones
/// for `instance_type` first, supplemented by remaining available zones from
/// `DescribeZones`.
pub async fn discover_zones(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    instance_type: &str,
) -> Result<Vec<String>> {
    discover_zones_with_stock(api, conn, region, instance_type, None).await
}

/// Orders candidate zones putting `precomputed_stock_zones` first (avoiding a
/// duplicate `DescribeAvailableResource` call when sizing already fetched them),
/// supplemented by remaining zones from `DescribeZones`.
pub(crate) async fn discover_zones_with_stock(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    instance_type: &str,
    precomputed_stock_zones: Option<&[String]>,
) -> Result<Vec<String>> {
    let profile_hint = api.profile_hint(conn);
    let ecs_ep = api.ecs_endpoint(region);

    let mut avail_err: Option<Error> = None;
    let mut stock_zones: Vec<String> = match precomputed_stock_zones {
        Some(zones) if !zones.is_empty() => {
            let mut z = zones.to_vec();
            z.sort();
            z
        }
        _ => {
            let mut found = Vec::new();
            match api
                .call_ok(
                    &ecs_ep,
                    "GET",
                    "DescribeAvailableResource",
                    ECS_API_VERSION,
                    &[
                        ("RegionId".into(), region.to_string()),
                        ("DestinationResource".into(), "InstanceType".into()),
                        ("InstanceChargeType".into(), "PostPaid".into()),
                        ("IoOptimized".into(), "optimized".into()),
                        ("InstanceType".into(), instance_type.to_string()),
                    ],
                    profile_hint,
                )
                .await
            {
                Ok(v) => {
                    for az in v["AvailableZones"]["AvailableZone"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        if let Some(st) = az["Status"].as_str()
                            && !st.eq_ignore_ascii_case("Available")
                        {
                            continue;
                        }
                        let Some(zone_id) = az["ZoneId"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            continue;
                        };
                        let has_type = az["AvailableResources"]["AvailableResource"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .flat_map(|ar| {
                                ar["SupportedResources"]["SupportedResource"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                            })
                            .any(|sr| available_instance_type(sr, None) == Some(instance_type));
                        if has_type && !found.iter().any(|z| z == zone_id) {
                            found.push(zone_id.to_string());
                        }
                    }
                    found.sort();
                }
                Err(e) => avail_err = Some(e),
            }
            found
        }
    };

    let mut all_zones = Vec::new();
    match api
        .call_ok(
            &ecs_ep,
            "GET",
            "DescribeZones",
            ECS_API_VERSION,
            &[
                ("RegionId".into(), region.to_string()),
                ("InstanceChargeType".into(), "PostPaid".into()),
            ],
            profile_hint,
        )
        .await
    {
        Ok(v) => {
            for z in v["Zones"]["Zone"].as_array().into_iter().flatten() {
                if let Some(st) = z["Status"].as_str()
                    && !st.eq_ignore_ascii_case("Available")
                {
                    continue;
                }
                if let Some(zid) = z["ZoneId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !all_zones.iter().any(|x| x == zid)
                {
                    all_zones.push(zid.to_string());
                }
            }
            all_zones.sort();
        }
        Err(e) if stock_zones.is_empty() => {
            if let Some(ae) = avail_err {
                return Err(ae);
            }
            return Err(e);
        }
        Err(_) => {}
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut ordered = Vec::new();
    for z in stock_zones.drain(..).chain(all_zones) {
        if seen.insert(z.clone()) {
            ordered.push(z);
        }
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::available_instance_type;
    use serde_json::json;

    #[test]
    fn non_replenishing_stock_requires_an_explicit_match_and_available_status() {
        let name = "ecs.c6.xlarge";
        let mut row = json!({"Status":"Available", "Value":name, "StatusCategory":"WithStock"});
        assert_eq!(available_instance_type(&row, None), Some(name));
        assert_eq!(available_instance_type(&row, Some(name)), Some(name));
        for category in ["WithoutStock", "ClosedWithoutStock", "Unknown", ""] {
            row["StatusCategory"] = json!(category);
            assert_eq!(available_instance_type(&row, Some(name)), None);
            assert_eq!(available_instance_type(&row, None), None);
        }
        row["StatusCategory"] = json!(null);
        assert_eq!(available_instance_type(&row, Some(name)), None);
        row["StatusCategory"] = json!("ClosedWithStock");
        assert_eq!(available_instance_type(&row, Some(name)), Some(name));
        assert_eq!(available_instance_type(&row, None), None);
        assert_eq!(available_instance_type(&row, Some("ecs.c7.xlarge")), None);
        row["Status"] = json!("SoldOut");
        assert_eq!(available_instance_type(&row, Some(name)), None);
        row["Status"] = json!(null);
        assert_eq!(available_instance_type(&row, Some(name)), None);
    }
}
