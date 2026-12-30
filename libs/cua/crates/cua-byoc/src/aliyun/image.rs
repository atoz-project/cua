// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Alibaba Cloud ECS Cloud Image ID resolution, validation, and official OS
//! image fallback.

use std::collections::BTreeMap;

use cua_sandbox_core::Error;
use serde_json::Value;

use super::AliyunEcs;
use super::client::ECS_API_VERSION;
use super::sizing;
use crate::api::Result;
use crate::model::{Connection, ProvisionSpec, WindowsBootstrapMode, WindowsDiskMode};

/// ECS image tag declaring an accelerated Cua bootstrap capability.
pub const TAG_CUA_BOOTSTRAP: &str = "cr-cua-bootstrap";
/// Supported accelerated bootstrap capability value for Alibaba Cloud ECS Windows images.
pub const BOOTSTRAP_ECS_V1: &str = "ecs-v1";
/// ECS image tag declaring Cloud Range release acceptance status.
pub const TAG_CR_STATUS: &str = "cr-status";
/// Accepted value required on [`TAG_CR_STATUS`] for accelerated images.
pub const CR_STATUS_ACCEPTED: &str = "accepted";
/// ECS image tag attesting verified cold-boot readiness.
pub const TAG_COLD_BOOT_VERIFIED: &str = "cr-cold-boot-verified";
/// Verified value required on [`TAG_COLD_BOOT_VERIFIED`] for accelerated images.
pub const COLD_BOOT_VERIFIED_TRUE: &str = "true";
/// Optional ECS image tag declaring the guest disk initialization variant.
pub const TAG_CUA_DISK: &str = "cr-cua-disk";
/// Standard disk initialization variant on [`TAG_CUA_DISK`].
pub const DISK_STANDARD: &str = "standard";
/// Dedicated no-data-disk experiment variant on [`TAG_CUA_DISK`].
pub const DISK_SYSTEM_ONLY: &str = "system-only";
const TAG_SCENARIO: &str = "cr-scenario";
const TAG_SESSION: &str = "cr-session-mode";
const TAG_VM_PROFILE: &str = "cr-vm-profile";
const TAG_ADAPTER: &str = "cr-bootstrap-adapter";
const CUA_SCENARIO: &str = "cua";
const PREWARMED_SESSION: &str = "prewarmed-autologon";

/// Resolved Alibaba Cloud ECS Cloud Image ID and metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedCloudImage {
    /// Alibaba Cloud ECS `ImageId` (e.g. `m-...` or `ubuntu_24_04_x64_...vhd`).
    pub image_id: String,
    /// Guest `OSType` reported by `DescribeImages` (`linux` or `windows`).
    pub os_type: String,
    /// Image size in GiB when reported by `DescribeImages`.
    pub size_gb: Option<u32>,
    /// Precedence tier (`"per-create"`, `"connection-default"`, or `"official-fallback"`).
    pub source: &'static str,
    /// Lowercased `ImageOwnerAlias` from `DescribeImages` (`"system"`, `"self"`, etc.).
    pub owner_alias: Option<String>,
    /// Selected Windows bootstrap contract derived from `DescribeImages` metadata and tags.
    pub bootstrap: WindowsBootstrapMode,
    /// Exact ECS hardware profile required by a VM-mode Windows capture.
    pub vm_profile: Option<String>,
}

fn is_headless_windows(img: &Value) -> bool {
    ["ImageId", "ImageName", "OSName", "OSNameEn"]
        .into_iter()
        .filter_map(|k| img[k].as_str())
        .any(|raw| {
            let lower = raw.to_ascii_lowercase();
            lower.contains("wincore")
                || lower.contains("without ui")
                || lower.contains("without_ui")
                || lower.contains("server core")
        })
}

fn windows_release_tier(img: &Value) -> u8 {
    let id_or_name = [img["ImageId"].as_str(), img["ImageName"].as_str()];
    let labels = [
        img["OSNameEn"].as_str(),
        img["OSName"].as_str(),
        img["Platform"].as_str(),
    ];
    let has_name_tok = |tok: &str| {
        id_or_name
            .into_iter()
            .flatten()
            .any(|s| s.to_ascii_lowercase().contains(tok))
    };
    let has_label_tok = |tok: &str| {
        labels
            .into_iter()
            .flatten()
            .any(|s| s.to_ascii_lowercase().contains(tok))
    };
    // Match release prefixes (`win2025` / `server 2025`), never bare 4-digit years
    // inside `_alibase_<YYYYMMDD>.vhd` build-date suffixes.
    if has_name_tok("win2025") || has_label_tok("server 2025") {
        4
    } else if has_name_tok("win2022") || has_label_tok("server 2022") {
        3
    } else if has_name_tok("win2019") || has_label_tok("server 2019") {
        2
    } else if has_name_tok("win20") || has_label_tok("server") {
        1
    } else {
        0
    }
}

fn is_en_image(img: &Value) -> bool {
    let name = img["ImageName"].as_str().unwrap_or("").to_ascii_lowercase();
    let en = img["OSNameEn"].as_str().unwrap_or("").to_ascii_lowercase();
    name.contains("en-us") || name.contains("_en_") || en.contains("english")
}

fn is_contract_tag_key(k: &str) -> bool {
    matches!(
        k,
        TAG_CUA_BOOTSTRAP
            | TAG_CR_STATUS
            | TAG_COLD_BOOT_VERIFIED
            | TAG_CUA_DISK
            | TAG_SCENARIO
            | TAG_SESSION
            | TAG_ADAPTER
            | TAG_VM_PROFILE
    )
}

fn parse_image_tags(img: &Value, image_id: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(tags_val) = img.get("Tags").filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let Some(tags_obj) = tags_val.as_object() else {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} returned malformed DescribeImages.Tags"
        )));
    };
    let Some(tag_list_val) = tags_obj.get("Tag").filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let Some(tag_list) = tag_list_val.as_array() else {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} returned non-array DescribeImages.Tags.Tag"
        )));
    };
    for item in tag_list {
        let Some(obj) = item.as_object() else {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} returned non-object tag entry"
            )));
        };
        let key_val = obj.get("TagKey").or_else(|| obj.get("Key"));
        let Some(k) = key_val
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} returned tag entry with missing or non-string TagKey"
            )));
        };
        let raw_val = obj.get("TagValue").or_else(|| obj.get("Value"));
        let v = if k.starts_with("cr-") {
            let Some(s) = raw_val.and_then(Value::as_str) else {
                return Err(Error::InvalidArgument(format!(
                    "aliyun-ecs: Cloud Image ID {image_id:?} has missing or non-string TagValue for {k:?}"
                )));
            };
            if is_contract_tag_key(k) && s.trim().is_empty() {
                return Err(Error::InvalidArgument(format!(
                    "aliyun-ecs: Cloud Image ID {image_id:?} has empty TagValue for {k:?}"
                )));
            }
            s
        } else {
            match raw_val.and_then(Value::as_str) {
                Some(s) => s,
                None => continue,
            }
        };
        if let Some(prev) = out.insert(k.to_string(), v.to_string())
            && k.starts_with("cr-")
            && prev != v
        {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} returned conflicting duplicate tag {k:?}"
            )));
        }
    }
    Ok(out)
}

fn validate_system_only_disk_layout(img: &Value, image_id: &str) -> Result<()> {
    let Some(mappings) = img["DiskDeviceMappings"]["DiskDeviceMapping"].as_array() else {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} is missing DescribeImages.DiskDeviceMappings (cannot verify system-only disk layout)"
        )));
    };
    if mappings.is_empty() {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} has empty DescribeImages.DiskDeviceMappings (cannot verify system-only disk layout)"
        )));
    }
    let mut system_disks = 0usize;
    for mapping in mappings {
        let Some(obj) = mapping.as_object() else {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} has malformed DiskDeviceMappings entry"
            )));
        };
        let disk_type = obj
            .get("Type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if disk_type.is_empty() {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} has a DescribeImages.DiskDeviceMappings entry with missing/unknown Type"
            )));
        }
        if disk_type.eq_ignore_ascii_case("system") {
            system_disks += 1;
        } else {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} has non-system attached disk (Type={disk_type:?}) in DescribeImages.DiskDeviceMappings"
            )));
        }
    }
    if system_disks != 1 {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_DISK}={DISK_SYSTEM_ONLY} must declare exactly one system disk in DescribeImages.DiskDeviceMappings (got {system_disks})"
        )));
    }
    Ok(())
}

fn require_accepted_desktop(tags: &BTreeMap<String, String>, image_id: &str) -> Result<()> {
    for (key, required) in [
        (TAG_CR_STATUS, CR_STATUS_ACCEPTED),
        (TAG_COLD_BOOT_VERIFIED, COLD_BOOT_VERIFIED_TRUE),
        (TAG_SCENARIO, CUA_SCENARIO),
        (TAG_SESSION, PREWARMED_SESSION),
    ] {
        if tags.get(key).map(String::as_str) != Some(required) {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} requires tag {key}={required:?}"
            )));
        }
    }
    Ok(())
}

fn classify_image_bootstrap(
    img: &Value,
    image_id: &str,
    os_type: &str,
    owner_alias: Option<&str>,
    explicit_request: bool,
) -> Result<(WindowsBootstrapMode, Option<String>)> {
    let mut tags = parse_image_tags(img, image_id)?;
    let vm_profile = tags.remove(TAG_VM_PROFILE);
    if vm_profile.is_some()
        && img["IsSelfShared"].as_bool() != Some(false)
        && !img["IsSelfShared"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("false"))
    {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: VM image {image_id:?} requires IsSelfShared=false"
        )));
    }
    if tags.contains_key("cr-deployment") && vm_profile.is_none() {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} is missing {TAG_VM_PROFILE}"
        )));
    }
    let Some(cap) = tags.get(TAG_CUA_BOOTSTRAP).map(String::as_str) else {
        // These tags are emitted only for accelerated images. A partial tag
        // copy must not route the stock logon script into an accelerated VM.
        if !os_type.eq_ignore_ascii_case("windows") {
            return Ok((WindowsBootstrapMode::Standard, None));
        }
        if tags.contains_key("cr-bootstrap-version")
            || tags.contains_key(TAG_ADAPTER)
            || tags
                .get(TAG_CUA_DISK)
                .is_some_and(|mode| mode != DISK_STANDARD)
        {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} has incomplete bootstrap metadata (missing {TAG_CUA_BOOTSTRAP})"
            )));
        }
        if tags.get(TAG_SCENARIO).map(String::as_str) == Some(CUA_SCENARIO)
            || tags.get(TAG_SESSION).map(String::as_str) == Some(PREWARMED_SESSION)
            || tags.contains_key(TAG_CUA_DISK)
            || vm_profile.is_some()
            || tags.contains_key("cr-spacesd-version")
        {
            if !explicit_request
                || owner_alias != Some("self")
                || img["IsPublic"].as_bool() != Some(false)
            {
                return Err(Error::InvalidArgument(format!(
                    "aliyun-ecs: Cloud Image ID {image_id:?} requires an explicitly requested private self-owned image"
                )));
            }
            require_accepted_desktop(&tags, image_id)?;
            return Ok((WindowsBootstrapMode::AliyunPrewarmed, vm_profile));
        }
        return Ok((WindowsBootstrapMode::Standard, None));
    };

    if !explicit_request {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} carries {TAG_CUA_BOOTSTRAP}={cap:?}, which requires an explicitly requested private Windows image"
        )));
    }
    if !os_type.eq_ignore_ascii_case("windows") {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} carries {TAG_CUA_BOOTSTRAP}={cap:?}, which is only supported for Windows images (got OSType {os_type:?})"
        )));
    }
    if cap != BOOTSTRAP_ECS_V1 {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} has unsupported {TAG_CUA_BOOTSTRAP} value {cap:?} (expected {BOOTSTRAP_ECS_V1:?})"
        )));
    }

    let Some(is_public) = img.get("IsPublic").and_then(Value::as_bool) else {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_BOOTSTRAP}={BOOTSTRAP_ECS_V1} is missing boolean IsPublic privacy evidence"
        )));
    };
    if owner_alias != Some("self") || is_public {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} with {TAG_CUA_BOOTSTRAP}={BOOTSTRAP_ECS_V1} must be a private self-owned image (got ImageOwnerAlias={owner_alias:?}, IsPublic={is_public})"
        )));
    }

    require_accepted_desktop(&tags, image_id)?;
    if tags.get(TAG_ADAPTER).is_some_and(|v| v != "aliyun-ecs") {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} conflicts with {TAG_ADAPTER}=aliyun-ecs"
        )));
    }

    let disk_mode = match tags.get(TAG_CUA_DISK).map(String::as_str) {
        None | Some(DISK_STANDARD) => WindowsDiskMode::Standard,
        Some(DISK_SYSTEM_ONLY) => {
            validate_system_only_disk_layout(img, image_id)?;
            WindowsDiskMode::SystemOnly
        }
        Some(other) => {
            return Err(Error::InvalidArgument(format!(
                "aliyun-ecs: Cloud Image ID {image_id:?} has unsupported {TAG_CUA_DISK} value {other:?} (expected {DISK_STANDARD:?} or {DISK_SYSTEM_ONLY:?})"
            )));
        }
    };

    Ok((WindowsBootstrapMode::AliyunEcsV1 { disk_mode }, vm_profile))
}

fn parse_size_and_owner(img: &Value, default_owner: Option<&str>) -> (Option<u32>, Option<String>) {
    let size_gb = img["Size"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0);
    let owner_alias = img["ImageOwnerAlias"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| default_owner.map(str::to_string));
    (size_gb, owner_alias)
}

fn is_gpu_linux(img: &Value) -> bool {
    ["ImageId", "ImageName", "OSName", "OSNameEn", "Description"]
        .into_iter()
        .filter_map(|k| img[k].as_str())
        .any(|raw| {
            let lower = raw.to_ascii_lowercase();
            lower.contains("with_gpu_driver")
                || lower.contains("gpu_driver")
                || lower.contains("nvidia")
                || lower.contains("cuda")
        })
}

pub(crate) fn pick_official_image(arr: &[Value], is_windows: bool) -> Option<&Value> {
    arr.iter()
        .filter(|img| {
            img["Status"].as_str() == Some("Available")
                && img["ImageId"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty())
                && (!is_windows || !is_headless_windows(img))
        })
        .max_by(|a, b| {
            let ta = if is_windows {
                windows_release_tier(a)
            } else {
                0
            };
            let tb = if is_windows {
                windows_release_tier(b)
            } else {
                0
            };
            ta.cmp(&tb).then_with(|| {
                let ea = is_windows && is_en_image(a);
                let eb = is_windows && is_en_image(b);
                ea.cmp(&eb).then_with(|| {
                    let ga = !is_windows && !is_gpu_linux(a);
                    let gb = !is_windows && !is_gpu_linux(b);
                    ga.cmp(&gb).then_with(|| {
                        a["CreationTime"]
                            .as_str()
                            .unwrap_or("")
                            .cmp(b["CreationTime"].as_str().unwrap_or(""))
                            .then_with(|| {
                                a["ImageId"]
                                    .as_str()
                                    .unwrap_or("")
                                    .cmp(b["ImageId"].as_str().unwrap_or(""))
                            })
                    })
                })
            })
        })
}

/// A mode prefix belongs to this selection only. Always return the provider's
/// raw ID for DescribeImages, RunInstances and the saved resource.
fn image_selection<'a>(raw: &'a str, os: &str) -> Result<(&'a str, Option<&'a str>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::InvalidArgument(
            "aliyun-ecs: Cloud Image ID cannot be empty".into(),
        ));
    }
    let Some((mode, id)) = raw.split_once(':') else {
        return Ok((raw, None));
    };
    if !os.eq_ignore_ascii_case("windows")
        || !matches!(mode, BOOTSTRAP_ECS_V1 | "prewarmed" | "standard")
        || id.is_empty()
        || id.contains(':')
        || id.contains(char::is_whitespace)
    {
        return Err(Error::InvalidArgument(
            "aliyun-ecs: invalid Windows image selector, expected ecs-v1:<id>, prewarmed:<id> or standard:<id>"
                .into(),
        ));
    }
    Ok((id, Some(mode)))
}

/// Validates an explicit Cloud Image ID (custom `m-xxx`, shared, marketplace, or official)
/// in `region` via `ecs:DescribeImages` without `ImageOwnerAlias=system`.
pub(crate) async fn validate_image_id(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    image_id: &str,
    expected_os: &str,
) -> Result<ResolvedCloudImage> {
    let (image_id, required) = image_selection(image_id, expected_os)?;
    let profile_hint = api.profile_hint(conn);
    let v = api
        .call_ok(
            &api.ecs_endpoint(region),
            "GET",
            "DescribeImages",
            ECS_API_VERSION,
            &[
                ("RegionId".into(), region.to_string()),
                ("ImageId".into(), image_id.to_string()),
            ],
            profile_hint,
        )
        .await?;
    let images = v["Images"]["Image"].as_array();
    let Some(img) = images.and_then(|arr| {
        arr.iter()
            .find(|i| i["ImageId"].as_str().map(str::trim) == Some(image_id))
    }) else {
        return Err(Error::Cloud(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} was not found in region {region}"
        )));
    };
    let status = img["Status"].as_str().unwrap_or("");
    if status != "Available" {
        return Err(Error::Cloud(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} in region {region} has status {status:?} (expected \"Available\")"
        )));
    }
    let os_type = img["OSType"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if os_type.is_empty() {
        return Err(Error::Cloud(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} in region {region} is missing OSType metadata (expected {expected_os:?})"
        )));
    }
    if !os_type.eq_ignore_ascii_case(expected_os) {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {image_id:?} has OSType {os_type:?}, expected {expected_os:?}"
        )));
    }
    let (size_gb, owner_alias) = parse_size_and_owner(img, None);
    let resolved_id = img["ImageId"]
        .as_str()
        .unwrap_or(image_id)
        .trim()
        .to_string();
    let (bootstrap, vm_profile) =
        classify_image_bootstrap(img, &resolved_id, &os_type, owner_alias.as_deref(), true)?;
    if bootstrap != WindowsBootstrapMode::Standard {
        let size = size_gb.ok_or_else(|| {
            Error::InvalidArgument(format!(
                "aliyun-ecs: baked desktop {resolved_id:?} is missing a valid system disk Size"
            ))
        })?;
        sizing::validate_capped_disk(conn, size)?;
    }
    if let Some(mode) = required
        && mode != bootstrap.as_str()
    {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: Cloud Image ID {resolved_id:?} requires {mode} but metadata selects {}",
            bootstrap.as_str()
        )));
    }
    Ok(ResolvedCloudImage {
        image_id: resolved_id,
        os_type,
        size_gb,
        source: "explicit",
        owner_alias,
        bootstrap,
        vm_profile,
    })
}

/// Looks up the newest available official Alibaba Cloud system image for `target_os`
/// (`"linux"` -> Ubuntu 24.04; `"windows"` -> Windows Server 2025/2022/2019 Desktop Experience).
pub(crate) async fn resolve_official_image(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    target_os: &str,
) -> Result<ResolvedCloudImage> {
    resolve_official_image_for_instance_type(api, conn, region, target_os, None).await
}

/// Looks up the newest available official Alibaba Cloud system image for `target_os`,
/// optionally filtered server-side by `InstanceType` (`ActionType=CreateEcs`) so
/// ECS returns only images compatible with the target instance type.
pub(crate) async fn resolve_official_image_for_instance_type(
    api: &AliyunEcs,
    conn: &Connection,
    region: &str,
    target_os: &str,
    instance_type: Option<&str>,
) -> Result<ResolvedCloudImage> {
    let profile_hint = api.profile_hint(conn);
    let ecs = api.ecs_endpoint(region);
    let is_windows = target_os.eq_ignore_ascii_case("windows");
    let instance_type_filter = instance_type.map(str::trim).filter(|s| !s.is_empty());

    let query_images = |image_name: Option<&'static str>| {
        let mut params = vec![
            ("RegionId".into(), region.to_string()),
            ("ImageOwnerAlias".into(), "system".into()),
            (
                "OSType".into(),
                if is_windows { "windows" } else { "linux" }.into(),
            ),
            ("Status".into(), "Available".into()),
            ("Architecture".into(), "x86_64".into()),
            ("PageSize".into(), "100".into()),
        ];
        if let Some(pat) = image_name {
            params.push(("ImageName".into(), pat.into()));
        }
        if let Some(it) = instance_type_filter {
            params.push(("InstanceType".into(), it.to_string()));
            params.push(("ActionType".into(), "CreateEcs".into()));
        }
        let ecs = ecs.clone();
        async move {
            let v = api
                .call_ok(
                    &ecs,
                    "GET",
                    "DescribeImages",
                    ECS_API_VERSION,
                    &params,
                    profile_hint,
                )
                .await?;
            Ok::<Vec<Value>, Error>(v["Images"]["Image"].as_array().cloned().unwrap_or_default())
        }
    };

    let chosen_val = if is_windows {
        let mut picked = None;
        for pat in [Some("win2025*"), Some("win2022*"), Some("win2019*"), None] {
            let arr = query_images(pat).await?;
            if let Some(img) = pick_official_image(&arr, true) {
                picked = Some(img.clone());
                break;
            }
        }
        picked
    } else {
        let arr = query_images(Some("ubuntu_24_04_x64*")).await?;
        pick_official_image(&arr, false).cloned()
    };

    let Some(img) = chosen_val else {
        let os_label = if is_windows {
            "Windows Server"
        } else {
            "Ubuntu 24.04"
        };
        return Err(Error::Cloud(match instance_type_filter {
            Some(it) => format!(
                "aliyun-ecs: no official {os_label} system image supporting {it} found in region {region}"
            ),
            None => {
                format!("aliyun-ecs: no official {os_label} system image found in region {region}")
            }
        }));
    };
    let image_id = img["ImageId"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_string();
    let (size_gb, owner_alias) = parse_size_and_owner(&img, Some("system"));
    let os_type = if is_windows { "windows" } else { "linux" };
    let (bootstrap, vm_profile) =
        classify_image_bootstrap(&img, &image_id, os_type, owner_alias.as_deref(), false)?;
    Ok(ResolvedCloudImage {
        image_id,
        os_type: os_type.into(),
        size_gb,
        source: "official-fallback",
        owner_alias,
        bootstrap,
        vm_profile,
    })
}

/// Resolves Cloud Image ID in precedence order within `spec.region_or(conn)`:
/// 1. per-create `spec.cloud_image_id` (`--cloud-image-id`)
/// 2. connection default (`conn.windows_image_id` / `conn.linux_image_id`)
/// 3. latest official Alibaba Cloud Windows Server or Ubuntu 24.04 image.
pub(crate) async fn resolve_image_id(
    api: &AliyunEcs,
    conn: &Connection,
    spec: &ProvisionSpec,
) -> Result<ResolvedCloudImage> {
    let instance_type_hint = sizing::configured_instance_type(conn, spec)?;
    let image = resolve_image_id_for_instance_type(api, conn, spec, instance_type_hint).await?;
    sizing::image_disk_gb(conn, spec, &image)?;
    Ok(image)
}

/// Resolves Cloud Image ID in precedence order within `spec.region_or(conn)`,
/// forwarding `instance_type` to official-image discovery when falling back.
pub(crate) async fn resolve_image_id_for_instance_type(
    api: &AliyunEcs,
    conn: &Connection,
    spec: &ProvisionSpec,
    instance_type: Option<&str>,
) -> Result<ResolvedCloudImage> {
    let region = spec.region_or(conn);
    let (target_os, default) = if spec.family == "windows" {
        ("windows", conn.windows_image_id.as_deref())
    } else {
        ("linux", conn.linux_image_id.as_deref())
    };
    let requested = [
        ("per-create", spec.cloud_image_id.as_deref()),
        ("connection-default", default),
    ]
    .into_iter()
    .find_map(|(source, raw)| Some((source, raw?.trim())).filter(|(_, id)| !id.is_empty()));
    let mut resolved = if let Some((source, id)) = requested {
        let mut image = validate_image_id(api, conn, region, id, target_os).await?;
        image.source = source;
        image
    } else {
        resolve_official_image_for_instance_type(api, conn, region, target_os, instance_type)
            .await?
    };
    if resolved.os_type.is_empty() {
        resolved.os_type = target_os.to_string();
    }
    resolved.for_instance_type(instance_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_images_require_positive_unshared_evidence() {
        for shared in [
            serde_json::json!(true),
            serde_json::json!("True"),
            Value::Null,
        ] {
            let img = serde_json::json!({"IsSelfShared": shared, "Tags": {"Tag": [
                {"TagKey": TAG_VM_PROFILE, "TagValue": "ecs.hfc6.xlarge"}
            ]}});
            let err =
                classify_image_bootstrap(&img, "m-vm", "windows", Some("self"), true).unwrap_err();
            assert!(err.to_string().contains("IsSelfShared"));
        }
    }

    #[test]
    fn pick_official_image_requires_explicit_available_status() {
        let images = vec![
            serde_json::json!({
                "ImageId": "ubuntu_missing_status",
                "ImageName": "ubuntu_24_04_x64_missing",
                "CreationTime": "2026-01-01T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "ubuntu_available",
                "ImageName": "ubuntu_24_04_x64_ok",
                "Status": "Available",
                "CreationTime": "2025-01-01T00:00:00Z"
            }),
        ];
        let picked = pick_official_image(&images, false).unwrap();
        assert_eq!(picked["ImageId"].as_str(), Some("ubuntu_available"));
    }

    #[test]
    fn pick_official_windows_image_excludes_server_core_and_ignores_build_year_dates() {
        let images = vec![
            serde_json::json!({
                "ImageId": "wincore_2025_x64_dtc_en-us_40G_alibase_20261014.vhd",
                "ImageName": "wincore_2025_x64_dtc_en-us_40G_alibase_20261014.vhd",
                "OSNameEn": "Windows Server 2025 DataCenter Edition 64bit English Edition(Without UI)",
                "Platform": "Windows Server 2025",
                "Status": "Available",
                "CreationTime": "2026-10-14T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "wincore_2022_x64_dtc_en-us_40G_alibase_20261014.vhd",
                "ImageName": "wincore_2022_x64_dtc_en-us_40G_alibase_20261014.vhd",
                "OSNameEn": "Windows Server 2022 DataCenter Edition 64bit English Edition(Without UI)",
                "Platform": "Windows Server 2022",
                "Status": "Available",
                "CreationTime": "2026-10-14T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "win2019_1809_x64_dtc_en-us_40G_alibase_20251101.vhd",
                "ImageName": "win2019_1809_x64_dtc_en-us_40G_alibase_20251101.vhd",
                "OSNameEn": "Windows Server 2019 DataCenter Edition 64bit English Edition",
                "Platform": "Windows Server 2019",
                "Status": "Available",
                "CreationTime": "2025-11-01T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "win2022_21H2_x64_dtc_en-us_40G_alibase_20240901.vhd",
                "ImageName": "win2022_21H2_x64_dtc_en-us_40G_alibase_20240901.vhd",
                "OSNameEn": "Windows Server 2022 DataCenter Edition 64bit English Edition",
                "Platform": "Windows Server 2022",
                "Status": "Available",
                "CreationTime": "2024-09-01T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd",
                "ImageName": "win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd",
                "OSNameEn": "Windows Server 2025 DataCenter Edition 64bit English Edition",
                "Platform": "Windows Server 2025",
                "Status": "Available",
                "CreationTime": "2025-10-01T00:00:00Z"
            }),
        ];
        let picked = pick_official_image(&images, true).unwrap();
        assert_eq!(
            picked["ImageId"].as_str(),
            Some("win2025_24H2_x64_dtc_en-us_40G_alibase_20251001.vhd")
        );

        let dated_2025_win2019_vs_2022 =
            vec![images[0].clone(), images[2].clone(), images[3].clone()];
        let picked_2022 = pick_official_image(&dated_2025_win2019_vs_2022, true).unwrap();
        assert_eq!(
            picked_2022["ImageId"].as_str(),
            Some("win2022_21H2_x64_dtc_en-us_40G_alibase_20240901.vhd")
        );

        let only_core = vec![images[0].clone(), images[1].clone()];
        assert!(pick_official_image(&only_core, true).is_none());
    }

    #[test]
    fn pick_official_linux_image_prefers_standard_over_newer_gpu_cuda_image() {
        let images = vec![
            serde_json::json!({
                "ImageId": "ubuntu_24_04_x64_20G_alibase_20250101.vhd",
                "ImageName": "ubuntu_24_04_x64_20G_alibase_20250101.vhd",
                "Status": "Available",
                "CreationTime": "2025-01-01T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "ubuntu_24_04_x64_20G_alibase_20260901.vhd",
                "ImageName": "ubuntu_24_04_x64_20G_alibase_20260901.vhd",
                "Status": "Available",
                "CreationTime": "2026-09-01T00:00:00Z"
            }),
            serde_json::json!({
                "ImageId": "ubuntu_24_04_x64_100G_with_gpu_driver_and_cuda_alibase_20261113.vhd",
                "ImageName": "ubuntu_24_04_x64_100G_with_gpu_driver_and_cuda_alibase_20261113.vhd",
                "Status": "Available",
                "CreationTime": "2026-11-13T00:00:00Z"
            }),
        ];
        let picked = pick_official_image(&images, false).unwrap();
        assert_eq!(
            picked["ImageId"].as_str(),
            Some("ubuntu_24_04_x64_20G_alibase_20260901.vhd")
        );

        let only_gpu = vec![images[2].clone()];
        let picked_gpu = pick_official_image(&only_gpu, false).unwrap();
        assert_eq!(
            picked_gpu["ImageId"].as_str(),
            Some("ubuntu_24_04_x64_100G_with_gpu_driver_and_cuda_alibase_20261113.vhd")
        );
    }

    #[test]
    fn classify_image_bootstrap_rejects_conflicting_duplicate_cr_tags_and_official_fallback() {
        let dup = serde_json::json!({
            "ImageId": "m-dup-status",
            "ImageOwnerAlias": "self",
            "IsPublic": false,
            "Tags": { "Tag": [
                { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                { "TagKey": "cr-status", "TagValue": "accepted" },
                { "TagKey": "cr-status", "TagValue": "candidate" },
                { "TagKey": "cr-cold-boot-verified", "TagValue": "true" }
            ]}
        });
        let err = classify_image_bootstrap(&dup, "m-dup-status", "windows", Some("self"), true)
            .unwrap_err();
        assert!(
            err.to_string().contains("conflicting duplicate tag"),
            "{err}"
        );

        let official_tagged = serde_json::json!({
            "ImageId": "win2025_tagged.vhd",
            "ImageOwnerAlias": "self",
            "IsPublic": false,
            "Tags": { "Tag": [
                { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                { "TagKey": "cr-status", "TagValue": "accepted" },
                { "TagKey": "cr-cold-boot-verified", "TagValue": "true" }
            ]}
        });
        let err_off = classify_image_bootstrap(
            &official_tagged,
            "win2025_tagged.vhd",
            "windows",
            Some("self"),
            false,
        )
        .unwrap_err();
        assert!(
            err_off.to_string().contains("explicitly requested"),
            "{err_off}"
        );
    }

    #[test]
    fn classify_image_bootstrap_fails_closed_on_malformed_capability_tags_and_missing_privacy() {
        // 1. cr-cua-bootstrap with null, bool, number, missing, or empty TagValue must NOT degrade to Standard!
        for bad_tag in [
            serde_json::json!({ "TagKey": "cr-cua-bootstrap", "TagValue": null }),
            serde_json::json!({ "TagKey": "cr-cua-bootstrap", "TagValue": 1 }),
            serde_json::json!({ "TagKey": "cr-cua-bootstrap", "TagValue": true }),
            serde_json::json!({ "TagKey": "cr-cua-bootstrap" }),
            serde_json::json!({ "TagKey": "cr-cua-bootstrap", "TagValue": "" }),
            serde_json::json!({ "TagKey": "cr-cua-bootstrap", "TagValue": "   " }),
        ] {
            let img = serde_json::json!({
                "ImageId": "m-bad-bootstrap-tag",
                "ImageOwnerAlias": "self",
                "IsPublic": false,
                "Tags": { "Tag": [bad_tag] }
            });
            let err = classify_image_bootstrap(
                &img,
                "m-bad-bootstrap-tag",
                "windows",
                Some("self"),
                true,
            )
            .expect_err("malformed cr-cua-bootstrap tag must fail closed");
            assert!(
                matches!(err, Error::InvalidArgument(_)),
                "expected InvalidArgument, got {err:?}"
            );
        }

        // 2. cr-cua-disk with null, number, missing, or empty TagValue must NOT default to standard disk!
        for bad_disk_tag in [
            serde_json::json!({ "TagKey": "cr-cua-disk", "TagValue": null }),
            serde_json::json!({ "TagKey": "cr-cua-disk", "TagValue": 42 }),
            serde_json::json!({ "TagKey": "cr-cua-disk" }),
            serde_json::json!({ "TagKey": "cr-cua-disk", "TagValue": "" }),
        ] {
            let img = serde_json::json!({
                "ImageId": "m-bad-disk-tag",
                "ImageOwnerAlias": "self",
                "IsPublic": false,
                "Tags": { "Tag": [
                    { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                    { "TagKey": "cr-status", "TagValue": "accepted" },
                    { "TagKey": "cr-cold-boot-verified", "TagValue": "true" },
                    bad_disk_tag
                ]}
            });
            let err =
                classify_image_bootstrap(&img, "m-bad-disk-tag", "windows", Some("self"), true)
                    .expect_err("malformed cr-cua-disk tag must fail closed");
            assert!(
                matches!(err, Error::InvalidArgument(_)),
                "expected InvalidArgument, got {err:?}"
            );
        }

        // 3. Missing or non-boolean IsPublic privacy evidence on ecs-v1 image must fail closed!
        for missing_priv in [
            serde_json::json!({
                "ImageId": "m-missing-ispublic",
                "ImageOwnerAlias": "self",
                "Tags": { "Tag": [
                    { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                    { "TagKey": "cr-status", "TagValue": "accepted" },
                    { "TagKey": "cr-cold-boot-verified", "TagValue": "true" }
                ]}
            }),
            serde_json::json!({
                "ImageId": "m-string-ispublic",
                "ImageOwnerAlias": "self",
                "IsPublic": "false",
                "Tags": { "Tag": [
                    { "TagKey": "cr-cua-bootstrap", "TagValue": "ecs-v1" },
                    { "TagKey": "cr-status", "TagValue": "accepted" },
                    { "TagKey": "cr-cold-boot-verified", "TagValue": "true" }
                ]}
            }),
        ] {
            let err = classify_image_bootstrap(
                &missing_priv,
                "m-missing-ispublic",
                "windows",
                Some("self"),
                true,
            )
            .expect_err("missing/non-bool IsPublic must fail closed");
            assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
        }

        // 4. Malformed Tags.Tag array item (non-object or non-string TagKey) must fail closed!
        let bad_entry = serde_json::json!({
            "ImageId": "m-bad-tag-entry",
            "ImageOwnerAlias": "self",
            "IsPublic": false,
            "Tags": { "Tag": [ { "TagKey": null, "TagValue": "ecs-v1" } ] }
        });
        assert!(
            classify_image_bootstrap(&bad_entry, "m-bad-tag-entry", "windows", Some("self"), true)
                .is_err()
        );
    }
}
