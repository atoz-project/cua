// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Validate ECS bootstrap requirements and build RunInstances request parameters.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cua_sandbox_core::Error;

use super::{client::sanitize_hostname_for_family, net, system_disk_for};
use crate::api::Result;
use crate::model::{self, Connection, ProvisionSpec, WindowsBootstrapMode, tag};

pub(super) fn validate_bootstrap(
    conn: &Connection,
    spec: Option<&ProvisionSpec>,
    bootstrap: WindowsBootstrapMode,
) -> Result<()> {
    if bootstrap == WindowsBootstrapMode::Standard {
        return Ok(());
    }
    if !conn.no_public_ip {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: desktop bootstrap ({}) requires --no-public-ip (isolated private instance without a public IP)",
            bootstrap.as_str()
        )));
    }
    // Connection tests have no per-create role, peer ports or TTL yet.
    let Some(spec) = spec else { return Ok(()) };
    if spec.family != "windows" || (!spec.runtime.is_empty() && spec.runtime != "native") {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: desktop bootstrap ({}) applies only to Windows native Direct VM sandboxes",
            bootstrap.as_str()
        )));
    }
    if spec.is_host() || spec.peer_ports.is_some() {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: desktop bootstrap ({}) allows only isolated single-sandbox instances (not pool hosts or peer-port groups)",
            bootstrap.as_str()
        )));
    }
    if spec.ttl_secs == 0 {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: desktop bootstrap ({}) requires a finite TTL (temporary instance; ttl must be > 0)",
            bootstrap.as_str()
        )));
    }
    Ok(())
}

fn accelerated_expiry(spec: &ProvisionSpec) -> Result<u64> {
    let Some(deploy_pw) = spec.desktop_password.as_deref().filter(|p| !p.is_empty()) else {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: accelerated bootstrap ({}) requires a fresh per-instance Deploy Account password on RunInstances",
            spec.windows_bootstrap.as_str()
        )));
    };
    if spec.user_data.len() > cua_bootstrap::MAX_USER_DATA_BYTES {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: accelerated bootstrap UserData is {} bytes, over the {} byte limit",
            spec.user_data.len(),
            cua_bootstrap::MAX_USER_DATA_BYTES
        )));
    }
    if spec.user_data.lines().next() != Some(cua_bootstrap::ALIYUN_VMINIT_HEADER) {
        return Err(Error::InvalidArgument(format!(
            "aliyun-ecs: accelerated bootstrap ({}) requires a valid [powershell] v1 UserData payload",
            spec.windows_bootstrap.as_str()
        )));
    }
    let cfg = cua_bootstrap::Config::parse_user_data_at(&spec.user_data, model::now())
        .map_err(|e| Error::InvalidArgument(format!(
            "aliyun-ecs: invalid accelerated bootstrap UserData contract: {e}"
        )))?
        .ok_or_else(|| Error::InvalidArgument(format!(
            "aliyun-ecs: accelerated bootstrap ({}) requires a strict v1 bootstrap envelope in UserData",
            spec.windows_bootstrap.as_str()
        )))?;
    let deploy_pw_b64 = STANDARD.encode(deploy_pw.as_bytes());
    let cfg_contains_pw = spec.user_data.contains(deploy_pw)
        || spec.user_data.contains(&deploy_pw_b64)
        || cfg.contains_secret(deploy_pw);
    if cfg_contains_pw {
        return Err(Error::InvalidArgument(
            "aliyun-ecs: accelerated bootstrap UserData must never contain the Deploy Account password".into(),
        ));
    }
    if spec.tags.get(tag::MACHINE).map(String::as_str) != Some(cfg.machine_id.as_str()) {
        return Err(Error::InvalidArgument(
            "aliyun-ecs: accelerated bootstrap config machine_id does not match cua-machine tag"
                .into(),
        ));
    }
    if model::tag_expires(&spec.tags) != cfg.expires {
        return Err(Error::InvalidArgument(
            "aliyun-ecs: accelerated bootstrap config expires does not match cua-expires tag"
                .into(),
        ));
    }
    Ok(cfg.expires)
}

/// Accelerated guests carry an absolute expiry in their immutable envelope.
/// Other images retain the provider's usual TTL from launch.
pub(super) enum Release {
    Standard(u64),
    Accelerated(u64),
}

impl Release {
    pub(super) fn validate(conn: &Connection, spec: &ProvisionSpec) -> Result<Self> {
        validate_bootstrap(conn, Some(spec), spec.windows_bootstrap)?;
        let release = if spec.windows_bootstrap.is_accelerated() {
            Self::Accelerated(accelerated_expiry(spec)?)
        } else {
            Self::Standard(spec.ttl_secs)
        };
        // Reject invalid timestamps before creating any network resources.
        release.timestamp(model::now())?;
        Ok(release)
    }

    fn timestamp(&self, now: u64) -> Result<Option<u64>> {
        let deadline = match *self {
            Self::Standard(0) => return Ok(None),
            Self::Standard(ttl) => now.saturating_add(ttl),
            Self::Accelerated(expires) if expires <= now => {
                return Err(Error::InvalidArgument(
                    "aliyun-ecs: accelerated bootstrap expired before RunInstances".into(),
                ));
            }
            Self::Accelerated(expires) => expires,
        };
        // ECS requires 31 minutes of lead time and whole-minute precision.
        // The last representable RFC3339 minute is 9999-12-31T23:59:00Z.
        let release = deadline.max(now.saturating_add(31 * 60));
        if release > 253_402_300_740 {
            return Err(Error::InvalidArgument(
                "aliyun-ecs: TTL exceeds the AutoReleaseTime range".into(),
            ));
        }
        Ok(Some(release.div_ceil(60) * 60))
    }

    pub(super) fn at(&self, now: u64) -> Result<Option<String>> {
        Ok(self.timestamp(now)?.map(model::rfc3339))
    }
}

/// The zone, VSwitch, client token and release timestamp are set per attempt.
pub(super) fn run_params(
    spec: &ProvisionSpec,
    net: &net::PreparedNetwork,
    region: &str,
    image_id: &str,
    run_tags: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    // Windows vminit needs IMDSv1. The early guest still uses IMDSv2 exclusively.
    let http_tokens = if spec.family == "windows" {
        "optional"
    } else {
        "required"
    };
    let mut params = vec![
        ("RegionId".into(), region.into()),
        ("SecurityGroupId".into(), net.security_group_id.clone()),
        ("ImageId".into(), image_id.into()),
        ("InstanceType".into(), spec.machine_type.trim().into()),
        ("Amount".into(), "1".into()),
        ("MinAmount".into(), "1".into()),
        ("InstanceName".into(), spec.name.clone()),
        (
            "HostName".into(),
            sanitize_hostname_for_family(&spec.name, &spec.family),
        ),
        ("InstanceChargeType".into(), "PostPaid".into()),
        ("StoppedMode".into(), "StopCharging".into()),
        ("DeletionProtection".into(), "false".into()),
        ("HttpEndpoint".into(), "enabled".into()),
        ("HttpTokens".into(), http_tokens.into()),
        (
            "SystemDisk.Size".into(),
            system_disk_for(spec).0.to_string(),
        ),
    ];
    if net.public_ip_mbps > 0 {
        params.push(("InternetChargeType".into(), "PayByTraffic".into()));
        params.push((
            "InternetMaxBandwidthOut".into(),
            net.public_ip_mbps.to_string(),
        ));
    } else {
        params.push(("InternetMaxBandwidthOut".into(), "0".into()));
    }
    if let Some(pw) = spec.desktop_password.as_deref().filter(|p| !p.is_empty()) {
        params.push(("Password".into(), pw.into()));
    }
    if !spec.user_data.is_empty() {
        params.push((
            "UserData".into(),
            STANDARD.encode(spec.user_data.as_bytes()),
        ));
    }
    params.extend(net::tag_params(run_tags));
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_rechecks_guest_expiry_on_each_attempt_and_rejects_unrepresentable_dates() {
        let release = Release::Accelerated(3_600);
        assert_eq!(release.timestamp(1_000).unwrap(), Some(3_600));
        assert_eq!(release.timestamp(3_599).unwrap(), Some(5_460));
        assert!(
            matches!(release.at(3_600), Err(Error::InvalidArgument(e)) if e.contains("expired before RunInstances"))
        );
        for release in [Release::Standard(u64::MAX), Release::Accelerated(u64::MAX)] {
            assert!(
                matches!(release.at(1), Err(Error::InvalidArgument(e)) if e.contains("AutoReleaseTime range"))
            );
        }
    }
}
