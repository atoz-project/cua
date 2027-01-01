// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! The records every provider shares: a connection (where Spaces go in an
//! account), a resource (one thing Cua created there, with its tags), what
//! a provision asks for, and the tag rules that make ownership provable.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The record type of a relay machine Cua registered and could not remove
/// (the relay was unreachable): the sweeper removes it.
pub const RELAY_MACHINE: &str = "relay_machine";

/// Tag keys every resource Cua creates carries (labels on Google Cloud,
/// tags on AWS and Modal). The values are provider-safe: lowercase
/// letters, digits and `-` (see [`label_value`]).
pub mod tag {
    /// `true` on everything Cua created.
    pub const MANAGED: &str = "cua-managed";
    /// The owner id of the cua home that created it ([`crate::Store::owner_id`]).
    pub const OWNER: &str = "cua-owner";
    /// The sandbox (and Space) it belongs to, by name; empty for shared
    /// resources.
    pub const SPACE: &str = "cua-space";
    /// The cua version that created it (`0-1-0`).
    pub const CREATED_BY: &str = "cua-created-by";
    /// Unix seconds after which it may be deleted (`0`: never).
    pub const EXPIRES: &str = "cua-expires";
    /// The relay machine the sandbox joined as (`cloud-...`).
    pub const MACHINE: &str = "cua-machine";
    /// On a security group: what it is for (`pool-hosts`; absent: the
    /// outbound-only group of sandboxes).
    pub const GROUP: &str = "cua-group";
    /// What a machine is for: `host` (an elastic pool host that provides
    /// Spaces) or `sandbox` (one sandbox's machine). Absent: `sandbox`.
    pub const ROLE: &str = "cua-role";
}

/// The `cua-role` of an elastic pool host.
pub const ROLE_HOST: &str = "host";
/// The `cua-role` of a one-sandbox machine.
pub const ROLE_SANDBOX: &str = "sandbox";

/// What a cloud supplies to the elastic pool (`provider-contract.md`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Supplies {
    /// Nothing: the cloud only runs one sandbox per machine (no elastic
    /// pool there).
    #[default]
    Nothing,
    /// Machines the pool controls: each runs cua-spacesd as a host and many
    /// Spaces run on it (AWS, GCP, Hetzner).
    Hosts,
    /// Spaces directly, one platform sandbox per Space; no host the pool
    /// controls (Modal). The solver prices each Space as a one-Space host.
    Spaces,
}

impl Supplies {
    /// The wire word: `hosts`, `spaces` (empty for nothing).
    pub fn as_str(self) -> &'static str {
        match self {
            Supplies::Nothing => "",
            Supplies::Hosts => "hosts",
            Supplies::Spaces => "spaces",
        }
    }
}

/// How a cloud bills a machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Billing {
    /// Billed in steps of this many seconds (Hetzner 3600, AWS 1).
    pub granularity_secs: u64,
    /// Minimum billed per machine (Hetzner 3600, AWS 60).
    pub minimum_secs: u64,
    /// A stopped machine is still billed (Hetzner).
    pub stopped_bills: bool,
}

/// What a cloud supplies, how it bills, where, and its limits.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    /// What it supplies.
    pub supplies: Supplies,
    /// How it bills.
    pub billing: Billing,
    /// Regions a host may be added in (the connection's first).
    pub regions: Vec<String>,
    /// Most machines Cua may run there at once.
    pub max_machines: u32,
    /// The cloud deletes a machine on its own when it shuts down (AWS).
    pub self_deletes: bool,
    /// vCPU limits per quota pool, when the cloud says them (`shared` ->
    /// 10). A pool not listed is learned from a refused create.
    #[serde(default)]
    pub vcpu_quotas: std::collections::BTreeMap<String, u32>,
}

/// One machine type a cloud offers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostType {
    /// The cloud's type name.
    pub name: String,
    /// `amd64` or `arm64`.
    pub arch: String,
    /// vCPUs.
    pub vcpus: u32,
    /// Memory, MiB.
    pub memory_mb: u64,
    /// Boot disk it comes with, GiB (0: Cua picks).
    pub disk_gb: u32,
    /// `/dev/kvm` on the machine.
    pub kvm: bool,
    /// Accelerator or empty.
    pub gpu: String,
    /// On-demand USD per hour with what every machine of it carries.
    pub usd_per_hour: f64,
    /// Where it is offered now.
    pub regions: Vec<String>,
    /// Typical seconds from create to ready.
    pub boot_secs: u32,
    /// The quota pool its vCPUs count against (`shared`, `dedicated`,
    /// `standard`, `g`); empty: none known.
    #[serde(default)]
    pub quota_pool: String,
}

/// How a cloud runs a Space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// One VM per sandbox: Docker runs the image on it.
    Vm,
    /// One platform sandbox per sandbox (Modal).
    Sandbox,
}

impl Tier {
    /// `vm` or `sandbox`.
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Vm => "vm",
            Tier::Sandbox => "sandbox",
        }
    }
}

/// How a connection reaches the cloud. Never a secret: the role ARN and
/// connection id are identifiers, useless without a token Cua's issuer
/// signed for this account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Auth {
    /// The cloud CLI's own sign-in on this device (profiles, SSO, gcloud,
    /// a stored token): every connection made before federation.
    #[default]
    Cli,
    /// OIDC federation: Cua's issuer signs a short-lived token for this
    /// account's connection `conn_id`, and the cloud trusts it: to assume
    /// `role_arn` (AWS), through the workload identity provider
    /// `gcp_provider` (Google Cloud), or as the managed identity
    /// `client_id` of tenant `tenant_id` (Azure). No cloud key is stored
    /// anywhere.
    Oidc {
        /// The account connection on the issuer (`conn_...`).
        conn_id: String,
        /// AWS: the role the token assumes
        /// (`arn:aws:iam::<acct>:role/cua-spaces`).
        #[serde(default)]
        role_arn: String,
        /// Google Cloud: the workload identity provider's full resource
        /// name, the token's audience
        /// (`//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/cua/providers/cua`).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        gcp_provider: String,
        /// Google Cloud: a service account to act as (empty: the federated
        /// identity calls Google directly).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        service_account: String,
        /// Azure: the Entra tenant id.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        tenant_id: String,
        /// Azure: the client id of the `cua-spaces` managed identity.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        client_id: String,
    },
    /// An API token sealed to the account's devices (Hetzner, Modal; not
    /// built yet).
    Sealed {
        /// The account connection on the issuer.
        conn_id: String,
    },
}

impl Auth {
    /// AWS OIDC: tokens for `conn_id` assume `role_arn`.
    pub fn aws(conn_id: impl Into<String>, role_arn: impl Into<String>) -> Auth {
        Auth::Oidc {
            conn_id: conn_id.into(),
            role_arn: role_arn.into(),
            gcp_provider: String::new(),
            service_account: String::new(),
            tenant_id: String::new(),
            client_id: String::new(),
        }
    }

    /// Google Cloud OIDC: tokens for `conn_id` are exchanged through the
    /// workload identity provider `provider` (its full resource name), and
    /// act as `service_account` when one is given.
    pub fn gcp(
        conn_id: impl Into<String>,
        provider: impl Into<String>,
        service_account: impl Into<String>,
    ) -> Auth {
        Auth::Oidc {
            conn_id: conn_id.into(),
            role_arn: String::new(),
            gcp_provider: provider.into(),
            service_account: service_account.into(),
            tenant_id: String::new(),
            client_id: String::new(),
        }
    }

    /// Azure OIDC: tokens for `conn_id` sign in as the managed identity
    /// `client_id` of tenant `tenant_id`.
    pub fn azure(
        conn_id: impl Into<String>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
    ) -> Auth {
        Auth::Oidc {
            conn_id: conn_id.into(),
            role_arn: String::new(),
            gcp_provider: String::new(),
            service_account: String::new(),
            tenant_id: tenant_id.into(),
            client_id: client_id.into(),
        }
    }

    /// The wire word: `cli`, `oidc`, `sealed`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Auth::Cli => "cli",
            Auth::Oidc { .. } => "oidc",
            Auth::Sealed { .. } => "sealed",
        }
    }

    /// Whether it is the CLI sign-in (the default, not written to the file).
    pub fn is_cli(&self) -> bool {
        matches!(self, Auth::Cli)
    }

    /// The account connection id on the issuer (empty for CLI sign-in).
    pub fn conn_id(&self) -> &str {
        match self {
            Auth::Cli => "",
            Auth::Oidc { conn_id, .. } | Auth::Sealed { conn_id } => conn_id,
        }
    }
}

/// The largest machine a connection may create.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxSize {
    /// vCPUs.
    pub vcpu: u32,
    /// Memory, GiB.
    pub mem_gib: u32,
    /// Optional disk size cap, GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u32>,
}

impl MaxSize {
    /// Parses `4x16` (4 vCPUs, 16 GiB) or `4x16x100` (plus 100 GiB disk cap).
    pub fn parse(s: &str) -> Option<MaxSize> {
        let lower = s.trim().to_ascii_lowercase();
        let parts: Vec<&str> = lower.split('x').collect();
        fn strip_gb(raw: &str) -> &str {
            raw.trim()
                .trim_end_matches("gib")
                .trim_end_matches("gb")
                .trim()
        }
        let (vcpu, mem_gib, disk_gib) = match parts.as_slice() {
            [c, m] => (
                c.trim().parse::<u32>().ok()?,
                strip_gb(m).parse::<u32>().ok()?,
                None,
            ),
            [c, m, d] => {
                let d: u32 = strip_gb(d).parse().ok()?;
                if d == 0 {
                    return None;
                }
                (
                    c.trim().parse::<u32>().ok()?,
                    strip_gb(m).parse::<u32>().ok()?,
                    Some(d),
                )
            }
            _ => return None,
        };
        (vcpu > 0 && mem_gib > 0).then_some(MaxSize {
            vcpu,
            mem_gib,
            disk_gib,
        })
    }

    /// Whether a machine of `vcpus` and `memory_mb` fits.
    pub fn fits(&self, vcpus: u32, memory_mb: u64) -> bool {
        vcpus <= self.vcpu && memory_mb <= u64::from(self.mem_gib) * 1024
    }

    /// Whether a boot disk of `disk_gb` fits (always true when no disk cap is set).
    pub fn fits_disk(&self, disk_gb: u32) -> bool {
        self.disk_gib.is_none_or(|max| disk_gb <= max)
    }
}

impl std::fmt::Display for MaxSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.disk_gib {
            Some(d) => write!(f, "{}x{}x{d}", self.vcpu, self.mem_gib),
            None => write!(f, "{}x{}", self.vcpu, self.mem_gib),
        }
    }
}

/// Extended per-connection options stored inline on [`Connection`] and mirrored
/// in `links.json` via `#[serde(flatten)]` so an older `cua` cannot drop them.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConnectionExtras {
    /// How it reaches the cloud (absent: the CLI sign-in, as every
    /// connection made before federation).
    #[serde(default, skip_serializing_if = "Auth::is_cli")]
    pub auth: Auth,
    /// The most Cua may spend here per calendar month (UTC), US dollars.
    /// New machines are refused once it is reached; stop and delete still
    /// work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd_month: Option<f64>,
    /// The largest machine Cua may create here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<MaxSize>,
    /// Per-connection relay base URL (`None`: official `https://relay.cua.ai`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Relay authentication mode (`None`: Account Relay Mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_mode: Option<cua_sandbox_core::byoc::RelayMode>,
    /// Optional custom `cua-spacesd` binary mirror URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spacesd_download_url: Option<String>,
    /// Existing Alibaba Cloud VPC ID (`aliyun-ecs` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpc_id: Option<String>,
    /// Existing Alibaba Cloud VSwitch ID (`aliyun-ecs` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vswitch_id: Option<String>,
    /// Disable public IPv4 assignment (`InternetMaxBandwidthOut=0`,
    /// `aliyun-ecs` only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_public_ip: bool,
    /// Default Windows Cloud Image ID (`aliyun-ecs`: `--windows-image-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_image_id: Option<String>,
    /// Default Linux Cloud Image ID (`aliyun-ecs`: `--linux-image-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_image_id: Option<String>,
    /// Default cloud instance type (`aliyun-ecs`: `--instance-type`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_type: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl std::fmt::Debug for ConnectionExtras {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionExtras")
            .field("auth", &self.auth)
            .field("budget_usd_month", &self.budget_usd_month)
            .field("max_size", &self.max_size)
            .field(
                "relay_url",
                &self
                    .relay_url
                    .as_deref()
                    .map(cua_sandbox_core::byoc::redact_url),
            )
            .field("relay_mode", &self.relay_mode)
            .field(
                "spacesd_download_url",
                &self
                    .spacesd_download_url
                    .as_deref()
                    .map(cua_sandbox_core::byoc::redact_url),
            )
            .field("vpc_id", &self.vpc_id)
            .field("vswitch_id", &self.vswitch_id)
            .field("no_public_ip", &self.no_public_ip)
            .field("windows_image_id", &self.windows_image_id)
            .field("linux_image_id", &self.linux_image_id)
            .field("instance_type", &self.instance_type)
            .finish()
    }
}

/// Where Spaces go in one cloud account: names only, never a secret.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    /// `aws`, `gcp`, `modal`.
    pub provider: String,
    /// AWS or Modal profile.
    #[serde(default)]
    pub profile: String,
    /// Region.
    #[serde(default)]
    pub region: String,
    /// GCP zone.
    #[serde(default)]
    pub zone: String,
    /// GCP project (its id; the project number when only that is known),
    /// or Azure resource group.
    #[serde(default)]
    pub project: String,
    /// Modal environment.
    #[serde(default)]
    pub environment: String,
    /// The account the credentials reached at connect (AWS account id,
    /// GCP project number, Azure subscription id, Modal workspace).
    #[serde(default)]
    pub account: String,
    /// Hours after which a Space deletes itself (0: never).
    #[serde(default = "default_ttl")]
    pub ttl_hours: u32,
    /// When it was connected (RFC 3339).
    #[serde(default)]
    pub connected_at: String,
    /// Extended connection options serialized flat alongside the base fields.
    #[serde(flatten)]
    pub extras: ConnectionExtras,
}

impl std::ops::Deref for Connection {
    type Target = ConnectionExtras;
    fn deref(&self) -> &Self::Target {
        &self.extras
    }
}

impl std::ops::DerefMut for Connection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.extras
    }
}

fn default_ttl() -> u32 {
    DEFAULT_TTL_HOURS
}

/// A Space's lifetime unless the connection says otherwise.
pub const DEFAULT_TTL_HOURS: u32 = 8;

impl Connection {
    /// Effective relay mode (`Account` when unset).
    pub fn effective_relay_mode(&self) -> cua_sandbox_core::byoc::RelayMode {
        self.relay_mode.unwrap_or_default()
    }

    /// Whether this connection uses Static Relay Mode.
    pub fn is_static_relay(&self) -> bool {
        self.effective_relay_mode() == cua_sandbox_core::byoc::RelayMode::Static
    }

    /// Effective relay base URL (`default` when `relay_url` is unset or empty).
    pub fn effective_relay_url<'a>(&'a self, default: &'a str) -> &'a str {
        self.relay_url
            .as_deref()
            .filter(|u| !u.is_empty())
            .unwrap_or(default)
    }

    /// Whether this connection carries any extended options (federated auth,
    /// limits, custom relay, mirror URL, existing VPC, or image/sizing defaults)
    /// that an older cua would drop when rewriting `state.json`.
    pub fn has_extended_options(&self) -> bool {
        self.extras != ConnectionExtras::default()
    }

    /// "AWS · us-west-2", "Google Cloud · my-project", "Modal · main".
    pub fn label(&self, title: &str) -> String {
        let place = [&self.region, &self.project, &self.environment]
            .into_iter()
            .find(|v| !v.is_empty())
            .cloned()
            .unwrap_or_default();
        if place.is_empty() {
            title.to_string()
        } else {
            format!("{title} \u{b7} {place}")
        }
    }
}

/// One thing Cua created in a cloud, as this cua home records it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// `aws`, `gcp`, `modal`.
    pub provider: String,
    /// The cloud's id (`i-...`, the instance name, `sb-...`). Empty while
    /// the create is under way ([`Resource::pending`]).
    pub id: String,
    /// `instance`, `security_group`, `firewall`, `sandbox`.
    #[serde(rename = "type")]
    pub resource_type: String,
    /// A name Cua chose before creating it (the instance name, the client
    /// token): how a create that died before recording its id is found.
    #[serde(default)]
    pub name: String,
    /// Region.
    #[serde(default)]
    pub region: String,
    /// Zone (GCP).
    #[serde(default)]
    pub zone: String,
    /// Project (GCP) or environment (Modal).
    #[serde(default)]
    pub project: String,
    /// The sandbox it belongs to (`aws:<name>`), empty for a shared
    /// resource.
    #[serde(default)]
    pub sandbox: String,
    /// The relay machine the sandbox joined as.
    #[serde(default)]
    pub machine: String,
    /// Unix seconds.
    #[serde(default)]
    pub created: u64,
    /// Unix seconds (0: never).
    #[serde(default)]
    pub expires: u64,
    /// The tags it was created with (what the cloud must show before Cua
    /// touches it again).
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// The last state seen (`pending`, `running`, `stopped`, `gone`).
    #[serde(default)]
    pub state: String,
    /// Provider details (the security group it uses, the machine type).
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl Resource {
    /// Whether the create is under way (no cloud id recorded yet).
    pub fn pending(&self) -> bool {
        self.id.is_empty()
    }

    /// Whether it is past its expiry.
    pub fn expired(&self, now: u64) -> bool {
        self.expires > 0 && now >= self.expires
    }

    /// The recorded origin account ID, if present.
    pub(crate) fn account_id(&self) -> Option<&str> {
        self.extra
            .get(RESOURCE_ACCOUNT)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// The per-create correlation token attached to this provision request, if any.
    pub(crate) fn create_request_id(&self) -> Option<&str> {
        self.extra
            .get(CREATE_REQUEST)
            .or_else(|| self.tags.get(CREATE_REQUEST_TAG))
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Whether this record's `machine` value was adopted solely from an unverified
    /// cloud tag during recovery and therefore must never authorize unregistering
    /// a relay machine without an authoritative local sandbox binding.
    pub(crate) fn has_untrusted_relay_machine(&self) -> bool {
        self.extra.get(RELAY_MACHINE_SOURCE).map(String::as_str)
            == Some(RELAY_MACHINE_SOURCE_CLOUD_TAG)
    }

    /// The stable creation machine ID from `machine` or the `cua-machine` tag.
    pub(crate) fn machine_id(&self) -> Option<&str> {
        let direct = self.machine.trim();
        if !direct.is_empty() {
            return Some(direct);
        }
        self.tags
            .get(tag::MACHINE)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Whether this record carries failed-create cleanup intent (distinct from
    /// the last observed cloud state).
    pub(crate) fn is_failed_create(&self) -> bool {
        self.state == "failed" || self.extra.get(FAILED_CREATE).map(String::as_str) == Some("true")
    }

    /// A retained rollback must never follow a cloud ID to a new binding.
    pub(crate) fn same_creation(&self, other: &Self) -> bool {
        self.same_identity(other)
            && self.account_id() == other.account_id()
            && self.region == other.region
            && self.sandbox == other.sandbox
            && self.machine_id() == other.machine_id()
            && self.create_request_id() == other.create_request_id()
    }

    /// A failed ECS create with a known request ID can only be retried
    /// against a cloud instance that still carries that request's tag.
    pub(crate) fn failed_create_request_conflicts(&self, tags: &BTreeMap<String, String>) -> bool {
        self.provider == "aliyun-ecs"
            && self.resource_type == "instance"
            && self.is_failed_create()
            && self.create_request_id().is_some_and(|expected| {
                tags.get(CREATE_REQUEST_TAG).map(String::as_str) != Some(expected)
            })
    }

    /// Marks this record as requiring failed-create cleanup without erasing
    /// any observed cloud state.
    pub(crate) fn mark_failed_create(&mut self) {
        self.extra.insert(FAILED_CREATE.into(), "true".into());
    }

    /// Transitions this record into failed-create cleanup intent while keeping
    /// any known observed cloud state separate for `status`, `sweep`, and
    /// running-instance counts.
    pub(crate) fn set_failed_create(&mut self, observed_cloud_state: Option<&str>) {
        self.mark_failed_create();
        if let Some(s) = observed_cloud_state
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "failed")
        {
            self.extra.insert(CLOUD_STATE.into(), s.to_string());
        } else if !self.id.is_empty()
            && !self.state.trim().is_empty()
            && self.state != "failed"
            && !self.extra.contains_key(CLOUD_STATE)
        {
            self.extra.insert(CLOUD_STATE.into(), self.state.clone());
        }
        self.state = "failed".into();
    }

    /// Whether a failed empty-ID create was explicitly refused without
    /// allocating a cloud instance.
    pub(crate) fn is_unallocated_create(&self) -> bool {
        self.extra.get(CREATE_ALLOCATION).map(String::as_str) == Some(ALLOCATION_UNALLOCATED)
    }

    /// The last observed cloud state for user-visible reports (`status`,
    /// `sweep`), keeping cleanup intent separate from cloud state.
    pub(crate) fn cloud_state(&self) -> &str {
        self.extra
            .get(CLOUD_STATE)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.state)
    }

    /// Whether `self` and `other` refer to the same cloud resource: same
    /// provider and type, and the same cloud id (or, while one is pending,
    /// the same name — except Aliyun ECS concrete and pending instance records
    /// never alias each other implicitly; only explicit verified pending
    /// upgrades may replace a pending Aliyun instance record).
    pub fn same_identity(&self, other: &Self) -> bool {
        self.provider == other.provider
            && self.resource_type == other.resource_type
            && if !self.id.is_empty() && !other.id.is_empty() {
                self.id == other.id
            } else if self.provider == "aliyun-ecs" && self.resource_type == "instance" {
                if !self.id.is_empty() || !other.id.is_empty() {
                    return false;
                }
                let region_ok = self.region.trim().is_empty()
                    || other.region.trim().is_empty()
                    || self.region.trim() == other.region.trim();
                let account_ok = match (self.account_id(), other.account_id()) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                if !region_ok || !account_ok {
                    return false;
                }
                let machine_ok = match (self.machine_id(), other.machine_id()) {
                    (Some(a), Some(b)) => a == b,
                    (None, None) => true,
                    (Some(_), None) | (None, Some(_)) => false,
                };
                let request_ok = match (self.create_request_id(), other.create_request_id()) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                !self.name.is_empty() && self.name == other.name && machine_ok && request_ok
            } else {
                !self.name.is_empty() && self.name == other.name
            }
    }

    /// Teardown priority (lower deletes first): machines first, then security
    /// groups / shared parts, then network parts from the inside out (subnets/
    /// vswitches, route tables, internet gateways), and the VPC last.
    pub fn delete_rank(&self) -> u8 {
        Self::delete_rank_for(&self.resource_type)
    }

    /// Teardown priority for a `resource_type` string.
    pub fn delete_rank_for(resource_type: &str) -> u8 {
        match resource_type {
            "instance" | "sandbox" => 0,
            "subnet" | "vswitch" => 2,
            "route_table" => 3,
            "internet_gateway" => 4,
            "vpc" => 5,
            _ => 1,
        }
    }

    /// The wire row.
    pub fn wire(&self, now: u64) -> cua_sandbox_core::byoc::CloudResource {
        cua_sandbox_core::byoc::CloudResource {
            provider: self.provider.clone(),
            id: if self.id.is_empty() {
                self.name.clone()
            } else {
                self.id.clone()
            },
            resource_type: self.resource_type.clone(),
            sandbox: self.sandbox.clone(),
            machine: self.machine.clone(),
            region: if self.zone.is_empty() {
                self.region.clone()
            } else {
                self.zone.clone()
            },
            state: self.cloud_state().to_string(),
            created: rfc3339(self.created),
            expires: if self.expires == 0 {
                String::new()
            } else {
                rfc3339(self.expires)
            },
            expired: self.expired(now),
            started_by: self.extra.get(STARTED_BY).cloned().unwrap_or_default(),
            cost_usd: crate::limits::cost_so_far(self, now),
        }
    }
}

/// The [`Resource::extra`] key that records which cloud account ID the
/// resource was created in (internal to `cua-byoc`, used to prevent
/// cross-account deletion or false absence confirmation).
pub(crate) const RESOURCE_ACCOUNT: &str = "account";

/// The [`Resource::extra`] key marking failed-create cleanup intent separately
/// from the last observed cloud state.
pub(crate) const FAILED_CREATE: &str = "failed_create";

/// The [`Resource::extra`] key holding the last observed cloud state when
/// `Resource::state` carries legacy `"failed"` rollback intent.
pub(crate) const CLOUD_STATE: &str = "cloud_state";

/// The [`Resource::extra`] key distinguishing an explicitly unallocated failed
/// create (`"unallocated"`) from an uncertain allocation.
pub(crate) const CREATE_ALLOCATION: &str = "create_allocation";

/// The cloud tag key carrying a per-request correlation token on `aliyun-ecs`
/// `RunInstances` calls so rollback/sweep can distinguish this creation from
/// earlier instances that share owner or reused machine tags.
pub(crate) const CREATE_REQUEST_TAG: &str = "cua-request";

/// The [`Resource::extra`] key storing the per-request correlation token.
pub(crate) const CREATE_REQUEST: &str = "create_request";

/// The [`Resource::extra`] key recording how `Resource::machine` was obtained
/// when recovered from cloud tags rather than created locally.
pub(crate) const RELAY_MACHINE_SOURCE: &str = "relay_machine_source";

/// Value of [`RELAY_MACHINE_SOURCE`] when `Resource::machine` was populated
/// solely from a cloud tag during unrecorded-resource recovery.
pub(crate) const RELAY_MACHINE_SOURCE_CLOUD_TAG: &str = "cloud_tag";

/// Value of [`CREATE_ALLOCATION`] when provisioning failed before or without
/// allocating a cloud instance (for example validation or HTTP 4xx refusal).
pub(crate) const ALLOCATION_UNALLOCATED: &str = "unallocated";

/// The [`Resource::extra`] key that says who started it: an agent's name,
/// or `user`. Records made before it was kept have none.
pub const STARTED_BY: &str = "started_by";

/// The [`Resource::extra`] key that marks one of our machines still in the
/// account's default VPC (placed before Cua had a VPC of its own): the
/// sweep says so, and it leaves on its next replacement.
pub const DEFAULT_VPC: &str = "default_vpc";

/// The [`Resource::extra`] key on a shared cloud network resource containing
/// the provider-formatted human-readable reason why deletion is held (for
/// example stopped decommissioned Cua instances awaiting scheduled release).
pub const DECOMMISSIONING_HOLD: &str = "decommissioning_hold";

/// Disk initialization variant declared by an accelerated Windows ECS image
/// (`cr-cua-disk` tag).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsDiskMode {
    /// Standard disk initialization (default when `cr-cua-disk` is absent or `"standard"`).
    #[default]
    Standard,
    /// Dedicated no-data-disk experiment variant (`cr-cua-disk=system-only`).
    SystemOnly,
}

/// Selected Windows Direct VM first-boot contract for a resolved Cloud Image ID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum WindowsBootstrapMode {
    /// Ordinary Vminit PowerShell `UserData` path (`bootstrap::win::windows_user_data`).
    #[default]
    Standard,
    /// A verified Cua desktop image with a fixed local sandbox account and
    /// regular Vminit UserData. Never bootstrap a replacement account here.
    AliyunPrewarmed,
    /// Accelerated Alibaba Cloud ECS v1 bootstrap (`cr-cua-bootstrap=ecs-v1`)
    /// using `cua_bootstrap::Config::user_data()`.
    AliyunEcsV1 {
        /// Disk variant labeled on the image (`cr-cua-disk`).
        disk_mode: WindowsDiskMode,
    },
}

impl WindowsBootstrapMode {
    /// Returns `true` when this image uses the accelerated `ecs-v1` bootstrap contract.
    pub fn is_accelerated(self) -> bool {
        matches!(self, Self::AliyunEcsV1 { .. })
    }

    /// Short telemetry/logging label for the bootstrap mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::AliyunPrewarmed => "prewarmed",
            Self::AliyunEcsV1 { .. } => "ecs-v1",
        }
    }
}

/// What one Space asks a provider for.
#[derive(Clone, Default)]
pub struct ProvisionSpec {
    /// The resource name Cua chose (`cua-space-<hex>`), unique per create.
    pub name: String,
    /// The image family (`linux`, `linux-slim`, `windows`, `omarchy`).
    pub family: String,
    /// The image reference (pinned by digest when it could be resolved).
    pub image: String,
    /// `container` or `vm` (what the Space is).
    pub kind: String,
    /// The machine type Cua picked ([`crate::Provider::kinds`]), or empty
    /// to let [`crate::CloudApi::prepare_provision`] pick an available default.
    pub machine_type: String,
    /// Whether `machine_type` was explicitly requested by the user/connection
    /// (`--instance-type`), disabling automatic availability fallback.
    pub machine_type_explicit: bool,
    /// Boot disk in GiB. Before preparation, zero defers the choice
    /// to the provider. A user-supplied zero is rejected at entry.
    pub disk_gb: u32,
    /// VM tier: the cloud-init user data (runs the image with Docker and
    /// joins the relay).
    pub user_data: String,
    /// Sandbox tier: the guest environment (secret: the machine token and
    /// the spacesd token).
    pub env: BTreeMap<String, String>,
    /// Sandbox tier: the command (`None`: the image's).
    pub command: Option<Vec<String>>,
    /// The CPU architecture of the image variant (`amd64`, `arm64`).
    pub arch: String,
    /// The engine asked for (`--runtime`), one of
    /// [`crate::CloudApi::runtimes`]; empty: the cloud's default.
    pub runtime: String,
    /// vCPUs and memory, when the caller asked.
    pub cpus: Option<u32>,
    /// MiB.
    pub memory_mb: Option<u64>,
    /// The tags every resource of this create carries.
    pub tags: BTreeMap<String, String>,
    /// Seconds until it expires (0: never).
    pub ttl_secs: u64,
    /// VM tier: boot this image, named by a public SSM parameter that
    /// holds its id (`/aws/service/...`), instead of the provider's
    /// default image (pool hosts: Ubuntu 24.04 or the AWS Deep Learning
    /// Base GPU image). Empty: the default.
    pub image_parameter: String,
    /// VM tier: a TCP port range the instances of this kind open to each
    /// other only (pool hosts: every port, since a framework's ranks open
    /// ports of their own choosing, as PyTorch's NCCL and Gloo do), and
    /// every UDP port (the mesh's direct path). Such instances get their own
    /// group, whose ingress rules name the group itself; nothing is opened
    /// to any address. `None`: the outbound-only group.
    pub peer_ports: Option<(u16, u16)>,
    /// Expose hardware virtualization extensions when the host type supports it.
    pub nested_virtualization: bool,
    /// [`ROLE_HOST`] (an elastic pool host: exactly `machine_type` in
    /// `region`, user data passed through) or [`ROLE_SANDBOX`] / empty.
    pub role: String,
    /// The region for this machine (empty: the connection's).
    pub region: String,
    /// Network rules the Space asked for, for a cloud that enforces them
    /// on its own side (Modal; [`crate::CloudApi::takes_network_rules`]).
    pub network: Option<crate::modal_net::NetworkRequest>,
    /// Direct VM (`windows`): optional custom `cua-spacesd` binary mirror URL.
    pub spacesd_download_url: Option<String>,
    /// Direct VM (`windows`): generated Administrator password for AutoLogon
    /// and ECS `RunInstances` `Password`. Secret: never printed or logged.
    pub desktop_password: Option<String>,
    /// Per-create Cloud Image ID override (e.g. Alibaba Cloud ECS `m-xxx`),
    /// distinct from `image` (the Sandbox Image).
    pub cloud_image_id: Option<String>,
    /// Optional ordered availability zones where the selected shape has stock,
    /// populated by [`crate::CloudApi::prepare_provision`].
    pub candidate_zones: Option<Vec<String>>,
    /// Whether [`crate::CloudApi::prepare_provision`] has already resolved and
    /// validated sizing, Cloud Image ID, and stock zones onto this spec.
    pub prepared: bool,
    /// Selected Windows Direct VM first-boot contract (`Standard` vs accelerated `ecs-v1`).
    pub windows_bootstrap: WindowsBootstrapMode,
}

impl std::fmt::Debug for ProvisionSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionSpec")
            .field("name", &self.name)
            .field("family", &self.family)
            .field("image", &self.image)
            .field("kind", &self.kind)
            .field("machine_type", &self.machine_type)
            .field("disk_gb", &self.disk_gb)
            .field("arch", &self.arch)
            .field("runtime", &self.runtime)
            .field("cpus", &self.cpus)
            .field("memory_mb", &self.memory_mb)
            .field("ttl_secs", &self.ttl_secs)
            .field("role", &self.role)
            .field("region", &self.region)
            .field("cloud_image_id", &self.cloud_image_id)
            .field("candidate_zones", &self.candidate_zones)
            .field("prepared", &self.prepared)
            .field("windows_bootstrap", &self.windows_bootstrap)
            .field(
                "spacesd_download_url",
                &self
                    .spacesd_download_url
                    .as_deref()
                    .map(cua_sandbox_core::byoc::redact_url),
            )
            .field(
                "desktop_password",
                &self.desktop_password.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl ProvisionSpec {
    /// Whether this is an elastic pool host.
    pub fn is_host(&self) -> bool {
        self.role == ROLE_HOST
    }

    /// The region to create it in.
    pub fn region_or<'a>(&'a self, conn: &'a Connection) -> &'a str {
        if self.region.is_empty() {
            &conn.region
        } else {
            &self.region
        }
    }
}

/// Unix seconds now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Unix seconds as RFC 3339 (UTC, seconds).
pub fn rfc3339(secs: u64) -> String {
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(secs)).to_string()
}

/// A tag value every provider accepts: lowercase ASCII letters, digits and
/// `-` (Google Cloud labels are the strictest: `[a-z0-9_-]{0,63}`), so
/// `0.1.0` is `0-1-0`.
pub fn label_value(v: &str) -> String {
    let mut out: String = v
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    out.truncate(63);
    out
}

/// The tags of one create: managed, this home's owner, the sandbox, its
/// relay machine, the cua version and the expiry.
pub fn tags(owner: &str, sandbox: &str, machine: &str, expires: u64) -> BTreeMap<String, String> {
    let mut t = BTreeMap::from([
        (tag::MANAGED.to_string(), "true".to_string()),
        (tag::OWNER.to_string(), label_value(owner)),
        (tag::SPACE.to_string(), label_value(sandbox)),
        (
            tag::CREATED_BY.to_string(),
            label_value(env!("CARGO_PKG_VERSION")),
        ),
        (tag::EXPIRES.to_string(), expires.to_string()),
    ]);
    if !machine.is_empty() {
        t.insert(tag::MACHINE.to_string(), label_value(machine));
    }
    t
}

/// Whether `tags` say Cua created it for `owner`: `cua-managed=true` and
/// `cua-owner=<owner>`. Nothing without both is ever touched.
pub fn is_ours(tags: &BTreeMap<String, String>, owner: &str) -> bool {
    tags.get(tag::MANAGED).map(String::as_str) == Some("true")
        && !owner.is_empty()
        && tags.get(tag::OWNER).map(String::as_str) == Some(label_value(owner).as_str())
}

/// The expiry a resource's tags carry (0: none or unreadable).
pub fn tag_expires(tags: &BTreeMap<String, String>) -> u64 {
    tags.get(tag::EXPIRES)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_needs_both_tags_and_the_same_owner() {
        let t = tags("abc123", "space-1", "cloud-1", 100);
        assert!(is_ours(&t, "abc123"));
        assert!(!is_ours(&t, "someone-else"));
        assert!(!is_ours(&t, ""));
        let mut unmanaged = t.clone();
        unmanaged.remove(tag::MANAGED);
        assert!(!is_ours(&unmanaged, "abc123"));
        let mut other = t.clone();
        other.insert(tag::MANAGED.into(), "false".into());
        assert!(!is_ours(&other, "abc123"));
        assert!(!is_ours(&BTreeMap::new(), "abc123"));
        assert_eq!(tag_expires(&t), 100);
    }

    #[test]
    fn tag_values_fit_every_provider() {
        assert_eq!(label_value("0.1.0"), "0-1-0");
        assert_eq!(label_value("Space:ABC"), "space-abc");
        assert!(label_value(&"x".repeat(100)).len() <= 63);
        let t = tags("o", "space-1", "", 0);
        for (k, v) in &t {
            assert!(
                v.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'),
                "{k}={v}"
            );
        }
        assert!(!t.contains_key(tag::MACHINE));
    }

    #[test]
    fn labels_name_the_place() {
        let c = Connection {
            region: "us-west-2".into(),
            ..Default::default()
        };
        assert_eq!(c.label("AWS"), "AWS \u{b7} us-west-2");
        let m = Connection {
            environment: "cua-byoc".into(),
            ..Default::default()
        };
        assert_eq!(m.label("Modal"), "Modal \u{b7} cua-byoc");
    }

    #[test]
    fn connection_and_provision_spec_debug_redact_url_secrets() {
        let secret_url = "https://dluser:MyPass998877@mirror.example.com/cua-spacesd.exe?sig=DeadBeefCafe9988#sha256=abab";
        let secret_relay = "https://ruser:RelayPass1122@relay.example.com?tok=RelayQuery33";
        let conn = Connection {
            provider: "aliyun-ecs".into(),
            extras: ConnectionExtras {
                relay_url: Some(secret_relay.into()),
                spacesd_download_url: Some(secret_url.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let c_dbg = format!("{conn:?}");
        assert!(!c_dbg.contains("MyPass998877"), "{c_dbg}");
        assert!(!c_dbg.contains("DeadBeefCafe9988"), "{c_dbg}");
        assert!(!c_dbg.contains("RelayPass1122"), "{c_dbg}");
        assert!(!c_dbg.contains("RelayQuery33"), "{c_dbg}");
        assert!(
            c_dbg.contains("https://mirror.example.com/cua-spacesd.exe#sha256=abab"),
            "{c_dbg}"
        );
        assert!(c_dbg.contains("https://relay.example.com"), "{c_dbg}");

        let spec = ProvisionSpec {
            name: "test".into(),
            spacesd_download_url: Some(secret_url.into()),
            desktop_password: Some("WinPass!99".into()),
            ..Default::default()
        };
        let s_dbg = format!("{spec:?}");
        assert!(!s_dbg.contains("WinPass!99"), "{s_dbg}");
        assert!(!s_dbg.contains("MyPass998877"), "{s_dbg}");
        assert!(!s_dbg.contains("DeadBeefCafe9988"), "{s_dbg}");
        assert!(
            s_dbg.contains("https://mirror.example.com/cua-spacesd.exe#sha256=abab"),
            "{s_dbg}"
        );
    }

    #[test]
    fn connection_json_is_flat_and_byte_compatible() {
        let sample = r#"{
  "provider": "aliyun-ecs",
  "profile": "",
  "region": "cn-hangzhou",
  "zone": "",
  "project": "",
  "environment": "",
  "account": "123456789012",
  "ttl_hours": 8,
  "connected_at": "2026-11-22T00:00:00Z",
  "budget_usd_month": 50.0,
  "max_size": {
    "vcpu": 4,
    "mem_gib": 16,
    "disk_gib": 100
  },
  "relay_url": "https://relay.example.com",
  "relay_mode": "static",
  "spacesd_download_url": "https://mirror.example.com/cua-spacesd.exe",
  "vpc_id": "vpc-123",
  "vswitch_id": "vsw-456",
  "no_public_ip": true,
  "windows_image_id": "m-win",
  "linux_image_id": "m-lin",
  "instance_type": "ecs.c7.xlarge"
}"#;
        let conn: Connection = serde_json::from_str(sample).unwrap();
        assert!(conn.has_extended_options());
        assert_eq!(conn.vpc_id.as_deref(), Some("vpc-123"));
        assert!(conn.no_public_ip);
        let serialized = serde_json::to_string_pretty(&conn).unwrap();
        assert_eq!(serialized, sample);
    }
}
