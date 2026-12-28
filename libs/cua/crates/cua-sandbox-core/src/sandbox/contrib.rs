//! [`ProviderKind::Contrib`] sandboxes: create, reattach and state files
//! over a registered [`crate::Provider`].

use super::*;
use crate::provider::{PortExposure, ProviderCapabilities, ProviderCreate, ProviderImage, RunKind};

/// State-file key naming the contrib provider (its presence marks a contrib
/// sandbox, whether or not this build has the provider).
pub(super) const CONTRIB_PROVIDER_KEY: &str = "contrib_provider";
/// State-file key of the provider's sandbox id.
pub(super) const CONTRIB_ID_KEY: &str = "contrib_id";
/// State-file key of the provider's public instance details.
pub(super) const DETAILS_KEY: &str = "provider_details";

/// How long image resolution may take before a contrib create continues
/// with the reference as given (the provider then builds by tag).
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// The contrib provider a state file names.
pub(super) fn contrib_of(s: &SandboxState) -> Option<(&str, &str)> {
    let SandboxState::Local(l) = s;
    let provider = l.extra.get(CONTRIB_PROVIDER_KEY)?.as_str()?;
    let id = l
        .extra
        .get(CONTRIB_ID_KEY)
        .and_then(Value::as_str)
        .unwrap_or_default();
    Some((provider, id))
}

fn supports_os(caps: &ProviderCapabilities, supported_oses: &[&str], os: &str) -> bool {
    if caps.oses.is_empty() {
        supported_oses
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(os))
    } else {
        caps.oses
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(os))
    }
}

fn is_windows_ref(raw: &str) -> bool {
    let (_, r) = split_kind(raw);
    let lower = r.trim().to_ascii_lowercase();
    lower == "windows"
        || lower.starts_with("windows:")
        || lower.contains("/windows:")
        || lower.ends_with("/windows")
}

fn is_linux_ref(raw: &str) -> bool {
    let (_, r) = split_kind(raw);
    let lower = r.trim().to_ascii_lowercase();
    lower == "linux"
        || lower.starts_with("linux:")
        || lower == "linux-slim"
        || lower.starts_with("linux-slim:")
        || lower.starts_with("ghcr.io/trycua/linux")
        || lower.starts_with("ghcr.io/trycua/omarchy")
}

fn effective_os(o: &CreateOptions) -> &str {
    if o.os.eq_ignore_ascii_case("linux") && is_windows_ref(&o.image) {
        "windows"
    } else {
        o.os.as_str()
    }
}

/// Choose the token we will persist before guest_env adds a canonical key.
/// Windows environment keys are case insensitive, including legacy aliases.
fn contrib_env_token(o: &CreateOptions, env_to_entrypoint: bool) -> Option<String> {
    if !env_to_entrypoint {
        return o.env_token.clone().filter(|t| !t.is_empty());
    }
    let windows = effective_os(o).eq_ignore_ascii_case("windows");
    let supplied = ["CUA_SPACESD_TOKEN", "CUA_ENV_TOKEN", "CUA_GUESTD_TOKEN"]
        .into_iter()
        .find_map(|alias| {
            if windows {
                o.env
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(alias))
                    .map(|(_, value)| value)
            } else {
                o.env.get(alias)
            }
        })
        .or(o.env_token.as_ref())
        .map(|value| {
            if windows {
                value.trim()
            } else {
                value.as_str()
            }
        })
        .filter(|value| !value.is_empty());
    Some(supplied.map_or_else(mint_env_token, str::to_owned))
}

/// Refuses what `caps` cannot run, before any API call.
fn check_request(
    word: &str,
    caps: &ProviderCapabilities,
    takes_network_rules: bool,
    supported_oses: &[&str],
    o: &CreateOptions,
) -> Result<()> {
    let unsupported = |op: String| crate::provider::unsupported(word, op);
    if o.network == NetworkMode::None && !takes_network_rules {
        return Err(unsupported(
            "network=\"none\" (only local QEMU VMs run without outbound network)".into(),
        ));
    }
    if !o.egress.is_empty() && !takes_network_rules {
        return Err(unsupported(crate::sandbox::EGRESS_LOCAL_ONLY.into()));
    }
    if !o.sidecars.is_empty() {
        return Err(unsupported("sidecars".into()));
    }
    let effective_os = effective_os(o);
    if !supports_os(caps, supported_oses, effective_os) {
        if supported_oses == ["linux"] && (caps.oses.is_empty() || caps.oses == ["linux"]) {
            return Err(Error::UnsupportedImage(format!(
                "{word} runs Linux sandboxes only (asked for {effective_os}); run {effective_os} guests with --on local",
            )));
        }
        let os_list = if caps.oses.is_empty() {
            supported_oses.join(", ")
        } else {
            caps.oses.join(", ")
        };
        return Err(Error::UnsupportedImage(format!(
            "{word} does not run {effective_os} sandboxes (it runs: {os_list})"
        )));
    }
    if effective_os.eq_ignore_ascii_case("windows") && is_linux_ref(&o.image) {
        return Err(Error::InvalidArgument(format!(
            "conflicting os {:?} and Linux image {:?} (use image \"windows\" for Windows sandboxes)",
            o.os, o.image
        )));
    }
    if effective_os.eq_ignore_ascii_case("windows")
        && (o.runtime.as_str() == "docker" || o.kind == Kind::Container)
    {
        return Err(Error::UnsupportedImage(format!(
            "Windows sandboxes on {word} run with --runtime native (--kind vm) only, not {}",
            if o.runtime.as_str() == "docker" {
                "--runtime docker"
            } else {
                "--kind container"
            }
        )));
    }
    if o.disk_gb == Some(0) {
        return Err(Error::InvalidArgument(
            "disk_gb must be greater than 0".into(),
        ));
    }
    if o.disk_gb.is_some() && !caps.custom_disk_gb {
        return Err(Error::InvalidArgument(
            "disk_gb sizes local VMs only: provider sandboxes boot the image's disk".into(),
        ));
    }
    if crate::byoc::normalize_optional_token("cloud_image_id", o.cloud_image_id.as_deref())?
        .is_some()
        && !caps.custom_cloud_image
    {
        return Err(unsupported(
            "custom Cloud Image IDs (--cloud-image-id)".into(),
        ));
    }
    if crate::byoc::normalize_optional_token("instance_type", o.instance_type.as_deref())?.is_some()
        && !caps.custom_cloud_image
    {
        return Err(unsupported(
            "custom instance types (--instance-type)".into(),
        ));
    }
    if o.command.as_ref().is_some_and(|c| !c.is_empty()) && !caps.command {
        return Err(unsupported(
            "a command replacing the image's entrypoint".into(),
        ));
    }
    if o.registry_credentials.is_some() && !caps.private_registry {
        return Err(unsupported("private registry credentials".into()));
    }
    if let Some(max) = caps.max_cpus
        && o.cpus > max
    {
        return Err(Error::InvalidArgument(format!(
            "{word} sandboxes have at most {max} vCPUs (asked for {})",
            o.cpus
        )));
    }
    if let Some(max) = caps.max_memory_mb
        && o.memory_mb > max
    {
        return Err(Error::InvalidArgument(format!(
            "{word} sandboxes have at most {max} MiB of memory (asked for {})",
            o.memory_mb
        )));
    }
    if caps.ports == PortExposure::None && (!o.ports.is_empty() || !o.services.is_empty()) {
        return Err(unsupported("exposing guest ports".into()));
    }
    Ok(())
}

/// The run kind an image prefix asks for (`container:` / `vm:`), and the
/// reference without it.
fn split_kind(image: &str) -> (Option<RunKind>, &str) {
    let image = image.trim();
    for (prefix, kind) in [
        ("container:", RunKind::Container),
        ("docker:", RunKind::Container),
        ("vm:", RunKind::Vm),
    ] {
        if let Some(rest) = image.strip_prefix(prefix)
            && !rest.starts_with("//")
        {
            return (Some(kind), rest);
        }
    }
    (None, image)
}

/// Resolves and pins the image for a provider: the variant it can run,
/// on an architecture it offers. Refuses VM-only images on container
/// platforms (and the reverse) and images with no build for the provider's
/// architectures. When the registry cannot be read the reference runs as
/// given (unpinned).
pub(super) async fn resolve_image(
    word: &str,
    caps: &ProviderCapabilities,
    supported_oses: &[&str],
    o: &CreateOptions,
) -> Result<(ProviderImage, Option<ImageInfo>)> {
    let (asked, reference) = split_kind(&o.image);
    let reference = cua_image::canonical::alias(reference).unwrap_or_else(|| reference.to_string());
    if reference.is_empty() {
        return Err(Error::InvalidArgument("image is required".into()));
    }
    if o.os.eq_ignore_ascii_case("windows") && asked == Some(RunKind::Container) {
        return Err(Error::UnsupportedImage(format!(
            "Windows sandboxes on {word} run as VM (--runtime native), not container"
        )));
    }
    let kinds: Vec<RunKind> = match asked {
        Some(k) if caps.kinds.contains(&k) => vec![k],
        Some(k) => {
            return Err(Error::UnsupportedImage(format!(
                "{word} does not run {} sandboxes (it runs: {}); use --on local",
                k.as_str(),
                caps.kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        None if o.kind == Kind::Vm && caps.kinds.contains(&RunKind::Vm) => vec![RunKind::Vm],
        None if o.kind == Kind::Container && caps.kinds.contains(&RunKind::Container) => {
            vec![RunKind::Container]
        }
        None => caps.kinds.clone(),
    };
    let arch = caps.arches.first().copied().unwrap_or("amd64");
    let is_windows = effective_os(o).eq_ignore_ascii_case("windows") || is_windows_ref(&reference);
    let is_native_vm = o.runtime == crate::placement::Runtime::Other("native".into());
    let has_cloud_image = o
        .cloud_image_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if caps.kinds.contains(&RunKind::Vm)
        && supports_os(caps, supported_oses, effective_os(o))
        && (is_native_vm || is_windows)
    {
        return Ok((
            ProviderImage {
                reference: reference.clone(),
                pinned_ref: reference,
                digest: String::new(),
                kind: RunKind::Vm,
                arch: arch.to_string(),
                spacesd: Some(true),
            },
            None,
        ));
    }
    let backend = match kinds.as_slice() {
        [RunKind::Container] => cua_image::Backend::Container,
        [RunKind::Vm] => cua_image::Backend::Vm,
        _ => cua_image::Backend::Provider,
    };
    let creds = o.scoped_credentials();
    let resolved = tokio::time::timeout(
        RESOLVE_TIMEOUT,
        cua_image::resolve::resolve_with_credentials(&reference, backend, arch, creds.as_ref()),
    )
    .await;
    let r = match resolved {
        Ok(Ok(r)) => r,
        Ok(Err(cua_image::ImageError::UnsupportedVariant { found, .. })) => {
            return Err(Error::UnsupportedImage(format!(
                "{reference} has no variant {word} can run: it offers {} and {word} runs {} \
                 (a VM image needs a provider with VMs, or --on local / --on cloud)",
                if found.is_empty() {
                    "none".to_string()
                } else {
                    found.join(", ")
                },
                kinds
                    .iter()
                    .map(|k| match k {
                        RunKind::Container => "rootfs (container)",
                        RunKind::Vm => "containerdisk (VM)",
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        Ok(Err(
            e @ (cua_image::ImageError::NotFound(_) | cua_image::ImageError::Unauthorized(_)),
        )) => {
            if has_cloud_image && caps.custom_cloud_image {
                return Ok((
                    ProviderImage {
                        reference: reference.clone(),
                        pinned_ref: reference,
                        digest: String::new(),
                        kind: kinds[0],
                        arch: arch.to_string(),
                        spacesd: Some(true),
                    },
                    None,
                ));
            }
            return Err(Error::UnsupportedImage(format!("{reference}: {e}")));
        }
        Ok(Err(e)) => {
            tracing::warn!(image = %reference, error = %e, "image not resolved; running it as given");
            return Ok((unpinned(&reference, kinds[0], arch), None));
        }
        Err(_) => {
            tracing::warn!(image = %reference, "image resolution timed out; running it as given");
            return Ok((unpinned(&reference, kinds[0], arch), None));
        }
    };
    let kind = match r.variant {
        cua_image::Variant::Rootfs => RunKind::Container,
        cua_image::Variant::Containerdisk => RunKind::Vm,
        cua_image::Variant::Lume => {
            return Err(Error::UnsupportedImage(format!(
                "{reference} is a macOS (Lume) image; macOS runs locally with Lume only"
            )));
        }
    };
    if !kinds.contains(&kind) {
        return Err(Error::UnsupportedImage(format!(
            "{reference} is a {} image and {word} runs {} sandboxes only",
            kind.as_str(),
            kinds
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if !supports_os(caps, supported_oses, &r.os) {
        if supported_oses == ["linux"] {
            return Err(Error::UnsupportedImage(format!(
                "{reference} is a {} image; {word} runs Linux sandboxes only",
                r.os
            )));
        }
        return Err(Error::UnsupportedImage(format!(
            "{reference} is a {} image; {word} runs {} sandboxes only",
            r.os,
            supported_oses.join(", ")
        )));
    }
    let run_arch = r.arch.clone().unwrap_or_else(|| arch.to_string());
    if r.emulated || !caps.arches.contains(&run_arch.as_str()) {
        return Err(Error::UnsupportedImage(format!(
            "{reference} has no {} build ({word} runs {}; the image offers {})",
            caps.arches.join("/"),
            caps.arches.join(", "),
            r.architectures.join(", ")
        )));
    }
    let info = ImageInfo::from(&r);
    Ok((
        ProviderImage {
            reference: r.reference,
            pinned_ref: r.pinned_ref,
            digest: r.digest,
            kind,
            arch: run_arch,
            spacesd: r.spacesd,
        },
        Some(info),
    ))
}

fn unpinned(reference: &str, kind: RunKind, arch: &str) -> ProviderImage {
    ProviderImage {
        reference: reference.to_string(),
        pinned_ref: reference.to_string(),
        digest: String::new(),
        kind,
        arch: arch.to_string(),
        spacesd: None,
    }
}

impl Sandboxes {
    pub(super) async fn create_contrib(&self, o: &CreateOptions) -> Result<Sandbox> {
        let word = o
            .contrib
            .as_deref()
            .filter(|w| !w.is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "a contrib sandbox needs its provider (--on e2b, --on daytona, ...)".into(),
                )
            })?;
        let provider = self.contrib_provider(word)?.clone();
        let caps = provider.capabilities();
        let supported_oses = provider.supported_oses();
        check_request(
            word,
            &caps,
            provider.takes_network_rules(),
            supported_oses,
            o,
        )?;
        provider.check_configured()?;
        let (image, image_info) = resolve_image(word, &caps, supported_oses, o).await?;
        let image_kind = image.kind;
        let mut services = o.all_services();
        // `env` (3211) only for images that carry cua-spacesd (or might).
        if !o.services.contains_key("env") && image.spacesd == Some(false) {
            services.remove("env");
        }
        let mut ports: Vec<u16> = services.values().copied().chain(o.ports.clone()).collect();
        ports.sort_unstable();
        ports.dedup();
        if caps.ports == PortExposure::None {
            services.clear();
            ports.clear();
        }
        let ephemeral = o.name.is_none();
        let name = o
            .name
            .clone()
            .or_else(|| o.ephemeral_name.clone())
            .unwrap_or_else(|| format!("cua-eph-{:08x}", rand_u32()));
        if !o.mounts.is_empty() {
            return Err(Error::Unsupported {
                provider: ProviderKind::Contrib,
                op: "host directories mounted into the guest (local Spaces only)".into(),
            });
        }
        // A GPU type the provider offers (refused before any API call).
        let gpu = match o.gpu.as_deref() {
            None => None,
            Some(g) => Some(
                crate::gpu::GpuSupport {
                    runtime: word.to_string(),
                    options: caps.gpus.clone(),
                    reason: format!("{word} offers no GPU sandboxes through cua"),
                }
                .pick(g)
                .map_err(Error::InvalidArgument)?
                .id
                .clone(),
            ),
        };
        // The token reaches spacesd through the environment only where the
        // platform hands it to the image's entrypoint (including BYOC Direct
        // VMs whose UserData stages `CUA_ENV_TOKEN` even on Windows);
        // elsewhere the driver starts in bootstrap mode and `spacesd()`
        // installs one with `Init`.
        let env_token = contrib_env_token(o, caps.env_to_entrypoint);
        let env = if caps.env_to_entrypoint {
            guest_env(o, env_token.as_deref())
        } else {
            o.env.clone()
        };
        let mut labels = BTreeMap::new();
        labels.insert("cua.managed".to_string(), "true".to_string());
        labels.insert("cua.name".to_string(), name.clone());
        labels.insert("cua.ephemeral".to_string(), ephemeral.to_string());
        let spec = ProviderCreate {
            name: name.clone(),
            image,
            os: effective_os(o).to_ascii_lowercase(),
            cpus: o.cpus,
            memory_mb: o.memory_mb,
            env,
            command: o.command.clone().filter(|c| !c.is_empty()),
            ports,
            ttl: o.ttl,
            labels,
            registry_credentials: o.scoped_credentials(),
            timeout: o.ready_timeout,
            runtime: o.runtime.clone(),
            gpu,
            egress: o.egress.clone(),
            no_network: o.network == NetworkMode::None,
            protect: cua_vmm::network::protects(o.network_settings.as_ref()),
            disk_gb: o.disk_gb,
            cloud_image_id: crate::byoc::normalize_optional_token(
                "cloud_image_id",
                o.cloud_image_id.as_deref(),
            )?,
            instance_type: crate::byoc::normalize_optional_token(
                "instance_type",
                o.instance_type.as_deref(),
            )?,
        };
        let instance = provider.create(&spec).await?;
        let sandbox = Sandbox {
            mgr: self.clone(),
            name: name.clone(),
            ephemeral,
            env_token: env_token.clone(),
            bootstrap_token: Default::default(),
            services: services.clone(),
            image_info: image_info.clone(),
            target: Target::Contrib {
                provider: ContribHandle(provider.clone()),
                instance: instance.clone(),
            },
        };
        if !ephemeral
            && let Err(e) = self.save_contrib_state(
                word,
                &instance,
                o,
                image_kind,
                &services,
                env_token.as_deref(),
                image_info.as_ref(),
            )
        {
            let _ = provider.delete(&instance.id).await;
            return Err(e);
        }
        Ok(sandbox)
    }

    #[allow(clippy::too_many_arguments)]
    fn save_contrib_state(
        &self,
        word: &str,
        instance: &crate::ProviderInstance,
        o: &CreateOptions,
        image_kind: RunKind,
        services: &BTreeMap<String, u16>,
        env_token: Option<&str>,
        image_info: Option<&ImageInfo>,
    ) -> Result<()> {
        let mut extra = Map::new();
        extra.insert(CONTRIB_PROVIDER_KEY.into(), Value::String(word.into()));
        extra.insert(CONTRIB_ID_KEY.into(), Value::String(instance.id.clone()));
        extra.insert("services".into(), serde_json::to_value(services)?);
        if let Some(t) = env_token {
            extra.insert("env_token".into(), Value::String(t.into()));
        }
        if let Some(i) = image_info {
            extra.insert(IMAGE_INFO_KEY.into(), serde_json::to_value(i)?);
        }
        for key in [crate::byoc::DETAIL_RELAY_MACHINE, crate::byoc::DETAIL_PLACE] {
            if let Some(v) = instance.details.get(key) {
                extra.insert(key.into(), Value::String(v.clone()));
            }
        }
        // The provider's public details (never `_`-prefixed private
        // state), so a listing from state shows them without a call.
        let public: Map<String, Value> = instance
            .details
            .iter()
            .filter(|(k, _)| !k.starts_with('_'))
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        if !public.is_empty() {
            extra.insert(DETAILS_KEY.into(), Value::Object(public));
        }
        self.inner.state.save(&SandboxState::Local(LocalState {
            name: instance_name(instance, &o.name),
            runtime_type: word.into(),
            image: registry_image_dict(
                &o.image,
                &o.os,
                Some(if o.kind == Kind::Vm || image_kind == RunKind::Vm {
                    "vm"
                } else {
                    "container"
                }),
            ),
            host: String::new(),
            api_port: ENV_PORT,
            os_type: Some(o.os.clone()),
            memory_mb: Some(o.memory_mb),
            cpu_count: Some(o.cpus),
            status: "running".into(),
            created_at: python_utc_now(),
            extra,
            ..Default::default()
        }))?;
        // The file holds the spacesd token (and the environment may carry
        // secrets): owner-only.
        self.inner
            .state
            .restrict(&instance_name(instance, &o.name))?;
        if let Some(ref clouds) = self.inner.clouds {
            clouds.register_sandbox_state_dir(self.inner.state.dir());
        }
        Ok(())
    }

    pub(super) fn refresh_contrib_state(
        &self,
        name: &str,
        instance: &crate::ProviderInstance,
    ) -> Result<()> {
        let Some(SandboxState::Local(mut state)) = self.inner.state.load(name) else {
            return Err(Error::NotFound(format!(
                "sandbox {name} has no persisted state"
            )));
        };
        state.status = match &instance.status {
            Status::Running => "running".into(),
            Status::Suspended => "suspended".into(),
            Status::Stopped => "stopped".into(),
            Status::Provisioning => "provisioning".into(),
            Status::Unknown(status) => status.clone(),
        };
        state.extra.remove(crate::state::STOP_REASON);
        let public: Map<String, Value> = instance
            .details
            .iter()
            .filter(|(key, _)| !key.starts_with('_'))
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect();
        if public.is_empty() {
            state.extra.remove(DETAILS_KEY);
        } else {
            state
                .extra
                .insert(DETAILS_KEY.into(), Value::Object(public));
        }
        self.inner.state.save(&SandboxState::Local(state))
    }

    /// Reattaches to a persisted contrib sandbox.
    pub(super) async fn connect_contrib(&self, l: LocalState) -> Result<Sandbox> {
        let state = SandboxState::Local(l.clone());
        let (word, id) = contrib_of(&state)
            .map(|(w, i)| (w.to_string(), i.to_string()))
            .ok_or_else(|| Error::InvalidArgument("not a contrib sandbox".into()))?;
        let provider = self.contrib_provider(&word)?.clone();
        provider.check_configured()?;
        let instance = provider.get(&id).await?;
        if instance.status != Status::Running {
            return Err(Error::InvalidArgument(format!(
                "sandbox {} is {:?} on {word}; resume it first",
                l.name, instance.status
            )));
        }
        let services = l
            .extra
            .get("services")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| [("env".to_string(), ENV_PORT)].into());
        Ok(Sandbox {
            mgr: self.clone(),
            name: l.name.clone(),
            ephemeral: false,
            env_token: l
                .extra
                .get("env_token")
                .and_then(Value::as_str)
                .map(str::to_string),
            bootstrap_token: Default::default(),
            services,
            image_info: image_info_of(&l.extra),
            target: Target::Contrib {
                provider: ContribHandle(provider),
                instance,
            },
        })
    }

    /// The provider and id of a persisted contrib sandbox.
    pub(super) fn contrib_target(
        &self,
        s: &SandboxState,
    ) -> Result<(Arc<dyn crate::Provider>, String)> {
        let (word, id) = contrib_of(s).ok_or_else(|| Error::NotFound(s.name().into()))?;
        Ok((self.contrib_provider(word)?.clone(), id.to_string()))
    }
}

fn instance_name(instance: &crate::ProviderInstance, name: &Option<String>) -> String {
    name.clone().unwrap_or_else(|| instance.name.clone())
}
