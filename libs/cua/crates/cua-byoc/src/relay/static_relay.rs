// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Static Relay Mode credential storage (guarded by an in-process mutex and a
//! cross-process advisory file lock `<home>/cloud/.env-tokens.lock`), relay
//! readiness probes, and [`ConnectionRelay`] unifying Account and Static modes.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use cua_host::RelayClient;
use cua_sandbox_core::Error;

use crate::api::Result;
use crate::relay::{Join, RelayAccess, is_fatal};

/// Resolves the [`cua_auth::Store`] for `home`: in test processes or when
/// `home` differs from `cua_auth::cua_home()`, uses a file-backed store under
/// `home` so tests remain hermetic and never touch the user's real vault.
pub(crate) fn secret_store(home: Option<&std::path::Path>) -> cua_auth::Store {
    match home {
        Some(h) if cua_home::is_test_process() || h != cua_auth::cua_home() => {
            cua_auth::Store::File(h.join("credentials.json"))
        }
        _ => cua_auth::Store::from_env(),
    }
}

fn store_err(e: cua_auth::Error) -> Error {
    Error::Io(std::io::Error::other(e.to_string()))
}

fn secret_key(prefix: &str, provider: &str) -> Result<String> {
    let p = provider.trim().to_ascii_lowercase();
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        return Err(Error::InvalidArgument(format!(
            "invalid cloud provider name {provider:?}"
        )));
    }
    Ok(format!("{prefix}{p}"))
}

pub(crate) fn load_static_relay_token(
    home: Option<&std::path::Path>,
    provider: &str,
) -> Result<Option<crate::api::Secret>> {
    let key = secret_key("byoc-relay-token-", provider)?;
    let bytes = secret_store(home).load_secret(&key).map_err(store_err)?;
    Ok(bytes.and_then(|b| {
        String::from_utf8(b)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(crate::api::Secret::new)
    }))
}

pub(crate) fn save_static_relay_token(
    home: Option<&std::path::Path>,
    provider: &str,
    token: &str,
) -> Result<()> {
    let key = secret_key("byoc-relay-token-", provider)?;
    secret_store(home)
        .save_secret(&key, token.trim().as_bytes())
        .map_err(store_err)
}

pub(crate) fn clear_static_relay_token(home: Option<&std::path::Path>, provider: &str) -> bool {
    let Ok(key) = secret_key("byoc-relay-token-", provider) else {
        return false;
    };
    secret_store(home).clear_secret(&key).unwrap_or(false)
}

static ENV_TOKENS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_env_tokens_file(home: Option<&std::path::Path>) -> Result<std::fs::File> {
    let dir = match home {
        Some(h) => h.join("cloud"),
        None => cua_auth::cua_home().join("cloud"),
    };
    std::fs::create_dir_all(&dir).map_err(Error::Io)?;
    let lock_path = dir.join(".env-tokens.lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let lock = opts.open(&lock_path).map_err(Error::Io)?;
    lock.lock().map_err(Error::Io)?;
    Ok(lock)
}

fn read_env_tokens_map(store: &cua_auth::Store, key: &str) -> Result<BTreeMap<String, String>> {
    let Some(bytes) = store.load_secret(key).map_err(store_err)? else {
        return Ok(BTreeMap::new());
    };
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

fn write_env_tokens_map(
    store: &cua_auth::Store,
    key: &str,
    map: &BTreeMap<String, String>,
) -> Result<()> {
    if map.is_empty() {
        let _ = store.clear_secret(key);
        return Ok(());
    }
    let bytes = serde_json::to_vec(map).map_err(|e| Error::Io(std::io::Error::other(e)))?;
    store.save_secret(key, &bytes).map_err(store_err)
}

pub(crate) fn save_env_token(
    home: Option<&std::path::Path>,
    provider: &str,
    machine_id: &str,
    token: &str,
) -> Result<()> {
    let key = secret_key("byoc-env-tokens-", provider)?;
    let _g = ENV_TOKENS_LOCK.lock().expect("env tokens lock");
    let _fl = lock_env_tokens_file(home)?;
    let store = secret_store(home);
    let mut map = read_env_tokens_map(&store, &key)?;
    map.insert(machine_id.to_string(), token.to_string());
    write_env_tokens_map(&store, &key, &map)
}

pub(crate) fn load_env_token(
    home: Option<&std::path::Path>,
    provider: &str,
    machine_id: &str,
) -> Result<Option<String>> {
    let key = secret_key("byoc-env-tokens-", provider)?;
    let _g = ENV_TOKENS_LOCK.lock().expect("env tokens lock");
    let _fl = lock_env_tokens_file(home)?;
    let store = secret_store(home);
    let map = read_env_tokens_map(&store, &key)?;
    Ok(map.get(machine_id).cloned())
}

pub(crate) fn remove_env_token(
    home: Option<&std::path::Path>,
    provider: &str,
    machine_id: &str,
) -> Result<()> {
    let key = secret_key("byoc-env-tokens-", provider)?;
    let _g = ENV_TOKENS_LOCK.lock().expect("env tokens lock");
    let _fl = lock_env_tokens_file(home)?;
    let store = secret_store(home);
    let mut map = read_env_tokens_map(&store, &key)?;
    if map.remove(machine_id).is_some() {
        write_env_tokens_map(&store, &key, &map)?;
    }
    Ok(())
}

pub(crate) fn clear_env_tokens(home: Option<&std::path::Path>, provider: &str) -> Result<bool> {
    let key = secret_key("byoc-env-tokens-", provider)?;
    let _g = ENV_TOKENS_LOCK.lock().expect("env tokens lock");
    let _fl = lock_env_tokens_file(home)?;
    secret_store(home).clear_secret(&key).map_err(store_err)
}

/// How one cloud connection talks to its relay: Account Relay Mode (account
/// bearer + machine directory) or Static Relay Mode (shared registration token
/// + per-sandbox environment tokens).
#[derive(Clone)]
pub enum ConnectionRelay {
    Account(RelayAccess),
    Static {
        relay_url: String,
        relay_token: Option<crate::api::Secret>,
    },
}

impl ConnectionRelay {
    /// Resolves the relay for creating a new sandbox on `conn`, validating the
    /// static relay URL and registration token before any cloud call.
    pub fn for_create(
        conn: &crate::model::Connection,
        default_relay: &RelayAccess,
        home: Option<&std::path::Path>,
        provider: &str,
        title: &str,
    ) -> Result<Self> {
        if conn.is_static_relay() {
            let relay_url = conn
                .relay_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    Error::Cloud(format!(
                        "{title} is connected in Static Relay Mode, but no relay URL is recorded; \
                         reconnect with `cua cloud connect {provider} --relay-mode static \
                         --relay-url <URL> --relay-token-stdin`"
                    ))
                })?
                .to_string();
            let relay_token = load_static_relay_token(home, provider)?.ok_or_else(|| {
                Error::Cloud(format!(
                    "{title} is connected in Static Relay Mode, but its relay token is missing \
                     from the credential store; reconnect with `cua cloud connect {provider} \
                     --relay-mode static --relay-url {relay_url} --relay-token-stdin`"
                ))
            })?;
            return Ok(ConnectionRelay::Static {
                relay_url,
                relay_token: Some(relay_token),
            });
        }
        let url = conn.effective_relay_url(&default_relay.url);
        Ok(ConnectionRelay::Account(default_relay.rebind(url)?))
    }

    /// Resolves the relay for operating on an existing sandbox (`connect_options`,
    /// `start`, `endpoint`, `forget_machine`, `sweep`).
    pub fn for_connection(
        conn: &crate::model::Connection,
        default_relay: &RelayAccess,
    ) -> Result<Self> {
        if conn.is_static_relay() {
            let relay_url = conn
                .relay_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    Error::Cloud(format!(
                        "{} is connected in Static Relay Mode, but no relay URL is recorded; \
                         reconnect with `cua cloud connect {} --relay-mode static \
                         --relay-url <URL> --relay-token-stdin`",
                        conn.provider, conn.provider
                    ))
                })?
                .to_string();
            return Ok(ConnectionRelay::Static {
                relay_url,
                relay_token: None,
            });
        }
        let url = conn.effective_relay_url(&default_relay.url);
        Ok(ConnectionRelay::Account(default_relay.rebind(url)?))
    }

    /// Resolves the relay for sweeping orphaned relay machines when a
    /// connection or account relay may be absent.
    pub fn for_optional(
        conn: Option<&crate::model::Connection>,
        default_relay: Option<&RelayAccess>,
    ) -> Option<Self> {
        match (conn, default_relay) {
            (Some(c), _) if c.is_static_relay() => Some(ConnectionRelay::Static {
                relay_url: c
                    .relay_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .unwrap_or_default()
                    .to_string(),
                relay_token: None,
            }),
            (Some(c), Some(r)) => Some(
                Self::for_connection(c, r).unwrap_or_else(|_| ConnectionRelay::Account(r.clone())),
            ),
            (None, Some(r)) => Some(ConnectionRelay::Account(r.clone())),
            (_, None) => None,
        }
    }

    /// Base relay URL.
    pub fn url(&self) -> &str {
        match self {
            ConnectionRelay::Account(r) => &r.url,
            ConnectionRelay::Static { relay_url, .. } => relay_url,
        }
    }

    /// `<relay>/m/<machine>`.
    pub fn machine_url(&self, machine: &str) -> String {
        format!("{}/m/{machine}", self.url().trim_end_matches('/'))
    }

    /// Registers a relay machine (Account mode) or mints and saves a per-sandbox
    /// `env_token` (Static mode). Returns `(join, static_env_token)`.
    pub async fn prepare_join(
        &self,
        store: &crate::state::Store,
        provider: &str,
        machine: &str,
        sandbox_name: &str,
        meta: BTreeMap<String, String>,
        explicit_env_token: Option<&str>,
    ) -> Result<(Join, Option<String>)> {
        match self {
            ConnectionRelay::Account(relay) => {
                let join = relay.register_with(machine, sandbox_name, meta).await?;
                if let Err(e) = relay.online(machine).await
                    && is_fatal(&e)
                {
                    self.forget_machine(store, provider, machine).await;
                    return Err(e);
                }
                Ok((join, None))
            }
            ConnectionRelay::Static {
                relay_url,
                relay_token,
            } => {
                let tok = relay_token.as_ref().ok_or_else(|| {
                    Error::Cloud(format!("{provider}: static relay token not loaded"))
                })?;
                let env_token = explicit_env_token
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        format!(
                            "{:016x}{:016x}",
                            rand::random::<u64>(),
                            rand::random::<u64>()
                        )
                    });
                save_env_token(store.home().as_deref(), provider, machine, &env_token)?;
                Ok((
                    Join {
                        relay_url: relay_url.clone(),
                        machine_id: machine.to_string(),
                        machine_token: tok.expose().to_string(),
                        jwks_json: String::new(),
                        owner: String::new(),
                        owner_email: String::new(),
                    },
                    Some(env_token),
                ))
            }
        }
    }

    /// Waits until `machine` is reachable on this relay.
    ///
    /// Shared by both sandbox creation (`CloudSandboxes::create`) and resume
    /// (`CloudSandboxes::start`). Account mode keeps [`RelayAccess::wait_online`]
    /// unchanged; Static mode uses [`wait_static_online`].
    pub async fn wait_online<F, Fut>(
        &self,
        home: Option<&std::path::Path>,
        provider: &str,
        machine: &str,
        env_token: Option<&str>,
        timeout: Duration,
        alive: F,
    ) -> Result<()>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        match self {
            ConnectionRelay::Account(relay) => relay.wait_online(machine, timeout, alive).await,
            ConnectionRelay::Static { .. } => {
                let owned_tok;
                let tok = match env_token {
                    Some(t) => t,
                    None => {
                        owned_tok = load_env_token(home, provider, machine)?.ok_or_else(|| {
                            Error::Cloud(format!(
                                "{provider}: environment token for static relay machine {machine} \
                                 is missing from the credential store"
                            ))
                        })?;
                        &owned_tok
                    }
                };
                wait_static_online(
                    provider,
                    machine,
                    &self.machine_url(machine),
                    tok,
                    timeout,
                    alive,
                )
                .await
            }
        }
    }

    /// Connect options for reaching `machine`'s `cua-spacesd` through this relay.
    pub fn connect_options(
        &self,
        home: Option<&std::path::Path>,
        provider: &str,
        machine: &str,
    ) -> Result<cua_spacesd_client::ConnectOptions> {
        match self {
            ConnectionRelay::Account(relay) => relay.connect_options(machine),
            ConnectionRelay::Static { .. } => {
                let mut opts =
                    cua_spacesd_client::ConnectOptions::parse(&self.machine_url(machine))
                        .map_err(|e| Error::InvalidArgument(e.to_string()))?;
                opts.gateway = None;
                opts.token = load_env_token(home, provider, machine)?;
                Ok(opts)
            }
        }
    }

    /// Best-effort cleanup of `machine`: deletes the per-sandbox `env_token`
    /// (Static) or forgets on the relay, queueing an orphaned record on error (Account).
    pub async fn forget_machine(&self, store: &crate::state::Store, provider: &str, machine: &str) {
        match self {
            ConnectionRelay::Static { .. } => {
                let _ = remove_env_token(store.home().as_deref(), provider, machine);
            }
            ConnectionRelay::Account(relay) => {
                if let Err(e) = relay.forget(machine).await {
                    tracing::warn!(machine, "relay machine left for the sweeper: {e}");
                    let _ = store.record(crate::model::Resource {
                        provider: provider.into(),
                        id: machine.into(),
                        resource_type: crate::model::RELAY_MACHINE.into(),
                        name: machine.into(),
                        machine: machine.into(),
                        created: crate::model::now(),
                        state: "orphaned".into(),
                        ..Default::default()
                    });
                }
            }
        }
    }

    /// Removes `machine` from the relay (Account) or clears its `env_token` (Static).
    pub async fn forget_or_err(
        &self,
        home: Option<&std::path::Path>,
        provider: &str,
        machine: &str,
    ) -> Result<()> {
        match self {
            ConnectionRelay::Static { .. } => {
                let _ = remove_env_token(home, provider, machine);
                Ok(())
            }
            ConnectionRelay::Account(relay) => relay.forget(machine).await,
        }
    }

    /// Cleans up or queues relay-machine cleanup after a swept VM is deleted.
    pub fn cleanup_deleted_machine(
        conn: &crate::model::Connection,
        store: &crate::state::Store,
        provider: &str,
        machine: &str,
        now: u64,
    ) {
        Self::cleanup_deleted_machine_for_resource(conn, store, provider, machine, None, now);
    }

    pub(crate) fn cleanup_deleted_machine_for_resource(
        conn: &crate::model::Connection,
        store: &crate::state::Store,
        provider: &str,
        machine: &str,
        deleted_resource_id: Option<&str>,
        now: u64,
    ) {
        if conn.is_static_relay() {
            let _ = remove_env_token(store.home().as_deref(), provider, machine);
        } else {
            let mut extra = BTreeMap::new();
            if let Some(id) = deleted_resource_id.map(str::trim).filter(|s| !s.is_empty()) {
                extra.insert("deleted_resource_id".into(), id.to_string());
            }
            let _ = store.record(crate::model::Resource {
                provider: provider.into(),
                id: machine.into(),
                resource_type: crate::model::RELAY_MACHINE.into(),
                name: machine.into(),
                machine: machine.into(),
                created: now,
                state: "orphaned".into(),
                extra,
                ..Default::default()
            });
        }
    }
}

/// Probes `GET /v1/info` on a relay URL and checks mode compatibility.
pub(crate) async fn probe_relay_check(
    url: &str,
    mode: cua_sandbox_core::byoc::RelayMode,
) -> cua_sandbox_core::byoc::CloudCheck {
    let client = match RelayClient::new(url) {
        Ok(c) => c,
        Err(e) => {
            return cua_sandbox_core::byoc::CloudCheck {
                name: "relay".into(),
                ok: false,
                detail: format!("invalid relay URL {url}: {e}"),
            };
        }
    };
    match client.info().await {
        Ok(info) => match mode {
            cua_sandbox_core::byoc::RelayMode::Static => {
                if info.static_tokens {
                    cua_sandbox_core::byoc::CloudCheck {
                        name: "relay".into(),
                        ok: true,
                        detail: format!("Static Relay Mode at {url}"),
                    }
                } else {
                    cua_sandbox_core::byoc::CloudCheck {
                        name: "relay".into(),
                        ok: false,
                        detail: format!(
                            "relay at {url} does not accept static tokens (`static_tokens: false`)"
                        ),
                    }
                }
            }
            cua_sandbox_core::byoc::RelayMode::Account => {
                if info.account_auth {
                    cua_sandbox_core::byoc::CloudCheck {
                        name: "relay".into(),
                        ok: true,
                        detail: format!("Account Relay Mode at {url}"),
                    }
                } else {
                    cua_sandbox_core::byoc::CloudCheck {
                        name: "relay".into(),
                        ok: false,
                        detail: format!(
                            "relay at {url} does not accept account auth (`account_auth: false`)"
                        ),
                    }
                }
            }
        },
        Err(e) => cua_sandbox_core::byoc::CloudCheck {
            name: "relay".into(),
            ok: false,
            detail: format!("relay at {url} unreachable: {e}"),
        },
    }
}

const STATIC_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STATIC_POLL_PROMPT_SLEEP: Duration = Duration::from_secs(1);
const STATIC_POLL_SLOW_SLEEP: Duration = Duration::from_secs(2);
const STATIC_SLOW_PROBE_THRESHOLD: Duration = Duration::from_secs(1);
const STATIC_ALIVE_INTERVAL: Duration = Duration::from_secs(8);

/// Waits until a Static Relay Mode machine answers authenticated
/// `GetCapabilities` through `<relay_url>/m/<machine_id>` with `Bearer <env_token>`.
///
/// Used by both sandbox creation (`CloudSandboxes::create`) and resume
/// (`CloudSandboxes::start`, via [`ConnectionRelay::wait_online`]). Account Relay
/// Mode keeps its separate cadence in [`RelayAccess::wait_online`].
///
/// Fails fast on `Unauthenticated` (wrong or rejected `env_token`). Prompt
/// offline probe failures (`< 1s`) sleep `1s` before retrying; slow probes
/// (`>= 1s`) sleep `2s` so sluggish links do not receive extra poll traffic.
/// Cloud `alive()` checks run on the first failure and at most once every `8s`
/// of elapsed time rather than scaling with retry count. Both probes and
/// `alive()` are bounded to the remaining online budget, and no extra probe
/// starts once the deadline is reached.
///
/// See `libs/cua/crates/cua-byoc/docs/windows-launch-timing.md` for how these
/// client tracing stages correlate with guest `boot.log` timestamps.
pub(crate) async fn wait_static_online<F, Fut>(
    provider: &str,
    machine: &str,
    machine_url: &str,
    env_token: &str,
    timeout: Duration,
    alive: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut base_opts = cua_spacesd_client::ConnectOptions::parse(machine_url)
        .map_err(|e| Error::InvalidArgument(e.to_string()))?;
    base_opts.gateway = None;
    base_opts.token = Some(env_token.to_string());
    base_opts.probe = true;
    base_opts.probe_timeout = STATIC_PROBE_TIMEOUT;
    wait_static_online_with(
        provider,
        machine,
        machine_url,
        timeout,
        move |remaining| {
            let mut opts = base_opts.clone();
            opts.probe_timeout = opts.probe_timeout.min(remaining);
            opts.connect_timeout = opts.connect_timeout.min(remaining);
            async move {
                cua_spacesd_client::SpacesdClient::connect(opts)
                    .await
                    .map(|_| ())
            }
        },
        alive,
    )
    .await
}

async fn wait_static_online_with<P, PFut, F, Fut>(
    provider: &str,
    machine: &str,
    machine_url: &str,
    timeout: Duration,
    mut probe: P,
    mut alive: F,
) -> Result<()>
where
    P: FnMut(Duration) -> PFut,
    PFut: Future<Output = std::result::Result<(), cua_spacesd_client::Error>>,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    use tokio::time::{Instant, sleep_until, timeout_at};

    let start = Instant::now();
    let deadline = start + timeout;
    let mut next_alive = start;
    let mut attempts = 0u32;
    let mut alive_checks = 0u32;
    let mut last_error = None;

    tracing::info!(
        stage = "static_relay_wait_start",
        provider,
        machine,
        timeout_ms = timeout.as_millis() as u64,
        "waiting for authenticated GetCapabilities"
    );

    // Use the same absolute deadline for both transports and the cloud check.
    // A failed probe's backoff includes the time spent checking the instance.
    let completed = loop {
        let started = Instant::now();
        if started >= deadline {
            break None;
        }
        attempts += 1;
        let response = timeout_at(deadline, probe(deadline - started)).await;
        let ended = Instant::now();
        if ended >= deadline {
            break None;
        }
        match response {
            Ok(Ok(())) => break Some(("ok", Ok(()))),
            Ok(Err(cua_spacesd_client::Error::Unauthenticated(detail))) => {
                let error = Error::Cloud(format!(
                    "static relay rejected environment token at {machine_url}: {detail}"
                ));
                break Some(("unauthenticated", Err(error)));
            }
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => break None,
        }

        let delay = if ended - started >= STATIC_SLOW_PROBE_THRESHOLD {
            STATIC_POLL_SLOW_SLEEP
        } else {
            STATIC_POLL_PROMPT_SLEEP
        };
        if ended >= next_alive {
            alive_checks += 1;
            match timeout_at(deadline, alive()).await {
                Ok(Ok(())) => next_alive = Instant::now() + STATIC_ALIVE_INTERVAL,
                Ok(Err(error)) => break Some(("instance_dead", Err(error))),
                Err(_) => break None,
            }
        }
        sleep_until(deadline.min(ended + delay)).await;
    };

    let (outcome, result) = completed.unwrap_or_else(|| {
        let suffix = last_error
            .map(|e| format!(" (last error: {e})"))
            .unwrap_or_default();
        let error = Error::Timeout(format!(
            "{machine_url} did not become reachable over the static relay within {}s{suffix}",
            timeout.as_secs()
        ));
        ("timeout", Err(error))
    });
    let stage = if result.is_ok() {
        "static_relay_first_observed_success"
    } else {
        "static_relay_wait_end"
    };
    tracing::info!(
        stage,
        provider,
        machine,
        attempts,
        alive_checks,
        outcome,
        elapsed_ms = start.elapsed().as_millis() as u64,
        "static relay readiness check finished"
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_tokens_concurrent_writers_preserve_all_entries_and_create_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let h = home.clone();
                std::thread::spawn(move || {
                    for i in 0..8 {
                        let id = format!("cloud-t{t}-{i}");
                        let tok = format!("tok-{t}-{i}");
                        save_env_token(Some(&h), "aliyun-ecs", &id, &tok).unwrap();
                    }
                })
            })
            .collect();
        for th in threads {
            th.join().unwrap();
        }
        assert!(
            home.join("cloud").join(".env-tokens.lock").exists(),
            "cross-process advisory lock file must be created"
        );
        for t in 0..8 {
            for i in 0..8 {
                let id = format!("cloud-t{t}-{i}");
                let want = format!("tok-{t}-{i}");
                assert_eq!(
                    load_env_token(Some(&home), "aliyun-ecs", &id).unwrap(),
                    Some(want),
                    "lost concurrent write for {id}"
                );
            }
        }
        remove_env_token(Some(&home), "aliyun-ecs", "cloud-t0-0").unwrap();
        assert_eq!(
            load_env_token(Some(&home), "aliyun-ecs", "cloud-t0-0").unwrap(),
            None
        );
        assert!(clear_env_tokens(Some(&home), "aliyun-ecs").unwrap());
        assert_eq!(
            load_env_token(Some(&home), "aliyun-ecs", "cloud-t1-1").unwrap(),
            None
        );
    }

    #[test]
    fn for_connection_rejects_static_connection_without_relay_url() {
        let default_relay = RelayAccess::new(
            "https://relay.cua.ai",
            std::sync::Arc::new(cua_host::relay::StaticToken("unused".into())),
        );
        let mut conn = crate::model::Connection {
            provider: "aliyun-ecs".into(),
            ..Default::default()
        };
        conn.relay_mode = Some(cua_sandbox_core::byoc::RelayMode::Static);
        let err = match ConnectionRelay::for_connection(&conn, &default_relay) {
            Ok(_) => panic!("expected static connection without relay_url to fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, Error::Cloud(ref m) if m.contains("no relay URL is recorded")),
            "unexpected error: {err:?}"
        );
        assert!(matches!(
            ConnectionRelay::for_optional(Some(&conn), Some(&default_relay)),
            Some(ConnectionRelay::Static { .. })
        ));
    }

    fn transient_probe_err() -> cua_spacesd_client::Error {
        cua_spacesd_client::Error::SpacesdNotAvailable {
            endpoint: "https://relay.secret.internal/m/cloud-test".into(),
            reason: "HTTP 502 Bad Gateway: secret_backend_detail".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn static_retries_depend_on_probe_latency_and_stop_on_success() {
        let start = tokio::time::Instant::now();
        let mut attempts = Vec::new();
        let mut checks = 0;
        wait_static_online_with(
            "aliyun-ecs",
            "vm",
            "https://relay.example/m/vm",
            Duration::from_secs(10),
            |_| {
                attempts.push(start.elapsed().as_millis());
                let attempt = attempts.len();
                async move {
                    match attempt {
                        1 => tokio::time::sleep(Duration::from_millis(50)).await,
                        2 => tokio::time::sleep(Duration::from_millis(1500)).await,
                        _ => return Ok(()),
                    }
                    Err(transient_probe_err())
                }
            },
            || {
                checks += 1;
                async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        // The cloud check fits inside the first retry delay.
        assert_eq!(attempts, [0, 1050, 4550]);
        assert_eq!(checks, 1);
        assert_eq!(start.elapsed().as_millis(), 4550);
    }

    #[tokio::test(start_paused = true)]
    async fn cloud_liveness_is_independent_of_probe_count_and_stops_at_deadline() {
        for budget in [0, 20_000, 20_500] {
            let start = tokio::time::Instant::now();
            let mut probes = 0;
            let mut checks = Vec::new();
            let err = wait_static_online_with(
                "aliyun-ecs",
                "vm",
                "https://relay.example/m/vm",
                Duration::from_millis(budget),
                |_| {
                    probes += 1;
                    async { Err(transient_probe_err()) }
                },
                || {
                    checks.push(start.elapsed().as_secs());
                    async { Ok(()) }
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, Error::Timeout(_)), "{err:?}");
            assert_eq!(start.elapsed(), Duration::from_millis(budget));
            assert_eq!(probes, budget.div_ceil(1000));
            if budget == 0 {
                assert!(checks.is_empty());
            } else {
                assert_eq!(checks, [0, 8, 16]);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn static_authentication_and_dead_instances_fail_immediately() {
        let start = tokio::time::Instant::now();
        let auth = wait_static_online_with(
            "aliyun-ecs",
            "vm",
            "https://relay.example/m/vm",
            Duration::from_secs(30),
            |_| async {
                Err(cua_spacesd_client::Error::Unauthenticated(
                    cua_spacesd_client::ErrorDetails {
                        code: 16,
                        message: "rejected".into(),
                        metadata: Default::default(),
                    },
                ))
            },
            || async { panic!("authentication refusal must skip the cloud check") },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(auth, Error::Cloud(ref m) if m.contains("static relay rejected environment token"))
        );
        let dead = wait_static_online_with(
            "aliyun-ecs",
            "vm",
            "https://relay.example/m/vm",
            Duration::from_secs(30),
            |_| async { Err(transient_probe_err()) },
            || async { Err(Error::Cloud("instance stopped".into())) },
        )
        .await
        .unwrap_err();
        assert!(matches!(dead, Error::Cloud(ref m) if m == "instance stopped"));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn static_probe_and_cloud_check_share_one_deadline() {
        for slow_cloud in [false, true] {
            let start = tokio::time::Instant::now();
            let mut budgets = Vec::new();
            let err = wait_static_online_with(
                "aliyun-ecs",
                "vm",
                "https://relay.example/m/vm",
                Duration::from_millis(1500),
                |remaining| {
                    budgets.push(remaining.as_millis());
                    let first = budgets.len() == 1;
                    async move {
                        if first {
                            return Err(transient_probe_err());
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        Ok(())
                    }
                },
                || async {
                    if slow_cloud {
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, Error::Timeout(_)), "{err:?}");
            assert_eq!(start.elapsed().as_millis(), 1500);
            if slow_cloud {
                assert_eq!(budgets, [1500]);
            } else {
                assert_eq!(budgets, [1500, 500]);
            }
        }
    }
}
